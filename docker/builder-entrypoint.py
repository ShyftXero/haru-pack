#!/opt/venv/bin/python
"""haru-pack builder image entrypoint — a stable, documented CLI for offline sidecar builds.

This wraps `haru build` with a predictable input/output naming contract so a caller can drive the
image over the host docker socket. It stays deliberately close to raw `haru`: one `haru build` per
requested target, no hidden behaviour and no names baked in for any one consumer.

CONTRACT (see docs/BUILDER-IMAGE.md for the full reference)

    docker run --rm --network none \
        -v <in>:/in:ro -v <out>:/out [-v <key>:/signing/key:ro] \
        ghcr.io/shyftxero/haru-pack-builder@sha256:... \
        --target windows-x86_64[,linux-x86_64] \
        --script app.py [--name app] \
        --mode unsigned|self-signed

    --target is allow-listed to {windows-x86_64, linux-x86_64}; anything else exits 2 before a
    build starts. --mode cert-file is REFUSED (exit 2): this image cannot Authenticode-sign, and
    a cert-file run would otherwise emit an UNSIGNED PE while exiting 0.

INPUT -> OUTPUT MAPPING

    The input script is chosen by name, not by a baked-in table:

      --script NAME            input basename for EVERY target (default: main.py)
      --script-for TARGET=FILE  override the input for one target (repeatable)

    The output is the input script's STEM plus a per-target suffix, written to /out:

      target           suffix              example: --script app.py
      windows-x86_64   .exe                app.exe
      linux-x86_64     .linux-x86_64       app.linux-x86_64

    --name NAME overrides the stem for every target, so --name app with those two targets writes
    app.exe and app.linux-x86_64 regardless of the input filename. --name is validated as a bare,
    conservative basename (letters, digits, '.', '-', '_'; no '/', no '..').

EXIT CODES

    0  every requested target built (and, for self-signed, verified)
    2  usage / configuration error (--target not in the allow-list, --script / --script-for /
       --name not a bare safe basename, an input — default or override — that is not a plain
       regular file inside /in (a symlink to the key, a symlink loop, a hard link, or one swapped
       under us mid-build), --in/--out pointed into /signing, no input script in /in, --mode
       self-signed with no readable 0600 key, --mode cert-file at all, bad --tier)
    1  a `haru build` or `haru verify` failed for a target (its stderr is shown)

OFFLINE: the image seeds the per-build uv into a file:// mirror (HARUPACK_UV_BASE) and sets
HARUPACK_CC=system, so the default and thin tiers build with the network disabled. thick also
needs a seeded Python mirror, which this image does not carry — build thick elsewhere.
"""
from __future__ import annotations

import argparse
import errno
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

_OFFLINE_TIERS = ("thin", "default")
DEFAULT_KEY = "/signing/key"
# Generic default input, used when neither --script nor a matching --script-for is given. It is a
# conventional entrypoint name, not tied to any one consumer; override it with --script.
DEFAULT_SCRIPT = "main.py"

# The only targets this image can build offline: they are the SEED_TARGETS whose uv asset the
# image mirrors (docker/builder.env). Anything else either has no seeded uv or cannot be built
# here, so it is refused up front (exit 2) — BEFORE any `haru build` runs, so a traversal payload
# like `linux-x86_64/../../etc` never reaches haru's output-dir creation.
ALLOWED_TARGETS = ("windows-x86_64", "linux-x86_64")

# A conservative output basename: letters/digits/dot/dash/underscore, not starting with a dot or
# dash. Used to validate --name (which becomes the output stem). It forbids '/', whitespace and
# shell metacharacters, so the output can only ever be one plain file inside /out.
_SAFE_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")


def _say(msg: str) -> None:
    print(f"haru-builder: {msg}", flush=True)


def _err(msg: str) -> None:
    print(f"haru-builder: {msg}", file=sys.stderr, flush=True)


def _split_target(t: str) -> tuple[str, str]:
    """'windows-x86_64' -> ('windows', 'x86_64'). Bare 'windows' is uv's/haru's x86_64 alias."""
    if "-" in t:
        os_, _, arch = t.partition("-")
        return os_, arch
    return t, "x86_64"


def _target_suffix(target: str) -> str:
    """The output extension for a target: '.exe' for Windows, '.linux-x86_64' for the Linux target,
    '.<os>-<arch>' (plus '.exe' on Windows) for any other allow-listed target added later."""
    os_, _arch = _split_target(target)
    if target in ("windows-x86_64", "windows"):
        return ".exe"
    if target == "linux-x86_64":
        return ".linux-x86_64"
    suffix = f".{target}"
    if os_ == "windows":
        suffix += ".exe"
    return suffix


def _output_name(target: str, in_name: str, name_override: str) -> str:
    """Output basename: the input script's stem (or --name) plus the per-target suffix.

    `app.py` -> `app.exe` / `app.linux-x86_64`; `--name app` -> the same regardless of the input
    filename. Both the stem (a validated --name, or the stem of a bare --script filename) and the
    suffix (ours) are free of path separators, so the result is always one plain file inside /out;
    the assert is defense in depth, not a reachable path.
    """
    stem = name_override or Path(in_name).stem
    out = stem + _target_suffix(target)
    if out != Path(out).name or out in ("", ".", ".."):
        raise ValueError(f"refusing unsafe output name {out!r}")
    return out


def _is_safe_basename(s: str) -> bool:
    """True if s is a bare, conservative output basename: non-empty, no '/', no '..', matching
    _SAFE_NAME. Used to validate --name."""
    return (bool(s) and ".." not in s and s not in (".", "..")
            and s == Path(s).name and bool(_SAFE_NAME.match(s)))


def _is_bare_filename(s: str) -> bool:
    """True if s is a bare input filename inside /in (no '/', no '..' component, not '.'/'..').

    This is the early, name-level guard with a clear message. The REAL confinement — that the
    input is a real, regular file whose real path sits in /in — is enforced in `_find_input`.
    """
    return bool(s) and s == Path(s).name and s not in (".", "..")


class InputEscape(Exception):
    """An input is present but can't be safely used as a confined, regular file.

    Raised by `_find_input` when the chosen input — the `--script` default or a `--script-for`
    override — cannot be pinned to a real, regular file whose real path sits directly in `in_dir`:
    it resolves out of the mount (e.g. a symlink to `/signing/key`), its path can't be resolved (a
    symlink loop), it is swapped to a symlink between the confinement check and the open (a swap
    race), or it is a hard link that could alias a file outside the mount. Refusing loudly (exit 2)
    stops a planted input from handing the signing key — or anything else outside `/in` — to
    `haru build` and packing it into the shipped binary with exit 0 (PR #88 review r2 finding 1
    and r3 finding 1).
    """

    def __init__(self, name: str, detail: str) -> None:
        self.name = name
        self.detail = detail
        super().__init__(f"{name!r}: {detail}")


def _find_input(in_dir: Path, script: str) -> tuple[int, str] | None:
    """Open `script` if it is a regular file CONFINED to in_dir; None if it is absent.

    Returns an `(fd, name)` pair: an OS file descriptor opened read-only on the confined input,
    plus the input's own name (the lookup basename, not the resolved target of an in-/in symlink).
    The caller copies the bytes FROM that fd into a private temp dir and builds from the copy, so
    the file haru compiles is pinned the instant it is validated — a later swap of the /in dentry
    can't change it (PR #88 review r3 finding 1).

    This is the single confinement gate: both the `--script` default and a `--script-for` override
    funnel the resolved basename through here, so one rule covers them. The input is accepted only
    if its REAL path (symlinks resolved) sits directly in in_dir AND it opens O_NOFOLLOW as a
    regular file with a single link. An input that is present but escapes in_dir (a symlink to
    `/signing/key`, say), can't be resolved (a symlink loop), is swapped to a symlink under us
    (ELOOP on open), or is a hard link raises `InputEscape` rather than being silently accepted. A
    present-but-confined input that is not a regular file (e.g. a directory) is treated as absent.
    """
    in_real = in_dir.resolve()
    name = script
    p = in_dir / name
    if not (p.is_symlink() or p.exists()):
        return None  # absent
    try:
        resolved = p.resolve()
    except (OSError, RuntimeError) as e:
        # py3.12's resolve() raises RuntimeError on a symlink loop; OSError covers other
        # resolution failures. Refuse with the documented rc 2, not an uncaught traceback.
        raise InputEscape(name, f"cannot be resolved ({e})") from e
    if resolved.parent != in_real:
        raise InputEscape(name, f"resolves to {resolved}, outside the input dir {in_real}")
    if not resolved.is_file():
        return None  # present and confined but not a regular file (e.g. a directory): absent
    # Open the RESOLVED real file WITHOUT following a final symlink, so check and read land on one
    # inode. If the dentry was swapped to a symlink (to the key, say) between the check above and
    # here, O_NOFOLLOW fails with ELOOP and we refuse. O_NONBLOCK keeps a fifo from blocking.
    try:
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOENT):
            raise InputEscape(
                name, "was replaced after the confinement check (symlink swap race?)") from e
        raise InputEscape(name, f"could not be opened ({e})") from e
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None  # swapped to a non-regular file under us: treat as absent, like a directory
    if st.st_nlink > 1:
        # A hard link is a regular file whose real path is inside in_dir, so it slips past the
        # checks above; refuse it here. It could alias a file outside the mount (the signing key) —
        # including as the swap target of a race that O_NOFOLLOW can't see, since a hard link is
        # not a symlink. Can't happen in-container (/in is :ro and a cross-mount link() is EXDEV);
        # cheap defense in depth all the same.
        os.close(fd)
        raise InputEscape(name, "is a hard link (st_nlink > 1); refusing — a hard link can "
                                "alias a file outside the mount, e.g. the signing key")
    return fd, name


def _key_is_safe(key: Path) -> bool:
    """haru refuses a group/other-readable Ed25519 key; pre-check so the message is clear."""
    mode = key.stat().st_mode
    return not (mode & (stat.S_IRWXG | stat.S_IRWXO))


def _build_one(in_dir: Path, out_dir: Path, target: str, mode: str, tier: str,
               key: str, script: str, name_override: str, verify: bool) -> int:
    try:
        found = _find_input(in_dir, script)
    except InputEscape as e:
        _err(f"[{target}] input {e.name!r} refused: {e.detail}. Inputs must be real files "
             f"inside the /in mount.")
        return 2
    if found is None:
        _err(f"[{target}] no input script {script!r} in {in_dir}. Put it in /in, pass a different "
             f"--script, or set a per-target --script-for {target}=<file>.")
        return 2
    fd, in_name = found

    # Copy the opened input into a private 0700 temp dir (mkdtemp) under its own name and build from
    # THAT copy. `fd` was opened O_NOFOLLOW on the confined real file, so the bytes are pinned: a
    # later swap of the /in dentry (regular file <-> symlink to the key) can't change what haru
    # compiles — the check and the read are on one open file (PR #88 review r3 finding 1). Keeping
    # the input's own name also keeps the packed entrypoint and the derived output name stable,
    # since both come from the file's name.
    work = None
    try:
        work = Path(tempfile.mkdtemp(prefix="haru-builder-in-"))
        script_copy = work / in_name
        with open(script_copy, "wb") as dst, os.fdopen(os.dup(fd), "rb") as src:
            shutil.copyfileobj(src, dst)
        return _run_build(out_dir, target, mode, tier, key, verify, script_copy, in_name,
                          name_override)
    finally:
        os.close(fd)
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


def _run_build(out_dir: Path, target: str, mode: str, tier: str, key: str, verify: bool,
               script: Path, in_name: str, name_override: str) -> int:
    out_path = out_dir / _output_name(target, in_name, name_override)

    cmd = ["haru", "build", str(script), "--target", target, "--tier", tier,
           "--out", str(out_path)]

    if mode == "self-signed":
        kp = Path(key)
        if not kp.is_file():
            _err(f"[{target}] --mode self-signed but no key at {key}. Mount one read-only "
                 f"(0600): -v <host-key>:{DEFAULT_KEY}:ro. Mint with `haru keygen`.")
            return 2
        if not _key_is_safe(kp):
            _err(f"[{target}] signing key {key} is group/other-readable; haru refuses it. "
                 f"`chmod 600` it on the host before mounting.")
            return 2
        if not os.access(kp, os.R_OK):
            _err(f"[{target}] signing key {key} is not readable by this container's uid "
                 f"({os.getuid()}); a 0600 key owned by another uid fails inside the build. "
                 f"Own it as the --user uid on the host before mounting.")
            return 2
        cmd += ["--self-signed", "--sign-key", key]

    # Create /out only now — after the input and (for self-signed) the key have passed their
    # checks — so a refused build (bad input, symlink escape, unreadable key) leaves no
    # filesystem trace, the same guarantee the target allow-list gives upstream.
    out_dir.mkdir(parents=True, exist_ok=True)

    # Clear a prior run's artifact so a FAILED rebuild cannot leave a stale binary behind for a
    # consumer that collects /out without checking the exit code. A legacy directory at this
    # path (e.g. from the pre-allow-list traversal bug) is reported, not crashed on.
    try:
        out_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as e:
        _err(f"[{target}] could not remove stale output {out_path}: {e}")
        return 1

    _say(f"[{target}] {' '.join(cmd)}")
    rc = subprocess.run(cmd).returncode
    if rc != 0:
        _err(f"[{target}] haru build failed (exit {rc})")
        return 1

    if not out_path.is_file():
        _err(f"[{target}] build reported success but {out_path} is missing")
        return 1
    try:
        os.chmod(out_path, out_path.stat().st_mode | stat.S_IROTH | stat.S_IRGRP)
    except OSError:
        pass
    _say(f"[{target}] wrote {out_path} ({out_path.stat().st_size} bytes)")

    if verify and mode == "self-signed":
        vr = subprocess.run(["haru", "verify", str(out_path)]).returncode
        if vr != 0:
            _err(f"[{target}] haru verify FAILED on {out_path} (exit {vr})")
            return 1
        # Self-consistency only: `haru verify` here checks the footer parses and the payload
        # digest matches the footer. It does NOT tie the output to the MOUNTED key — `--pin`
        # (github:/keys-url:) needs the network and we run --network none. Verify the published
        # fingerprint out of band (see docs/BUILDER-IMAGE.md, "Signing").
        _say(f"[{target}] haru verify: footer + payload integrity OK "
             f"(self-consistency only; not bound to the mounted key)")
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="haru-builder", add_help=True,
        description="Build native binaries with haru-pack, offline.")
    p.add_argument("--target", action="append", default=[],
                   help="target(s): repeatable or comma-separated, e.g. "
                        "--target windows-x86_64,linux-x86_64")
    p.add_argument("--mode", choices=("unsigned", "self-signed", "cert-file"),
                   default="unsigned",
                   help="signing mode (default: unsigned). 'cert-file' is accepted only to "
                        "return a clear error: this image cannot Authenticode-sign.")
    p.add_argument("--tier", choices=_OFFLINE_TIERS, default="default",
                   help="haru tier; only offline-safe tiers are allowed here (default: default)")
    p.add_argument("--in", dest="in_dir", default="/in", help="input dir (default: /in)")
    p.add_argument("--out", dest="out_dir", default="/out", help="output dir (default: /out)")
    p.add_argument("--sign-key", default=DEFAULT_KEY,
                   help=f"Ed25519 key for --mode self-signed (default: {DEFAULT_KEY})")
    p.add_argument("--cert-ref", default="",
                   help="accepted but unused: --mode cert-file is refused (this image cannot "
                        "Authenticode-sign). Sign the PE yourself after an unsigned build.")
    p.add_argument("--script", default=DEFAULT_SCRIPT,
                   help=f"input basename in /in for every target (default: {DEFAULT_SCRIPT}). A "
                        f"bare filename — no '/', no '..'.")
    p.add_argument("--script-for", dest="script_for", action="append", default=[],
                   metavar="TARGET=FILE",
                   help="override the input for one target, e.g. --script-for "
                        "windows-x86_64=win.py. Repeatable; TARGET must be allow-listed, FILE a "
                        "bare filename in /in.")
    p.add_argument("--name", default=None,
                   help="output basename (stem) for every target; the per-target suffix (.exe, "
                        ".linux-x86_64) is appended. Default: the input script's stem. Must be a "
                        "bare, conservative basename (letters, digits, '.', '-', '_').")
    p.add_argument("--no-verify", dest="verify", action="store_false", default=True,
                   help="skip `haru verify` after a self-signed build")
    args = p.parse_args(argv)

    targets: list[str] = []
    for t in args.target:
        targets += [x.strip() for x in t.split(",") if x.strip()]
    # de-dup, preserve order
    targets = list(dict.fromkeys(targets))
    if not targets:
        _err("no --target given. Example: --target windows-x86_64,linux-x86_64")
        return 2

    # Allow-list the targets BEFORE anything is built, so a traversal payload
    # (e.g. 'linux-x86_64/../../tmp/x') never reaches haru's output-dir creation and cannot
    # plant a stray directory in the /out bind mount.
    bad_targets = [t for t in targets if t not in ALLOWED_TARGETS]
    if bad_targets:
        _err(f"unsupported --target {', '.join(bad_targets)}; this builder only builds "
             f"{', '.join(ALLOWED_TARGETS)} offline.")
        return 2

    # cert-file cannot be honored here: this image does not hold an Authenticode key, so the PE
    # would come out UNSIGNED. Refuse loudly rather than exit 0 on an unsigned binary (a
    # "UI says signed, build is unsigned" split is exactly what this seam must not recreate).
    if args.mode == "cert-file":
        _err("cert-file signing is not supported by this builder; the PE would be unsigned. "
             "Use --mode unsigned (the default) or --mode self-signed. For Authenticode, build "
             "--mode unsigned and sign the output PE yourself afterwards.")
        return 2

    # --name becomes the output stem, so hold it to a conservative basename. An explicitly empty
    # --name "" is a usage error (exit 2); omitting it (None) derives the stem from the script.
    name_override = args.name
    if name_override is not None and not _is_safe_basename(name_override):
        _err(f"--name must be a bare output basename (letters, digits, '.', '-', '_'; no '/', "
             f"no '..', not starting with '.' or '-'); got {name_override!r}")
        return 2
    name_override = name_override or ""  # None/"" both mean: derive the stem from the script

    # --script must be a BARE filename (no '/', no '..'). The ACTUAL confinement — that the input
    # is a real, regular file inside /in — is enforced for BOTH --script and --script-for in one
    # place, `_find_input`, which OPENS the confined file (O_NOFOLLOW) and hands back a pinned fd.
    # `_build_one` builds from a private copy of that fd, so even a swap race on the /in dentry
    # cannot slip the mounted signing key into `haru build` (PR #88 review r3 finding 1).
    if not _is_bare_filename(args.script):
        _err(f"--script must be a bare filename inside /in (no '/', no '..'); got {args.script!r}")
        return 2

    # --script-for TARGET=FILE: a per-target input override. The target must be allow-listed and
    # the file a bare filename; the same `_find_input` gate confines it at build time.
    per_target: dict[str, str] = {}
    for spec in args.script_for:
        tgt, sep, fname = spec.partition("=")
        if not sep or not tgt or not fname:
            _err(f"--script-for must be TARGET=FILE (e.g. --script-for windows-x86_64=win.py); "
                 f"got {spec!r}")
            return 2
        if tgt not in ALLOWED_TARGETS:
            _err(f"--script-for target {tgt!r} is not one of {', '.join(ALLOWED_TARGETS)}")
            return 2
        if not _is_bare_filename(fname):
            _err(f"--script-for {tgt}: file must be a bare filename inside /in (no '/', no '..'); "
                 f"got {fname!r}")
            return 2
        per_target[tgt] = fname

    in_dir, out_dir = Path(args.in_dir), Path(args.out_dir)
    if not in_dir.is_dir():
        _err(f"input dir {in_dir} is not a directory (mount it: -v <host-in>:/in:ro)")
        return 2

    # Defense-in-depth: argv is caller-controlled, but keep --in/--out out of the signing mount
    # so a redirected --in /signing can't turn the key dir into an input source (r2 finding 2).
    signing = Path(DEFAULT_KEY).parent.resolve()  # /signing
    for flag, d in (("--in", in_dir), ("--out", out_dir)):
        rd = d.resolve()
        if rd == signing or signing in rd.parents:
            _err(f"{flag} {d} resolves into the signing mount ({signing}); refused — the key "
                 f"lives there and must not be an input or output root.")
            return 2

    _say(f"targets={','.join(targets)} mode={args.mode} tier={args.tier} "
         f"in={in_dir} out={out_dir}")

    worst = 0
    for target in targets:
        script = per_target.get(target, args.script)
        rc = _build_one(in_dir, out_dir, target, args.mode, args.tier,
                        args.sign_key, script, name_override, args.verify)
        # 2 (usage) outranks 1 (build failure) for the aggregate exit, so a config mistake is
        # never masked by a later target's build error.
        worst = 2 if (worst == 2 or rc == 2) else max(worst, rc)
    if worst == 0:
        _say(f"OK — {len(targets)} target(s) built")
    return worst


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
