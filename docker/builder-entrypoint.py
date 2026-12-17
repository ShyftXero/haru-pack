#!/opt/venv/bin/python
"""haru-pack builder image entrypoint — a stable, documented CLI for lotek's sidecar builds.

This wraps `haru build` with a fixed input/output naming contract so lotek's dashboard can call
the image predictably over the host docker socket. It stays deliberately close to raw `haru`:
one `haru build` per requested target, no hidden behaviour.

CONTRACT (see docs/BUILDER-IMAGE.md for the full reference)

    docker run --rm --network none \
        -v <in>:/in:ro -v <out>:/out [-v <key>:/signing/key:ro] \
        ghcr.io/shyftxero/haru-pack-builder@sha256:... \
        --target windows-x86_64[,linux-x86_64] \
        --mode unsigned|self-signed|cert-file [--cert-ref /signing/cert]

INPUT -> OUTPUT MAPPING (per target; override the input with --script NAME)

    target           input script (first found in /in)                output in /out
    windows-x86_64   lotek_runner_win.py, lotek_runner.py             lotek_runner.exe
    linux-x86_64     lotek_runner_linux.py, lotek_runner.py,          lotek_runner.linux-x86_64
                     lotek_runner_win.py
    <os>-<arch>      lotek_runner_<os>.py, lotek_runner.py            lotek_runner.<os>-<arch>[.exe]

EXIT CODES

    0  every requested target built (and, for self-signed, verified)
    2  usage / configuration error (bad --target, no input script in /in, --mode self-signed
       with no readable 0600 key, --mode cert-file on a non-Windows target, bad --tier)
    1  a `haru build` or `haru verify` failed for a target (its stderr is shown)

OFFLINE: the image seeds the per-build uv into a file:// mirror (HARUPACK_UV_BASE) and sets
HARUPACK_CC=system, so the default and thin tiers build with the network disabled. thick also
needs a seeded Python mirror, which this image does not carry — build thick elsewhere.
"""
from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

# os -> exe suffix, and the per-target output basename lotek expects. Windows is the #1
# priority target (lotek_runner.exe); linux ships as lotek_runner.linux-x86_64.
_EXE_SUFFIX = {"windows": ".exe"}
_OFFLINE_TIERS = ("thin", "default")
DEFAULT_KEY = "/signing/key"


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


def _output_name(target: str) -> str:
    os_, _arch = _split_target(target)
    suffix = _EXE_SUFFIX.get(os_, "")
    if target in ("windows-x86_64", "windows"):
        return "lotek_runner.exe"
    if target == "linux-x86_64":
        return "lotek_runner.linux-x86_64"
    return f"lotek_runner.{target}{suffix}"


def _input_candidates(target: str, script_override: str) -> list[str]:
    if script_override:
        return [script_override]
    os_, _arch = _split_target(target)
    if os_ == "windows":
        return ["lotek_runner_win.py", "lotek_runner.py"]
    if target == "linux-x86_64":
        return ["lotek_runner_linux.py", "lotek_runner.py", "lotek_runner_win.py"]
    return [f"lotek_runner_{os_}.py", "lotek_runner.py"]


def _find_input(in_dir: Path, target: str, script_override: str) -> Path | None:
    for name in _input_candidates(target, script_override):
        p = in_dir / name
        if p.is_file():
            return p
    return None


def _key_is_safe(key: Path) -> bool:
    """haru refuses a group/other-readable Ed25519 key; pre-check so the message is clear."""
    mode = key.stat().st_mode
    return not (mode & (stat.S_IRWXG | stat.S_IRWXO))


def _build_one(in_dir: Path, out_dir: Path, target: str, mode: str, tier: str,
               key: str, cert_ref: str, script_override: str, verify: bool) -> int:
    os_, _arch = _split_target(target)
    script = _find_input(in_dir, target, script_override)
    if script is None:
        _err(f"[{target}] no input script found in {in_dir}; looked for "
             f"{', '.join(_input_candidates(target, script_override))}")
        return 2
    out_path = out_dir / _output_name(target)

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
        cmd += ["--self-signed", "--sign-key", key]
    elif mode == "cert-file":
        if os_ != "windows":
            _err(f"[{target}] --mode cert-file is Windows-only (Authenticode). "
                 f"Use --mode self-signed for {target}.")
            return 2
        if not cert_ref or not Path(cert_ref).is_file():
            _err(f"[{target}] --mode cert-file needs --cert-ref pointing at a mounted cert; "
                 f"got {cert_ref!r}. (Authenticode is deferred: haru emits the signing "
                 f"command, it does not hold the key.)")
            return 2
        cmd += ["--cert-file", cert_ref]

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
        _say(f"[{target}] haru verify: footer + payload integrity OK")
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="haru-builder", add_help=True,
        description="Build lotek runner binaries with haru-pack, offline.")
    p.add_argument("--target", action="append", default=[],
                   help="target(s): repeatable or comma-separated, e.g. "
                        "--target windows-x86_64,linux-x86_64")
    p.add_argument("--mode", choices=("unsigned", "self-signed", "cert-file"),
                   default="unsigned", help="signing mode (default: unsigned)")
    p.add_argument("--tier", choices=_OFFLINE_TIERS, default="default",
                   help="haru tier; only offline-safe tiers are allowed here (default: default)")
    p.add_argument("--in", dest="in_dir", default="/in", help="input dir (default: /in)")
    p.add_argument("--out", dest="out_dir", default="/out", help="output dir (default: /out)")
    p.add_argument("--sign-key", default=DEFAULT_KEY,
                   help=f"Ed25519 key for --mode self-signed (default: {DEFAULT_KEY})")
    p.add_argument("--cert-ref", default="",
                   help="cert path for --mode cert-file (Windows Authenticode, deferred)")
    p.add_argument("--script", default="",
                   help="use this input basename for EVERY target instead of the default table")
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

    in_dir, out_dir = Path(args.in_dir), Path(args.out_dir)
    if not in_dir.is_dir():
        _err(f"input dir {in_dir} is not a directory (mount it: -v <host-in>:/in:ro)")
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)

    _say(f"targets={','.join(targets)} mode={args.mode} tier={args.tier} "
         f"in={in_dir} out={out_dir}")

    worst = 0
    for target in targets:
        rc = _build_one(in_dir, out_dir, target, args.mode, args.tier,
                        args.sign_key, args.cert_ref, args.script, args.verify)
        # 2 (usage) outranks 1 (build failure) for the aggregate exit, so a config mistake is
        # never masked by a later target's build error.
        worst = 2 if (worst == 2 or rc == 2) else max(worst, rc)
    if worst == 0:
        _say(f"OK — {len(targets)} target(s) built")
    return worst


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
