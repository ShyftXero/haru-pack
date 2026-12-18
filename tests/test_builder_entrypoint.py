"""The builder image entrypoint confines its inputs BEFORE it builds anything.

`docker/builder-entrypoint.py` is the stable CLI lotek's sidecar calls (installed as
`/usr/local/bin/haru-builder`). It is not part of the installed package, so it is loaded here
straight from the source tree. These tests reproduce the cases lotek's Plague review (PR #88)
walked on hhr2:

  * a traversal `--target` (`linux-x86_64/../../tmp/x`) must be refused (exit 2) BEFORE any
    `haru build` runs, so haru's `prepare_output_dir` never plants a stray directory in /out;
  * a bogus `--target` must exit **2** (the docs promise 2, the old code leaked haru's 1);
  * `--script ../signing/key` must be refused — a bare filename only, resolving inside /in;
  * `--mode cert-file` must FAIL with a clear "unsigned" message instead of exiting 0 on an
    unsigned PE.

Everything here is upstream of Nim/haru: `subprocess.run` is stubbed, so these run on any box.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

_ENTRY = Path(__file__).resolve().parent.parent / "docker" / "builder-entrypoint.py"
_spec = importlib.util.spec_from_file_location("builder_entrypoint", _ENTRY)
be = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(be)


class _FakeProc:
    def __init__(self, rc: int) -> None:
        self.returncode = rc


def _fake_run(rc: int, *, write_out: bool = True):
    """Stand in for `subprocess.run`. On a `haru build`, optionally write the --out file so the
    entrypoint's post-build existence check passes; return the given exit code."""
    def _run(cmd, *a, **k):
        if write_out and list(cmd[:2]) == ["haru", "build"] and "--out" in cmd:
            out = Path(cmd[cmd.index("--out") + 1])
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(b"\x7fELF-stub")
        return _FakeProc(rc)
    return _run


@pytest.fixture
def in_out(tmp_path):
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()
    (in_dir / "lotek_runner.py").write_text("print('hi')\n")
    return in_dir, out_dir


# --------------------------------------------------------------- target allow-list / traversal

def test_traversal_target_refused_before_build_and_leaves_no_dir(in_out, tmp_path, monkeypatch):
    in_dir, out_dir = in_out
    # If the allow-list ever regresses, this records the failure loudly instead of silently
    # letting haru run on a traversal path.
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("haru build must not run for a bad target"))
    rc = be.main(["--target", "linux-x86_64/../../../tmp/x",
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    # The pre-fix bug created a root-owned /out/lotek_runner.linux-x86_64 directory here.
    assert not (out_dir / "lotek_runner.linux-x86_64").exists()
    assert list(out_dir.iterdir()) == []


def test_bogus_target_exits_2(in_out, monkeypatch):
    in_dir, out_dir = in_out
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("haru build must not run for a bad target"))
    rc = be.main(["--target", "bogus-os", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2


def test_allowed_targets_are_exactly_the_two(in_out, monkeypatch, capsys):
    # A valid target still builds (exit 0) with the stub; proves the allow-list is not too tight.
    in_dir, out_dir = in_out
    monkeypatch.setattr(be.subprocess, "run", _fake_run(0))
    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 0
    assert (out_dir / "lotek_runner.linux-x86_64").is_file()
    assert set(be.ALLOWED_TARGETS) == {"windows-x86_64", "linux-x86_64"}


# --------------------------------------------------------------- --script confinement

@pytest.mark.parametrize("bad", ["../signing/key", "sub/dir.py", "/etc/passwd", ".."])
def test_script_must_be_bare_filename(in_out, tmp_path, bad, monkeypatch):
    in_dir, out_dir = in_out
    # Make the escape targets REAL so the refusal comes from the guard, not from "no such file"
    # (the r2 review flagged ../signing/key, sub/dir.py and .. as passing vacuously). With the
    # files present, a regression that dropped the bare-name / confinement check would actually
    # find and build them — and then the stubbed subprocess.run below fails the test loudly.
    #   ../signing/key -> tmp_path/signing/key (in_dir is tmp_path/in), the mounted-key path.
    (tmp_path / "signing").mkdir()
    (tmp_path / "signing" / "key").write_text("-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n")
    (in_dir / "sub").mkdir()
    (in_dir / "sub" / "dir.py").write_text("print('hi')\n")
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("haru build must not run for a bad --script"))
    rc = be.main(["--target", "linux-x86_64", "--script", bad,
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2


def test_script_symlink_escape_refused(in_out, tmp_path, monkeypatch):
    in_dir, out_dir = in_out
    secret = tmp_path / "secret.py"
    secret.write_text("x = 1\n")
    (in_dir / "evil.py").symlink_to(secret)   # bare name, but resolves out of /in
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("haru build must not run for an escaping link"))
    rc = be.main(["--target", "linux-x86_64", "--script", "evil.py",
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2


def test_default_path_symlink_escape_refused_and_writes_nothing(in_out, tmp_path, monkeypatch):
    # The r2 CONCERN: on the DEFAULT lookup path (no --script, the one lotek uses) a symlinked
    # input still escaped /in, and the mounted signing key got packed with exit 0. Reproduce it:
    # /in/lotek_runner.py -> a key file outside /in, default --mode unsigned.
    in_dir, out_dir = in_out
    (in_dir / "lotek_runner.py").unlink()     # drop the fixture's real file
    key = tmp_path / "signing" / "key"
    key.parent.mkdir()
    key.write_text("-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n")
    (in_dir / "lotek_runner.py").symlink_to(key)   # default candidate, escapes /in
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("haru build must not run for an escaping link"))
    rc = be.main(["--target", "linux-x86_64",
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    assert list(out_dir.iterdir()) == []      # refused before any build: no output written


def test_default_path_symlink_inside_in_is_accepted(in_out, tmp_path, monkeypatch):
    # A symlink that resolves INSIDE /in is legitimate and must still build (the fix confines,
    # it does not ban symlinks outright).
    in_dir, out_dir = in_out
    (in_dir / "lotek_runner.py").unlink()
    real = in_dir / "actual_runner.py"
    real.write_text("print('hi')\n")
    (in_dir / "lotek_runner.py").symlink_to(real)   # bare name, resolves within /in
    monkeypatch.setattr(be.subprocess, "run", _fake_run(0))
    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 0
    assert (out_dir / "lotek_runner.linux-x86_64").is_file()


def test_default_path_toctou_swap_builds_original_not_key(in_out, tmp_path, monkeypatch):
    """r3 finding 1: a swap race must not pack the signing key.

    On the vulnerable code `_find_input` validated `/in/lotek_runner.py`, then handed haru the
    *path*, which haru re-opens later — so a host-side swap to `-> /signing/key` in that window
    packed the key with exit 0 (the Plague got it into 5 of 8 hhr2 builds). The fix opens the
    confined file and builds from a private copy, pinning the bytes at validation time. Here we
    model the worst-case window: swap the dentry to a symlink to the key the instant
    `_find_input` returns, then assert haru was handed the ORIGINAL bytes, never the key. This
    goes RED on 9ac23ab (whose `cmd[2]` is a path haru re-opens through the planted symlink).
    """
    in_dir, out_dir = in_out
    original = b"print('the real runner')\n"
    (in_dir / "lotek_runner.py").write_bytes(original)
    key = tmp_path / "signing" / "key"
    key.parent.mkdir()
    key.write_bytes(b"-----BEGIN PRIVATE KEY-----\nSUPER-SECRET-KEY-CANARY\n")

    real_find = be._find_input

    def swapping_find(*a, **k):
        result = real_find(*a, **k)              # the gate runs on the real file...
        link = in_dir / "lotek_runner.py"
        link.unlink()
        link.symlink_to(key)                     # ...then the attacker swaps in the key
        return result
    monkeypatch.setattr(be, "_find_input", swapping_find)

    seen = {}

    def capture_run(cmd, *a, **k):
        if list(cmd[:2]) == ["haru", "build"]:
            seen["bytes"] = Path(cmd[2]).read_bytes()   # exactly what haru would compile
            out = Path(cmd[cmd.index("--out") + 1])
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(b"\x7fELF-stub")
        return _FakeProc(0)
    monkeypatch.setattr(be.subprocess, "run", capture_run)

    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    # The build must NEVER feed haru the key; the fix pins the original bytes.
    assert b"SUPER-SECRET-KEY-CANARY" not in seen.get("bytes", b"")
    assert rc == 0
    assert seen["bytes"] == original


def test_symlink_loop_refused_exit_2(in_out, monkeypatch):
    """r3 NIT: a symlink loop in /in must exit 2 (documented), not crash with a traceback.

    On py3.12 `Path.resolve()` raises RuntimeError on a loop; `_find_input` catches it and
    refuses with rc 2. (On newer Pythons resolve() returns the path and the subsequent
    is_file() check skips it, still giving rc 2 — asserted here regardless of interpreter.)
    """
    in_dir, out_dir = in_out
    (in_dir / "lotek_runner.py").unlink()
    loop = in_dir / "lotek_runner.py"
    loop.symlink_to(loop)                         # lotek_runner.py -> lotek_runner.py
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("build must not run on a symlink loop"))
    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    assert list(out_dir.iterdir()) == []


def test_hardlink_input_refused_exit_2(in_out, tmp_path, monkeypatch):
    """Notes/r3: a hard link in /in to a file outside the mount is refused (rc 2).

    A hard link is a regular file whose real path is inside /in, so resolve() + the parent check
    pass and O_NOFOLLOW opens it (it is not a symlink); the st_nlink > 1 check on the opened fd
    catches it. In-container this can't happen (/in is :ro, a cross-mount link() is EXDEV), but
    it is a swap-race variant O_NOFOLLOW alone would miss, so the entrypoint refuses it.
    """
    in_dir, out_dir = in_out
    (in_dir / "lotek_runner.py").unlink()
    secret = tmp_path / "secret_key"
    secret.write_bytes(b"-----BEGIN PRIVATE KEY-----\nKEYBYTES\n")
    try:
        os.link(secret, in_dir / "lotek_runner.py")   # hard link, same tmpfs
    except OSError:
        pytest.skip("cannot hard link across these paths on this filesystem")
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("build must not run on a hard-linked input"))
    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    assert list(out_dir.iterdir()) == []


def test_in_into_signing_mount_refused(in_out, tmp_path, monkeypatch):
    # r2 finding 2: --in redirected into the signing mount must be refused. DEFAULT_KEY is
    # /signing/key, so patch it to a tmp dir to exercise the rule without a real /signing.
    in_dir, out_dir = in_out
    fake_signing = tmp_path / "signing"
    (fake_signing).mkdir()
    (fake_signing / "lotek_runner.py").write_text("print('hi')\n")
    monkeypatch.setattr(be, "DEFAULT_KEY", str(fake_signing / "key"))
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("build must not run with --in inside /signing"))
    rc = be.main(["--target", "linux-x86_64",
                  "--in", str(fake_signing), "--out", str(out_dir)])
    assert rc == 2


# --------------------------------------------------------------- cert-file must fail

def test_cert_file_mode_fails_clearly(in_out, monkeypatch, capsys):
    in_dir, out_dir = in_out
    monkeypatch.setattr(be.subprocess, "run",
                        lambda *a, **k: pytest.fail("cert-file must be refused before any build"))
    rc = be.main(["--target", "windows-x86_64", "--mode", "cert-file",
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "cert-file signing is not supported" in err
    assert "unsigned" in err.lower()


# --------------------------------------------------------------- signing key preconditions

def test_self_signed_missing_key_exits_2(in_out, tmp_path, monkeypatch):
    in_dir, out_dir = in_out
    monkeypatch.setattr(be.subprocess, "run", _fake_run(0))
    rc = be.main(["--target", "linux-x86_64", "--mode", "self-signed",
                  "--sign-key", str(tmp_path / "nope"),
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2


def test_self_signed_group_readable_key_exits_2(in_out, tmp_path, monkeypatch):
    in_dir, out_dir = in_out
    key = tmp_path / "key"
    key.write_text("k\n")
    key.chmod(0o640)   # group-readable: haru refuses it
    monkeypatch.setattr(be.subprocess, "run", _fake_run(0))
    rc = be.main(["--target", "linux-x86_64", "--mode", "self-signed", "--sign-key", str(key),
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2


def test_self_signed_key_unreadable_by_uid_exits_2(in_out, tmp_path, monkeypatch, capsys):
    in_dir, out_dir = in_out
    key = tmp_path / "key"
    key.write_text("k\n")
    key.chmod(0o600)                               # mode is fine...
    monkeypatch.setattr(be.os, "access", lambda *a, **k: False)   # ...but this uid can't read it
    monkeypatch.setattr(be.subprocess, "run", _fake_run(0))
    rc = be.main(["--target", "linux-x86_64", "--mode", "self-signed", "--sign-key", str(key),
                  "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
    assert "not readable" in capsys.readouterr().err


# --------------------------------------------------------------- stale output is cleared

def test_stale_output_removed_even_when_build_fails(in_out, monkeypatch):
    in_dir, out_dir = in_out
    stale = out_dir / "lotek_runner.linux-x86_64"
    stale.write_bytes(b"OLD-BINARY")
    # Build "fails" (rc 1) and writes nothing; the stale artifact must still be gone.
    monkeypatch.setattr(be.subprocess, "run", _fake_run(1, write_out=False))
    rc = be.main(["--target", "linux-x86_64", "--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 1
    assert not stale.exists()


# --------------------------------------------------------------- exit-code aggregation

def test_no_target_exits_2(in_out):
    in_dir, out_dir = in_out
    rc = be.main(["--in", str(in_dir), "--out", str(out_dir)])
    assert rc == 2
