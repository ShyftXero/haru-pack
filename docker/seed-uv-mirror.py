#!/usr/bin/env python3
"""Seed a file:// uv mirror so `haru build` makes NO network fetch at run time.

    python3 seed-uv-mirror.py <pins.toml> <mirror-dir> <uv-version> <target[,target...]>

WHY THIS EXISTS

`haru build` downloads a `uv` release asset on every non-thin build (bundle.bundle_uv), even
at the `default` tier — that is the one network fetch a default-tier build still makes. The
builder image must build with `docker run --network none`, so that asset has to be present
locally before the build starts.

`haru_pack.sources` already supports an offline mirror: set HARUPACK_UV_BASE to a base URL and
bundle_uv fetches `<base>/<version>/<asset>` instead of GitHub. `urllib.urlretrieve` (what
`archives.fetch_verified` uses) speaks `file://`, so a directory tree is a valid mirror. This
script downloads the pinned assets ONCE at image-build time (when the network is available) and
lays them out as `<mirror>/<version>/<asset>`.

INTEGRITY IS UNCHANGED (INV-SUPPLY-01, INV-SUPPLY-10/11). The mirror only changes WHERE the
bytes come from. bundle_uv still looks the digest up by the upstream asset name and verifies
what it read from the mirror against src/haru_pack/pins.toml. A tampered mirror therefore gets
a DigestMismatch, not a compromised build. This script verifies each asset against the SAME
pin before writing it, so a bad download never lands in the mirror in the first place.

It is a small stdlib-only duplicate of the pin logic on purpose, exactly like
docker/install-uv.py: it runs during `docker build`, and the asset layout it writes is the
contract bundle_uv reads back.
"""
from __future__ import annotations

import hashlib
import sys
import tomllib
import urllib.request
from pathlib import Path

# target "<os>-<arch>" -> the uv release asset name. Mirror of
# src/haru_pack/targets._UV_ASSETS; kept in sync by hand (the subset the image seeds).
UV_ASSETS = {
    "linux-x86_64": "uv-x86_64-unknown-linux-gnu.tar.gz",
    "linux-aarch64": "uv-aarch64-unknown-linux-gnu.tar.gz",
    "linux-armv7": "uv-armv7-unknown-linux-gnueabihf.tar.gz",
    "macos-x86_64": "uv-x86_64-apple-darwin.tar.gz",
    "macos-aarch64": "uv-aarch64-apple-darwin.tar.gz",
    "windows-x86_64": "uv-x86_64-pc-windows-msvc.zip",
    "windows-aarch64": "uv-aarch64-pc-windows-msvc.zip",
}


def _request(url: str) -> urllib.request.Request:
    # A real User-Agent: some publishers answer urllib's default with 403. Weakens nothing —
    # the digest check below decides whether the bytes are acceptable. See install-uv.py.
    return urllib.request.Request(url, headers={"User-Agent": "haru-pack-image-build"})


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    pins_path, mirror_dir, version, targets_csv = (
        Path(argv[1]), Path(argv[2]), argv[3], argv[4])

    targets = [t.strip() for t in targets_csv.split(",") if t.strip()]
    assets: list[str] = []
    for t in targets:
        asset = UV_ASSETS.get(t)
        if asset is None:
            print(f"seed-uv-mirror: unknown target {t!r}; known: {sorted(UV_ASSETS)}",
                  file=sys.stderr)
            return 2
        if asset not in assets:
            assets.append(asset)

    pins = tomllib.loads(pins_path.read_text(encoding="utf-8"))

    def find(asset: str) -> dict | None:
        return next((a for a in pins.get("artifact", [])
                     if a.get("kind") == "uv" and a.get("version") == version
                     and a.get("asset") == asset), None)

    dest_dir = mirror_dir / version
    dest_dir.mkdir(parents=True, exist_ok=True)

    for asset in assets:
        entry = find(asset)
        if entry is None:
            # Refused, not downloaded — the same rule pins.toml states for everything else.
            print(f"seed-uv-mirror: no pin for uv {version} asset {asset} in {pins_path}. "
                  f"Add it with tools/add-pin.py; do NOT download and hash whatever the "
                  f"server sent.", file=sys.stderr)
            return 1
        url, want = entry["url"], entry["sha256"]
        print(f"seed-uv-mirror: {asset} (uv {version}) from {url}")
        with urllib.request.urlopen(_request(url), timeout=300) as r:
            blob = r.read()
        got = hashlib.sha256(blob).hexdigest()
        if got != want:
            print(f"DIGEST MISMATCH for {asset}\n  pinned: {want}\n  got:    {got}\n"
                  f"This is not the artifact this repo pinned. Do not 'fix' the pin.",
                  file=sys.stderr)
            return 1
        out = dest_dir / asset
        out.write_bytes(blob)
        print(f"seed-uv-mirror: wrote {out} ({len(blob)} bytes, sha256 ok)")

    print(f"seed-uv-mirror: {len(assets)} asset(s) seeded under {dest_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
