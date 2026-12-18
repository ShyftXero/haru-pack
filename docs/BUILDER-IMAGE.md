# The haru-pack builder image

A pinned, **offline** container that carries haru-pack and its whole build toolchain, so a
caller can build runner binaries without installing Nim, uv, a C cross-compiler, or haru-pack
itself. It exists so lotek's dashboard can build `lotek_runner.exe` (and a Linux runner) from a
sidecar instead of growing its own image with the toolchain (issue #87; lotek#2264 / #2270).

- Dockerfile: `docker/builder.Dockerfile`
- Entrypoint: `docker/builder-entrypoint.py` (installed as `/usr/local/bin/haru-builder`)
- Published to: `ghcr.io/shyftxero/haru-pack-builder` by `.github/workflows/builder-image.yml`

It is a different artifact from `docker/flex.Dockerfile`, which exists to run stranger code in a
sandbox and overrides the installed haru-pack with the working tree. This image's installed
haru-pack is **authoritative and pinned** — there is no `/src` override.

## The CLI contract

```
docker run --rm --network none \
    -v <host-in>:/in:ro \
    -v <host-out>:/out \
    [-v <host-key>:/signing/key:ro] \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target <t[,t2]> \
    --mode <unsigned|self-signed|cert-file> \
    [--cert-ref /signing/cert] [--script NAME] [--tier default|thin] [--no-verify]
```

Pin the **digest** (`@sha256:…`), not the tag — the publish workflow prints it in the run
summary. A tag is mutable; a digest is the thing you audited.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--target` | (required) | One or more targets, comma-separated or repeated: `--target windows-x86_64,linux-x86_64`. |
| `--mode` | `unsigned` | `unsigned`, `self-signed` (Ed25519 footer), or `cert-file` (Windows Authenticode, deferred). |
| `--tier` | `default` | `default` (uv bundled) or `thin` (nothing bundled). Both build offline. `thick` is **not** offered — it needs a Python mirror this image does not carry. |
| `--sign-key` | `/signing/key` | Ed25519 key for `--mode self-signed`. Mount it **read-only, mode 0600**. |
| `--cert-ref` | — | Cert path for `--mode cert-file` (Windows only). |
| `--script NAME` | — | Use this input basename for **every** target instead of the default table below. |
| `--no-verify` | (verify on) | Skip the `haru verify` that follows a self-signed build. |
| `--in` / `--out` | `/in` / `/out` | Override the bind-mount dirs. |

### Input → output mapping

The entrypoint picks the input script per target (first that exists in `/in`) and writes a
fixed output name to `/out`:

| target | input script (first found) | output |
|---|---|---|
| `windows-x86_64` | `lotek_runner_win.py`, then `lotek_runner.py` | `lotek_runner.exe` |
| `linux-x86_64` | `lotek_runner_linux.py`, `lotek_runner.py`, `lotek_runner_win.py` | `lotek_runner.linux-x86_64` |
| `<os>-<arch>` | `lotek_runner_<os>.py`, `lotek_runner.py` | `lotek_runner.<os>-<arch>[.exe]` |

So the usual lotek call drops `lotek_runner_win.py` (and optionally a Linux script) in `/in` and
asks for both targets:

```
docker run --rm --network none -v ./in:/in:ro -v ./out:/out \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target windows-x86_64,linux-x86_64 --mode unsigned
```

Outputs are `chmod`ed group/other-readable so lotek can collect them whatever uid the build ran
as. The image runs fine under `docker run --user <uid>` — `HOME`, the uv cache and `/out` are all
world-writable.

### Exit codes

| code | meaning |
|---|---|
| `0` | every requested target built (and, for self-signed, `haru verify` passed) |
| `2` | usage / configuration error: bad `--target`, no input script in `/in`, `--mode self-signed` with no readable 0600 key, `--mode cert-file` on a non-Windows target, or a bad `--tier` |
| `1` | a `haru build` or `haru verify` failed for a target (its stderr is shown) |

With multiple targets, the aggregate exit is the worst one, and a config error (`2`) always
outranks a build failure (`1`) so a mistake is never masked.

## The offline guarantee

`haru build` normally makes exactly one network fetch even at the `default` tier: it downloads
the per-build `uv` release asset (`bundle.bundle_uv`). The image removes that fetch:

- At build time, `docker/seed-uv-mirror.py` downloads the pinned uv assets for the seeded
  targets (`docker/builder.env` `SEED_TARGETS`), verifies each against `src/haru_pack/pins.toml`,
  and lays them out as `/opt/haru-uv-mirror/<version>/<asset>`.
- `HARUPACK_UV_BASE=file:///opt/haru-uv-mirror` points haru-pack at that mirror. `bundle_uv`
  still looks the digest up by the upstream asset name and verifies what it reads, so the mirror
  changes *where* the bytes come from, never *whether they are trusted* (INV-SUPPLY-01,
  INV-SUPPLY-10/11). A tampered mirror yields a `DigestMismatch`, not a bad build.

`docker/builder.env` pins the seeded uv version in one place; the Dockerfile asserts it equals
`bundle.UV_VERSION` and fails the build on drift, because a mismatch would send a `--network
none` build to GitHub for an asset the mirror does not hold.

Result: `default` and `thin` builds run with `--network none`. `thick` additionally bundles a
Python interpreter, whose download is **not** seeded here — build thick images elsewhere.

## Supply-chain posture

- **haru-pack's third-party deps are hashed.** `docker/builder-requirements.txt` is the
  `--generate-hashes` closure of haru-pack's runtime deps; the Dockerfile installs it with
  `uv pip install --require-hashes`, then installs haru-pack itself `--no-deps`. This closes the
  unhashed-deps gap lotek's Plague review flagged (INV-SUPPLY-08). Regenerate it after a
  dependency bump (command in the file header).
- **The toolchain is pinned.** Build-host uv comes from `docker/install-uv.py` (pinned+verified
  against `pins.toml`); Nim comes from `haru bootstrap` (choosenim on amd64; pinned source on
  arm64). The one named residual gap is the Nim compiler choosenim itself downloads — the same
  gap `INV-SUPPLY-01` documents for every haru-pack build.
- **Provenance.** The image records `org.opencontainers.image.version` (the git-derived build id)
  and `.revision` (the commit) as OCI labels, and bakes the build id as the frozen version so
  `haru version` reports it.

## Why `HARUPACK_CC=system` (not zig)

The image sets `HARUPACK_CC=system` and bakes `build-essential` (native Linux cc) and
`mingw-w64` (`x86_64-w64-mingw32-gcc`, the Windows cross cc). This is deliberate: haru-pack's
default `zig` provider has a bug found in lotek#2270 — the **native** Linux launcher links the
system gcc even when the C compiler is set to zig, so a zig build is not actually self-contained
there. Using `system` sidesteps it and matches the proven Windows cross-build path (lotek#2268:
system mingw works). zig is therefore not installed in this image at all.

> Size: the published image is **~3.08 GB** (amd64; measured on PR #88). The `mingw-w64`
> metapackage is the bulk of it — it pulls both i686 and x86_64 and both the win32 and posix
> threading variants, where only `x86_64-w64-mingw32-gcc` is used. Narrowing the apt install to
> `gcc-mingw-w64-x86-64` would cut a few hundred MB. The size is **left as-is on purpose** for
> this release (Eli has not asked to slim it); the slimming is a documented follow-up, not a
> blocker — lotek pins the digest and pulls once.

## Signing

A build never mints a key (that would rotate it on every run). Mint one out of band with
`haru keygen`, publish its fingerprint, and mount the key **read-only, mode 0600**:

```
docker run --rm --network none -v ./in:/in:ro -v ./out:/out \
    -v ~/.config/haru-pack/key:/signing/key:ro \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target windows-x86_64 --mode self-signed
```

haru refuses a group/other-readable key; the entrypoint pre-checks and exits `2` with the fix.
`--mode self-signed` writes a v3 footer and the entrypoint then runs `haru verify`. `--mode
cert-file` is Windows Authenticode: haru does not hold the key, it records the deferred signing
intent and emits the command to run against the PE later (see `docs/SIGNING.md`).

## Releasing

The builder image and the PyPI package are two artifacts cut from the **same commit**, so their
versions match. Both the PyPI tag (`scripts/cut-release.sh` → `vYYYYMMDDHHMMSS`) and the image
tag (`builder-vYYYYMMDDHHMMSS`) derive the build id from that commit's date
(`src/haru_pack/_version.py`), so tagging the same `HEAD` twice gives the same `<build-id>`.

Release order for a given `<build-id>` (`YYYYMMDDHHMMSS`, from the HEAD commit):

1. **PyPI first.** Push `v<build-id>` (via `scripts/cut-release.sh`). `publish.yml` runs CI, then
   publishes the wheel/sdist. This is the irreversible step — a yanked release is still a
   released filename — so it goes first and gates the rest.
2. **Then the image.** Push `builder-v<build-id>` on the **same commit**. `builder-image.yml`
   builds `docker/builder.Dockerfile` and pushes `ghcr.io/shyftxero/haru-pack-builder:v<build-id>`
   (+ `:latest`). The image carries haru-pack installed from this repo at that commit (not from
   PyPI), so step 2 does not depend on step 1 having propagated — the ordering is about keeping
   one `<build-id>` meaning one audited state, not a build dependency.
3. **Record the digest.** `builder-image.yml`'s run summary prints the pushed
   `ghcr.io/shyftxero/haru-pack-builder@sha256:<digest>`. Copy that `@sha256:` digest into the
   release notes (and hand it to lotek). lotek pins the **digest**, never the tag — a tag is
   mutable, the digest is the thing that was audited.

```
git tag -a v<build-id>        -m "haru-pack <build-id>"          # or: scripts/cut-release.sh
git push origin v<build-id>                                       # -> PyPI (publish.yml)
git tag -a builder-v<build-id> -m "haru-pack-builder <build-id>"  # same commit
git push origin builder-v<build-id>                               # -> GHCR (builder-image.yml)
# then read @sha256:<digest> from the builder-image run summary into the release notes
```

The image is ~3.08 GB (see the size note above); record it alongside the digest so pinners know
what they are pulling.

## Consumer note (lotek)

Pin the image by digest:

```
ghcr.io/shyftxero/haru-pack-builder@sha256:<digest-from-the-release-notes>
```

Run it over the host docker socket with `--network none`, a read-only `/in`, a writable `/out`,
and (for signing) a read-only 0600 key at `/signing/key`. Collect `lotek_runner.exe` and
`lotek_runner.linux-x86_64` from `/out`.
