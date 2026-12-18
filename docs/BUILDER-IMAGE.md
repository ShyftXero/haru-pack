# The haru-pack builder image

A pinned, **offline** container that carries haru-pack and its whole build toolchain, so a
caller can build native binaries (a Windows `.exe` and a Linux ELF) without installing Nim, uv,
a C cross-compiler, or haru-pack itself. It exists so an application can build its runner from a
sidecar instead of growing its own image with the toolchain (issue #87).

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
    --target <windows-x86_64[,linux-x86_64]> \
    --script <NAME> [--name <BASENAME>] \
    --mode <unsigned|self-signed> \
    [--script-for <target>=<file>] [--tier default|thin] [--no-verify]
```

`--target` is **allow-listed** to `windows-x86_64` and `linux-x86_64` (the only targets this
image can build offline); anything else exits `2` before a build starts. `--mode cert-file` is
**refused** (exit `2`) — see *Signing* below.

Pin the **digest** (`@sha256:…`), not the tag — the publish workflow prints it in the run
summary. A tag is mutable; a digest is the thing you audited.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--target` | (required) | One or both of `windows-x86_64`, `linux-x86_64`, comma-separated or repeated. Allow-listed: any other value exits `2` before building. |
| `--mode` | `unsigned` | `unsigned` or `self-signed` (Ed25519 footer). `cert-file` is **refused** (exit `2`): this image cannot Authenticode-sign, and a cert-file run would emit an *unsigned* PE. |
| `--tier` | `default` | `default` (uv bundled) or `thin` (nothing bundled). Both build offline. `thick` is **not** offered — it needs a Python mirror this image does not carry. |
| `--sign-key` | `/signing/key` | Ed25519 key for `--mode self-signed`. Mount it **read-only, mode 0600**, owned by the uid you `--user`. |
| `--cert-ref` | — | Accepted but unused (`--mode cert-file` is refused). |
| `--script NAME` | `main.py` | Input basename in `/in` for **every** target. A generic default; no consumer-specific names are baked in. Must be a **bare filename** (no `/`, no `..`, no symlink escape), else exit `2`. |
| `--script-for TARGET=FILE` | — | Override the input for one target, e.g. `--script-for windows-x86_64=win.py`. Repeatable. `TARGET` must be allow-listed and `FILE` a bare filename in `/in`, else exit `2`. |
| `--name BASENAME` | (input stem) | Output basename (stem) for **every** target; the per-target suffix is appended. Validated as a bare, conservative basename (letters, digits, `.`, `-`, `_`; no `/`, no `..`), else exit `2`. |
| `--no-verify` | (verify on) | Skip the `haru verify` that follows a self-signed build. |
| `--in` / `--out` | `/in` / `/out` | Override the bind-mount dirs. |

### Input → output mapping

The input script is chosen **by name**, not from a baked-in table: `--script NAME` applies to
every target, and `--script-for TARGET=FILE` overrides one target. The output is the input
script's **stem** plus a per-target suffix, written to `/out`:

| target | output suffix | example (`--script app.py`) |
|---|---|---|
| `windows-x86_64` | `.exe` | `app.exe` |
| `linux-x86_64` | `.linux-x86_64` | `app.linux-x86_64` |

`--name NAME` overrides the stem for every target, so `--name app` yields `app.exe` and
`app.linux-x86_64` whatever the input filenames are. That is how a caller gives both targets the
same base name from two different per-target scripts:

```
docker run --rm --network none -v ./in:/in:ro -v ./out:/out \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target windows-x86_64,linux-x86_64 --mode unsigned \
    --name runner \
    --script-for windows-x86_64=runner_win.py \
    --script-for linux-x86_64=runner.py
# -> /out/runner.exe (from runner_win.py), /out/runner.linux-x86_64 (from runner.py)
```

The simplest call drops a single `main.py` in `/in` and asks for both targets (output
`main.exe` and `main.linux-x86_64`):

```
docker run --rm --network none -v ./in:/in:ro -v ./out:/out \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target windows-x86_64,linux-x86_64 --mode unsigned
```

Outputs are `chmod`ed group/other-readable so the caller can collect them whatever uid the build
ran as. The image runs fine under `docker run --user <uid>` — `HOME`, the uv cache and `/out` are
all world-writable.

### Exit codes

| code | meaning |
|---|---|
| `0` | every requested target built (and, for self-signed, `haru verify` passed) |
| `2` | usage / configuration error: `--target` not in the allow-list, `--script` / `--script-for` / `--name` not a bare safe basename, no input script in `/in`, `--mode self-signed` with no readable 0600 key, `--mode cert-file` (always), or a bad `--tier` |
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

What this image hashes, and — just as important — what it does **not**. Reviewers audit the image
against this list, so it is kept honest rather than flattering.

**Hash-verified (a tampered artifact fails the build):**

- **haru-pack's Python runtime deps.** `docker/builder-requirements.txt` is the
  `--generate-hashes` closure of haru-pack's runtime deps; the Dockerfile installs it with
  `uv pip install --require-hashes` (INV-SUPPLY-08).
- **haru-pack's Python build backend.** `docker/builder-build-requirements.txt` is the
  `--generate-hashes` closure of `hatchling` (plus `packaging`, `pathspec`, `pluggy`, `tomlkit`,
  `trove-classifiers`); it is installed `--require-hashes` and haru-pack is then built
  `--no-build-isolation --no-deps`, so the backend that produces the wheel is pinned and verified
  rather than fetched fresh from PyPI at build time. Regenerate both files after a dependency or
  `[build-system]` bump (commands in their headers).
- **The per-build uv** that the shipped launcher carries, and the **build-host uv**
  (`docker/install-uv.py`), are pinned and digest-verified against `src/haru_pack/pins.toml`.
- **The base image** is pinned by digest (`FROM debian:12-slim@sha256:…`), kept current by
  Dependabot's `docker` ecosystem (`.github/dependabot.yml`).

**Residual gaps — trusted, not verified (named so they are not mistaken for closed):**

- **The Nim compiler.** `haru bootstrap` runs choosenim (itself pinned in `pins.toml`), but the
  Nim toolchain choosenim then downloads from nim-lang.org is hashed by nothing here. This is the
  gap `INV-SUPPLY-01` documents for every haru-pack build.
- **The nimble packages compiled into every launcher.** `zippy`, `puppy`, `parsetoml` and
  `nimcrypto` are requested by version (`src/haru_pack/bootstrap.py`), but `INV-SUPPLY-02` stays
  **`proposed`**: `build.compile_launcher` runs a bare `nim c` with no `--nimblePath` and no
  lockfile, so Nim links whatever version is highest in the package dir, and puppy's transitive
  deps **`webby` and `libcurl` are not pinned at all**. The same commit is not guaranteed to link
  the same crypto. Do not read a green build as reproducibility here.
- **The apt packages.** `mingw-w64`, `build-essential`, `curl`, `git`, `xz-utils`, `python3` are
  installed by name at their newest bookworm version, not pinned. Debian *signs* them (so they are
  authentic), but the versions float, so a rebuild of the same commit is **not** byte-identical.
  Full reproducibility would need a `snapshot.debian.org` dated source or explicit `pkg=version`
  pins; that is deferred because snapshot pins rot (a security point update removes the old
  version from the mirror and breaks the rebuild) — the honest state today is "signed, unpinned".

**Provenance.** The image records `org.opencontainers.image.version` (the git-derived build id)
and `.revision` (the commit) as OCI labels, and bakes the build id as the frozen version so
`haru version` reports it.

## Why `HARUPACK_CC=system` (not zig)

The image sets `HARUPACK_CC=system` and bakes `build-essential` (native Linux cc) and
`mingw-w64` (`x86_64-w64-mingw32-gcc`, the Windows cross cc). This is deliberate: haru-pack's
default `zig` provider has a bug — the **native** Linux launcher links the system gcc even when
the C compiler is set to zig, so a zig build is not actually self-contained there. Using `system`
sidesteps it and matches the proven Windows cross-build path (system mingw works). zig is
therefore not installed in this image at all.

> Size: the published image is **~3.08 GB** (amd64; measured on PR #88). The `mingw-w64`
> metapackage is the bulk of it — it pulls both i686 and x86_64 and both the win32 and posix
> threading variants, where only `x86_64-w64-mingw32-gcc` is used. Narrowing the apt install to
> `gcc-mingw-w64-x86-64` would cut a few hundred MB. The size is **left as-is on purpose** for
> this release; the slimming is a documented follow-up, not a blocker — a consumer pins the
> digest and pulls once.

## Signing

A build never mints a key (that would rotate it on every run). Mint one out of band with
`haru keygen`, publish its fingerprint, and mount the key **read-only, mode 0600**:

```
docker run --rm --network none -v ./in:/in:ro -v ./out:/out \
    -v ~/.config/haru-pack/key:/signing/key:ro \
    ghcr.io/shyftxero/haru-pack-builder@sha256:<digest> \
    --target windows-x86_64 --mode self-signed
```

The entrypoint pre-checks the key and exits `2` with the fix when it is group/other-readable
(haru refuses it) **or** not readable by the container's uid (a 0600 key owned by another uid
fails inside `haru build`; mount it owned by the uid you `--user`). It does **not** verify the
mount is read-only — `:ro` is the caller's responsibility, documented in the contract, not
enforced here.

`--mode self-signed` writes a v3 Ed25519 footer and the entrypoint then runs `haru verify`. That
verify is **self-consistency only**: it confirms the footer parses and the payload digest matches
the footer. It does **not** bind the output to the *mounted* key, because `haru verify --pin`
needs the network (`github:` / `keys-url:`) and the image runs `--network none`. Confirm the
output carries the public key you expect by checking its `pubkey_sha256` against your published
fingerprint out of band.

**`--mode cert-file` is refused (exit `2`).** This image cannot perform Windows Authenticode
signing — haru does not hold an Authenticode key — so a cert-file run would write an **unsigned**
PE while the build still succeeded. Rather than produce a "thinks it is signed, build is unsigned"
split at this seam, the entrypoint fails fast with a clear message. Unsigned is the default and is
fine; an operator who asks for `cert-file` gets a hard error, not a fake signature. If you need
Authenticode, build `--mode unsigned` and sign the output PE yourself afterwards (see
`docs/SIGNING.md`) — and do not label it signed until you have.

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
   release notes (and hand it to the consumer). A consumer pins the **digest**, never the tag — a
   tag is mutable, the digest is the thing that was audited.

```
git tag -a v<build-id>        -m "haru-pack <build-id>"          # or: scripts/cut-release.sh
git push origin v<build-id>                                       # -> PyPI (publish.yml)
git tag -a builder-v<build-id> -m "haru-pack-builder <build-id>"  # same commit
git push origin builder-v<build-id>                               # -> GHCR (builder-image.yml)
# then read @sha256:<digest> from the builder-image run summary into the release notes
```

The image is ~3.08 GB (see the size note above); record it alongside the digest so pinners know
what they are pulling.

## Consumer note

Pin the image by digest:

```
ghcr.io/shyftxero/haru-pack-builder@sha256:<digest-from-the-release-notes>
```

Run it over the host docker socket with `--network none`, a read-only `/in`, a writable `/out`,
and (for signing) a read-only 0600 key at `/signing/key`. Pass `--script`/`--script-for` for your
inputs and `--name` for the output base name; collect the resulting `<name>.exe` and
`<name>.linux-x86_64` from `/out`.
