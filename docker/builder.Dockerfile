# haru-pack BUILDER image — the pinned, offline toolchain lotek's dashboard runs as a sidecar
# to build runner binaries (windows-x86_64 → lotek_runner.exe, linux-x86_64 → ELF). Issue #87.
#
#   docker build -f docker/builder.Dockerfile \
#       --build-arg HARU_PACK_VERSION=$(python3 -c 'import sys;sys.path.insert(0,"src");\
#           from haru_pack._version import git_build_id;from pathlib import Path;\
#           print(git_build_id(Path("."),with_hash=False))') \
#       --build-arg GIT_SHA=$(git rev-parse HEAD) \
#       -t haru-pack-builder:dev .
#
# HOW IT DIFFERS FROM docker/flex.Dockerfile (which exists for a different job — see its header):
#   * The INSTALLED haru-pack is authoritative. flex overrides it with a read-only /src mount at
#     run time (it tests the working tree); this image ships a fixed, pinned haru-pack and there
#     is no PYTHONPATH override.
#   * haru-pack's third-party deps AND its build backend are installed WITH HASHES
#     (--require-hashes against docker/builder-requirements.txt and
#     docker/builder-build-requirements.txt), and the package is built --no-build-isolation so
#     nothing — not even hatchling — is fetched from PyPI unhashed. This image holds a signing
#     key at run time, so lotek's Plague review asked for the fully hashed closure
#     (INV-SUPPLY-08).
#   * It bakes mingw-w64 and sets HARUPACK_CC=system. The native-Linux launcher links system gcc
#     even when CC=zig (a haru-pack bug found in lotek#2270/#2268); `system` sidesteps it and
#     gives a mingw cross-cc for the Windows target. zig is NOT installed — nothing uses it here.
#   * It SEEDS the per-build uv into a file:// mirror and points HARUPACK_UV_BASE at it, so a
#     `default`/`thin`-tier build makes NO network fetch (docker run --network none).
#
# ARCHITECTURE: linux/amd64 (and linux/arm64 — arm64 compiles Nim from the pinned source, which
# is slow; the publish workflow builds amd64 by default).

FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# The git-derived haru-pack build id (YYYYMMDDHHMMSS) and commit, recorded as OCI labels and
# baked as a frozen version so `haru version` and wheel metadata report the real build, not
# 0+unknown (there is no .git in the build context). The publish workflow computes these.
ARG HARU_PACK_VERSION=0+unknown
ARG GIT_SHA=unknown
# Nim acquisition route (see docker/acquire-nim.sh). `auto` on amd64 uses choosenim.
ARG NIM_FROM=auto

LABEL org.opencontainers.image.title="haru-pack-builder" \
      org.opencontainers.image.description="Pinned, offline haru-pack toolchain for lotek runner builds (issue #87)" \
      org.opencontainers.image.source="https://github.com/ShyftXero/haru-pack" \
      org.opencontainers.image.version="${HARU_PACK_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}"

# ca-certificates + curl: choosenim is fetched over TLS at build time. xz-utils: the launcher's
# payload compression + zig/nim tarballs. git: uv may resolve VCS deps. build-essential: Nim's
# own bootstrap, and the native-Linux launcher's C compiler (HARUPACK_CC=system). mingw-w64:
# the Windows cross C compiler (x86_64-w64-mingw32-gcc). python3: the stdlib-only build helpers.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git xz-utils build-essential mingw-w64 python3 \
 && rm -rf /var/lib/apt/lists/*

# One place for everything baked, readable+writable by whatever uid lotek runs us as. HOME and
# the XDG dirs live under /opt/haru (the toolchain's home); /in and /out are the bind-mount
# points; /signing is where a read-only key is mounted.
ENV HARU_ROOT=/opt/haru \
    HOME=/opt/haru \
    XDG_DATA_HOME=/opt/haru/data \
    XDG_CACHE_HOME=/opt/haru/buildcache \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HARUPACK_CC=system \
    HARUPACK_UV_BASE=file:///opt/haru-uv-mirror

RUN mkdir -p /opt/haru/data /opt/haru/buildcache /opt/haru-uv-mirror /in /out /signing

# haru-pack source + the build helpers. The nim helpers go to /tmp/ with the names
# acquire-nim.sh hardcodes; everything else rides along there too.
COPY pyproject.toml README.md hatch_build.py /tmp/pkg/
COPY src /tmp/pkg/src
COPY docker/install-uv.py docker/seed-uv-mirror.py docker/builder-entrypoint.py \
     docker/builder-requirements.txt docker/builder-build-requirements.txt docker/builder.env \
     docker/acquire-nim.sh docker/install-nim-binary.py docker/install-nim-source.py /tmp/

# Freeze the version so the installed package reports the real build id (no .git here).
RUN printf 'VERSION = "%s"\n' "${HARU_PACK_VERSION}" > /tmp/pkg/src/haru_pack/_frozen_version.py

# Build-host uv (pinned+verified), a 3.12 venv, haru-pack's RUNTIME deps WITH HASHES, then the
# BUILD BACKEND (hatchling + its closure) WITH HASHES, then haru-pack itself
# --no-build-isolation --no-deps. Nothing reaches PyPI unhashed: build isolation is OFF so the
# source build uses the hatchling we just hash-verified instead of fetching a fresh one. Then
# fail the build if the uv version the image will SEED (docker/builder.env) disagrees with the
# one `haru build` will REQUEST (bundle.UV_VERSION) — a drift would send a --network none build
# to GitHub for a missing asset.
RUN set -eu; \
    python3 /tmp/install-uv.py /tmp/pkg/src/haru_pack/pins.toml /usr/local/bin; \
    uv venv --python 3.12 /opt/venv; \
    uv pip install --no-cache-dir --python /opt/venv/bin/python --require-hashes \
        -r /tmp/builder-requirements.txt; \
    uv pip install --no-cache-dir --python /opt/venv/bin/python --require-hashes \
        -r /tmp/builder-build-requirements.txt; \
    uv pip install --no-cache-dir --python /opt/venv/bin/python \
        --no-build-isolation --no-deps /tmp/pkg; \
    . /tmp/builder.env; \
    BUNDLE_UV="$(/opt/venv/bin/python -c 'from haru_pack.bundle import UV_VERSION; print(UV_VERSION)')"; \
    [ "$UV_VERSION" = "$BUNDLE_UV" ] || { \
        echo "PIN DRIFT: builder.env UV_VERSION=$UV_VERSION != bundle.UV_VERSION=$BUNDLE_UV" >&2; \
        echo "A --network none build would fetch a uv the seeded mirror does not hold." >&2; \
        exit 1; }

# Toolchain (Nim via choosenim on amd64, pinned source on arm64) + the offline uv mirror +
# the entrypoint, in ONE layer. The chmod is in-place, in the SAME layer that created the
# files: on overlayfs a chmod in a later layer copies every touched file up and roughly
# doubles the image (measured in flex.Dockerfile's header). /opt/haru is world-WRITABLE
# because it is HOME at run time and nim/nimble/uv write under it during a build; those writes
# land in the container's ephemeral layer and die with --rm.
RUN set -eu; \
    pins=/tmp/pkg/src/haru_pack/pins.toml; \
    . /tmp/builder.env; \
    arch="$(uname -m)"; \
    if [ "$arch" = "x86_64" ] && [ "$NIM_FROM" = auto ]; then \
        haru bootstrap --minimal --yes </dev/null; \
    else \
        sh /tmp/acquire-nim.sh "$pins" /opt/haru/nim "$NIM_FROM"; \
        /opt/venv/bin/python -c "from haru_pack.bootstrap import ensure_nim_deps, find_nim; \
raise SystemExit(0 if ensure_nim_deps(find_nim()) else 'nimble deps failed')"; \
    fi; \
    haru bootstrap --target windows-x86_64 --yes </dev/null; \
    python3 /tmp/seed-uv-mirror.py "$pins" /opt/haru-uv-mirror "$UV_VERSION" "$SEED_TARGETS"; \
    install -m 0755 /tmp/builder-entrypoint.py /usr/local/bin/haru-builder; \
    chmod -R a+rwX /opt/haru; \
    chmod -R a+rX /opt/venv /usr/local/bin /opt/haru-uv-mirror; \
    chmod 1777 /in /out; \
    chmod 0755 /signing; \
    rm -rf /tmp/pkg /tmp/install-uv.py /tmp/seed-uv-mirror.py /tmp/builder-entrypoint.py \
           /tmp/builder-requirements.txt /tmp/builder-build-requirements.txt \
           /tmp/builder.env /tmp/acquire-nim.sh \
           /tmp/install-nim-binary.py /tmp/install-nim-source.py

# A build-time smoke as the kind of uid lotek will run us as: a permission mistake in the layer
# above should surface here, not minutes into lotek's first build. doctor exits nonzero if nim
# or the host C toolchain is missing (zig is reported "not set up" and that is fine — CC=system).
USER 65534:65534
RUN haru version && uv --version && haru doctor \
 || (echo "the builder image is not usable by a non-root uid" && exit 1)
USER 0:0

WORKDIR /out
ENTRYPOINT ["/usr/local/bin/haru-builder"]
