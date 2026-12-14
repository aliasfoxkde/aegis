# aegis-builder:1 — image for the GitForge release pipeline (.gitforce.yml).
#
# Rust toolchain plus the cross-linker set used by scripts/release/build.sh:
# cargo-zigbuild and zig cover aarch64 glibc, both darwin targets and
# windows-gnu, so no per-target gcc/SDK packages are needed.
#
# Build and load locally where the GitForge runner executes:
#   docker build -t aegis-builder:1 scripts/release
#
# Pinned multi-platform index, not a mutable base tag. Refresh only after
# reviewing the new digest, MSRV result, vulnerabilities, and release build.
# The multi-platform index digest preserves architecture selection.
# Pinned minor, not `rust:1`: a floating tag means the same release tag
# built in different weeks can carry different rustc versions (and
# therefore different binaries), and it would drift away from the
# workspace MSRV that the CI MSRV job enforces. `docker/Dockerfile` pins
# the same series for the runtime image; bump both together, and only
# after the MSRV job proves the workspace builds on the new minor.
FROM rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0

# Keep both Debian package repositories at one immutable archive timestamp.
# snapshot.debian.org requires expiry checks to be disabled for old Release
# metadata; package signatures and the Debian archive keyring remain enabled.
ENV AEGIS_BUILDER_APT_SNAPSHOT=20261210T000000Z
RUN rm -f /etc/apt/sources.list \
    && find /etc/apt/sources.list.d -maxdepth 1 -type f -delete \
    && printf '%s\n' \
        'Types: deb' \
        "URIs: https://snapshot.debian.org/archive/debian/${AEGIS_BUILDER_APT_SNAPSHOT}/" \
        'Suites: bookworm' \
        'Components: main' \
        'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
        'Check-Valid-Until: no' \
        '' \
        'Types: deb' \
        "URIs: https://snapshot.debian.org/archive/debian-security/${AEGIS_BUILDER_APT_SNAPSHOT}/" \
        'Suites: bookworm-security' \
        'Components: main' \
        'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
        'Check-Valid-Until: no' \
        > /etc/apt/sources.list.d/aegis-builder.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl xz-utils git \
    && mkdir -p /usr/share/aegis-builder \
    && dpkg-query -W -f='${binary:Package}=${Version}\n' | LC_ALL=C sort \
        > /usr/share/aegis-builder/system-packages.txt \
    && rm -rf /var/lib/apt/lists/*

# The `rust:1` image ships rustup without the lint/format components the
# quality-gates job runs; add them explicitly so the image owns its toolchain.
RUN rustup component add rustfmt clippy

# Every release target's std libraries. The host triple ships with the
# image; the four cross targets and wasm32 do not, and without their std
# crates every cross build dies with "can't find crate for `std`".
RUN rustup target add \
    aarch64-unknown-linux-gnu \
    x86_64-apple-darwin \
    aarch64-apple-darwin \
    x86_64-pc-windows-gnu \
    wasm32-unknown-unknown

# Zig pinned to the version the release attestation records; bump here and
# rebuild the image when the toolchain moves.
ARG ZIG_VERSION=0.16.0
ARG ZIG_SHA256=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
RUN curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" \
        -o /tmp/zig.tar.xz \
    && echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum --check --status \
    && mkdir -p /usr/local/zig \
    && tar -xJf /tmp/zig.tar.xz --strip-components=1 -C /usr/local/zig \
    && rm /tmp/zig.tar.xz \
    && ln -s /usr/local/zig/zig /usr/local/bin/zig

ARG CARGO_ZIGBUILD_VERSION=0.24.1
RUN cargo install --locked --version "${CARGO_ZIGBUILD_VERSION}" cargo-zigbuild
