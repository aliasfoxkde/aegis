#!/usr/bin/env bash
# Build the full release asset matrix into ./artifacts/.
#
# Usage: scripts/release/build.sh [tag]
#
# `tag` defaults to the exact annotated tag reachable from HEAD. The script
# refuses to run on anything other than a plain vX.Y.Z tag whose version
# matches the workspace manifest, so a release can never be cut from an
# untagged or mis-versioned tree.
#
# Outputs (uploaded verbatim by publish.sh):
#   aegis-<os>-<arch>.tar.gz  x5   the four binaries + LICENSE + notices
#   aegis-wasm.wasm                the browser/Node scanner module
#   source.tar.gz / source.zip     `git archive` of the tag
#   checksums.txt                  `sha256sum -c` manifest over all of the above
#   attestation.json               build provenance (schema below)
set -euo pipefail

source "$(git rev-parse --show-toplevel)/scripts/release/lib.sh"

repo="$(git rev-parse --show-toplevel)"
tag="${1:-$(git describe --tags --exact-match HEAD)}"
version="$(version_from_tag "$tag")"
check_manifest_version "$repo" "$version"
commit="$(git rev-parse --verify "$tag^{commit}")"
# Fixed mtime for the platform tarballs (see build_platform): the tag's
# commit time, so archives never carry a builder's wall clock. Read %ct from
# the commit, not the tag: on an annotated tag, `git show -s` still prints
# the whole tag-object display, and tar would silently substitute a garbage
# date for the multi-line string instead of failing.
tag_epoch="$(git show -s --format=%ct "$commit")"
[[ "$tag_epoch" =~ ^[0-9]+$ ]] || {
    printf 'tag epoch is not a bare number: %q\n' "$tag_epoch" >&2
    exit 1
}
# Deterministic cross-linking: lld stamps the windows PE TimeDateStamp with
# the link wall clock, which made two builds of one tag drift — the v0.6.4
# pipeline cross-check caught 3 bytes differing in every windows binary on
# exactly that field. Pin the link epoch to the tag's commit time — the
# same value tar pins below. Exported, not just set: the zigbuild link runs
# in child processes, and lld reads the environment. Measured in
# aegis-builder:1: with the epoch pinned, two independent windows builds
# link byte-identical.
#
# The darwin targets keep one per-link nondeterminism: the 16-byte LC_UUID
# (plus its page-0 hash inside the ad-hoc code signature) differs between
# links of identical input even with the epoch pinned. zig's published
# calcUuid is a content hash, but the dev build in the builder image
# demonstrably seeds it from something the environment does not expose.
# It is execution-irrelevant metadata, so it is disclosed in the
# attestation note below rather than papered over.
export SOURCE_DATE_EPOCH="$tag_epoch"

# The absolute build path is compiled into the binaries - it appears in
# the panic locations - so two builds of one tag at different paths
# produce different bytes, and the tarball digests drift even though
# the code is identical. Measured on v0.6.5: a pipeline build at
# /workspace and an independent build at /src differed only in those
# path strings (see
# docs/progress/AEGIS_V0_6_5_RELEASE_RECEIPT_2026-11-17.md). The
# dependency sources carry the same property, so the cargo home is
# remapped as well; see remap_path_prefix in lib.sh for the reasoning.
remap_path_prefix "$repo" "the workspace path"
remap_path_prefix "${CARGO_HOME:-$HOME/.cargo}" "the cargo home"

cd "$repo"

missing=0
for tool in sha256sum git; do
    command -v "$tool" >/dev/null || { printf 'missing tool: %s\n' "$tool" >&2; missing=1; }
done
command -v cargo >/dev/null || { printf 'missing tool: cargo\n' >&2; missing=1; }
# The matrix always includes cross targets, which zigbuild links with zig.
command -v cargo-zigbuild >/dev/null || { printf 'missing tool: cargo-zigbuild (cross targets)\n' >&2; missing=1; }
command -v zig >/dev/null || { printf 'missing tool: zig (cross linker)\n' >&2; missing=1; }
(( missing == 0 )) || exit 1

out="$repo/artifacts"
rm -rf "$out"
mkdir -p "$out"

rustc_version="$(rustc --version)"
zig_version="$(zig version 2>/dev/null || printf 'n/a')"
expected_apt_snapshot="$(sed -n 's/^ENV AEGIS_BUILDER_APT_SNAPSHOT=//p' "$repo/scripts/release/Dockerfile")"
builder_apt_snapshot="${AEGIS_BUILDER_APT_SNAPSHOT:-}"
builder_packages_manifest="/usr/share/aegis-builder/system-packages.txt"
[[ -n "$expected_apt_snapshot" && "$builder_apt_snapshot" == "$expected_apt_snapshot" ]] || {
    printf 'builder image apt snapshot does not match the checked-out Dockerfile (expected %s, got %s); rebuild aegis-builder first\n' \
        "$expected_apt_snapshot" "${builder_apt_snapshot:-unset}" >&2
    exit 1
}
[[ -r "$builder_packages_manifest" ]] || {
    printf 'builder package manifest is missing; rebuild aegis-builder first\n' >&2
    exit 1
}
builder_packages_sha256="$(sha256sum "$builder_packages_manifest" | awk '{print $1}')"
[[ "$builder_packages_sha256" =~ ^[0-9a-f]{64}$ ]] || {
    printf 'builder package manifest SHA-256 is invalid\n' >&2
    exit 1
}
builder_container_image_id_json="$(render_container_image_id_json "${GITFORGE_CONTAINER_IMAGE_ID:-}")"
builder_dockerfile_sha256="$(sha256sum "$repo/scripts/release/Dockerfile" | awk '{print $1}')"

build_platform() {
    local target="$1"
    local dir bin

    # cargo-zigbuild wraps `cargo build` — it takes no `build` subcommand.
    # Only the four binary packages are built: `--workspace` would also build
    # aegis-wasm's cdylib on every platform, and its Mach-O dylib link needs
    # a macOS SDK that a cross host does not have.
    local -a pkgs=(-p aegis-cli -p aegis-mcp -p aegis-daemon -p aegis-bundler)
    if [[ "$target" == x86_64-unknown-linux-gnu ]]; then
        cargo build "${pkgs[@]}" --release --locked
        dir="target/release"
    else
        cargo zigbuild "${pkgs[@]}" --release --locked --target "$target"
        dir="target/$target/release"
    fi

    local archive members=()
    # `|| [[ -n $bin ]]` keeps a final unterminated line from being dropped.
    while read -r bin || [[ -n "$bin" ]]; do
        members+=("$(bin_name "$bin" "$target")")
    done < <(platform_binaries)

    for bin in "${members[@]}"; do
        [[ -f "$dir/$bin" ]] || { printf 'missing binary %s/%s\n' "$dir" "$bin" >&2; return 1; }
    done

    archive="$(archive_for "$target")"
    # Every tarball ships the license set: aegis's own Apache-2.0 text and
    # the third-party notices generated from Cargo.lock. The committed files
    # are the artifacts (see about.toml and scripts/release/
    # generate-notices.sh), so what goes in the archive is exactly what
    # review approved.
    cp "$repo/LICENSE" "$repo/THIRD-PARTY-NOTICES.md" "$dir/"
    members+=("LICENSE" "THIRD-PARTY-NOTICES.md")
    # Reproducible by construction: two builds of the same tag must produce
    # byte-identical tarballs no matter who runs them. The v0.6.3 cross-check
    # (pipeline build vs builder-image fallback, identical binaries) showed
    # the only digest drift was tar recording each builder's uid/gid and the
    # binaries' build-time mtimes, so owner, group, mode, and mtime are all
    # pinned here. The pinned mtime is the tag's commit time — deterministic
    # and meaningful — and `gzip -n` drops the wall-clock gzip header. GNU
    # tar flags: the builder image is debian-based.
    tar -cf - \
        --sort=name --numeric-owner --owner=0 --group=0 \
        --mode='u+rwX,go+rX,go-w' --mtime="@$tag_epoch" \
        -C "$dir" "${members[@]}" | gzip -n > "$out/$archive"
    tar -tzf "$out/$archive" >/dev/null   # the archive itself must be readable

    printf 'built %s\n' "$archive"
}

for target in "${TARGETS[@]}"; do
    build_platform "$target"
done

# WASM module. The crate is `aegis-wasm`; its artifact is `aegis_wasm.wasm`
# (cargo munges the crate name), and the published name uses the same dash
# style as every other asset.
cargo build --release --locked --package aegis-wasm --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/aegis_wasm.wasm "$out/aegis-wasm.wasm"
printf 'built aegis-wasm.wasm\n'

# Source archives, generated from the tag itself so they cannot drift.
git archive --format=zip     --prefix="aegis-$tag/" -o "$out/source.zip"   "$tag"
git archive --format=tar.gz  --prefix="aegis-$tag/" -o "$out/source.tar.gz" "$tag"
printf 'built source.zip, source.tar.gz\n'

# Pass 1: checksum everything except attestation.json and checksums.txt.
# attestation.json then embeds this file's digest, and pass 2 adds the
# attestation itself — digests stay acyclic.
(cd "$out" && sha256sum -- *.tar.gz *.wasm *.zip > checksums.txt)

# Build provenance. Built where the toolchain runs; darwin targets are
# cross-linked with zig on this host and are NOT Apple-hardware builds —
# recorded here rather than papered over.
host="$(uname -s)-$(uname -m)"
digest_of() { (cd "$out" && sha256sum "$1" | awk '{print $1}'); }
bytes_of()  { stat -c '%s' "$out/$1"; }

{
    printf '{\n'
    printf '  "schema": "aegis.release-attestation/v1",\n'
    printf '  "tag": "%s",\n' "$tag"
    printf '  "version": "%s",\n' "$version"
    printf '  "commit": "%s",\n' "$commit"
    printf '  "built_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"
    printf '  "builder": {\n'
    printf '    "platform": "%s",\n' "$host"
    printf '    "rustc": "%s",\n' "$rustc_version"
    printf '    "zig": "%s",\n' "$zig_version"
    printf '    "apt_snapshot": "%s",\n' "$builder_apt_snapshot"
    printf '    "system_packages_manifest_sha256": "%s",\n' "$builder_packages_sha256"
    printf '    "dockerfile_sha256": "%s",\n' "$builder_dockerfile_sha256"
    printf '    "container_image_id": %s,\n' "$builder_container_image_id_json"
    printf '    "note": "all targets cross-compiled on %s; darwin binaries are zig-linked (cargo-zigbuild), not built on Apple hardware, and carry a per-link LC_UUID that is not reproducible"\n' "$host"
    printf '  },\n'
    printf '  "source": {\n'
    printf '    "url": "https://github.com/aliasfoxkde/aegis",\n'
    printf '    "ref": "%s",\n' "$tag"
    printf '    "commit": "%s",\n' "$commit"
    printf '    "lockfile_sha256": "%s"\n' "$(sha256sum Cargo.lock | awk '{print $1}')"
    printf '  },\n'
    printf '  "checks": {\n'
    printf '    "version_match": true,\n'
    printf '    "tarball_members_verified": true,\n'
    printf '    "checksums_txt_sha256": "%s"\n' "$(digest_of checksums.txt)"
    printf '  },\n'
    printf '  "assets": [\n'
    first=1
    while read -r asset; do
        [[ "$asset" == "attestation.json" ]] && continue
        (( first )) || printf ',\n'
        first=0
        printf '    {"name": "%s", "sha256": "%s", "bytes": %s}' \
            "$asset" "$(digest_of "$asset")" "$(bytes_of "$asset")"
    done < <(uploaded_assets | sort)
    printf '\n  ]\n}\n'
} > "$out/attestation.json"

# Pass 2: the manifest covers the attestation too.
(cd "$out" && sha256sum -- *.tar.gz *.wasm *.zip attestation.json > checksums.txt)

# Self-check: the manifest must verify and the uploaded set must be exact.
(cd "$out" && sha256sum -c checksums.txt >/dev/null)
[[ "$(cd "$out" && printf '%s\n' * | sort)" == "$(uploaded_assets | sort)" ]] || {
    printf 'artifact set mismatch:\n' >&2
    diff <(uploaded_assets | sort) <(cd "$out" && printf '%s\n' * | sort) >&2 || true
    exit 1
}

printf 'release %s built into %s:\n' "$tag" "$out"
ls -la "$out"
