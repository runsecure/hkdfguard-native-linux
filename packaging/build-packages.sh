#!/usr/bin/env bash
# Builds the .deb and .rpm packages for every target distribution (table
# below) on linux/amd64 and linux/arm64, each in its own container, then
# installs each set into a clean container of its distribution and runs
# packaging/smoke-test.sh against it. Packages land in
# dist/packages/<distro>-<arch>/.
#
# Each package build runs the test suite twice, with the default
# features and with every provider,
# (dh_auto_test / %check) on its own distribution; the hardware-backed
# matrix (swtpm, SoftHSM2) stays in docker/run-tests.sh.
#
# The non-native architecture builds under QEMU emulation, as in
# docker/build-dist.sh, and is much slower. To build a subset:
#   DISTROS="debian sles16" ARCHES=amd64 packaging/build-packages.sh
#
# Usage: packaging/build-packages.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# Target distributions: the build image and the base image, pinned by
# digest. The package build and its smoke test run on the same base. To
# take an update, re-resolve deliberately:
#   docker buildx imagetools inspect <image>:<tag>     (the index digest)
# Every target ships tpm2-tss >= 4.0. Debian 12, EL9 and SLES 15 / Leap
# 15.6 ship 3.x, and Amazon Linux 2 older still: none are targets. The
# Ubuntu pin is the one docker/Dockerfile builds the release binaries on.
target() {
    case "$1" in
        debian)      echo "packaging/Dockerfile.debian debian:13@sha256:913f6706df59a68922d1dd08f78c2476560a8d367897200a6005b00e5f67c2d5" ;;
        ubuntu24.04) echo "packaging/Dockerfile.debian ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55" ;;
        el10)        echo "packaging/Dockerfile.dnf almalinux:10@sha256:838c2fafefb1a8a0d7f8cdbc3b0551c2a2b1eb0cd87aad6d62aecadb18311f1b" ;;
        al2023)      echo "packaging/Dockerfile.dnf amazonlinux:2023@sha256:8ed3c0a996841537f75607e7d1de2114d8150391f75792e8da9268738547e73f" ;;
        sles16)      echo "packaging/Dockerfile.suse registry.suse.com/bci/bci-base:16.0@sha256:23e3d679d07fe982d1e306bb2536ef7279aa82f7d296ed3f990f5c55c53f1878" ;;
        *) return 1 ;;
    esac
}

DISTROS=${DISTROS:-"debian ubuntu24.04 el10 al2023 sles16"}
ARCHES=${ARCHES:-"amd64 arm64"}

for distro in $DISTROS; do
    target "$distro" >/dev/null || { echo "error: unknown distro '$distro'" >&2; exit 1; }
done

packaging/check-version.sh

BUILT_TAGS=()
cleanup() {
    for tag in "${BUILT_TAGS[@]}"; do
        docker rmi -f "$tag" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

for distro in $DISTROS; do
    read -r dockerfile base_image < <(target "$distro")

    for arch in $ARCHES; do
        platform="linux/$arch"
        tag="hkdfguard-pkg-$distro-$arch"
        out_dir="dist/packages/$distro-$arch"

        echo
        echo "=== Building $distro packages for $platform ==="
        docker build --platform "$platform" --build-arg "BASE_IMAGE=$base_image" \
            -t "$tag" -f "$dockerfile" .
        BUILT_TAGS+=("$tag")

        rm -rf "$out_dir"
        mkdir -p "$out_dir"
        docker run --rm --platform "$platform" -v "$(pwd)/$out_dir:/dist" "$tag"

        echo
        echo "=== Smoke-testing $distro packages for $platform in a clean $base_image ==="
        # Docker's classic image store keeps one platform's image per
        # multi-arch digest: with the other architecture's copy present,
        # pulling this one fails with "cannot overwrite digest". Drop it so
        # `docker run` pulls the right one.
        docker image rm "$base_image" >/dev/null 2>&1 || true
        docker run --rm --platform "$platform" \
            -v "$(pwd)/$out_dir:/packages:ro" \
            -v "$(pwd)/examples:/examples:ro" \
            -v "$(pwd)/packaging/smoke-test.sh:/smoke-test.sh:ro" \
            -v "$(pwd)/packaging/check-shipped-binary.sh:/check-shipped-binary.sh:ro" \
            "$base_image" bash /smoke-test.sh /packages /examples
    done
done

echo
echo "Packages:"
find dist/packages -maxdepth 2 -type f \( -name '*.deb' -o -name '*.rpm' \) | sort
