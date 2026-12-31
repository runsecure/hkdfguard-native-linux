#!/usr/bin/env bash
# Builds and lightly tests HKDFGuard inside the container built from
# docker/Dockerfile (the same image docker/run-tests.sh uses), then copies
# the release library/CLI/header, and the pipeline tool, into /dist --
# bind-mount that to a host directory to collect them (see
# docker/build-dist.sh, which does this).
#
# Not a substitute for docker/run-tests.sh's full hardware-backed matrix
# (swtpm/SoftHSM2): this just runs the standard test suite plus an
# every-provider build/link check as a sanity gate before packaging, so it
# stays fast enough to run on every distribution build.
set -euo pipefail

DIST_DIR=/dist

section() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }

# Builds and tests run as the image's unprivileged `ci` user (see
# docker/Dockerfile); only collecting into the bind-mounted /dist runs as
# root.
as_ci() { setpriv --reuid=ci --regid=ci --init-groups env HOME=/home/ci USER=ci LOGNAME=ci "$@"; }

section "cargo test (default features)"
as_ci cargo test --locked

# Every provider, on top of the default features. Named, not
# --all-features: that would also turn on `pipeline`, which only
# hkdfguard-pipeline is built with (ADR-0006).
FEATURES=(--features "tpm2,pkcs11")

section "cargo test ${FEATURES[*]} (also confirms real link against libtss2-esys + cryptoki)"
as_ci cargo test --locked -p hkdfguard "${FEATURES[@]}"

# --locked throughout: what ships is built from exactly the dependency
# versions in Cargo.lock, the ones cargo-deny and the package builds see.
section "cargo build --release --locked ${FEATURES[*]}"
as_ci cargo build --release --locked -p hkdfguard "${FEATURES[@]}"

# The pipeline tool, for build machines: a build of its own, in a target
# directory of its own, so neither's features reach the other -- no
# `pipeline` in the library above, no provider in this.
section "cargo build --release --locked -p hkdfguard-pipeline"
as_ci env CARGO_TARGET_DIR=target/pipeline cargo build --release --locked -p hkdfguard-pipeline
PIPELINE=target/pipeline/release/hkdfguard-pipeline
libraries=$(ldd "$PIPELINE")
if grep -Ei 'tss2|pkcs11|softhsm' <<<"$libraries"; then
    echo "error: hkdfguard-pipeline links a provider library" >&2
    exit 1
fi
"$PIPELINE" help > /dev/null

section "collecting release artifacts into $DIST_DIR"
mkdir -p "$DIST_DIR"
cp target/release/libhkdfguard.so "$DIST_DIR"/
cp target/release/libhkdfguard.a "$DIST_DIR"/
cp target/release/hkdfguard "$DIST_DIR"/
cp "$PIPELINE" "$DIST_DIR"/
cp include/hkdfguard.h "$DIST_DIR"/

section "nothing collected is a test build"
packaging/check-shipped-binary.sh "$DIST_DIR"/libhkdfguard.so "$DIST_DIR"/libhkdfguard.a "$DIST_DIR"/hkdfguard \
    "$DIST_DIR"/hkdfguard-pipeline

section "dist contents"
ls -la "$DIST_DIR"

section "BUILD COMPLETE"
