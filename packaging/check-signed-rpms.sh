#!/usr/bin/env bash
# Fails unless <signed-dir> is <unsigned-dir> with only a signature added to
# each RPM: the same file names; every file that isn't an RPM byte for byte
# the same; each RPM's main header (which carries the payload's digest)
# unchanged, so the signing added a signature and nothing else; and each RPM
# signed by the key in packaging/repo/hkdfguard-signing-key.asc.
#
# release.yml's candidate job runs this on what its sign-rpms job hands
# back, before anything is assembled or attested: the job that holds the
# signing key never decides what the packages contain.
#
# Needs rpm and rpmkeys.
#
# Usage: packaging/check-signed-rpms.sh <unsigned-dir> <signed-dir>
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || { echo "usage: $0 <unsigned-dir> <signed-dir>" >&2; exit 2; }
unsigned=$(realpath "$1")
signed=$(realpath "$2")
cd "$(dirname "$0")/.."
public_key=$(pwd)/packaging/repo/hkdfguard-signing-key.asc
[[ -f "$public_key" ]] || die "$public_key is missing: commit the signing key's public half there"

list() { (cd "$1" && find . -type f | LC_ALL=C sort); }
[[ "$(list "$unsigned")" = "$(list "$signed")" ]] \
    || die "$signed does not hold exactly the files of $unsigned"

rpmdb=$(mktemp -d)
trap 'rm -rf "$rpmdb"' EXIT
rpmkeys --dbpath "$rpmdb" --import "$public_key"

rpms=0
while IFS= read -r rel; do
    case "$rel" in
    *.rpm)
        before=$(rpm -qp --nosignature --qf '%{SHA256HEADER}' "$unsigned/$rel")
        after=$(rpm -qp --nosignature --qf '%{SHA256HEADER}' "$signed/$rel")
        [[ "$before" =~ ^[0-9a-f]{64}$ ]] || die "$rel has no SHA-256 header digest"
        [[ "$before" = "$after" ]] || die "$rel: signing changed more than the signature"
        checked=$(rpmkeys --dbpath "$rpmdb" --checksig "$signed/$rel" || true)
        case "$checked" in
        *"digests signatures OK") ;;
        *) die "$rel is not signed by the signing key: $checked" ;;
        esac
        rpms=$((rpms + 1))
        ;;
    *)
        cmp -s "$unsigned/$rel" "$signed/$rel" || die "$rel changed, and it isn't an RPM"
        ;;
    esac
done < <(list "$unsigned")
[[ "$rpms" -gt 0 ]] || die "no RPMs in $unsigned"
echo "$rpms RPMs signed, and otherwise unchanged"
