#!/usr/bin/env bash
# Signs every .rpm under a directory with the package signing key, in
# place, then checks each signature against the public key in
# packaging/repo/hkdfguard-signing-key.asc. release.yml's sign-rpms job runs this
# before the release assets are assembled and attested, so a released RPM,
# the one in the dnf and zypper repositories (packaging/build-repos.sh)
# and the attested one are the same file.
#
# The key is taken from the environment into a keyring that lasts only as
# long as this script:
#   PACKAGE_SIGNING_KEY   the ASCII-armoured secret key, with no passphrase
#
# Needs rpmsign and rpmkeys (rpm) and gpg.
#
# Usage: packaging/sign-rpms.sh <dir>
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 1 ]] || { echo "usage: $0 <dir>" >&2; exit 2; }
[[ -n "${PACKAGE_SIGNING_KEY:-}" ]] || die "PACKAGE_SIGNING_KEY is not set"
dir=$(realpath "$1")
cd "$(dirname "$0")/.."
public_key=$(pwd)/packaging/repo/hkdfguard-signing-key.asc
[[ -f "$public_key" ]] || die "$public_key is missing: commit the signing key's public half there"

work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
cleanup() {
    gpgconf --kill all >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import <<<"$PACKAGE_SIGNING_KEY"
key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
[[ -n "$key" ]] || die "PACKAGE_SIGNING_KEY holds no secret key"
gpg --batch --show-keys --with-colons "$public_key" \
    | awk -F: '$1 == "fpr" { print $10 }' | grep -qx "$key" \
    || die "PACKAGE_SIGNING_KEY ($key) is not the key in $public_key"

mapfile -d '' rpms < <(find "$dir" -type f -name '*.rpm' -print0 | sort -z)
[[ "${#rpms[@]}" -gt 0 ]] || die "no .rpm files under $dir"
# Ubuntu's rpm looks for /usr/bin/gpg2, which Ubuntu doesn't ship: name the gpg
# that is here.
rpmsign --define "__gpg $(command -v gpg)" --define "_gpg_name $key" --define "_gpg_digest_algo sha256" --addsign "${rpms[@]}"

mkdir "$work/rpmdb"
rpmkeys --dbpath "$work/rpmdb" --import "$public_key"
for rpm in "${rpms[@]}"; do
    checked=$(rpmkeys --dbpath "$work/rpmdb" --checksig "$rpm" || true)
    case "$checked" in
        *"digests signatures OK") ;;
        *) die "signing left $rpm unverifiable: $checked" ;;
    esac
done
echo "signed ${#rpms[@]} RPMs with $key"
