#!/usr/bin/env bash
# Tests packaging/sign-rpms.sh and packaging/check-signed-rpms.sh, as
# release.yml's sign-rpms and candidate jobs use them, with a throwaway key
# and a tiny RPM built here. Needs rpmbuild, rpmsign and rpmkeys (Ubuntu's
# `rpm` package) and gpg.
set -euo pipefail

src="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
export HOME="$work/home" GNUPGHOME="$work/gnupg"
mkdir -p "$HOME" && install -d -m 0700 "$GNUPGHOME"

# A copy of the two scripts, beside a public key of the test's own: they
# find the key relative to themselves.
repo="$work/repo"
mkdir -p "$repo/packaging/repo"
cp "$src/packaging/sign-rpms.sh" "$src/packaging/check-signed-rpms.sh" "$repo/packaging/"
newkey() {
    gpg --batch --quiet --passphrase '' --quick-generate-key "$1 <test@example.invalid>" rsa2048 sign 1d
    gpg --batch --with-colons --list-secret-keys "$1" | awk -F: '$1 == "fpr" { print $10; exit }'
}
key=$(newkey release)
other=$(newkey other)
gpg --batch --armor --export "$key" > "$repo/packaging/repo/hkdfguard-signing-key.asc"
secret() { gpg --batch --armor --export-secret-keys "$1"; }

rpm_of() { # rpm_of <name> <content>: builds <name>-1-1.noarch.rpm holding one file
    local top="$work/rpmbuild-$1-$RANDOM"
    mkdir -p "$top/SPECS"
    cat > "$top/SPECS/t.spec" <<EOF
Name: $1
Version: 1
Release: 1
Summary: test
License: MIT
BuildArch: noarch
%description
test
%install
mkdir -p %{buildroot}/usr/share/t
echo '$2' > %{buildroot}/usr/share/t/$1
%files
/usr/share/t/$1
EOF
    rpmbuild --quiet --define "_topdir $top" -bb "$top/SPECS/t.spec" 2>/dev/null
    find "$top/RPMS" -name '*.rpm'
}

fresh() { # unsigned/ and a copy to sign in signed/, each with two RPMs and a non-RPM
    rm -rf "$work/unsigned" "$work/signed"
    mkdir -p "$work/unsigned/packages-el10-amd64"
    cp "$(rpm_of alpha one)" "$(rpm_of beta two)" "$work/unsigned/packages-el10-amd64/"
    echo notes > "$work/unsigned/packages-el10-amd64/notes.txt"
    cp -r "$work/unsigned" "$work/signed"
}
check() { "$repo/packaging/check-signed-rpms.sh" "$work/unsigned/packages-el10-amd64" "$work/signed/packages-el10-amd64" 2>&1; }
sign() { PACKAGE_SIGNING_KEY="$(secret "${1:-$key}")" "$repo/packaging/sign-rpms.sh" "$work/signed" 2>&1; }
refuses() { # name, text the error must contain
    local out
    if out=$(check); then echo "FAIL $1: it succeeded"; exit 1; fi
    [[ "$out" == *"$2"* ]] || { echo "FAIL $1: unexpected error: $out"; exit 1; }
    echo "ok $1"
}

fresh; out=$(sign) || { echo "FAIL sign-rpms: $out"; exit 1; }
out=$(check) || { echo "FAIL check: $out"; exit 1; }; echo "ok signs, and the signed set checks"
fresh; refuses "an unsigned RPM" "is not signed by the signing key"

fresh
if out=$(sign "$other"); then echo "FAIL another key: sign-rpms accepted it"; exit 1; fi
[[ "$out" == *"is not the key in"* ]] || { echo "FAIL another key: $out"; exit 1; }
echo "ok sign-rpms refuses a key other than the committed one"

fresh; sign >/dev/null
alpha=$(ls "$work/signed/packages-el10-amd64"/alpha-*.rpm)
cp "$(rpm_of alpha changed)" "$alpha"
PACKAGE_SIGNING_KEY="$(secret "$key")" "$repo/packaging/sign-rpms.sh" "$work/signed" >/dev/null 2>&1
refuses "a signed RPM with other contents" "changed more than the signature"

fresh; sign >/dev/null; echo changed > "$work/signed/packages-el10-amd64/notes.txt"
refuses "a changed file that isn't an RPM" "isn't an RPM"
fresh; sign >/dev/null; echo extra > "$work/signed/packages-el10-amd64/extra"
refuses "an extra file" "does not hold exactly the files"
fresh; sign >/dev/null; rm "$work/signed/packages-el10-amd64/notes.txt"
refuses "a missing file" "does not hold exactly the files"
echo "All RPM signing tests passed."
