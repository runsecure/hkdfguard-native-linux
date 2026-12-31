#!/usr/bin/env bash
# Builds the apt, dnf and zypper repositories as one static site, from the
# package tarballs of published releases (packaging/release-assets.sh:
# hkdfguard-<version>-<distro>-<arch>.tar.gz). Every version given is
# published, so the site is rebuilt whole each time and nothing on it is
# edited in place. .github/workflows/package-repos.yml runs this and
# deploys the result.
#
# The packages are published as they are in the release: the same bytes
# the release workflow attested. Only the indexes are made and signed
# here. RPMs must already carry the signing key's signature
# (packaging/sign-rpms.sh, at release time) and are refused otherwise.
#
# Layout of <site-dir>:
#   hkdfguard-signing-key.asc            the public key, for every repository
#   apt/<debian|ubuntu>/                 dists/<suite>/, pool/, <suite>.sources
#   rpm/<el10|al2023|sles16>/            hkdfguard.repo, <x86_64|aarch64>/
#   index.html, _headers                 instructions; Cloudflare Pages headers
#
# Environment:
#   REPO_URL      where the site will be served, e.g. https://packages.example.com
#   SIGNING_KEY   fingerprint of the signing key, whose secret half is in
#                 the gpg keyring (GNUPGHOME) and whose public half is
#                 packaging/repo/hkdfguard-signing-key.asc
#
# Needs apt-ftparchive (apt-utils), createrepo_c, rpmkeys (rpm) and gpg.
#
# Usage: packaging/build-repos.sh <assets-dir> <site-dir>
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || { echo "usage: $0 <assets-dir> <site-dir>" >&2; exit 2; }
: "${REPO_URL:?set REPO_URL to the address the repositories are served from}"
: "${SIGNING_KEY:?set SIGNING_KEY to the fingerprint of the signing key}"
REPO_URL=${REPO_URL%/}
assets=$(realpath "$1")
mkdir -p "$2"
site=$(realpath "$2")
[[ -z "$(ls -A "$site")" ]] || die "$site is not empty"
cd "$(dirname "$0")/.."

public_key=$(pwd)/packaging/repo/hkdfguard-signing-key.asc
[[ -f "$public_key" ]] || die "$public_key is missing: commit the signing key's public half there"
# The key that signs must be the one users are told to trust.
gpg --batch --show-keys --with-colons "$public_key" \
    | awk -F: '$1 == "fpr" { print $10 }' | grep -qx "$SIGNING_KEY" \
    || die "SIGNING_KEY $SIGNING_KEY is not a key in $public_key"

# Where each build target (packaging/build-packages.sh) is published.
apt_target() {   # -> <directory under apt/> <suite>
    case "$1" in
        debian)      echo "debian trixie" ;;
        ubuntu24.04) echo "ubuntu noble" ;;
        *) return 1 ;;
    esac
}
rpm_target() {
    case "$1" in el10 | al2023 | sles16) return 0 ;; *) return 1 ;; esac
}
rpm_arch() {
    case "$1" in amd64) echo x86_64 ;; arm64) echo aarch64 ;; *) die "unknown architecture '$1'" ;; esac
}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
sign() {   # sign <gpg signing mode...> <output> <input>
    gpg --batch --yes --local-user "$SIGNING_KEY" --digest-algo SHA512 "${@:1:$#-2}" \
        --output "${@: -2:1}" "${@: -1}"
}
# publish <file> <dir>: one file name is one file, whatever tarball it came from.
publish() {
    local to="$2/$(basename "$1")"
    mkdir -p "$2"
    if [[ -e "$to" ]]; then
        cmp -s "$1" "$to" || die "two different files are both named $(basename "$1")"
    else
        install -m 0644 "$1" "$to"
    fi
}

rpm_keys="$stage/rpmdb"
mkdir -p "$rpm_keys"
declare -A apt_arches=() rpm_dirs=()
found=0
for tarball in "$assets"/hkdfguard-*.tar.gz; do
    [[ -f "$tarball" ]] || continue
    # hkdfguard-<version>-<distro>-<arch>: the version may hold a `-`, the
    # other two never do.
    name=$(basename "$tarball" .tar.gz)
    arch=${name##*-}
    rest=${name%-*}
    distro=${rest##*-}
    [[ "$distro" != linux ]] || continue   # the standalone binaries
    unpacked="$stage/unpacked/$name"
    mkdir -p "$unpacked"
    tar -xzf "$tarball" -C "$unpacked" --strip-components=1

    if target=$(apt_target "$distro"); then
        read -r dir suite <<<"$target"
        debs=("$unpacked"/*.deb)
        [[ -f "${debs[0]}" ]] || die "no .deb files in $tarball"
        for deb in "${debs[@]}"; do
            publish "$deb" "$site/apt/$dir/pool/main/h/hkdfguard"
        done
        apt_arches["$dir $suite"]+=" $arch"
    elif rpm_target "$distro"; then
        rpms=("$unpacked"/*.rpm)
        [[ -f "${rpms[0]}" ]] || die "no .rpm files in $tarball"
        [[ -n "$(ls -A "$rpm_keys")" ]] || rpmkeys --dbpath "$rpm_keys" --import "$public_key"
        for rpm in "${rpms[@]}"; do
            checked=$(rpmkeys --dbpath "$rpm_keys" --checksig "$rpm" || true)
            case "$checked" in
                *"digests signatures OK") ;;
                *) die "$(basename "$rpm") in $(basename "$tarball") is not signed by the signing key: $checked" ;;
            esac
            publish "$rpm" "$site/rpm/$distro/$(rpm_arch "$arch")"
        done
        rpm_dirs["$distro/$(rpm_arch "$arch")"]=1
    else
        die "$(basename "$tarball"): no repository is defined for '$distro'"
    fi
    found=$((found + 1))
done
[[ "$found" -gt 0 ]] || die "no package tarballs in $assets"

install -m 0644 "$public_key" "$site/hkdfguard-signing-key.asc"

# --- apt ---------------------------------------------------------------
for key in "${!apt_arches[@]}"; do
    read -r dir suite <<<"$key"
    arches=$(tr ' ' '\n' <<<"${apt_arches[$key]}" | sort -u | xargs)
    (
        cd "$site/apt/$dir"
        for arch in $arches; do
            index="dists/$suite/main/binary-$arch"
            mkdir -p "$index"
            apt-ftparchive --arch "$arch" packages pool > "$index/Packages"
            [[ -s "$index/Packages" ]] || die "no $arch packages for apt/$dir"
            gzip -9n --keep "$index/Packages"
        done
        # Written outside dists/ first, so the Release file doesn't list itself.
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin=HKDFGuard \
            -o APT::FTPArchive::Release::Label=HKDFGuard \
            -o APT::FTPArchive::Release::Suite="$suite" \
            -o APT::FTPArchive::Release::Codename="$suite" \
            -o APT::FTPArchive::Release::Architectures="$arches" \
            -o APT::FTPArchive::Release::Components=main \
            release "dists/$suite" > "$stage/Release"
        mv "$stage/Release" "dists/$suite/Release"
        sign --clearsign "dists/$suite/InRelease" "dists/$suite/Release"
        sign --armor --detach-sign "dists/$suite/Release.gpg" "dists/$suite/Release"
        cat > "$suite.sources" <<EOF
Types: deb
URIs: $REPO_URL/apt/$dir
Suites: $suite
Components: main
Signed-By: /etc/apt/keyrings/hkdfguard.asc
EOF
    )
done

# --- dnf, zypper -------------------------------------------------------
for key in "${!rpm_dirs[@]}"; do
    dir="$site/rpm/$key"
    createrepo_c --quiet "$dir"
    sign --armor --detach-sign "$dir/repodata/repomd.xml.asc" "$dir/repodata/repomd.xml"
    # zypper looks for the key beside the index.
    install -m 0644 "$public_key" "$dir/repodata/repomd.xml.key"
    cat > "$site/rpm/${key%/*}/hkdfguard.repo" <<EOF
[hkdfguard]
name=HKDFGuard
baseurl=$REPO_URL/rpm/${key%/*}/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$REPO_URL/hkdfguard-signing-key.asc
EOF
done

# --- the site itself ---------------------------------------------------
# Indexes are fetched fresh on every refresh; a stale one would name
# packages or checksums that are no longer the published ones.
cat > "$site/_headers" <<'EOF'
/apt/:distro/dists/*
  Cache-Control: public, max-age=0, must-revalidate
/rpm/:distro/:arch/repodata/*
  Cache-Control: public, max-age=0, must-revalidate
/rpm/:distro/hkdfguard.repo
  Cache-Control: public, max-age=0, must-revalidate
EOF

{
    cat <<EOF
<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>HKDFGuard packages</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem}
pre{background:#8881;padding:.75rem;overflow-x:auto}</style>
<h1>HKDFGuard packages</h1>
<p>Signed with <a href="hkdfguard-signing-key.asc">hkdfguard-signing-key.asc</a>,
fingerprint <code>$SIGNING_KEY</code>.</p>
EOF
    for key in $(printf '%s\n' "${!apt_arches[@]}" | sort | tr ' ' ':'); do
        dir=${key%:*} suite=${key#*:}
        cat <<EOF
<h2>apt: $dir $suite</h2>
<pre>sudo install -d /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/hkdfguard.asc $REPO_URL/hkdfguard-signing-key.asc
sudo curl -fsSL -o /etc/apt/sources.list.d/hkdfguard.sources $REPO_URL/apt/$dir/$suite.sources
sudo apt update && sudo apt install hkdfguard</pre>
EOF
    done
    for distro in $(printf '%s\n' "${!rpm_dirs[@]}" | cut -d/ -f1 | sort -u); do
        if [[ "$distro" = sles16 ]]; then
            install="sudo zypper addrepo --refresh $REPO_URL/rpm/$distro/hkdfguard.repo
sudo zypper install hkdfguard"
        else
            install="sudo curl -fsSL -o /etc/yum.repos.d/hkdfguard.repo $REPO_URL/rpm/$distro/hkdfguard.repo
sudo dnf install hkdfguard"
        fi
        printf '<h2>rpm: %s</h2>\n<pre>%s</pre>\n' "$distro" "$install"
    done
    echo '</html>'
} > "$site/index.html"

# Cloudflare Pages refuses a deployment over either limit; say so here,
# with the file's name, not in the middle of an upload.
big=$(find "$site" -type f -size +25M)
[[ -z "$big" ]] || die "over Cloudflare Pages' 25 MiB file limit: $big"
count=$(find "$site" -type f | wc -l)
[[ "$count" -le 20000 ]] || die "$count files: over Cloudflare Pages' 20,000 file limit"

echo "$count files in $site:"
(cd "$site" && find . -type f | sort)
