#!/usr/bin/env bash
# Installs hkdfguard from the published package repositories
# (packaging/build-repos.sh) into a clean container of one target, the way
# the site's own instructions tell a user to, with signature checking left
# on. .github/workflows/package-repos.yml runs it after each deployment.
#
# Usage (as root, in the clean container):
#   repo-install-test.sh <repo-url> <distro> [expected-version]
# where <distro> is a target of packaging/build-packages.sh.
set -euo pipefail

[[ $# -ge 2 ]] || { echo "usage: $0 <repo-url> <distro> [expected-version]" >&2; exit 2; }
url=${1%/}
distro=$2
expected=${3:-}

apt_install() {   # apt_install <directory under apt/> <suite>
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends ca-certificates curl
    install -d /etc/apt/keyrings
    curl -fsSL -o /etc/apt/keyrings/hkdfguard.asc "$url/hkdfguard-signing-key.asc"
    curl -fsSL -o /etc/apt/sources.list.d/hkdfguard.sources "$url/apt/$1/$2.sources"
    apt-get update -q
    apt-get install -y -q --no-install-recommends hkdfguard libhkdfguard-dev
    installed=$(dpkg-query -W -f '${Version}' hkdfguard)
}
dnf_install() {
    curl -fsSL -o /etc/yum.repos.d/hkdfguard.repo "$url/rpm/$distro/hkdfguard.repo"
    dnf -y install hkdfguard hkdfguard-devel
    installed=$(rpm -q --qf '%{VERSION}' hkdfguard)
}

case "$distro" in
    debian)      apt_install debian trixie ;;
    ubuntu24.04) apt_install ubuntu noble ;;
    el10)
        # hkdfguard-devel needs tpm2-tss-devel, which is in CRB.
        dnf -y install dnf-plugins-core
        dnf config-manager --set-enabled crb
        dnf_install
        ;;
    al2023)      dnf_install ;;
    sles16)
        zypper --non-interactive --gpg-auto-import-keys addrepo --refresh "$url/rpm/$distro/hkdfguard.repo"
        zypper --non-interactive --gpg-auto-import-keys refresh
        zypper --non-interactive install hkdfguard hkdfguard-devel
        installed=$(rpm -q --qf '%{VERSION}' hkdfguard)
        ;;
    *) echo "error: unknown distro '$distro'" >&2; exit 1 ;;
esac

command -v hkdfguard >/dev/null || { echo "error: hkdfguard is not on PATH after the install" >&2; exit 1; }
echo "installed hkdfguard $installed from $url"
# The Ubuntu build's version carries a suffix (0.9.4-1~ubuntu24.04.1).
case "$installed" in
    "$expected"*) ;;
    *) echo "error: expected version $expected, the repository installed $installed" >&2; exit 1 ;;
esac
