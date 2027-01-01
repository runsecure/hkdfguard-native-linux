#!/usr/bin/env bash
# Installs the built packages into a clean container of their target
# (Debian 13, Ubuntu 24.04, EL10, Amazon Linux 2023, SLES 16) --
# the plain base image, not the build image, so a missing runtime
# dependency can't be masked by build tools -- and uses them as a consumer
# would: dynamic and static linking through pkg-config, dlopen by the
# SONAME, libhkdfguard.so.1, and the CLI's provision/wrap output
# unwrapped through the installed library.
#
# There is no TPM or PKCS#11 module in the container, so under the example
# policy the external-secret provider serves every call, once the test
# services' keys are pinned in it: the packages install no policy, the
# library refuses every call without one, and the production model serves
# only pinned services.
#
# Usage (as root, in the clean container; packaging/build-packages.sh
# runs it):
#   smoke-test.sh <package-dir> <examples-dir>
set -euo pipefail

section() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }

[[ $# -eq 2 ]] || { echo "usage: $0 <package-dir> <examples-dir>" >&2; exit 2; }
pkgs=$1
examples=$2
# Root's own private directory, not /tmp, for the build and scratch files.
# Key files go beneath /var/lib/hkdfguard/keys (below): the example policy
# names no other key_files.roots.
work=$(mktemp -d /root/hkdfguard-smoke.XXXXXX)

# The RPMs to install, by glob rather than find: Amazon Linux's base image
# has no findutils, and a failed $(find) would silently install nothing.
rpms=()
for f in "$pkgs"/*.rpm; do
    case "$f" in *-debuginfo-*|*-debugsource-*) ;; *) if [[ -f "$f" ]]; then rpms+=("$f"); fi ;; esac
done

section "installing packages"
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends gcc libc6-dev pkgconf \
        "$pkgs"/hkdfguard_*.deb "$pkgs"/libhkdfguard1_*.deb "$pkgs"/libhkdfguard-dev_*.deb
elif [[ "${#rpms[@]}" -eq 0 ]]; then
    echo "no .rpm packages in $pkgs" >&2
    exit 1
elif command -v dnf >/dev/null; then
    # EL10's tpm2-tss-devel is in CRB; Amazon Linux has no CRB.
    dnf -y install dnf-plugins-core
    if dnf repolist --all | grep -q '^crb[[:space:]]'; then dnf config-manager --set-enabled crb; fi
    dnf -y install gcc pkgconf-pkg-config "${rpms[@]}"
elif command -v zypper >/dev/null; then
    # The packages are unsigned local files. SUSE's base image has no awk.
    zypper --non-interactive install --no-recommends --allow-unsigned-rpm \
        gcc glibc-devel pkgconf-pkg-config gawk "${rpms[@]}"
else
    echo "none of apt-get, dnf or zypper found" >&2
    exit 1
fi

section "installed layout"
[[ "$(stat -c '%U:%G %a' /etc/hkdfguard)" = "root:root 755" ]] \
    || { echo "/etc/hkdfguard must be root:root 0755" >&2; exit 1; }
[[ ! -e /etc/hkdfguard/policy.toml ]] || { echo "packages must not install a policy" >&2; exit 1; }
# The security model's groups, created on install (packaging/hkdfguard.sysusers).
for group in hkdfguard hkdfguard-deployers; do
    getent group "$group" >/dev/null || { echo "the packages must create group $group" >&2; exit 1; }
done
[[ -f /usr/lib/sysusers.d/hkdfguard.conf ]] || { echo "/usr/lib/sysusers.d/hkdfguard.conf must be installed" >&2; exit 1; }
# The TPM key directory, group-owned by hkdfguard so its members can use TPM keys.
[[ "$(stat -c '%U:%G %a' /var/lib/hkdfguard/tpm)" = "root:hkdfguard 750" ]] \
    || { echo "/var/lib/hkdfguard/tpm must be root:hkdfguard 0750, is $(stat -c '%U:%G %a' /var/lib/hkdfguard/tpm 2>&1)" >&2; exit 1; }
# The delivery directory and its replay state directory, for envelope
# delivery: the deployers' group reads the delivery keys root writes, and
# writes the replay state.
[[ "$(stat -c '%U:%G %a' /var/lib/hkdfguard/delivery)" = "root:hkdfguard-deployers 750" ]] \
    || { echo "/var/lib/hkdfguard/delivery must be root:hkdfguard-deployers 0750, is $(stat -c '%U:%G %a' /var/lib/hkdfguard/delivery 2>&1)" >&2; exit 1; }
[[ "$(stat -c '%U:%G %a' /var/lib/hkdfguard/delivery/state)" = "root:hkdfguard-deployers 2770" ]] \
    || { echo "/var/lib/hkdfguard/delivery/state must be root:hkdfguard-deployers 2770, is $(stat -c '%U:%G %a' /var/lib/hkdfguard/delivery/state 2>&1)" >&2; exit 1; }
for dir in /etc/hkdfguard/keys /var/lib/hkdfguard/keys; do
    [[ "$(stat -c '%U:%G %a' "$dir")" = "root:root 755" ]] \
        || { echo "$dir (a default key file root) must be root:root 0755, is $(stat -c '%U:%G %a' "$dir" 2>&1)" >&2; exit 1; }
done

section "an administrator's owner and mode on the TPM key directory survive a reinstall"
# What an upgrade runs: the postinst / %post again, and rpm reapplying the
# attributes of what it installs. Neither may put root:hkdfguard 0750 back
# over a deliberate choice.
chgrp hkdfguard-deployers /var/lib/hkdfguard/tpm
chmod 0710 /var/lib/hkdfguard/tpm
if command -v apt-get >/dev/null; then
    apt-get install -y --reinstall "$pkgs"/libhkdfguard1_*.deb
elif command -v dnf >/dev/null; then
    dnf -y reinstall "${rpms[@]}"
else
    zypper --non-interactive install --force --allow-unsigned-rpm "${rpms[@]}"
fi
[[ "$(stat -c '%U:%G %a' /var/lib/hkdfguard/tpm)" = "root:hkdfguard-deployers 710" ]] \
    || { echo "a reinstall reset /var/lib/hkdfguard/tpm to $(stat -c '%U:%G %a' /var/lib/hkdfguard/tpm 2>&1)" >&2; exit 1; }
chgrp hkdfguard /var/lib/hkdfguard/tpm
chmod 0750 /var/lib/hkdfguard/tpm
echo "kept root:hkdfguard-deployers 0710 across the reinstall."
example_policy=/usr/share/hkdfguard/policy.toml.example
[[ "$(stat -c '%U:%G %a' "$example_policy")" = "root:root 644" ]] \
    || { echo "$example_policy must be installed, root:root 0644" >&2; exit 1; }
libdir=$(pkg-config --variable=libdir hkdfguard)
ls -l "$libdir"/libhkdfguard*
# What the packages installed is what ships (the overlay images take their
# files from these packages too): none of it may be a test build.
"$(dirname "$0")"/check-shipped-binary.sh "$libdir"/libhkdfguard.so.1 "$libdir"/libhkdfguard.a "$(command -v hkdfguard)"
hkdfguard --help

section "external secrets for the test services (root's mount, as a platform's would be)"
install -d -m 0755 /run/secrets/hkdfguard
for service in com.company.orders com.company.cli; do
    install -m 0600 /dev/null "/run/secrets/hkdfguard/$service"
    head -c 32 /dev/urandom > "/run/secrets/hkdfguard/$service"
done

section "no policy file: every call is refused, saying one is required"
if out=$(hkdfguard provision -sn com.company.cli 2>&1); then
    echo "provision succeeded with no policy file: $out" >&2
    exit 1
fi
grep -q 'a policy file is required' <<< "$out" \
    || { echo "with no policy file, provision failed for another reason: $out" >&2; exit 1; }
echo "refused: a policy file is required"

section "example policy, copied into place"
# The documented way to start a policy. Unedited, it must load (a policy
# the library rejects would fail every call) -- and, being a production
# policy, serve no service whose key it doesn't pin: provision refuses
# each, printing the fingerprint of the key mounted for it.
install -m 0644 -o root -g root "$example_policy" /etc/hkdfguard/policy.toml
grep -q '^\[external_secret\.pinned_keys\]$' /etc/hkdfguard/policy.toml \
    || { echo "the example policy has no [external_secret.pinned_keys] table to add pins to" >&2; exit 1; }
for service in com.company.orders com.company.cli; do
    if out=$(hkdfguard provision -sn "$service" 2>&1); then
        echo "the unedited example policy served $service, which it pins no key for: $out" >&2
        exit 1
    fi
    grep -q 'has no pinned key' <<< "$out" \
        || { echo "unexpected refusal of unpinned $service: $out" >&2; exit 1; }
    fingerprint=$(grep -o '[0-9a-f]\{64\}' <<< "$out" | head -n 1)
    [[ ${#fingerprint} -eq 64 ]] || { echo "the refusal printed no fingerprint to pin: $out" >&2; exit 1; }
    sed -i "/^\[external_secret\.pinned_keys\]\$/a \"$service\" = \"$fingerprint\"" /etc/hkdfguard/policy.toml
    echo "pinned $service to $fingerprint"
done

section "dynamic link via pkg-config"
# shellcheck disable=SC2046 # pkg-config output is a list of flags
cc -o "$work/wrap_unwrap" "$examples/wrap_unwrap.c" $(pkg-config --cflags --libs hkdfguard)
# Compared as real paths: EL's linker cache reports /lib64, a symlink to
# /usr/lib64.
resolved=$(ldd "$work/wrap_unwrap" | awk '$1 == "libhkdfguard.so.1" { print $3 }')
if [[ -z "$resolved" ]] || [[ "$(readlink -f "$resolved")" != "$(readlink -f "$libdir/libhkdfguard.so.1")" ]]; then
    echo "libhkdfguard.so.1 resolves to '${resolved:-nothing}', not the installed $libdir/libhkdfguard.so.1" >&2
    exit 1
fi
echo "libhkdfguard.so.1 => $resolved"
"$work/wrap_unwrap"

section "static link via pkg-config --static"
# shellcheck disable=SC2046
cc -o "$work/wrap_unwrap_static" "$examples/wrap_unwrap.c" $(pkg-config --cflags hkdfguard) \
    "$libdir/libhkdfguard.a" $(pkg-config --static --libs hkdfguard | sed 's/-lhkdfguard\b//')
if ldd "$work/wrap_unwrap_static" | grep -F libhkdfguard; then
    echo "static build still depends on the shared library" >&2
    exit 1
fi
"$work/wrap_unwrap_static"

section "dlopen(\"libhkdfguard.so.1\")"
cat > "$work/dlopen_check.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void* lib = dlopen("libhkdfguard.so.1", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    if (!dlsym(lib, "hkdfguard_wrap_dek")) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    puts("libhkdfguard.so.1 loads and exports hkdfguard_wrap_dek");
    return 0;
}
C
cc -o "$work/dlopen_check" "$work/dlopen_check.c" -ldl
"$work/dlopen_check"

section "CLI provision + wrap, unwrapped through the installed library"
# shellcheck disable=SC2046
cc -o "$work/cli_unwrap_check" "$examples/cli_unwrap_check.c" $(pkg-config --cflags --libs hkdfguard)
# The key file goes beneath a default key file root, which the packages
# created (checked above): the example policy lists no other. So does the
# DEK, which cli_unwrap_check also opens, expecting it refused as plaintext.
keys=$(mktemp -d /var/lib/hkdfguard/keys/smoke.XXXXXX)
install -m 0600 /dev/null "$keys/dek.bin"
head -c 32 /dev/urandom > "$keys/dek.bin"
hkdfguard provision -sn com.company.cli
# base64 reads the DEK from stdin and writes it to a pipe: it never
# reaches an argument list.
base64 -w0 < "$keys/dek.bin" | hkdfguard wrap -kf "$keys/wrapped.key" -sn com.company.cli --dek-stdin
"$work/cli_unwrap_check" "$keys/wrapped.key" com.company.cli "$keys/dek.bin"
# Outside every root (/root): wrap refuses to write a key file there, and
# the library to read one (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, -40).
if base64 -w0 < "$keys/dek.bin" | hkdfguard wrap -kf "$work/outside.key" -sn com.company.cli --dek-stdin 2>/dev/null; then
    echo "wrap wrote a key file outside key_files.roots" >&2; exit 1
fi
[[ ! -e "$work/outside.key" ]] || { echo "a refused wrap left $work/outside.key" >&2; exit 1; }
cp "$keys/wrapped.key" "$work/outside.key"
if out=$("$work/cli_unwrap_check" "$work/outside.key" com.company.cli "$keys/dek.bin" 2>&1); then
    echo "the library read a key file outside key_files.roots" >&2; exit 1
fi
grep -q -- 'failed: -40$' <<<"$out" || { echo "a key file outside key_files.roots was refused, but not with -40: $out" >&2; exit 1; }
rm -rf "$keys"

rm /etc/hkdfguard/policy.toml

section "SMOKE TEST PASSED"
