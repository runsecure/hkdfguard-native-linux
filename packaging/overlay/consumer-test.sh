#!/usr/bin/env bash
# Runs inside a consumer image -- plain Ubuntu 24.04 with the overlay copied
# in (`COPY --from=<overlay> / /`) and the library's runtime dependencies
# installed -- and uses HKDFGuard the way an application there would. No
# ldconfig has run: the library must load from its multiarch directory as
# copied.
#
#   consumer-test.sh plain  the overlay target: no policy shipped; the consumer
#                           writes one, pinning its external-secret KEKs
#   consumer-test.sh dev    the overlay-dev target: ephemeral without a PIN
#                           file, then SoftHSM2 once one exists
#
# Expects examples/ at /examples and include/ at /include (read-only
# mounts; the runtime overlay has no header), and, to test that a language
# binding loads the library, its load check at /binding-check.
# packaging/build-overlay.sh runs it.
set -euo pipefail

section() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }

[[ $# -eq 1 ]] || { echo "usage: $0 plain|dev" >&2; exit 2; }
mode=$1
# Root's own private directory, not /tmp: the library refuses a key file
# anywhere under a sticky, world-writable directory, and `hkdfguard wrap`
# refuses to write one there. / and /root are root's and not writable by
# anyone else.
work=$(mktemp -d /root/hkdfguard-consumer.XXXXXX)
multiarch=$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || gcc -print-multiarch)
libdir=/usr/lib/$multiarch

section "overlay layout"
for f in "$libdir/libhkdfguard.so.1" /usr/bin/hkdfguard; do
    [[ -e "$f" ]] || { echo "missing: $f" >&2; exit 1; }
done
case "$mode" in
    # Not even /etc/hkdfguard: the policy is the consumer image's to
    # write, and until it does the library refuses every call.
    plain) [[ ! -e /etc/hkdfguard ]] || { echo "the overlay target must not create /etc/hkdfguard" >&2; exit 1; } ;;
    dev)   [[ "$(stat -c '%U:%G %a' /etc/hkdfguard)" = "root:root 755" ]] \
               || { echo "/etc/hkdfguard must be root:root 0755" >&2; exit 1; }
           [[ "$(stat -c '%U:%G %a' /etc/hkdfguard/policy.toml)" = "root:root 644" ]] \
               || { echo "overlay-dev must ship /etc/hkdfguard/policy.toml as root:root 0644" >&2; exit 1; } ;;
    *) echo "usage: $0 plain|dev" >&2; exit 2 ;;
esac
hkdfguard --help >/dev/null
echo "files in place; CLI runs"

# Linked by SONAME: the runtime overlay has no libhkdfguard.so dev symlink.
build() { cc -I /include -o "$work/$1" "/examples/$1.c" -l:libhkdfguard.so.1; }

section "dlopen(\"libhkdfguard.so.1\") without ldconfig"
cat > "$work/dlopen_check.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void* lib = dlopen("libhkdfguard.so.1", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    if (!dlsym(lib, "hkdfguard_unwrap_dek")) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    puts("libhkdfguard.so.1 loads and exports hkdfguard_unwrap_dek");
    return 0;
}
C
cc -o "$work/dlopen_check" "$work/dlopen_check.c" -ldl
"$work/dlopen_check"

if [[ -e /binding-check ]]; then
    section "a language binding loads the library"
    # No package installed it, so the binding can only go by the version the
    # library states itself (src/version_note.rs).
    if dpkg-query -W libhkdfguard1 >/dev/null 2>&1; then
        echo "dpkg has a record of libhkdfguard1, so this would not test the library's own version" >&2
        exit 1
    fi
    /binding-check
fi

build wrap_unwrap
build cli_unwrap_check

# CLI provisions and wraps; a separate process unwraps through the library.
# The wrapped payload's second byte names the provider that served it
# (src/payload.rs): 2 PKCS#11, 3 external secret, 5 ephemeral. The key
# file -- and the plaintext DEK beside it, which cli_unwrap_check also
# opens to see it refused as one -- go in /var/lib/hkdfguard/keys, one of
# the built-in key_files.roots: neither policy here names any.
cli_round_trip() { # cli_round_trip <service> <expected provider byte>
    install -d -m 0755 /var/lib/hkdfguard /var/lib/hkdfguard/keys
    local keys
    keys=$(mktemp -d /var/lib/hkdfguard/keys/consumer.XXXXXX)
    install -m 0600 /dev/null "$keys/dek.bin"
    head -c 32 /dev/urandom > "$keys/dek.bin"
    hkdfguard provision -sn "$1"
    base64 -w0 < "$keys/dek.bin" | hkdfguard wrap -kf "$keys/wrapped.key" -sn "$1" --dek-stdin --force
    "$work/cli_unwrap_check" "$keys/wrapped.key" "$1" "$keys/dek.bin"
    # The same file anywhere else is refused (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS).
    cp "$keys/wrapped.key" "$keys/dek.bin" "$work/"
    if out=$("$work/cli_unwrap_check" "$work/wrapped.key" "$1" "$work/dek.bin" 2>&1); then
        echo "a key file outside key_files.roots was opened: $out" >&2
        exit 1
    fi
    grep -q -- '-40' <<< "$out" || { echo "expected HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40): $out" >&2; exit 1; }
    rm -f "$work/wrapped.key" "$work/dek.bin"
    local provider
    provider=$(od -An -tu1 -j1 -N1 "$keys/wrapped.key" | tr -d ' ')
    [[ "$provider" = "$2" ]] || { echo "wrapped by provider $provider, expected $2" >&2; exit 1; }
    echo "wrapped and unwrapped by provider $provider"
}

if [[ "$mode" = plain ]]; then
    section "no policy file: every call is refused, saying one is required"
    if out=$(hkdfguard provision -sn com.company.cli 2>&1); then
        echo "provision succeeded with no policy file: $out" >&2
        exit 1
    fi
    grep -q 'a policy file is required' <<< "$out" \
        || { echo "with no policy file, provision failed for another reason: $out" >&2; exit 1; }
    echo "refused: a policy file is required"

    section "the consumer's policy: external-secret KEKs from /run/secrets/hkdfguard, pinned"
    install -d -m 0755 /run/secrets/hkdfguard
    install -d -m 0755 /etc/hkdfguard
    printf '[selection]\nmode = "prefer"\n\n[external_secret.pinned_keys]\n' > /etc/hkdfguard/policy.toml
    chmod 0644 /etc/hkdfguard/policy.toml
    for service in com.company.orders com.company.cli; do
        install -m 0600 /dev/null "/run/secrets/hkdfguard/$service"
        head -c 32 /dev/urandom > "/run/secrets/hkdfguard/$service"
        # Production serves only pinned services: provision refuses, and
        # prints the mounted key's fingerprint to pin.
        if out=$(hkdfguard provision -sn "$service" 2>&1); then
            echo "$service was served with no key pinned for it: $out" >&2
            exit 1
        fi
        fingerprint=$(grep -o '[0-9a-f]\{64\}' <<< "$out" | head -n 1)
        [[ ${#fingerprint} -eq 64 ]] || { echo "the refusal printed no fingerprint to pin: $out" >&2; exit 1; }
        printf '"%s" = "%s"\n' "$service" "$fingerprint" >> /etc/hkdfguard/policy.toml
    done
    "$work/wrap_unwrap"
    cli_round_trip com.company.cli 3
else
    section "dev policy, no PIN file: ephemeral"
    # In one process, ephemeral keys work. The CLI refuses them: a key it
    # created would be gone when it exits, so it must fail and say why
    # rather than "provision" a KEK nothing could ever use.
    "$work/wrap_unwrap"
    if hkdfguard provision -sn com.company.ephemeral 2> "$work/ephemeral.log"; then
        cat "$work/ephemeral.log" >&2
        echo "provision must refuse an ephemeral KEK" >&2
        exit 1
    fi
    grep -q 'exist only inside the process' "$work/ephemeral.log" \
        || { cat "$work/ephemeral.log" >&2; echo "expected provision to explain the ephemeral refusal" >&2; exit 1; }
    echo "the CLI refuses an ephemeral KEK and says why"

    section "dev policy, SoftHSM2 token and PIN file: PKCS#11"
    softhsm2-util --init-token --free --label hkdfguard --pin 1234 --so-pin 5678 >/dev/null
    ( umask 077; printf '1234\n' > /etc/hkdfguard/pkcs11.pin )
    "$work/wrap_unwrap"
    # Across processes, and wrapped by PKCS#11 (2), not ephemeral (5).
    cli_round_trip com.company.cli 2
fi

section "CONSUMER TEST PASSED ($mode)"
