#!/bin/sh
# End to end for ADR-0006, on one machine playing both sides: the
# pipeline (hkdfguard-pipeline's agent) and a host (hkdfguard with an
# external-secret KEK, a delivery key and a pinned signer).
#
#   sealed: start -> encrypt N random secrets (N >= 5) -> export (signed
#           envelope) -> host: wrap --dek-envelope-file -> decrypt each
#           value and compare it byte for byte with the original
#   secret: seal-secret (no agent) -> host: protect --secret-envelope-file
#           -> refused a second time; and, where openssl has ML-DSA, the
#           same with --unsigned, an openssl signature and attach-signature
#   plain:  start -> encrypt -> export --plain-dek-file
#           -> legacy host: wrap --dek-file -> decrypt
#
# hkdfguard is built with --cfg hkdfguard_test_paths so that it reads the
# policy this script writes (HKDFGUARD_POLICY_FILE); nothing that ships is
# built that way. Runs as an ordinary user. Work files go under
# $HKDFGUARD_TEST_TMPDIR (or $XDG_RUNTIME_DIR), which must be a folder only
# this user can write, all the way up.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
root=${HKDFGUARD_TEST_TMPDIR:-${XDG_RUNTIME_DIR:-}}
if [ -z "$root" ]; then
    echo "set HKDFGUARD_TEST_TMPDIR (or XDG_RUNTIME_DIR) to a private folder" >&2
    exit 2
fi
umask 077
mkdir -p "$root"
cd "$repo"

RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths cargo build -q -p hkdfguard --bin hkdfguard
CARGO_TARGET_DIR=target/pipeline cargo build -q -p hkdfguard-pipeline
HK=$repo/target/test-paths/debug/hkdfguard
HP=$repo/target/pipeline/debug/hkdfguard-pipeline

work=$(mktemp -d "$root/pe2e.XXXXXX")
work=$(cd "$work" && pwd -P)
cleanup() {
    [ -n "${HKDFGUARD_PIPELINE_AGENT:-}" ] && "$HP" stop >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

service=com.example.orders
mkdir -m 700 "$work/secrets" "$work/delivery" "$work/delivery/state" "$work/keys" "$work/run" "$work/build"
head -c 32 /dev/urandom > "$work/secrets/$service"
chmod 600 "$work/secrets/$service"

pass() { printf 'ok   %s\n' "$1"; }
die() { printf 'FAIL %s\n' "$1" >&2; exit 1; }

# The pipeline's signer, and the host's policy pinning it.
"$HK" signer-key create --private-key-out "$work/build/signer.key" --public-key-out "$work/build/signer.pub" >/dev/null
signer_fp=$("$HK" delivery-signer fingerprint --public-key "$work/build/signer.pub")
cat > "$work/policy.toml" <<EOF
security_model = "developer"
[selection]
mode = "require"
provider = "external-secret"
[external_secret]
dir = "$work/secrets"
[startup_behavior]
setup_min_delay_ms = 0
[key_files]
roots = ["$work"]
[delivery]
key_dir = "$work/delivery"
[delivery.pinned_signers]
"$service" = ["$signer_fp"]
EOF
export HKDFGUARD_POLICY_FILE="$work/policy.toml"

# The host's delivery key, and the pipeline's hosts file pinning it.
ek_fp=$("$HK" delivery-key create --service-name "$service" --public-key-out "$work/build/host-01.ek")
cat > "$work/build/hosts.toml" <<EOF
[[hosts]]
name = "host-01"
encapsulation_key = "host-01.ek"
fingerprint = "$ek_fp"
EOF
chmod 644 "$work/build/hosts.toml"

# ---- sealed -------------------------------------------------------------
# $count secrets (default 6, at least 5), each random bytes of random
# length (1..4096) under a random name. The first two fix the algorithm
# (aesgcm256, chachapoly) so both are always covered; the rest pick at
# random. Purposes rotate configuration -> cache -> none, and every other
# value carries a random enc::v<n>:: key version. The plaintexts stay on
# disk only to be compared with what the host decrypts.
count=${PIPELINE_E2E_SECRETS:-6}
[ "$count" -ge 5 ] || die "PIPELINE_E2E_SECRETS must be at least 5"
rand() { od -An -N2 -tu2 /dev/urandom | tr -d ' \n'; }
mkdir -m 700 "$work/plain" "$work/values" "$work/decrypted"

eval "$("$HP" start --service-name "$service" --export sealed --hosts "$work/build/hosts.toml" --agent-dir "$work/run")"
export HKDFGUARD_PIPELINE_AGENT
i=1
while [ "$i" -le "$count" ]; do
    len=$(( $(rand) % 4096 + 1 ))
    head -c "$len" /dev/urandom > "$work/plain/$i.bin"
    case $i in
        1) alg=aesgcm256 ;;
        2) alg=chachapoly ;;
        *) if [ $(( $(rand) % 2 )) -eq 0 ]; then alg=aesgcm256; else alg=chachapoly; fi ;;
    esac
    case $(( i % 3 )) in
        1) purpose=configuration ;;
        2) purpose=cache ;;
        0) purpose=none ;;
    esac
    name=""
    set -- --algorithm "$alg" --purpose "$purpose" --value-file "$work/plain/$i.bin"
    if [ "$purpose" != none ]; then
        name="Secret$i:$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
        set -- "$@" --secret-name "$name"
    fi
    if [ $(( i % 2 )) -eq 0 ]; then
        set -- "$@" --key-version $(( $(rand) % 100 + 1 ))
    fi
    "$HP" encrypt "$@" > "$work/values/$i.txt" || die "secret $i: the agent refused to encrypt"
    printf '%s %s %s %s\n' "$alg" "$purpose" "$len" "$name" > "$work/values/$i.meta"
    i=$((i + 1))
done
"$HP" export --out "$work/build/release" --expires-in 10m --sign-key "$work/build/signer.key" 2>/dev/null
unset HKDFGUARD_PIPELINE_AGENT
pass "sealed: agent encrypted $count random secrets and wrote one signed envelope"

"$HK" wrap -kf "$work/keys/orders.key" -sn "$service" --dek-envelope-file "$work/build/release/hosts/host-01/dek.envelope" >/dev/null 2>&1 \
    || die "the host refused the envelope"
pass "sealed: host wrapped the DEK from the envelope"

i=1
while [ "$i" -le "$count" ]; do
    read -r alg purpose len name < "$work/values/$i.meta"
    value=$(cat "$work/values/$i.txt")
    case $value in
        enc::v*::*) value=${value#enc::v*::} ;;
    esac
    [ -n "$value" ] || die "secret $i: empty value"
    set -- decrypt -kf "$work/keys/orders.key" -sn "$service" --algorithm "$alg" --purpose "$purpose" --value "$value" --raw
    [ "$purpose" != none ] && set -- "$@" --secret-name "$name"
    "$HK" "$@" > "$work/decrypted/$i.bin" || die "secret $i ($alg, $purpose, $len bytes): the host could not decrypt it"
    cmp -s "$work/plain/$i.bin" "$work/decrypted/$i.bin" \
        || die "secret $i ($alg, $purpose, $len bytes): decrypted bytes differ from the original"
    if [ "$purpose" != none ]; then
        "$HK" decrypt -kf "$work/keys/orders.key" -sn "$service" --algorithm "$alg" --purpose "$purpose" \
            --secret-name "$name.other" --value "$value" --raw >/dev/null 2>&1 \
            && die "secret $i: decrypted under the wrong secret name"
    fi
    pass "sealed: secret $i ($alg, $purpose, $len random bytes) decrypts on the host and matches the original"
    i=$((i + 1))
done

grep -q "\"envelope_id\"" "$work/build/release/manifest.json" || die "manifest has no envelope_id"
"$HK" wrap -kf "$work/keys/again.key" -sn "$service" --dek-envelope-file "$work/build/release/hosts/host-01/dek.envelope" >/dev/null 2>&1 \
    && die "a replayed envelope was accepted"
pass "sealed: the same envelope is refused a second time (replay)"

# ---- sealed secrets (ADR-0008) ------------------------------------------
# No agent, no policy: the pipeline side runs without either.
seal_secret() { # <name> <signer flags...>, the value on stdin
    seal_name=$1
    shift
    env -u HKDFGUARD_POLICY_FILE "$HP" seal-secret --service-name "$service" --secret-name "$seal_name" \
        --hosts "$work/build/hosts.toml" --expires-in 10m --out "$work/build/release" --value-stdin "$@" 2>/dev/null
}
sealed=$work/build/release/hosts/host-01
head -c 256 /dev/urandom > "$work/plain/cert.bin"
seal_secret ssl.certificate --sign-key "$work/build/signer.key" < "$work/plain/cert.bin" || die "seal-secret failed"
"$HK" protect -sn "$service" -sid ssl.certificate --secret-envelope-file "$sealed/ssl.certificate.sealed" \
    -kf "$work/keys/cert.pass" >/dev/null 2>&1 || die "the host refused the sealed secret"
[ "$(stat -c %a "$work/keys/cert.pass")" = 600 ] || die "the secret's key file is not 0600"
"$HK" protect -sn "$service" -sid ssl.certificate --secret-envelope-file "$sealed/ssl.certificate.sealed" \
    -kf "$work/keys/cert.pass" --force >/dev/null 2>&1 && die "a replayed sealed secret was accepted"
pass "secret: host protected a sealed secret, and refuses it a second time"

if openssl list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-87'; then
    # The signer's own seed, as the PKCS#8 "seed-only" key openssl reads.
    { printf '\060\064\002\001\000\060\013\006\011\140\206\110\001\145\003\004\003\023\004\042\200\040'
      cat "$work/build/signer.key"; } > "$work/build/signer.der"
    printf 'hunter2' | seal_secret vault.password --unsigned --signer-public-key "$work/build/signer.pub" || die "seal-secret --unsigned failed"
    printf 'hunter3' | seal_secret smtp.password --unsigned --signer-public-key "$work/build/signer.pub" || die "seal-secret --unsigned failed"
    openssl pkeyutl -sign -rawin -keyform DER -inkey "$work/build/signer.der" -in "$sealed/vault.password.sealed.message" -out "$work/build/m.sig" \
        || die "openssl could not sign M"
    openssl pkeyutl -sign -keyform DER -inkey "$work/build/signer.der" -pkeyopt mu:1 -in "$sealed/smtp.password.sealed.mu" -out "$work/build/mu.sig" \
        || die "openssl could not sign mu"
    openssl pkeyutl -sign -rawin -keyform DER -inkey "$work/build/signer.der" -pkeyopt context-string:x \
        -in "$sealed/vault.password.sealed.message" -out "$work/build/context.sig" || die "openssl could not sign with a context"
    "$HK" attach-signature --envelope "$sealed/vault.password.sealed" --signature "$work/build/context.sig" --out "$work/build/context.done" \
        >/dev/null 2>&1 && die "a signature with a non-empty context was accepted"
    for pair in vault.password:m smtp.password:mu; do
        name=${pair%:*}
        "$HK" attach-signature --envelope "$sealed/$name.sealed" --signature "$work/build/${pair#*:}.sig" --out "$work/build/$name.done" \
            >/dev/null 2>&1 || die "attach-signature refused openssl's signature over ${pair#*:}"
        "$HK" protect -sn "$service" -sid "$name" --secret-envelope-file "$work/build/$name.done" -kf "$work/keys/$name" >/dev/null 2>&1 \
            || die "the host refused $name, signed by openssl over ${pair#*:}"
    done
    pass "secret: openssl's signatures over M and mu are attached and accepted; one with a context is not"
else
    printf 'skip %s\n' "secret: signing with openssl needs ML-DSA (openssl 3.5)"
fi

# ---- plain --------------------------------------------------------------
eval "$("$HP" start --service-name "$service" --export plain --agent-dir "$work/run")"
export HKDFGUARD_PIPELINE_AGENT
v3=$(printf '%s' 'legacy-secret' | "$HP" encrypt --secret-name Legacy:Value --value-stdin)
"$HP" export --out "$work/build/legacy" --plain-dek-file "$work/build/dek.b64" 2>/dev/null
unset HKDFGUARD_PIPELINE_AGENT
"$HK" wrap -kf "$work/keys/legacy.key" -sn "$service" --dek-file "$work/build/dek.b64" >/dev/null 2>&1 || die "wrap --dek-file refused the exported DEK"
rm -f "$work/build/dek.b64"
got=$("$HK" decrypt -kf "$work/keys/legacy.key" -sn "$service" --secret-name Legacy:Value --algorithm aesgcm256 --value "$v3" --raw)
[ "$got" = 'legacy-secret' ] || die "plain value: got '$got'"
pass "plain: legacy host wrapped the exported DEK and the value decrypts"

ls "$work/run" | grep -q . && die "an agent folder was left behind"
pass "no agent left running"
echo "pipeline end-to-end: all passed"
