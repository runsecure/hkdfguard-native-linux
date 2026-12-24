# ADR-0008: Seal each secret on its own, and expire deliveries at the earlier of two limits

**Status:** Proposed (revision 2), implemented on Linux after 0.9.5, unreleased (macOS and Windows to follow)
**Date:** 2026-12-23, revised 2026-12-24 (each secret is sealed on its own; the earlier draft
put the DEK and its secrets in one bundle)
**Deciders:** HKDFGuard maintainers
**Specification:** [secret-delivery-v1](../specs/secret-delivery-v1.md)
**Amends:**
[ADR-0004](0004-signed-ml-kem-dek-delivery.md): its "Not in this decision" entry on
delivering anything other than a DEK, and its rule on an envelope's lifetime;
[ADR-0006](0006-pipeline-sealing-package.md): the same entry, and decision 9's advice on
`--expires-in`
**Related:** [dek-delivery-v1](../specs/dek-delivery-v1.md),
[ADR-0005](0005-wrapped-key-sessions.md) decision 11 (why wrapped secrets have no age limit)

## Context

ADR-0004 and ADR-0006 deliver one thing to a host under ML-KEM-1024 and ML-DSA-87: a DEK.
Two needs are not met.

**Secrets have no sealed delivery.** `hkdfguard protect` wraps a password, such as a
certificate's, but takes it in plaintext on the host. Whatever carried it there saw it.

**The limits on age do not combine well.** An envelope carries `created_at` and `expires_at`.
The host refuses one whose declared lifetime is over its own maximum, even seconds after it
was made. A pipeline therefore has to know the maximum of every host it seals for.

## Decision

### 1. Each secret is sealed on its own

A **sealed secret** is one file holding one named secret for one service on one host, with
its own encryption, times, ID and signature. It uses the DEK envelope's primitives, delivery
keys and pinned signers. There is no bundle: secrets, and the DEK, are made, sent and
installed independently.

### 2. The pipeline seals a secret in one command

```sh
printf '%s' "$CERT_PASSWORD" | hkdfguard-pipeline seal-secret \
    --service-name com.company.orders --secret-name ssl.certificate --value-stdin \
    --hosts deploy/hosts.toml --expires-in 30m --sign-key signer.key --out release
```

It writes `release/hosts/<host>/ssl.certificate.sealed` for each host in the hosts file. It
needs no agent and no DEK, and keeps nothing afterwards. A KMS or HSM can sign instead, with
`--unsigned` and `hkdfguard attach-signature`, as for a DEK.

`start`, `encrypt` and `export` are unchanged. They make the DEK and the values encrypted
under it.

### 3. The host takes it in with `protect`

```sh
hkdfguard protect --service-name com.company.orders --secret-name ssl.certificate \
    --secret-envelope-file ssl.certificate.sealed --key-file-path /etc/hkdfguard/keys/cert.key
```

`protect` checks everything public first, then decrypts the secret in protected memory and
wraps it under the KEK. What it writes is what it writes today, so applications, the C API
and the wrapped format do not change. The service and secret names are signed: a sealed vault
password cannot be installed as the certificate password.

### 4. The earlier of the two limits applies

The sender sets `expires_at`, the host's policy sets a maximum age, and both must hold:

```text
created_at <= now + clock_skew_seconds
now < expires_at
now < created_at + max_envelope_lifetime_seconds
```

| Sender's `--expires-in` | Host's maximum | Accepted for |
|---|---|---|
| 30 minutes | 1 hour | 30 minutes |
| 4 hours | 1 hour | 1 hour |

- This applies to sealed secrets and to DEK envelopes. The DEK envelope's bytes do not
  change. The host's check does: a long declared lifetime is no longer refused by itself.
- **The host's guarantee is the same as before:** nothing older than its maximum is accepted.
- `max_envelope_lifetime_seconds` keeps its name, range and default of one hour.
- The refusal says which limit was passed, so the reader knows whether to change the
  pipeline or the policy.

### 5. Replay is tracked per secret

Each secret name has its own replay state, separate from the DEK's. Different items can
arrive in any order. Two versions of the same secret must arrive in the order they were
sealed, so an old password cannot replace a newer one.

### 6. Secrets stay at 256 bytes

Larger data, such as an RSA private key, is encrypted under the DEK with
`hkdfguard-pipeline encrypt`, which takes 1 MiB. It then depends on that DEK's key file and
age limits, which a secret does not.

### 7. A policy can refuse plaintext secrets

`[delivery] require_signed_secrets` works for `protect` as `require_signed_delivery` does for
`wrap`. It is a separate setting, so an upgrade does not start refusing `protect` on hosts
that already require signed DEKs.

## Consequences

- **A secret can be rotated by itself,** without a new DEK or release.
- **A release is not one unit.** A deployment that stops halfway can leave a new DEK beside an
  old password. The host cannot tell that an item is missing, so the deployment must check
  that every install succeeded before it switches the application over.
- **There is one signature per secret per host.** Ten secrets for five hosts take 50 signing
  calls to a KMS.
- **A compromised signer can deliver secrets as well as DEKs** to every host that pins it. The
  docs recommend a KMS or HSM signer, and one signer per environment.
- **Secret names are visible** to whoever carries the file. Lengths are not.
- **Upgrade hosts first.** A 0.9.5 host cannot read a sealed secret, still refuses a DEK
  envelope with a long lifetime, and treats a policy with the new setting as invalid.
- The macOS and Windows ports need the new format and the new time rule.

## Alternatives considered

- **One signed bundle per host,** holding the DEK and every secret (revision 1). It installs
  all or nothing and needs one signature per host. Rejected: a secret could not be sealed or
  rotated by itself, and it needed a new install command and directory layout.
- **The host's limit only,** with no `expires_at`. Rejected: a sender that knows a delivery
  should be short-lived could not say so.
- **Keep refusing long declared lifetimes.** Rejected: it makes pipelines depend on every
  host's policy and protects nothing more.
- **One replay state per service, shared by every item.** Rejected: items would have to
  arrive in the order they were sealed.
- **Extend the DEK envelope with a kind field.** Rejected: a separate format leaves published
  DEK envelopes and their vectors valid, and neither can be mistaken for the other.
- **Raise the secret limit to 16 KiB.** Rejected: `encrypt` already carries larger data, and
  every port's wrapped format would change.

## Not in this decision

- Checking that a set of deliveries is complete.
- Parsing or validating certificates and keys. A secret is opaque bytes.
- Age limits for installed secrets.
- Support for hosts at 0.9.5 or earlier.
