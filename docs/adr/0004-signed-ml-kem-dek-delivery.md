# ADR-0004: Deliver DEKs encrypted to a host ML-KEM key and signed by a pinned signer

**Status:** Proposed (to follow ADR-0003)
**Date:** 2026-12-13
**Deciders:** HKDFGuard maintainers
**Related:** [ADR-0001](0001-post-quantum-wrapping-suite.md) (post-quantum wrapping suite),
[ADR-0003](0003-native-aead-sessions.md) (AEAD sessions)

## Context

A wrapped payload can only be produced on the host that holds the service's KEK. So
today a deployment pipeline delivers the **plaintext** DEK to the host, and
`hkdfguard wrap --dek-stdin | --dek-file` wraps it there. The plaintext DEK therefore
exists:

- in the pipeline;
- in transit;
- in whatever secret store or mount carries it (Vault, a Kubernetes Secret, a systemd
  credential);
- on the host's disk or tmpfs until `wrap` reads it.

Anyone who can read any of those can read the DEK. Anyone who can write any of them can
substitute a DEK of their choosing, and `wrap` will commit it.

Two forces from earlier decisions shape the answer:

- **Post-quantum (ADR-0001).** The wrapping suite dropped ECDH because a recorded payload
  plus a future quantum computer would recover the key. An RSA or ECC delivery envelope
  would reintroduce that weakness one step earlier, and no shipping TPM implements
  ML-KEM.
- **Forgery resistance (ADR-0001).** Encrypting to a public key proves nothing about who
  sent the DEK. The same argument that rejected ECIES and HPKE for the KEK applies here.
  Confidentiality without sender authentication would let anyone holding the public key
  plant a DEK.

The platforms now offer standardised post-quantum primitives:

- **macOS 26:** CryptoKit has ML-KEM-1024 and ML-DSA-87, including a Secure Enclave
  ML-KEM key.
- **Windows 11 24H2+ and Windows Server 2025** (November 2025 update): CNG has ML-KEM and
  ML-DSA.
- **Linux:** pure-Rust implementations (RustCrypto `ml-kem`, `ml-dsa`) and AWS-LC
  (FIPS 140-3-validated ML-KEM).

## Decision

### 0. Requirement: both delivery mechanisms are supported, side by side

Signed envelope delivery is **added alongside** today's plaintext delivery. It does not
replace it. Every implementation on every platform MUST meet all of the following, and
the spec and agent briefs that follow this ADR carry these as hard requirements:

1. **The existing path is unchanged.** `hkdfguard wrap --dek-stdin` and
   `--dek-file <path>` keep their flags, input rules (strict base64, bounded read, no
   TTY, the `--dek-file` ownership and mode checks), output, exit codes, messages, audit
   events (1002) and permission rules. Scripts that use them today keep working without
   edits after the upgrade.
2. **The C ABI is unchanged.** Envelope delivery is a feature of the `hkdfguard`
   command-line tool only. It adds no C function and changes none:
   `hkdfguard_wrap_dek`, `hkdfguard_generate_and_wrap_dek` and `hkdfguard_unwrap_dek`
   keep their signatures and behaviour, and no application linking the library can
   create, rotate or retire a delivery key, or open an envelope (§6).
3. **Same result either way.** A DEK delivered in an envelope is wrapped by the same code
   as one delivered in plaintext. The key file has the same format, is written by the
   same atomic write, and is read by `hkdfguard_open_file`, sessions and every port
   exactly as today. Nothing downstream can tell, or needs to know, how the DEK arrived.
4. **One source per invocation.** `wrap` takes exactly one of `--dek-stdin`,
   `--dek-file`, `--dek-envelope-stdin` or `--dek-envelope-file`. Two or more is a usage
   error (exit 2). The shared options (`--key-file-path`, `--service-name`, `--force`,
   `--group`, `--fingerprint`) mean the same thing with every source.
5. **Both paths work by default.** With no `[delivery]` policy at all, plaintext delivery
   works exactly as it does today. Envelope delivery is available for any service with
   at least one pinned signer, and is refused (`ENVELOPE_SIGNER_UNTRUSTED`) for a service
   without one. Installing the new version enables nothing and disables nothing.
6. **Only the policy can turn plaintext off, per service, as an explicit opt-in.**
   `require_signed_delivery` (a list of services, or `true` for all) makes the CLI's
   `wrap` refuse `--dek-stdin`/`--dek-file` for those services with reason
   `SIGNED_DELIVERY_REQUIRED` and audit event 2013. It is off by default.

   It is a rule of the CLI's `wrap` and of nothing else. The C ABI never consults it:
   - `hkdfguard_wrap_dek` called by an application in its own process (the .NET
     `NativeHkdfKeyWrapperV1`, for example) is unaffected;
   - so is `hkdfguard_generate_and_wrap_dek`, where no DEK is delivered at all.

   It governs the deployment workflow; it is **not** a security boundary against a local
   process allowed to call the library. The docs say so.
7. **No deprecation is implied.** Plaintext delivery is not marked deprecated, warned
   about at run time, or scheduled for removal. Any future change to that would be its
   own ADR.
8. **Both paths are tested on every platform:**
   - every existing `wrap --dek-*` test passes unmodified;
   - new tests show that the same DEK delivered both ways yields key files that unwrap
     to the same DEK;
   - `require_signed_delivery` refuses plaintext only for the services it names;
   - `hkdfguard-interop-tests` (which drives `wrap --dek-stdin`) passes unchanged.

### 1. Each service gets a host-held ML-KEM-1024 *delivery key*

`hkdfguard delivery-key create --service-name <svc>` generates an ML-KEM-1024 key pair
(FIPS 203) for the service. Like `provision`, it is a setup call: production model, root
only, deliberately slow, idempotent, and it requires the service's KEK to exist. It
prints:

- the public encapsulation key (1568 bytes), written to a file;
- its fingerprint, `SHA-256(encapsulation key)`.

The private key never leaves the host in usable form:

| Platform | Where the private key lives |
|---|---|
| Linux | The 64-byte FIPS 203 seed (`d ‖ z`) is **wrapped under the service's KEK** with the existing wrapping suite, under its own SP 800-108 label `hkdfguard-delivery-key-v1`, so it can never open as a DEK or a secret. It is stored as `<key_dir>/delivery/<service>.dk`, root-owned, with the same file-trust rules as TPM key files. A TPM-backed service's delivery key is therefore exactly as host-bound as its KEK. |
| macOS | A Secure Enclave ML-KEM-1024 key (`SecureEnclave.MLKEM1024.PrivateKey`), stored as its enclave-encrypted `dataRepresentation` with the same keychain access controls as the KEK. This requires macOS 26 at runtime. |
| Windows | The seed, wrapped under the service's KEK as on Linux. CNG ML-KEM performs decapsulation. This requires Windows 11 24H2+ or Server 2025+. |

At use, the seed (Linux, Windows) is unwrapped straight into the protected slab of
ADR-0003 §7, expanded, used for one decapsulation, and wiped.

**Rotation:** `delivery-key rotate` makes a new current key and keeps the old one as
*previous*, still accepted until `delivery-key retire --fingerprint <old>`. That is at
most two per service, so in-flight deliveries survive a rotation.

### 2. Senders are authenticated by ML-DSA-87 keys pinned in the host's policy

The policy names, per service, the SHA-256 fingerprints of the ML-DSA-87 (FIPS 204)
public keys allowed to sign deliveries for it. It is a list, so a signer can be rotated
with an overlap. An envelope carries its signer's full public key. The host accepts it
only if that key's fingerprint is pinned for the envelope's service, and only then
checks the signature.

- Pinning by fingerprint keeps the policy small: an ML-DSA-87 public key is 2592 bytes.
  It is as strong as pinning the key itself, because SHA-256 is collision-resistant.
- The policy stays the single trust anchor. On Linux it is the root-owned
  `/etc/hkdfguard/policy.toml`, with every existing ownership, mode and parent-folder
  rule, and the strictest setting when invalid. On macOS it is the MDM or root plist. On
  Windows it is `HKLM\Software\Policies\HkdfGuard`.
- **The library never writes the policy.** `hkdfguard delivery-signer fingerprint
  <public-key-file>` prints the exact line or value to add. Configuration management,
  MDM or Group Policy puts it there.
- Envelope delivery is **off for a service until a signer is pinned for it**. Until
  then, `wrap` refuses every envelope for that service. Plaintext `--dek-stdin` and
  `--dek-file` keep working regardless, unless the policy opts a service into
  `require_signed_delivery` (§0, item 6).

Linux example:

```toml
[delivery]
max_envelope_lifetime_seconds = 86400   # longest expires_at - created_at accepted (max 7 days)
clock_skew_seconds = 300                # tolerance for a created_at in the future
require_signed_delivery = ["com.company.orders"]   # optional opt-in; default: none (plaintext allowed everywhere)

[delivery.pinned_signers]               # per service: SHA-256 of each allowed ML-DSA-87 public key
"com.company.orders" = ["<64 hex>", "<64 hex>"]
```

### 3. The delivery envelope

The format is binary, version 1, suite 1 (ML-KEM-1024, an SP 800-108 HMAC-SHA-256 KDF,
AES-256-GCM, ML-DSA-87). Integers are little-endian:

```text
magic           4     "HKDE"
version         1     0x01
suite           1     0x01
service_len     2     1..128
service         n     normalized (lower-case) service name
delivery_key_id 32    SHA-256 of the host's encapsulation key it was sealed to
signer_pubkey   2592  ML-DSA-87 public key
envelope_id     16    random
created_at      8     Unix seconds
expires_at      8     Unix seconds
kem_ciphertext  1568  ML-KEM-1024 encapsulation to the delivery key
nonce           12    random
encrypted_dek   32+16 AES-256-GCM ciphertext of the 32-byte DEK, then the tag
signature       4627  ML-DSA-87 over every byte above, context string "hkdfguard-dek-delivery-v1"
```

The key and AAD are:

```text
K   = HMAC-SHA-256(ss, [1]_32 || "hkdfguard-delivery-v1" || 0x00 || SHA-256(header) || [256]_32)
      header = every byte from magic through kem_ciphertext; ss = the ML-KEM shared secret
AAD = every byte from magic through nonce
```

The KDF is the framing the wrapping suite and ADR-0003 already use. The envelope is about
9 KB.

It is **encrypt-then-sign**, so the signature covers everything, the KEM ciphertext and
the encrypted DEK included. It can therefore be verified **before** any private key is
touched. Someone who strips the signature and re-signs gains nothing, because only pinned
signers are accepted.

### 4. The host checks in a fixed order, and decrypts last

`hkdfguard wrap … --dek-envelope-file <path> | --dek-envelope-stdin` is a third source,
alongside `--dek-stdin` and `--dek-file` (§0).
The CLI does this through an administrative interface of the library that is not part of
the C ABI (§6). The envelope is verified, decrypted and wrapped inside the library, and
only the wrapped payload comes back to the CLI, so the plaintext DEK never leaves it:

1. **Structure.** Bounded read, size, magic, version, suite, lengths.
2. **Service.** The envelope's service equals `--service-name`, after normalisation.
3. **Delivery key.** `delivery_key_id` is this service's current or previous delivery key.
4. **Signer.** `SHA-256(signer_pubkey)` is pinned for this service in the policy as it
   reads now.
5. **Signature.** ML-DSA-87 verification passes.
6. **Time:**
   - `created_at ≤ now + clock_skew`;
   - `now < expires_at`;
   - `expires_at − created_at ≤ max_envelope_lifetime`.
7. **Replay and rollback.** `envelope_id` has not been accepted before, and `created_at`
   is later than the last accepted envelope for this service. Both are recorded in
   `<key_dir>/delivery/<service>.state` (root-owned) once the wrap commits. This stops an
   old, validly signed envelope being replayed to roll a key file back to a retired DEK.
8. **Only now** unwrap the delivery private key into protected memory, decapsulate, derive
   `K`, and decrypt the DEK into protected memory. Wipe the seed, the shared secret and
   `K`.
9. **Wrap** the DEK under the KEK exactly as `wrap` does today: the atomic write,
   `--force`, `--group`, and `--fingerprint` all still apply. Then wipe the DEK.

Steps 1–7 involve no secret material, and a failure there never reaches a private key.
Each refusal has its own error code and audit record. ML-KEM's implicit rejection means a
corrupted `kem_ciphertext` that somehow passed the signature shows up as an AES-GCM
authentication failure at step 8, never as a wrong DEK.

### 5. The pipeline side

The sender needs no TPM and no host policy, so this part runs anywhere:

- `hkdfguard seal-dek --service <svc> --to <encapsulation-key-file> --expires-in <dur> --sign-key <ml-dsa-file>`
  reads the DEK from stdin or a file (the same input rules as `--dek-*`) and writes the
  envelope.
- **Signing outside the tool.** `seal-dek --unsigned` writes the to-be-signed bytes, an
  external signer (a KMS or HSM that does ML-DSA-87) signs them, and
  `hkdfguard attach-signature` completes the envelope. The pipeline's signing key then
  never has to exist as a file.
- `hkdfguard signer-key create` makes an ML-DSA-87 key pair for development and for
  pipelines without a KMS.
- **How the pipeline trusts the host.** It pins each host and service encapsulation key
  by the fingerprint `delivery-key create` printed. TPM attestation of the delivery key
  is out of scope here; see "Not in this decision".

The language ports (.NET, Go, Java, Node, Python) may later get a sealing library on the
same format, verified against shared vectors.

### 6. Interface, reason codes and audit

**No C functions.** Envelope delivery protects the command-line delivery of a DEK and
nothing else, so it is reachable only from the `hkdfguard` CLI. The C ABI gains nothing,
and the existing `hkdfguard_wrap_dek`, `hkdfguard_generate_and_wrap_dek` and
`hkdfguard_unwrap_dek` are unchanged (§0).

The CLI needs these operations from the library, through an interface that is not
exported to C:

- create a delivery key (a gated setup call), and read its public key;
- rotate a delivery key, and retire a previous one;
- wrap a DEK from an envelope: returns a wrapped payload; the DEK stays inside;
- record an accepted envelope in the service's state file, once the key file is written;
- ask whether the policy accepts envelopes, and allows plaintext, for a service, and
  record a plaintext refusal (event 2013).

On Linux this is the library's Rust-only `admin` module, which `hkdfguard retire` already
uses for the same reason: a C, Python or .NET application linking the shared library
cannot call it. As that module's own documentation says, this is not a security boundary
against Rust code that depends on the crate. What protects each operation is what it
checks itself: root only for the delivery-key setup calls under the production model, and
steps 1–7 of §4 for an envelope.

The macOS and Windows CLIs today reach their libraries only through the C ABI. Each
needs an equivalent route that is not exported to applications; choosing it belongs to
that platform's brief.

A new common band of reason codes, `-128..-143`. No C function returns them. They are
reserved in the shared status table so that the three platforms' CLI messages and audit
records (the `reason` of event 2012) use the same names and numbers:

- `DELIVERY_UNSUPPORTED` (the OS lacks ML-KEM or ML-DSA);
- `DELIVERY_KEY_NOT_FOUND`;
- `ENVELOPE_MALFORMED`;
- `ENVELOPE_WRONG_SERVICE`;
- `ENVELOPE_WRONG_DELIVERY_KEY`;
- `ENVELOPE_SIGNER_UNTRUSTED`;
- `ENVELOPE_SIGNATURE_INVALID`;
- `ENVELOPE_EXPIRED` (also covers a lifetime that is too long, or `created_at` in the
  future);
- `ENVELOPE_REPLAYED`;
- `ENVELOPE_AUTH_FAILED`;
- `SIGNED_DELIVERY_REQUIRED`: plaintext delivery was refused because the policy opted
  this service into envelopes only.

Audit events, continuing after ADR-0003's numbers:

| ID | Severity | Event | Fields |
|---|---|---|---|
| 1013 | info | delivery key created | its fingerprint |
| 1014 | warning | delivery key rotated or retired | |
| 1015 | info | DEK wrapped from an envelope | `envelope_id`, `signer` fingerprint, `delivery_key_id`, the KEK fingerprint and payload hash as 1002 has |
| 2012 | warning or error | envelope refused | the reason code and every public field that parsed; the signer fingerprint even when it isn't pinned, so an attempt by an unknown signer is visible |
| 2013 | warning | plaintext delivery refused by `require_signed_delivery` | the service |

A plaintext delivery that is allowed is audited exactly as today (1002). Its record gains
one field, `delivery=plaintext`, and an envelope delivery's 1015 record carries
`delivery=envelope`, so the audit trail shows which path each key file came from.

## Consequences

- **Two supported delivery paths (§0).** Plaintext delivery keeps working exactly as
  before. Teams move to envelopes service by service, when their pipeline can seal, and
  can make the move binding with `require_signed_delivery`. Nobody is forced to move by
  an upgrade.
- **For envelope deliveries, the plaintext DEK no longer travels.** It exists only where
  it is generated (the pipeline) and, briefly, in the host's protected memory between
  decryption and wrapping. The channel and any intermediate store hold only a
  post-quantum-encrypted, signed envelope. Plaintext deliveries keep today's exposure.
- **For services in `require_signed_delivery`, substitution needs a pinned signer's
  private key.** Writing to the delivery path, the secret store or the mount is no longer
  enough to plant a DEK. For services still accepting plaintext, a deployer who can run
  `wrap --dek-*` can still plant one, as today. Compromise of a signing
  key is handled by removing its pin; no host keys change.
- **Replay and rollback are refused** through the per-service state file. Restoring that
  file from backup re-opens a rollback window; the docs say so.
- **Trust boundary on Linux and Windows.** The delivery key is protected by the service's
  KEK. Whoever can unwrap for the service (on a TPM host, a reader of the key files who
  can reach the TPM) can also decapsulate. That is the same boundary as the DEK itself:
  no weaker, but no stronger. macOS is stronger, because the private key is in the Secure
  Enclave.
- **No hybrid.** Pure ML-KEM-1024 and ML-DSA-87 depend on lattice assumptions alone.
  This matches the Mac library's ML-KEM-1024 KEK suite and keeps one KEM and one
  signature in the format. The suite byte leaves room for a hybrid suite (an X-Wing-style
  KEM, composite signatures) without a format break.
- **New setup state** per service (`delivery/<service>.dk`, `.state`, and the
  encapsulation key file), covered by the existing file-trust machinery and by
  `hkdfguard retire`, which removes them with the KEK.
- **Platform reach:**
  - Windows Server 2022 and macOS before 26 have no OS ML-KEM or ML-DSA. Delivery there
    returns `DELIVERY_UNSUPPORTED`, and plaintext `--dek-*` remains the path.
  - Hosts that need delivery must run Windows 11 24H2+, Server 2025+ or macOS 26+, unless
    Q2 below decides to vendor an implementation.

## Alternatives considered

- **TPM RSA or ECC delivery key, or TPM2_Duplicate/TPM2_Import.** Keeps the private key
  inside the TPM, but the transport is quantum-breakable, which contradicts ADR-0001.
  Useful later as the classical half of a hybrid suite.
- **Hybrid ECDH + ML-KEM now.** Stronger against a break of ML-KEM, but it adds a second
  KEM to every platform and to the pipeline tooling. Deferred to a future suite.
- **Sign-then-encrypt.** Hides the signer's identity from the channel, but the host would
  have to decapsulate and decrypt before knowing whether the sender is trusted. Rejected:
  the requirement is to verify before decrypting.
- **Full public keys in the policy.** Equivalent security, but a 2592-byte key per signer
  per service bloats policy files, registry values and MDM profiles. A fingerprint pin is
  the existing `pinned_keys` pattern.
- **A trusted-signer directory of key files.** Adds a second trust anchor beside the
  policy, with its own ownership rules. Rejected: one anchor.
- **Encrypt with an HPKE library.** HPKE with ML-KEM is still settling across platforms
  (CryptoKit has it; CNG and RustCrypto differ). A small fixed construction built from
  FIPS 203, FIPS 204, SP 800-108 and AES-GCM is easier to implement identically three
  times and to cover with shared vectors.

## Not in this decision

- Remote attestation of the delivery key (TPM2_Certify chained to the EK certificate),
  so the pipeline can prove the key is TPM-bound instead of trusting it on enrolment.
  This is a candidate follow-up.
- Delivering anything other than a 32-byte DEK, such as the secrets of
  `hkdfguard_wrap_secret`.
- Port libraries for sealing.

## Open questions

1. **Linux ML-KEM and ML-DSA implementation.** RustCrypto `ml-kem` and `ml-dsa` (pure
   Rust, consistent with today's stack and `deny.toml`, but pre-1.0 with no published
   audit I could confirm), or `aws-lc-rs` (FIPS 140-3-validated ML-KEM; it brings a C/CMake
   build to every distribution in the fleet). Either way, the spec requires the NIST ACVP
   known-answer vectors for both algorithms in the test suite.
2. **Older Windows and macOS.** Accept "delivery unsupported" on Windows Server 2022 and
   macOS < 26, or vendor an implementation there (for example AWS-LC), which ADR-0003's
   rule against new crypto libraries currently forbids?
3. **Does every platform's ML-DSA API accept a FIPS 204 context string?** If not, the
   `hkdfguard-dek-delivery-v1` label moves into the signed bytes (the magic and version
   already separate domains) and the context is left empty everywhere.
4. **Default `max_envelope_lifetime_seconds`.** 24 hours, with a 7-day ceiling, is
   proposed.

## Next step

Once ADR-0003 is implemented, write `docs/specs/dek-delivery-v1.md`, with generated
vectors and per-platform agent briefs, in the same form as the AEAD sessions spec. §0's eight requirements go into that spec as normative MUSTs, and into each
brief's definition of done.
