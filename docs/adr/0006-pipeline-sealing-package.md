# ADR-0006: A pipeline package that generates a DEK, encrypts values under it, and seals it to hosts

**Status:** Proposed (draft)
**Date:** 2026-12-21
**Deciders:** HKDFGuard maintainers
**Amends:** [ADR-0004](0004-signed-ml-kem-dek-delivery.md) "One executable. The host side is
not split out." and the out-of-scope list of
[dek-delivery-v1](../specs/dek-delivery-v1.md) §1 ("a separate executable for sealing or
opening"), for the pipeline side only
**Related:** [ADR-0003](0003-native-aead-sessions.md) (the sealed-value format),
[ADR-0005](0005-wrapped-key-sessions.md) (DEK age)

## Context

ADR-0004 removed the plaintext DEK from the channel between a pipeline and a host. The
pipeline seals the DEK to the host's ML-KEM-1024 delivery key and signs it with a pinned
ML-DSA-87 key (`hkdfguard seal-dek`). The host verifies the envelope, decrypts it in
protected memory and wraps it (`hkdfguard wrap --dek-envelope-*`).

That left the pipeline's own side as it was:

- **`seal-dek` does not make the DEK.** It reads one from `--dek-stdin` or `--dek-file`.
  Whatever generated it (`openssl rand`, a script, a secret store) held the plaintext DEK
  in ordinary memory, a shell variable, a pipe or a file before `seal-dek` saw it.
- **The pipeline cannot encrypt values.** A common deployment has the pipeline encrypt
  configuration values (connection strings, API keys, `secrets.json` entries) under the
  DEK and push them to the host beside the envelope. The host decrypts them with
  `hkdfguard_decrypt` or `hkdfguard decrypt` once `wrap` has written the key file. The
  library can produce such values, but only through a session on a key file, which needs
  the service's KEK and so only works on the host. The format code itself
  (`aead::format::encrypt_into`) is private to the crate. The .NET library can encrypt
  them, but it holds the DEK in managed memory, which is the weakness ADR-0003 was written
  to remove.

So for an envelope delivery the plaintext DEK has left the channel but is still exposed in
the pipeline. It is generated in one tool, handed to another to seal, and used by a third
to encrypt values, with copies in memory nobody locks.

Two facts make a better answer cheap:

- **A value depends only on the DEK, the algorithm and the AAD** (aead-sessions-v1 §3).
  AES-256-GCM is keyed by the DEK itself. ChaCha20-Poly1305 is keyed by one SP 800-108
  block derived from it. No host state, KEK or service name is involved, so a value
  encrypted anywhere under the DEK opens on the host under any key file that wraps that
  DEK.
- **The sealer is already pure Rust API.** `admin::seal_dek` takes the DEK by reference
  (`&[u8; 32]`), needs no policy, provider or file, and runs its key operations on a
  wiped stack of its own (dek-delivery-v1 §7.2). The protected memory the library uses
  for sessions (`SecurePages`) and for delivery (`wiped_stack`) already exists, has been
  audited (`docs/unsafe-audit.md`) and is checked under Miri, but it is private to the
  crate.

## Decision

### 1. A separate package for the pipeline, `hkdfguard-pipeline`

A new crate in this repository, in a Cargo workspace with `hkdfguard`:

```text
Cargo.toml                 the workspace root, and still the hkdfguard package
pipeline/Cargo.toml        hkdfguard-pipeline: a library and a binary of the same name
```

- It is for the machine that builds a release: CI runners, release jobs and build
  servers. It never runs on a host, needs no policy, provider, KEK or delivery
  directory, and reads none of them.
- It ships a Rust library (`hkdfguard_pipeline`) and a command-line tool
  (`hkdfguard-pipeline`). It adds no C function: a pipeline in another language uses the
  command-line tool.
- The `hkdfguard` executable and its pipeline commands (`seal-dek`, `attach-signature`,
  `signer-key create`, `delivery-signer fingerprint`) are unchanged and stay supported.
  `hkdfguard-pipeline` is a second way to seal, for pipelines that also generate the DEK
  and encrypt values.
- The host side is not split out. `wrap`, `delivery-key`, `decrypt` and everything that
  needs a policy stay in `hkdfguard` only. ADR-0004's single-executable decision still
  holds for the host.

### 2. It reuses the library's code and does not copy it

`hkdfguard-pipeline` depends on `hkdfguard` with `default-features = false` and the
features `delivery` and a new `pipeline`:

- **`pipeline` is a new Cargo feature of `hkdfguard`, off by default.** It gates the
  Rust-only exports of decision 3, so the shipped library, its distribution packages and
  the `hkdfguard` CLI do not grow any API.
- No provider feature is enabled, so `tss-esapi`, `cryptoki` and their system libraries
  are not in the pipeline's build.
- No `unsafe` code is written in the new crate. Protected memory, wiped stacks, the value
  format and the envelope are the library's, under the library's audits, fuzzing,
  vectors and Miri runs. A change to any of them is a change to `hkdfguard`, reviewed as
  such.

### 3. The library gains one type, behind the `pipeline` feature

In `hkdfguard::admin`, compiled only with `pipeline`:

```rust
pub struct ProtectedDek { /* a SecurePages mapping; no field is public */ }

impl ProtectedDek {
    /// 32 bytes from getrandom(2), written straight into the mapping.
    pub fn generate() -> Result<ProtectedDek, AdminError>;

    /// Encrypts each value with the sealed-value format of aead-sessions-v1 §3.
    /// The whole batch runs in one call on one wiped stack.
    pub fn encrypt_values(&self, algorithm: ValueAlgorithm, items: &[ValueToEncrypt<'_>])
        -> Result<Vec<String>, AdminError>;

    /// admin::seal_dek for this DEK: one envelope for one host.
    pub fn seal(&self, request: &PipelineSealRequest<'_>) -> Result<SealedDek, AdminError>;
}

impl Drop for ProtectedDek { /* wipes and unmaps */ }
```

- **The DEK never leaves the type.** No method returns, prints, compares, hashes or
  serializes its bytes. The type implements neither `Clone` nor `Debug` with content,
  `Serialize` nor `Deref`. There is no constructor from caller-supplied bytes: a DEK the
  caller already holds goes through `hkdfguard seal-dek` as today.
- **The mapping** is a `SecurePages` with guard pages, excluded from core dumps, wiped on
  fork, and **locked**. If it cannot be locked, `generate` fails with
  `MEMORY_PROTECTION_FAILED`: a pipeline exists to be run on purpose, so there is no
  warn-and-continue mode. `memfd_secret` is used when available and not required.
- **Key operations run on the wiped stack of dek-delivery-v1 §7.2.** That covers the
  AES-GCM key schedule, the ChaCha20 subkey and its derivation, and `seal_dek`'s ML-KEM,
  HMAC and ML-DSA calls. `encrypt_values` runs a whole batch inside one `wiped_stack::run`,
  so a thousand values cost one stack and not a thousand.
- **`seal` is `admin::seal_dek`** with the DEK taken from the mapping. Its checks, its
  envelope and its errors are unchanged: the encapsulation key is checked against its
  pinned fingerprint, the lifetime is 60 seconds to 24 hours, signing is hedged, and
  `mu` is returned for an external signer.
- As `admin`'s documentation already says, this is not a security boundary against Rust
  code in the same process. What protects the DEK is that no API hands it out and the
  memory it lives in.

### 4. One run, one DEK, one service

The DEK exists only inside the process that generated it. It is never written to a file,
a secret store, standard output or the environment, and no option asks for that. So
everything that needs it happens in a single invocation:

```text
hkdfguard-pipeline release
    --service-name <name>
    --manifest <path>            the values to encrypt and the hosts to seal to (§5)
    --out <directory>            created, must not exist
    --expires-in <duration>      as seal-dek, 60 s to 24 h
    one of:
      --sign-key <path>
      --unsigned --signer-public-key <path>
```

1. Read and check everything public first: the manifest, every host's encapsulation key
   against its pinned fingerprint, the signer's key, and the output directory. A failure
   here happens before any DEK exists.
2. Generate the DEK (`ProtectedDek::generate`).
3. Encrypt every value (`encrypt_values`).
4. Seal one envelope for each host (`seal`).
5. Drop the DEK, which wipes it, then write the output (§6).

- **One service per run.** An envelope is sealed for one service (dek-delivery-v1 §4.1)
  and its values belong to that service's key file.
- **One DEK for every host in the run.** The values are identical on every host, so they
  are encrypted once. The cost is that compromising any host that wraps this DEK exposes
  every value of the run. A deployment that wants a DEK per host runs the command once
  per host (open question 1).
- **No `--dek-*` input.** This command only generates. Supplying a DEK is the existing
  `hkdfguard seal-dek` path.

### 5. The manifest

A TOML file, parsed strictly: unknown keys, duplicate names, duplicate hosts and an
invalid service name are all refused. It holds no secret except the values to encrypt,
and the tool treats it accordingly: it is read under `--dek-file`'s rules (owner, mode,
no symlink, bounded read), into a self-wiping buffer.

```toml
algorithm = "aesgcm256"           # or "chachapoly"; default aesgcm256
purpose = "configuration"         # configuration | cache | none, as `hkdfguard decrypt --purpose`
key_version = 3                   # optional: write values as enc::v3::<base64>

[values]
"ConnectionStrings:Orders" = { file = "secrets/orders-db" }
"Stripe:ApiKey"            = { env = "STRIPE_API_KEY" }

[[hosts]]
name = "orders-01"                             # a label for the output directory only
encapsulation_key = "keys/orders-01.ek"        # from `hkdfguard delivery-key create`
fingerprint = "<64 hex>"                       # pinned out of band
```

- **The AAD** is the ports' AAD, byte for byte (aead-sessions-v1 §15.3): the UTF-8 of
  `"HkdfGuard.EncryptedConfiguration:"` or `"HkdfGuard.Cache:"` and the value's name, with
  ASCII `a`–`z` upper-cased. With `purpose = "none"` the AAD is empty.
- **Value sources** are a file or an environment variable, never the manifest's own text,
  so the manifest can be committed. Values are read into self-wiping buffers. They are
  **not** held in protected memory: they arrive from the pipeline's own secret store,
  which is outside this tool's control.
- **The value format** is exactly `hkdfguard_encrypt`'s, and with `key_version` it carries
  the `enc::v<n>::` prefix the ports write. `hkdfguard decrypt` takes it after the prefix
  is stripped (aead-sessions-v1 §15.2).

### 6. The output

```text
<out>/manifest.json            public: what was made, for the deployment and the audit trail
<out>/values.json              the encrypted values, by name, the same for every host
<out>/hosts/<name>/dek.envelope       the signed envelope (or unsigned, with --unsigned)
<out>/hosts/<name>/dek.message        only with --unsigned: M
<out>/hosts/<name>/dek.mu             only with --unsigned: mu
```

- `manifest.json` records the service, the algorithm, the purpose, the key version, the
  signer's fingerprint, and per host its delivery key ID, `envelope_id`, `created_at` and
  `expires_at`. The host's audit event 1015 records the same `envelope_id` with the
  wrapped payload's hash, which links a release to the key file it produced.
- Every file is ciphertext or public. Each is created `0600` (`0644` for the manifest)
  and never replaces an existing file.
- With `--unsigned`, each envelope is completed by an external signer and
  `hkdfguard attach-signature` as today. The DEK no longer exists by then, and nothing in
  the unsigned files reveals it. The envelope's lifetime is counted from step 4, so
  signing must fit inside it.

### 7. Delivery is bounded by the envelope's lifetime

An envelope is refused once it expires: after 24 hours at most, and after 1 hour under a
host's default policy (`max_envelope_lifetime_seconds`). A release is therefore delivered
within the shortest lifetime any of its hosts allows, or it is made again.

- **Making it again is the answer to a late deployment.** A new run generates a new DEK
  and re-encrypts the values. There is no way to keep the DEK between runs and seal
  later. That is decision 4, and it is deliberate (see "Alternatives considered").
- The docs say to choose `--expires-in` no longer than the hosts allow, and to run
  `release` as part of the deployment stage, not the build stage, when the two are far
  apart.
- On each host, envelopes for one service are accepted in sealing order
  (dek-delivery-v1 §5.3). Two releases for one service must reach each host in the order
  they were made.

### 8. What the deployment must do on the host

The package cannot enforce these, and the docs say so:

1. Run `hkdfguard wrap --dek-envelope-file hosts/<name>/dek.envelope` **before**
   installing `values.json`. The values cannot be decrypted until the key file exists.
2. Write each release's key file to a **new path** (for example one that names the key
   version), not over the old one with `--force`. Values from the previous release then
   keep decrypting until the application switches to the new ones, and a rollback is
   possible.
3. Remove the old key file once nothing uses its values.

### 9. Encryption count and DEK age

- **Count.** A run refuses to encrypt more than 2^31 values under one DEK, the host's
  budget limit (aead-sessions-v1 §8). In practice a run encrypts a few hundred. Hosts do
  not count the pipeline's encryptions against their own budgets.
- **Age.** The host stamps `dek_created_at` when `wrap` wraps the DEK, not when the
  pipeline generated it (aead-sessions-v1 §17.1, unchanged). `encrypt_max_age_seconds`
  and `max_age_seconds` therefore count from the delivery. The gap is at most the
  envelope's lifetime, and the docs say so.

### 10. Linux only, for now

`hkdfguard-pipeline` builds and runs on Linux (x86_64 and aarch64). That is where
`wiped_stack` and `MADV_WIPEONFORK` exist and are tested. A build for another target
fails with a `compile_error!` naming this ADR. CI runners for Windows and macOS, and a
.NET-native sealing library, are out of scope (see "Not in this decision").

### 11. Errors, exit status and audit

- The tool uses the existing status codes and the existing CLI conventions: usage errors
  exit 2, every other failure exits 1 with a message starting `error: `, and nothing but
  the stated result goes to standard output.
- It writes no syslog audit record. It runs on a build machine, not a host, and its record
  is `manifest.json`, which the pipeline keeps with its build logs. No new reason codes or
  audit IDs are added.
- No message, file or log line contains the DEK, a value's plaintext, a signing key's
  seed, a shared secret or `K`.

## Consequences

- **The DEK's whole life in the pipeline is one process, in locked memory.** It is
  generated there, used there, and wiped before the output is written. It never passes
  through a shell, a pipe, a file, a secret store or another tool. Together with
  ADR-0004, the plaintext DEK exists only in that process and, briefly, in the host's
  protected memory between decryption and wrapping.
- **Values and their key arrive together, in ciphertext.** A deployment pushes
  `values.json` and the envelopes over any channel. Neither tells an observer anything
  without a host's KEK.
- **A late deployment means a new release.** Envelopes expire, and the DEK is not kept
  for re-sealing. A pipeline whose deploy stage runs days after its build has to move the
  `release` step to the deploy stage.
- **A shared DEK widens the blast radius.** Every host in a run holds the same DEK. A
  deployment that cares runs once per host, and gets a release per host.
- **`hkdfguard` gains a feature, not an interface.** The `pipeline` feature is off in every
  distribution package, the C ABI and `debian/libhkdfguard1.symbols` are unchanged, and
  the host CLI is unchanged. ADR-0004 §0's eight requirements still hold.
- **A second executable to release.** The release workflow builds, signs and publishes
  `hkdfguard-pipeline` beside `hkdfguard`, with the same reproducibility and licence
  checks. The two are versioned together, since the pipeline depends on the library's
  exact envelope and value formats.
- **`admin` is reachable from the pipeline crate.** Any Rust crate that depends on
  `hkdfguard` can call `admin`, including `retire_kek`. In a build without providers
  those calls fail for want of a provider, and a pipeline machine has no KEKs. The docs
  say the package is for build machines and should not be installed on hosts.

## Alternatives considered

- **New `hkdfguard` subcommands (`seal-dek --generate`, `encrypt-value`).** No new package,
  no ADR-0004 amendment. Rejected because each subcommand is a separate process, so the
  DEK would have to cross from one to the next: back through a file or a pipe, which is
  what this ADR removes. A single `hkdfguard release` subcommand would avoid that, but
  would put a manifest parser, value sources and a build-machine workflow into the
  executable installed on every host. Kept as the fallback if a second package is not
  wanted (open question 2).
- **Extract a shared `hkdfguard-core` crate** (formats, sealer, protected memory) that
  both packages depend on. Cleaner boundaries, and the pipeline would not link the
  provider and policy code at all. Rejected for now because it is a refactor of the
  security-critical library with no change in behaviour, which can follow once the
  pipeline package has settled what it needs.
- **Reimplement protected memory in the new crate** (with `memsec`, `secrecy` or
  `region`). Rejected: it duplicates audited `unsafe` code, and the wiped-stack
  requirement of dek-delivery-v1 §7.2 has no off-the-shelf equivalent.
- **Keep the DEK between runs**, wrapped under a pipeline KMS key, so it can be sealed
  again at deploy time. This is what a late deployment would want. Rejected: it creates
  a long-lived, stored DEK in the pipeline, and whoever can call that KMS key can
  re-seal it to any host, which is the exposure ADR-0004 removed. A new release is cheap.
- **Accept a caller's DEK** (`--dek-stdin`) in `release`. Rejected: the point of the
  package is that the DEK is born in protected memory. A caller with a DEK already has
  `hkdfguard seal-dek`.
- **A sealing library for .NET first.** The .NET port already encrypts values. But it
  would need ML-KEM-1024 and ML-DSA-87 from the platform (Windows 11 24H2+ or Server
  2025+ CNG, or OpenSSL 3.5) and its own protected memory, and would be verified against
  the same vectors. That is a larger and separate piece of work.

## Not in this decision

- A sealing library or tool for Windows, macOS or the language ports. The formats are
  shared and covered by vectors, so any of them can follow.
- Delivering anything other than a 32-byte DEK, such as `hkdfguard_wrap_secret`'s
  secrets (ADR-0004 also excludes this).
- Distributing the release bundle to hosts. That is the deployment system's job.
- Remote attestation of a host's delivery key (ADR-0004 "Not in this decision").

## Open questions

1. **Per-host DEKs in one run.** Should `release` take a `dek_per_host = true` that makes
   one DEK and one `values.json` per host in a single invocation? It contains a host
   compromise at the cost of N encryptions of every value. This draft leaves it out and
   uses one run per host.
2. **A second package, or one `hkdfguard release` subcommand?** This draft chooses a
   package (decision 1), to keep the build-machine workflow off hosts. The subcommand
   avoids a second executable and the ADR-0004 amendment.
3. **A DEK commitment in `manifest.json`.** A keyed or salted commitment to the DEK would
   let a deployment check that a host's key file and a release's values belong together
   before installing them. The library deliberately avoids stable fingerprints of keys
   (aead-sessions-v1 §8 indexes budgets by HMAC), so this needs its own construction and
   review. Until then the `envelope_id` in event 1015 is the link.
4. **Distribution.** Should `hkdfguard-pipeline` be in the deb and rpm packages, or only a
   release asset and a crate? It is not for hosts, which argues for a release asset only.
5. **Manifest value sources.** Are a file and an environment variable enough, or does the
   pipeline need standard input (one value) or a directory of files?

## Next step

If accepted:

1. A spec, `docs/specs/pipeline-release-v1.md`, fixing the manifest schema, the output
   layout, the CLI, and the tests:
   - a value made by the package opens under `hkdfguard decrypt` on a host after
     `wrap --dek-envelope-file`, for both algorithms and all three purposes;
   - the values match `aead-sessions-v1-vectors.json` under the vector's DEK through a
     test seam for the DEK and the nonce;
   - the reveal-path probe sees the DEK only inside the `ProtectedDek` mapping;
   - the DEK never appears in any output file, on standard output or on standard error;
   - the manifest parser is fuzzed.
2. ADR-0004's status line gains "amended by ADR-0006", and dek-delivery-v1 §1's
   out-of-scope list points here.
3. The work, in order, each step leaving the tree green:
   1. the Cargo workspace, with no change in `hkdfguard`'s build or artefacts;
   2. the `pipeline` feature and `ProtectedDek`, with their tests;
   3. the `hkdfguard-pipeline` crate and its CLI;
   4. the release workflow and docs.
