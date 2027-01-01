# ADR-0006: A pipeline agent that generates a DEK, encrypts values under it, and exports it sealed or plain

**Status:** Proposed (draft, revision 2)
**Date:** 2026-12-21, revised 2026-12-22 (a per-job agent replaces the single `release`
run; plain export for legacy hosts; review findings)
**Deciders:** HKDFGuard maintainers
**Amends:** [ADR-0004](0004-signed-ml-kem-dek-delivery.md) "One executable. The host side is
not split out." and the out-of-scope list of
[dek-delivery-v1](../specs/dek-delivery-v1.md) §1 ("a separate executable for sealing or
opening"), for the pipeline side only
**Amended by:** [ADR-0008](0008-sealed-secrets.md) (`seal-secret`, and the advice on
`--expires-in`)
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
  DEK and push them to the host. The host decrypts them with `hkdfguard_decrypt` or
  `hkdfguard decrypt` once `wrap` has written the key file. The library can produce such
  values only through a session on a key file, which needs the service's KEK and so only
  works on a host. The format code (`aead::format::encrypt_into`) is private to the crate.
  The .NET library can encrypt them, but it holds the DEK in managed memory, which is the
  weakness ADR-0003 was written to remove.
- **Not every host can take an envelope.** Hosts without a delivery key (older releases,
  or deployments that have not adopted ADR-0004) still receive a plaintext DEK through
  `wrap --dek-stdin` or `--dek-file`. Those pipelines need the same generator and the same
  encryption, and then the DEK itself.

The pipelines this is for run as a sequence of **steps**, each a separate process (a
GitHub Actions or Azure DevOps step, a GitLab script line, a Jenkins `sh`). The expected
use is one step that creates the key, one step per secret that encrypts it, and one final
step that exports the key. A design in which the DEK lives only for one process cannot
serve that.

Two facts make a better answer cheap:

- **A value depends only on the DEK, the algorithm and the AAD** (aead-sessions-v1 §3).
  AES-256-GCM is keyed by the DEK itself. ChaCha20-Poly1305 is keyed by one SP 800-108
  block derived from it. No host state, KEK or service name is involved, so a value
  encrypted anywhere under the DEK opens on the host under any key file that wraps that
  DEK.
- **The sealer is already pure Rust API.** `admin::seal_dek` takes the DEK by reference
  (`&[u8; 32]`), needs no policy, provider or file, and runs its key operations on a
  wiped stack of its own (dek-delivery-v1 §7.2). The protected memory the library uses
  for sessions (`SecurePages`) and for delivery (`wiped_stack`), and its process
  hardening (`hkdfguard_harden_process`), already exist, have been audited
  (`docs/unsafe-audit.md`) and are checked under Miri.

## Decision

### 1. A separate package for the pipeline, `hkdfguard-pipeline`

A new crate in this repository, in a Cargo workspace with `hkdfguard`:

```text
Cargo.toml                 the workspace root, and still the hkdfguard package
pipeline/Cargo.toml        hkdfguard-pipeline: a library and a binary of the same name
```

- It is for the machine that builds a release: CI runners, release jobs and build
  servers. It never runs on a host and needs no provider, KEK or delivery directory.
- It ships a Rust library (`hkdfguard_pipeline`) and a command-line tool
  (`hkdfguard-pipeline`). It adds no C function: a pipeline in any language uses the
  command-line tool, which loads the library's code into its own processes.
- The `hkdfguard` executable and its pipeline commands (`seal-dek`, `attach-signature`,
  `signer-key create`, `delivery-signer fingerprint`) are unchanged and stay supported.
  `hkdfguard-pipeline` is a second way to seal, for pipelines that also generate the DEK
  and encrypt values.
- The host side is not split out. `wrap`, `delivery-key`, `decrypt` and everything that
  needs a policy stay in `hkdfguard` only. ADR-0004's single-executable decision still
  holds for the host.
- The tool runs a background process (decision 4). Keeping that process out of the
  executable installed on every host is the main reason for a separate package.

### 2. It reuses the library's code and does not copy it

`hkdfguard-pipeline` depends on `hkdfguard` with `default-features = false` and the
features `delivery` and a new `pipeline`:

- **`pipeline` is a new Cargo feature of `hkdfguard`, off by default.** It gates the
  Rust-only exports of decision 3.
- No provider feature is enabled, so `tss-esapi`, `cryptoki` and their system libraries
  are not in the pipeline's build.
- **Features are unified across a workspace build.** `cargo build --workspace` would
  compile `hkdfguard` with `pipeline` on, and `--features hkdfguard/tpm2` would link
  `tss-esapi` into the pipeline binary. So:
  - `pipeline/` is a workspace member but not in `default-members`. A plain `cargo build`
    or `cargo test` at the root builds `hkdfguard` alone, as today.
  - The release workflow and the distribution packages build each package on its own
    (`-p hkdfguard`, `-p hkdfguard-pipeline`).
  - CI checks the artefacts: `libhkdfguard.so` exports exactly
    `debian/libhkdfguard1.symbols`, and `hkdfguard-pipeline` links no `libtss2-*` or
    PKCS#11 library.
- No `unsafe` code is written in the new crate. Protected memory, wiped stacks, process
  hardening, the value format and the envelope are the library's, under its audits,
  fuzzing, vectors and Miri runs. A change to any of them is a change to `hkdfguard`,
  reviewed as such.

### 3. The library gains one type, behind the `pipeline` feature

In `hkdfguard::admin`, compiled only with `pipeline`:

```rust
pub struct ProtectedDek { /* a SecurePages mapping and an export state; no field is public */ }

impl ProtectedDek {
    /// 32 bytes from getrandom(2), written straight into the mapping.
    pub fn generate() -> Result<ProtectedDek, AdminError>;

    /// One value in the sealed-value format of aead-sessions-v1 §3, on a wiped stack.
    /// Counts toward the 2^31 limit (decision 7).
    pub fn encrypt_value(&mut self, algorithm: ValueAlgorithm, aad: &[u8], plaintext: &[u8])
        -> Result<String, AdminError>;

    /// admin::seal_dek for this DEK: one envelope for one host.
    /// Refused once the DEK has been exported in plaintext.
    pub fn seal(&mut self, request: &PipelineSealRequest<'_>) -> Result<SealedDek, AdminError>;

    /// The DEK as `wrap --dek-stdin` reads it: strict padded base64.
    /// Refused if any envelope was sealed (or a seal attempted) for it;
    /// afterwards `seal` is refused.
    pub fn export_plaintext(&mut self) -> Result<Zeroizing<String>, AdminError>;
}

impl Drop for ProtectedDek { /* wipes and unmaps */ }

/// A signing key file's 32-byte seed, read straight from the file into a
/// locked mapping of its own; `PipelineSigner::Key` takes it.
pub struct ProtectedSigningKey { /* a SecurePages mapping */ }
```

The `pipeline` feature also exports, so that the new crate needs no `unsafe` code and
copies none of the library's checks:

- the hardened file reader (`secure_file::open_checked`, `FileRequirements`,
  `SecretBuffer`) and the private-file rules `--sign-key` and `--dek-file` use;
- `check_encapsulation_key` and `normalize_service_name`, so `start` refuses a wrong key
  or service name with `seal_dek`'s own checks before any DEK exists;
- four thin system calls, audited with the rest (`docs/unsafe-audit.md`): `peer_uid`
  (`SO_PEERCRED`), `effective_uid`, `memlock_limit` (`RLIMIT_MEMLOCK`), and
  `block_termination_signals` / `wait_for_termination_signal` (`pthread_sigmask`,
  `sigwait`).

- **The DEK leaves the type only through `export_plaintext`.** No other
  method returns, prints, compares, hashes or serializes its bytes. The type implements
  neither `Clone` nor `Debug` with content, `Serialize` nor `Deref`. There is no
  constructor from caller-supplied bytes: a DEK the caller already holds goes through
  `hkdfguard seal-dek` as today.
- **Sealed and plain are exclusive for one DEK, and the type enforces it.** A DEK that was
  sealed for a host, or for which a seal was attempted, cannot then be exported in
  plaintext, and a DEK exported in plaintext cannot then be sealed. Otherwise a post-quantum host would be exactly as safe as the
  plaintext channel to a legacy host that shares its DEK.
- **The mapping** is a `SecurePages` with guard pages, excluded from core dumps, wiped on
  fork, and **locked**. If it cannot be locked, `generate` fails with
  `MEMORY_PROTECTION_FAILED`. `memfd_secret` is used when available and not required.
- **Key operations run on the wiped stack of dek-delivery-v1 §7.2.** That covers the
  AES-GCM key schedule, the ChaCha20 subkey and its derivation, the base64 encoding of an
  exported DEK, and `seal_dek`'s ML-KEM, HMAC and ML-DSA calls. For `ProtectedDek` the
  stack's lock is **required** and passed in explicitly. Today `wiped_stack::run` takes
  that requirement from the host policy's `session.require_locked_memory`, so a build
  machine that also has a policy file allowing unlocked memory would warn and continue.
  The pipeline never reads the policy.
- **`seal` is `admin::seal_dek`** with the DEK taken from the mapping. Its checks, its
  envelope and its errors are unchanged: the encapsulation key is checked against its
  pinned fingerprint, the lifetime is 60 seconds to 24 hours, signing is hedged, and
  `mu` is returned for an external signer.
- **The test seam** that injects a vector's DEK and nonce (next step 1) is compiled only
  under `cfg(test)` or `--cfg hkdfguard_test_paths`, never under `pipeline` alone.
- As `admin`'s documentation already says, this is not a security boundary against Rust
  code in the same process. What protects the DEK is that only one API hands it out, and
  the memory it lives in.

### 4. A per-job agent holds the DEK between CLI calls

The pipeline's steps are separate processes, so the DEK lives in a background process,
the **agent**, that each later CLI call talks to over a Unix socket. The DEK never passes
through a file, the environment or a pipe until the final export, and in sealed mode not
even then.

```text
hkdfguard-pipeline start   --service-name <name> --export sealed --hosts <hosts.toml> [--ttl <d>] [--agent-dir <dir>]
hkdfguard-pipeline start   --service-name <name> --export plain                        [--ttl <d>] [--agent-dir <dir>]
hkdfguard-pipeline encrypt --secret-name <name> [--purpose ...] [--algorithm ...] [--key-version <n>]
                           (--value-stdin | --value-file <path>)
hkdfguard-pipeline export  --out <dir> --expires-in <d> (--sign-key <path> | --unsigned --signer-public-key <path>)   sealed
hkdfguard-pipeline export  --out <dir> (--plain-dek-file <path> | --plain-dek-stdout)                                plain
hkdfguard-pipeline stop
hkdfguard-pipeline status
```

`encrypt`, `export`, `stop` and `status` find the agent through `--agent <socket>` or the
`HKDFGUARD_PIPELINE_AGENT` environment variable, which `start` prints for the pipeline to
keep:

```sh
hkdfguard-pipeline start --service-name com.company.orders --export sealed \
    --hosts deploy/hosts.toml >> "$GITHUB_ENV"   # HKDFGUARD_PIPELINE_AGENT=<socket path>
```

The agent's life:

1. **`start` checks everything public first.** In sealed mode that is the hosts file and
   every host's encapsulation key against its pinned fingerprint (§6). In both modes it
   checks the agent directory, the socket path's length (at most 107 bytes) and
   `RLIMIT_MEMLOCK` (§5). A failure here happens before any DEK exists.
2. **`start` launches the agent** by running its own executable again (`std::process`,
   so no `fork` in this crate), in its own process group, with standard input and output
   on `/dev/null`. It waits for the agent to report ready on a pipe, prints the variable
   line, and exits 0. If the agent fails, `start` prints its error and exits 1.
3. **The agent hardens itself**: `hkdfguard_harden_process` with
   `REQUIRE_PROTECTED_SIGNATURE`, so it is non-dumpable, has no core dumps, and refuses to
   start while traced. Then it generates the DEK (`ProtectedDek::generate`), binds the
   socket, and reports ready.
4. **`encrypt`, once per secret.** Each call sends one value and gets back one encrypted
   value (§7).
5. **`export`, once.** It seals one envelope per host, or exports the plaintext DEK, and
   writes the output (§8). Then the agent drops the DEK, which wipes it, removes its
   socket and directory, and exits.

The agent also ends, wiping the DEK and producing nothing, on `stop`, when `--ttl` runs
out (default 1 hour, at most 24 hours), and on `SIGTERM`, `SIGINT` or `SIGHUP`: the agent
blocks those three before it starts any thread, and one thread waits for them
(`sigwait`) and then wipes the DEK and removes the socket, as `stop` does. A CI
runner that kills the job's processes at the end of the job ends it too. A crashed agent
(or one killed with `SIGKILL`) leaves nothing on disk except its directory and a dead
socket, which the next `start` in the same directory removes. Its pages, locked and
excluded from core dumps, are released by the kernel and never written to swap or disk. A lost DEK costs nothing: no host has it yet, and
the pipeline runs again.

- **One agent, one DEK, one service.** An envelope is sealed for one service
  (dek-delivery-v1 §4.1), and its values belong to that service's key file. Two services
  in one job use two agents, each with its own variable (`start --print-as <VAR>`).
- **One DEK for every host of an agent.** The values are identical on every host, so they
  are encrypted once. The cost is that compromising any host that wraps this DEK exposes
  every value. A deployment that wants a DEK per host starts one agent per host (open
  question 1).
- **No `--dek-*` input.** The agent only generates. Supplying a DEK is the existing
  `hkdfguard seal-dek` path.
- **No decrypt.** The agent has no request that decrypts, and none that returns the DEK
  except a plain-mode export.

### 5. Who can use the agent

- **The socket** is in a new directory made by `start` with mode `0700`, under
  `--agent-dir`, which defaults to `$XDG_RUNTIME_DIR` (many CI runners have no
  `$XDG_RUNTIME_DIR`, and then `--agent-dir` is required). The parent directory is checked
  as the library checks directories (`first_untrusted_dir`): a sticky, world-writable
  parent such as `/tmp` is refused. There are no abstract-namespace sockets, which have no
  permissions.
- **Every connection is checked with `SO_PEERCRED`.** A peer whose UID is not the agent's
  is refused and the connection closed, before any request is read. The client checks the
  other way round, before it sends anything: a socket served by another UID, root's
  included, gets no request and so no value.
- **The protocol** is one request per connection: a length-prefixed binary frame of at
  most 32 MiB (a sealed export's envelopes for every host), parsed strictly; the value in
  an `encrypt` request is at most 1 MiB. Requests are served one at a time. The parser is
  to be fuzzed (see "Left to do").
- **Memory.** The DEK's mapping and one 2 MiB wiped stack at a time must be lockable.
  `start` checks that `RLIMIT_MEMLOCK` allows at least 4 MiB and refuses with a message
  naming the setting otherwise (`ulimit -l`, `docker run --ulimit memlock=…`, a
  Kubernetes `securityContext`, or `CAP_IPC_LOCK`). There is no unlocked mode.

**What other code running as the same user can still do.** In CI, every step of a job, and
every third-party action it runs, is the same user. While the agent runs, such code:

- **cannot read the DEK** from the agent's memory: the agent is non-dumpable, so ptrace
  and `/proc/<pid>/mem` are refused;
- **can encrypt values** under the DEK. A host would trust them. Code that can do that can
  already rewrite the pipeline's output files, so this gives it no new power, but the docs
  say so;
- **can end the agent** with `stop` or a signal, or call `export` first. In sealed mode an
  early export seals only to the hosts pinned at `start`, so it reveals nothing. It only
  spends the agent, and the legitimate `export` then fails.
- **in plain mode, can call `export` first and take the DEK.** That is the weakness of
  plain mode itself, no worse than a DEK in a pipeline variable. Export happens only
  once and the agent ends with it, so a stolen export makes the legitimate `export` fail
  (`no agent answers`). The theft cannot go unnoticed.

### 6. The export mode and the hosts are fixed at `start`

`--export sealed` or `--export plain` is chosen when the agent starts, not at the final
call, so code that reaches the socket later cannot turn a sealed release into a plaintext
one. In sealed mode, the hosts are fixed at `start` too:

```toml
# deploy/hosts.toml: public, safe to commit
[[hosts]]
name = "orders-01"                             # [A-Za-z0-9._-]{1,64}, not "." or ".."; names the output folder
encapsulation_key = "keys/orders-01.ek"        # from `hkdfguard delivery-key create`
fingerprint = "<64 hex>"                       # pinned out of band
```

- The file is parsed strictly: unknown keys, duplicate names and duplicate
  fingerprints are refused, as are 0 hosts or more than 256.
- It holds nothing secret, but it decides where the DEK may go, so it must be what was
  committed: no symlink at the final component, a regular file, a bounded read, owned by
  root or this user, and writable by nobody else (mode bits or ACL). Group and others may
  read it: a file checked out by git is `0644`, and that must not be refused.
- `encapsulation_key` paths are relative to the hosts file's folder. The key files need
  no owner or mode check: each is checked against its pin.
- The agent keeps the encapsulation keys it checked. `export` takes no host arguments, so
  it cannot seal to a key that was not pinned at `start`.

### 7. `encrypt`

```text
hkdfguard-pipeline encrypt
    --secret-name <name>              the value's name, as the application looks it up
    --purpose configuration|cache|none   default configuration, as `hkdfguard decrypt --purpose`
    --algorithm aesgcm256|chachapoly  default aesgcm256
    --key-version <n>                 optional, 0 to 2147483647: print enc::v<n>::<base64>
    (--value-stdin | --value-file <path>)
```

- **The AAD** is the ports' AAD, byte for byte (aead-sessions-v1 §15.3): the UTF-8 of
  `"HkdfGuard.EncryptedConfiguration:"` or `"HkdfGuard.Cache:"` and the name, with ASCII
  `a`–`z` upper-cased. With `--purpose none` the AAD is empty and `--secret-name` is
  refused, as `decrypt` refuses it.
- **The plaintext** comes from standard input (refused from a terminal) or from a file
  checked under the private-file rules: owner the caller, no group or other access, no
  symlink, a bounded read. It is at most 1 MiB, and taken byte for byte: no trailing
  newline is stripped (`printf '%s'`, not `echo`). It is read into a `SecretBuffer`, sent
  to the agent, and wiped on both sides. Plaintext values are **not** held in protected
  memory: they come from the pipeline's own secret store, which is outside this tool's
  control. There is no environment-variable source. A secret already in an environment
  variable stays in that process's environment block, which nothing here can wipe, and the
  docs say to pipe it in (`printf '%s' "$X" | … --value-stdin`).
- **The output** is the value on standard output, one line, nothing else: exactly
  `hkdfguard_encrypt`'s format, and with `--key-version` the `enc::v<n>::` prefix the
  ports write. `hkdfguard decrypt` takes it once the prefix is stripped
  (aead-sessions-v1 §15.2). The pipeline places each value where its application reads
  it (a `secrets.json`, an environment file, a template). The tool does not assemble
  configuration files.
- **Count.** The agent refuses a 2^31st encryption, the host's budget limit
  (aead-sessions-v1 §8). In practice an agent encrypts a few hundred values. Hosts do
  not count the pipeline's encryptions against their own budgets.

### 8. `export`

Sealed mode writes:

```text
<out>/manifest.json                  public: what was made, for the deployment and the audit trail
<out>/hosts/<name>/dek.envelope      the signed envelope (or unsigned, with --unsigned)
<out>/hosts/<name>/dek.message       only with --unsigned: M
<out>/hosts/<name>/dek.mu            only with --unsigned: mu
```

Plain mode writes `<out>/manifest.json`, and the DEK to `--plain-dek-file` (created new,
`0600`, never replacing a file, and refused inside `<out>`) or to standard output with
`--plain-dek-stdout` (refused when standard output is a terminal). The DEK is written as
`hkdfguard wrap --dek-stdin` reads it: strict padded base64 and one LF. Keeping it out of
`<out>` stops a pipeline that uploads `<out>` as a build artefact from uploading the DEK
with it.

- `--out` is created by the call and must not exist. Each file is created `0600`
  (`0644` for the manifest) and never replaces an existing file.
- **The signing key** is opened by the agent, not by the client. The client sends only
  the key file's absolute path, so the ML-DSA seed never crosses the socket. It is read
  under `--sign-key`'s existing rules into protected memory and wiped after signing.
- `manifest.json` records the service, the mode, the agent's start and export times, the
  names, purposes, algorithms and key versions of the values encrypted, and their count.
  In sealed mode it also records the signer's fingerprint and, per host, its delivery key
  ID, `envelope_id`, `created_at` and `expires_at`. In plain mode it records
  `"dek_exported": "plaintext"`. The host's audit event 1015 records the same
  `envelope_id` with the wrapped payload's hash, which links a sealed release to the key
  file it produced. A plaintext delivery has no such link (open question 3).
- With `--unsigned`, each envelope is completed by an external signer and
  `hkdfguard attach-signature` as today. The DEK no longer exists by then, and nothing in
  the unsigned files reveals it. The envelope's lifetime is counted from the export, so
  signing must fit inside it.
- The client checks its destinations (`--out` and `--plain-dek-file` free, their folders
  present, standard output not a terminal) before it asks the agent. If the agent refuses
  (the wrong mode, an unreadable signing key, a seal that fails), it stays up and the call
  can be repeated. Once the agent has answered with the envelopes or the DEK it has
  ended, so a write that still fails after that means starting a new agent; the message
  says so. In plain mode the DEK is written last, after the manifest, so a failed export
  leaves no plaintext DEK file; and if the DEK itself can't be written, `<out>` is removed.
- Every file's mode is set explicitly, not left to the umask. The client processes
  (`encrypt`, `export`) are hardened like the agent (non-dumpable, no core dumps), since
  they briefly hold a value or the exported DEK.

### 9. Delivery is bounded by the envelope's lifetime

An envelope is refused once it expires: after 24 hours at most, and after 1 hour under a
host's default policy (`max_envelope_lifetime_seconds`). A sealed release is therefore
delivered within the shortest lifetime any of its hosts allows, or it is made again.

- **Making it again is the answer to a late deployment.** A new agent generates a new DEK
  and the values are encrypted again. There is no way to keep the DEK beyond the agent
  and seal later (see "Alternatives considered").
- The docs say to choose `--expires-in` no longer than the hosts allow, and to run the
  agent in the deployment stage, not the build stage, when the two are far apart.
- On each host, envelopes for one service are accepted in sealing order
  (dek-delivery-v1 §5.3). Two releases for one service must reach each host in the order
  they were exported.
- A plaintext export has no expiry. The DEK file is as sensitive as the DEK, for as long as
  it exists, and the docs say to remove it as soon as the legacy host has wrapped it.

### 10. What the deployment must do on the host

The package cannot enforce these, and the docs say so:

1. Run `hkdfguard wrap --dek-envelope-file hosts/<name>/dek.envelope` (sealed) or
   `hkdfguard wrap --dek-stdin` / `--dek-file` (plain) **before** installing the
   encrypted values. They cannot be decrypted until the key file exists.
2. Write each release's key file to a **new path** (for example one that names the key
   version), not over the old one with `--force`. Values from the previous release then
   keep decrypting until the application switches to the new ones, and a rollback is
   possible.
3. Remove the old key file once nothing uses its values.
4. A host whose policy has `require_signed_delivery` covering the service refuses a
   plaintext DEK (dek-delivery-v1 §7.3). That is intended: plain mode is for hosts that do
   not require signed delivery.

### 11. DEK age

The host stamps `dek_created_at` when `wrap` wraps the DEK, not when the agent generated
it (aead-sessions-v1 §17.1, unchanged). `encrypt_max_age_seconds` and `max_age_seconds`
therefore count from the delivery. In sealed mode the gap is at most the agent's TTL plus
the envelope's lifetime. In plain mode it is the TTL plus however long the DEK file is
kept. The docs say so.

### 12. Linux only, for now

`hkdfguard-pipeline` builds and runs on Linux (x86_64 and aarch64). That is where
`wiped_stack`, `MADV_WIPEONFORK` and `SO_PEERCRED` exist and are tested. On any other
target the crate's library compiles empty (`#![cfg(target_os = "linux")]`), and the
binary prints `error: hkdfguard-pipeline runs on Linux only (ADR-0006)` and exits 1. A
`compile_error!` would break `cargo check --workspace` on a developer's macOS or Windows
machine. CI runners for Windows and macOS, and a .NET-native sealing library, are out of
scope (see "Not in this decision").

### 13. Errors, exit status and audit

- The tool uses the existing status codes and CLI conventions: usage errors exit 2,
  every other failure exits 1 with a message starting `error: `, and nothing but the
  stated result goes to standard output. A call that cannot reach the agent says so and
  names the socket it tried.
- The agent's own errors go back to the calling CLI over the socket. Its standard error
  goes to `/dev/null`, since it outlives the step that started it.
- It writes no syslog audit record. It runs on a build machine, not a host, and its record
  is `manifest.json`, which the pipeline keeps with its build logs. No new reason codes or
  audit IDs are added.
- No message, file or log line contains the DEK (except the plain export's own output),
  a value's plaintext, a signing key's seed, a shared secret or `K`.

## Consequences

- **The DEK lives in one process, in locked memory, until the export.** It is generated
  in the agent, used there, and in sealed mode wiped there: it never passes through a
  shell, a pipe, a file, a secret store or another tool. Together with ADR-0004, a sealed
  DEK exists in plaintext only in the agent and, briefly, in the host's protected memory
  between decryption and wrapping.
- **Plain mode is a better generator, not a secure channel.** The DEK is born in
  protected memory and values are encrypted without it leaving, but the export puts it in
  a file or a pipe, as legacy delivery always has. The type and the agent make sure a DEK
  that was sealed to a host is never also exported.
- **A process that outlives its step.** The agent is a background process on the build
  machine for up to its TTL. Code running as the same user can use it, though not read
  it (decision 5). A runner that does not clean up the job's processes is protected by the
  TTL.
- **Values and their key arrive together, in ciphertext** (sealed mode). A deployment
  pushes the values and the envelopes over any channel. Neither tells an observer
  anything without a host's KEK.
- **A late deployment means a new release.** Envelopes expire and the DEK is not kept.
- **A shared DEK widens the blast radius.** Every host of an agent holds the same DEK. A
  deployment that cares starts one agent per host.
- **`hkdfguard` gains a feature, not an interface.** The `pipeline` feature is off in every
  distribution package, the C ABI and `debian/libhkdfguard1.symbols` are unchanged
  (checked in CI, decision 2), and the host CLI is unchanged. ADR-0004 §0's eight
  requirements still hold.
- **A second executable to release.** The release workflow builds, signs and publishes
  `hkdfguard-pipeline` beside `hkdfguard`, with the same reproducibility and licence
  checks. The two are versioned together, since the pipeline depends on the library's
  exact envelope and value formats.
- **`admin` is reachable from the pipeline crate.** Any Rust crate that depends on
  `hkdfguard` can call `admin`, including `retire_kek`. In a build without providers
  those calls fail for want of a provider, and a pipeline machine has no KEKs. The docs
  say the package is for build machines and should not be installed on hosts.

## Alternatives considered

- **One `release` run with a manifest of values and hosts** (this ADR's first draft). The
  DEK never outlives one process, and there is no socket. Rejected because pipelines
  encrypt secrets in separate steps, often from separate secret stores, and a manifest
  that names every value's source in advance does not fit them. Kept as a possible
  convenience command in a later version: `release` could start an agent, encrypt, export
  and stop in one process.
- **A coprocess** speaking over its standard input and output, so that no other process
  can connect. Rejected: it cannot outlive the CI step that started it.
- **The kernel keyring** (`add_key`, `keyctl`) to hold the DEK between calls. No
  background process. Rejected: Docker's default seccomp profile blocks those calls, so it
  fails in common CI containers. Each call would also copy the DEK out of the kernel into
  its own memory, and a keyring readable by the user is readable by every step.
- **A DEK file encrypted under a key held somewhere else.** That only moves the problem to
  the other key.
- **Choose the export mode at the final call.** Simpler, and it matches "export as plain
  or sealed". Rejected: any same-user code that reaches the socket could then take the
  DEK in plaintext from an agent meant to seal it. Choosing at `start` costs nothing,
  because the pipeline knows its hosts when it starts.
- **New `hkdfguard` subcommands.** No new package and no ADR-0004 amendment. Rejected
  because it would put a background agent, a socket protocol and a build-machine workflow
  into the executable installed on every host. Kept as the fallback if a second package is
  not wanted (open question 2).
- **Extract a shared `hkdfguard-core` crate** (formats, sealer, protected memory) that
  both packages depend on. Cleaner boundaries, and the pipeline would not link the
  provider and policy code at all. Rejected for now because it is a refactor of the
  security-critical library with no change in behaviour, which can follow once the
  pipeline package has settled what it needs.
- **Reimplement protected memory in the new crate** (with `memsec`, `secrecy` or
  `region`). Rejected: it duplicates audited `unsafe` code, and the wiped-stack
  requirement of dek-delivery-v1 §7.2 has no off-the-shelf equivalent.
- **Keep the DEK beyond the agent**, wrapped under a pipeline KMS key, so it can be sealed
  again at deploy time. Rejected: it creates a long-lived, stored DEK in the pipeline, and
  whoever can call that KMS key can re-seal it to any host, which is the exposure ADR-0004
  removed. A new release is cheap.
- **Accept a caller's DEK** (`--dek-stdin`) in `start`. Rejected: the point of the package
  is that the DEK is born in protected memory. A caller with a DEK already has
  `hkdfguard seal-dek`.
- **A sealing library for .NET first.** The .NET port already encrypts values. But it
  would need ML-KEM-1024 and ML-DSA-87 from the platform (Windows 11 24H2+ or Server
  2025+ CNG, or OpenSSL 3.5) and its own protected memory, and would be verified against
  the same vectors. That is a larger and separate piece of work.

## Not in this decision

- A pipeline agent for Windows (named pipes) or macOS, or a sealing library for the
  language ports. The formats are shared and covered by vectors, so any of them can
  follow.
- Delivering anything other than a 32-byte DEK, such as `hkdfguard_wrap_secret`'s
  secrets (ADR-0004 also excludes this).
- Assembling configuration files from the encrypted values, or distributing them and
  the envelopes to hosts. That is the pipeline's and the deployment system's job.
- Remote attestation of a host's delivery key (ADR-0004 "Not in this decision").

## Open questions

1. **Per-host DEKs in one agent.** Should one agent hold one DEK per host, and `encrypt`
   print one value per host? It contains a host compromise at the cost of N encryptions of
   every value and a more complex output. This draft uses one agent per host.
2. **A second package, or `hkdfguard` subcommands?** This draft chooses a package
   (decision 1), to keep the agent off hosts.
3. **A DEK commitment in `manifest.json`.** A keyed or salted commitment to the DEK would
   let a deployment check that a host's key file and a release's values belong together
   before installing them, and would give plaintext deliveries the link that
   `envelope_id` gives sealed ones. The library deliberately avoids stable fingerprints
   of keys (aead-sessions-v1 §8 indexes budgets by HMAC), so this needs its own
   construction and review.
4. **Distribution.** Should `hkdfguard-pipeline` be in the deb and rpm packages, or only a
   release asset and a crate? It is not for hosts, which argues for a release asset only.
5. **The default TTL.** One hour matches the hosts' default envelope lifetime. Pipelines
   with long test stages between encrypting and exporting may need more. The maximum is
   24 hours.

## Next step

If accepted:

1. A spec, `docs/specs/pipeline-agent-v1.md`, fixing the CLI, the socket protocol, the
   hosts file, the output layout, and the tests:
   - a value made through the agent opens under `hkdfguard decrypt` on a host after
     `wrap --dek-envelope-file` (sealed) and after `wrap --dek-stdin` with the exported
     DEK (plain), for both algorithms and all three purposes;
   - the values match `aead-sessions-v1-vectors.json` under the vector's DEK through the
     test seam of decision 3;
   - `ProtectedDek` refuses `export_plaintext` after `seal`, and the agent refuses an
     `export` of the other mode, a second `export`, and any request after one;
   - a peer of another UID is refused before its request is read, and a client sends
     nothing to an agent of another UID; the agent directory is
     `0700`; a sticky parent is refused; the agent cannot be ptraced by its own user;
   - the agent ends and wipes on `stop`, TTL, `SIGTERM`, `SIGINT` and `SIGHUP`, and leaves
     no file but an empty directory after a `SIGKILL`;
   - `start` with `ulimit -l` below 4 MiB fails before generating a DEK;
   - the reveal-path probe sees the DEK only inside the `ProtectedDek` mapping, and the
     signing seed only inside its own;
   - the DEK never appears in any output file other than the plain export, on standard
     output other than `--plain-dek-stdout`, or on standard error;
   - the socket protocol parser and the hosts-file parser are fuzzed.
2. ADR-0004's status line gains "amended by ADR-0006", and dek-delivery-v1 §1's
   out-of-scope list points here.
3. The work, in order, each step leaving the tree green:
   1. the Cargo workspace (`pipeline/` not in `default-members`), with no change in
      `hkdfguard`'s build or artefacts, and the CI artefact checks of decision 2;
   2. the `pipeline` feature: `ProtectedDek`, the explicit lock requirement for
      `wiped_stack`, the file-reader exports, and their tests;
   3. the `hkdfguard-pipeline` crate: the agent, the protocol and the CLI;
   4. the release workflow and docs.

### Where the work stands (2026-12-22)

Steps 3.1 to 3.3 are implemented; 3.4 is in part. Updated 2026-12-28: the release
workflow builds, attests and publishes `hkdfguard-pipeline` as an asset of its own.

- **Done.** The workspace and the CI job of decision 2 (`pipeline` in
  `.github/workflows/build.yml`: clippy, tests, the end-to-end script, and the check that
  the binary links no provider library); `packaging/check-version.sh` covers
  `pipeline/Cargo.toml`. The `pipeline` feature (`src/pipeline.rs`) with its tests,
  checked under Miri. The crate (`pipeline/`): agent, protocol, hosts file, manifest and
  CLI, with tests that run the real binary (`pipeline/tests/agent.rs`) and
  `scripts/pipeline-e2e.sh`, which runs both modes against a real `hkdfguard` host
  (`delivery-key create`, `wrap --dek-envelope-file` or `--dek-file`, `decrypt`).
- **Tested by execution.** Values open under the exported DEK and on a host after `wrap`,
  for both algorithms and all three purposes: the end-to-end script seals one DEK over at
  least five random secrets (random bytes, length and name), and the host decrypts each and
  compares it byte for byte with the original; a replayed envelope is refused; the mode
  fixed at `start` is the only export; the agent's memory cannot be read by its own user
  (`/proc/<pid>/mem`); a memory-lock limit under 4 MiB, a wrong pin, a hosts file others
  can write and an agent folder others can write all fail before a DEK exists; the agent
  wipes and removes its socket on `stop`, its TTL, `SIGTERM`, `SIGINT` and `SIGHUP`; a
  `SIGKILL`ed agent's leftovers are removed by the next `start`; malformed frames are
  refused and the agent carries on.
- **Code-checked only.** The agent refuses a peer of another UID (`SO_PEERCRED`): this
  needs a second account, which the development machine does not have. The Docker test
  image can run it as root with a second user, as it can the client's own check
  (`a_client_sends_nothing_to_another_user_s_socket`, which skips unless run as root).
- **Left to do.** The spec (`docs/specs/pipeline-agent-v1.md`); fuzz targets for the
  protocol and hosts-file parsers; the reveal-path probe test of step 1; user
  documentation beyond installing the tool (step 3.4). Step 2's notes in ADR-0004 and
  dek-delivery-v1 §1 are made.
