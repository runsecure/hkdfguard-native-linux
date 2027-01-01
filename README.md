# hkdfguard-native-linux

Linux implementation of HKDFGuard: a stable C ABI for wrapping/unwrapping
32-byte Data Encryption Keys (DEKs) under a persistent, per-service Key
Encryption Key (KEK), using the strongest KEK backing available on the
host. A wrapped payload pertains only to the host that wrapped it: it is
only ever opened there, never on another host or by another
implementation.

```
HMAC-SHA-256 KEK  ->  SP 800-108 counter-mode KDF (per payload)  ->  AES-256-GCM
```

A wrapped payload can only be **created** and **opened** on the host that
holds the KEK. Each service's KEK is a 256-bit HMAC-SHA-256 key that never
leaves the TPM, HSM, or root-owned secret file. For each payload the
provider computes one block of the NIST SP 800-108 counter-mode KDF, with
HMAC-SHA-256 as the PRF:

```
K_wrap  = HMAC(KEK, [1]_32 || "hkdfguard-wrap-v1" || 0x00 || Context || [256]_32)
Context = len(service)_16le || service || header
```

where `header` is every payload field before the ciphertext (version,
provider tag, key ID, the random 32-byte salt, the nonce,
`dek_created_at` and the ciphertext length). `K_wrap` is the AES-256-GCM key directly. There is no
public key anywhere in wrapping, so producing a valid payload requires the
KEK itself. Because the salt is in the KDF context, every payload has its
own wrapping key: capturing one `K_wrap` (core dump, swap, a discrete TPM's
bus) opens exactly that one payload, not every payload the service has
ever wrapped.

There is no discrete-log or factoring step for a quantum computer to
attack; Grover's algorithm only halves the strength of a symmetric key, and
256-bit keys keep about 128 bits. Every function is NIST-approved
(HMAC-SHA-256, FIPS 198-1; the KDF, SP 800-108; AES-256-GCM, SP 800-38D),
but the library is **not** FIPS 140 validated: its software crypto is
RustCrypto, not a validated module, and neither Intel PTT, AMD fTPM nor
SoftHSM2 is a validated device. See [docs/why-hmac-prf.md](docs/why-hmac-prf.md)
for the full rationale (and
[docs/adr/0001-post-quantum-wrapping-suite.md](docs/adr/0001-post-quantum-wrapping-suite.md)
for the decision record), and note the consequence: a build server
**cannot** pre-wrap a DEK for a host. DEKs are delivered to the host and
wrapped there.

Wire format version 1. (Payloads from pre-release builds, which used an
ECDH construction under the same version number, fail the KEK fingerprint
check and are never decrypted.) The header is bound into the KDF context, and the AEAD's
associated data is the header plus the KEK fingerprint -- every byte of a
payload except the ciphertext -- so the `provider_type` tag and the
fingerprint are authenticated rather than merely present. The fingerprint,
`HMAC(KEK, [1]_32 || "hkdfguard-kek-fingerprint-v1" || 0x00 || [256]_32)`,
is public, the same for every payload a KEK wraps, and reveals nothing
about the KEK; unwrap checks it before decrypting. The provider computes
the fingerprint and the wrapping key in one call.

`dek_created_at` (u64 little-endian, Unix seconds) records when the DEK or
secret was first wrapped on this host. The library sets it from the wall
clock on the first wrap and refuses to wrap if the clock reads before
2026-01-01; no caller can supply it. Because it is in the header, changing
it fails authentication.

Treat a wrapped payload as opaque bytes: size buffers with
`HKDFGUARD_WRAPPED_MAX_LEN` or a size probe, and never parse one.

## Documentation

For installing, configuring and using HKDFGuard on a host:

- [Installation](docs/installation.md): packages, standalone tarball, container overlay, verifying downloads
- [Configuration](docs/configuration.md): `/etc/hkdfguard/policy.toml`, setting up each provider, example policies, permissions
- [Usage](docs/usage.md): the deployment workflow, the CLI, the C API, linking, the application's account
- [Troubleshooting](docs/troubleshooting.md): finding out why a call fails, and what each error means
- [Why an HMAC PRF](docs/why-hmac-prf.md): why keys are wrapped with a per-payload key from an HMAC-SHA-256 KDF, and why the design is post-quantum

The rest of this README covers the design and building from source.

## Quick start

```sh
scripts/build-release.sh
```

Runs `cargo build --release`, which produces
`target/release/libhkdfguard.so` (dynamic) and
`libhkdfguard.a` (static) -- the `[lib] name` in
`Cargo.toml` controls that output name directly, and Cargo has no way to
produce a name containing dots. The library's name on a running system is
its SONAME, `libhkdfguard.so.1` ([`build.rs`](build.rs)): a program linked
against it records that name and looks for it at run time, and it is what
the packages, the release tarballs and the container overlay install. The
script's one additional step creates `target/release/libhkdfguard.so.1` as
a symlink to Cargo's output. A plain `cargo build --release` still works
for local iteration; link against `libhkdfguard` directly and add the
same symlink (or set `LD_LIBRARY_PATH`) to run. Installed from the packages
(see "Packages"), the library is simply `-lhkdfguard`, via
`pkg-config --cflags --libs hkdfguard`. The C header
(`include/hkdfguard.h`) and exported C symbols (`hkdfguard_create_kek`,
`hkdfguard_kek_exists`, `hkdfguard_wrap_dek`, `hkdfguard_unwrap_dek`,
`hkdfguard_generate_and_wrap_dek`, `hkdfguard_open_file`,
`hkdfguard_security_model`, `hkdfguard_key_file_principal_trusted`) are the
same either way.

```c
#include "hkdfguard.h"

/* Once, at startup: make sure the service has a KEK. This is the only
 * call that creates one -- wrap never does -- and it is deliberately
 * slow (see "Setup calls are deliberately slow"). Idempotent. */
hkdfguard_create_kek("com.company.orders");

uint8_t dek[32] = { ... };
uint8_t wrapped[512];
int wrapped_len = sizeof(wrapped);
hkdfguard_wrap_dek("com.company.orders", dek, 32, wrapped, &wrapped_len);

uint8_t recovered[32];
int recovered_len = sizeof(recovered);
hkdfguard_unwrap_dek("com.company.orders", wrapped, wrapped_len, recovered, &recovered_len);
```

`hkdfguard_wrap_dek` and `hkdfguard_generate_and_wrap_dek` return
`HKDFGUARD_ERR_KEK_NOT_FOUND` (`-17`) if `hkdfguard_create_kek` has never
succeeded for that `service`; `hkdfguard_kek_exists` reports whether it
has, without creating anything.

`hkdfguard_generate_and_wrap_dek` generates its own cryptographically random
32-byte DEK (via the OS CSPRNG) and wraps it in one call, for callers minting
a brand new DEK -- the plaintext never crosses back out to the caller; it's
zeroed internally the moment it's wrapped. Recover it later via
`hkdfguard_unwrap_dek` on the resulting payload, with the same `service`:

```c
uint8_t wrapped[512];
int wrapped_len = sizeof(wrapped);
hkdfguard_generate_and_wrap_dek("com.company.orders", wrapped, &wrapped_len);
```

### Hardening the host process (opt-in)

(Automatic once the process holds an ephemeral key: see
[Provider chain](#provider-chain).)

Keys and DEKs pass through your process's memory. `hkdfguard_harden_process`
makes that memory harder to recover: it disables core dumps (`RLIMIT_CORE`
set to 0, hard limit included) and calls `prctl(PR_SET_DUMPABLE, 0)`,
which also stops other non-root processes running as the same user from
attaching a debugger or reading `/proc/<pid>/mem`. Call it once, early,
and after any privilege drop (the kernel resets the flag when a
process's credentials change):

```c
if (hkdfguard_harden_process() != HKDFGUARD_OK) { /* refuse to start */ }
```

It is opt-in because it is process-wide: debuggers and crash reporters
stop working for your application. It does not stop root or a process
with `CAP_SYS_PTRACE`, and it does not keep memory out of swap; those are
host settings -- no swap or encrypted swap, `kernel.yama.ptrace_scope` of
2 or 3, and for a systemd service `LimitCORE=0` and
`ProtectProc=invisible`.

`hkdfguard_harden_process_with_flags(flags)` is the same call with options;
`hkdfguard_harden_process()` is `..._with_flags(0)`. The one flag,
`HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE`, makes the call fail unless no
other process of the same user can debug or inject code into this one. It
exists for macOS, where that depends on the host executable's code signature
and is otherwise only a logged warning. On Linux `PR_SET_DUMPABLE` stops
anyone attaching from then on, and the flag also makes the call fail if a
process is tracing this one already, or if that can't be determined because
`/proc` isn't mounted. A cross-platform caller can pass it everywhere. Unknown flag bits return
`HKDFGUARD_ERR_INVALID_ARGUMENT` before anything is changed.

The `hkdfguard` command always calls it, and refuses to run if it fails.
The CLI also locks its memory out of swap with `mlockall`, but only when
the process has `CAP_IPC_LOCK` or an unlimited `RLIMIT_MEMLOCK` (root, or
`ulimit -l unlimited`). Under a finite limit, locking future
allocations could make one fail and abort the CLI mid-operation. In that
case it locks only the one small buffer that holds its copies of the DEK
(the base64 text it reads and the bytes that decodes to) with `mlock`, which
fits even a 64 KiB limit, and warns that the library's own transient
copies while it wraps are not locked.

See [`examples/wrap_unwrap.c`](examples/wrap_unwrap.c) for a complete,
buildable example, and [`include/hkdfguard.h`](include/hkdfguard.h) for the
full API contract (status codes, buffer sizing, safety requirements). The
status codes are one table shared with the Windows and macOS libraries: a
name always has the same number on every platform, and the header defines
every code, including the few only another platform returns. The table,
with what each code means, is in [docs/usage.md](docs/usage.md#the-c-api).

## Encrypt and decrypt

`hkdfguard_encrypt` and `hkdfguard_decrypt` encrypt and decrypt an
application's own data (configuration values, cached secrets) with the DEK
in a key file, without the DEK ever reaching the application. Values are
bare base64 of `nonce(12) | ciphertext | tag(16)`: exactly what the .NET,
Go, Java, Node and Python ports write inside `enc::v<n>::<base64>`, so
either side can read the other's values. The `enc::v<n>::` prefix is the
caller's to add and strip; the library never writes or accepts it. The
design is in [ADR-0003](docs/adr/0003-native-aead-sessions.md), and the
normative rules in [the spec](docs/specs/aead-sessions-v1.md).

```c
#include "hkdfguard.h"

const char* aad = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";
const uint8_t secret[] = "Server=db;Password=...";
char value[HKDFGUARD_AEAD_VALUE_LEN(sizeof secret - 1) + 1];
int value_len = sizeof value;
int rc = hkdfguard_encrypt("com.company.orders", "/var/lib/hkdfguard/keys/orders/key.bin",
                           HKDFGUARD_AEAD_AES_256_GCM,
                           (const uint8_t*)aad, (int)strlen(aad),
                           secret, (int)(sizeof secret - 1),
                           value, &value_len);
/* value: NUL-terminated base64, value_len characters */

uint8_t plain[256];
int plain_len = sizeof plain;
rc = hkdfguard_decrypt("com.company.orders", "/var/lib/hkdfguard/keys/orders/key.bin",
                       HKDFGUARD_AEAD_AES_256_GCM,
                       (const uint8_t*)aad, (int)strlen(aad),
                       value, value_len, plain, &plain_len);
```

[examples/encrypt_decrypt.c](examples/encrypt_decrypt.c) is a complete
program. Two algorithms, and nothing in a value records which made it, so
both calls name it:

| `algorithm` | Name | Key | Use |
|---|---|---|---|
| `HKDFGUARD_AEAD_AES_256_GCM` (1) | `aesgcm256` | the DEK itself | the ports' format, both ways |
| `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2) | `chachapoly` | a subkey: HMAC-SHA-256 of the DEK | values only native callers read |

A value decrypted under the other algorithm, another AAD or another DEK
fails authentication (`HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED`); anything
that isn't strict, padded, standard base64 of at least 28 bytes is
`HKDFGUARD_ERR_CIPHERTEXT_MALFORMED`, refused before the key file is read.

### The key file is the session

There is no handle and nothing to open or close. The first call for a
(service, key file path) pair reads the key file with every check
`hkdfguard_open_file` makes, unwraps its DEK as `hkdfguard_unwrap_dek`
would (the same provider walk, KEK fingerprint check and policy rules), and
keeps it in protected memory: that is the pair's *session*. Later calls
reuse it, reading no file and reaching no provider. A session is
identified by the caller's identity, the service (case-insensitively, as
everywhere) and the path exactly as passed, so two spellings of one file
are two sessions: use one spelling. A relative path also counts the
working directory it is relative to (by device and inode), so the same
spelling after a `chdir` is another session, for the file it names now.
Threads that make the first call at once wait for one reveal.

**A session belongs to the identity that opened it**
([ADR-0003](docs/adr/0003-native-aead-sessions.md) decision 9). Whether a
key file is trusted and a KEK may be used depends on who is calling, so the
identity is the effective uid, the effective gid and the supplementary
groups, read on every call. A call under other credentials never uses
another identity's session; it opens its own, with every check made for it,
and counts against `max_sessions`. The refresher runs with the process's
credentials: once they no longer match a session's identity, its refreshes
fail without reading anything (event 2000, `result=KEK_ACCESS_DENIED`,
`last_result=IDENTITY_CHANGED` in the 2009 that suspends it), so a daemon
that drops privileges stops using the sessions it opened before within
`refresh_seconds × (max_refresh_failures + 1)`. A process that switches its
effective uid only briefly may see a refresh land in the switch and fail;
it takes `max_refresh_failures` in a row to suspend. Per-thread credential
changes made with raw system calls (`setfsuid`, a per-thread `setresuid`)
are not supported with encrypt and decrypt.

What keeps a cached key honest, all set in the policy's
[`[session]`](#policy-file-reference) table:

- **Refresh.** Every `refresh_seconds` (60) a background thread,
  `hkdfguard-refresh`, re-reads the key file and reveals the DEK again,
  re-checking the KEK, its fingerprint and the policy. A revoked KEK, a
  changed policy or an untrusted key file is noticed within one interval.
  Each attempt runs on its own thread, so a provider that hangs delays
  nothing else; an attempt still running when the next is due counts as a
  failure (`TIMEOUT`).
- **Suspension.** After `max_refresh_failures` (3) failures in a row, the
  keys are wiped and calls return `HKDFGUARD_ERR_SESSION_SUSPENDED`
  (event 2009) until a refresh succeeds (event 1009). Independently of the
  thread, a call that finds the last successful reveal older than
  `refresh_seconds × (max_refresh_failures + 1)` on the boot clock
  (`CLOCK_BOOTTIME`, which counts suspend) treats the session as suspended,
  so a starved thread or a machine that slept never extends a key's life.
  `max_refresh_failures = 0` keeps the keys however many refreshes fail; it
  needs `allow_fail_open = true` as well, and is audited (event 1010).
- **A new key file.** A refresh that finds different contents, or a
  different file (device and inode), at the path ends the session; the next
  call reveals the new DEK. A removed or unreadable key file is a refresh
  failure, and so is an unchanged file whose DEK no longer matches the one
  the session holds (a substituted KEK or provider: event 2003,
  `result=DEK_MISMATCH`); the keys never change underneath a session.
- **Idle eviction.** A session unused for `idle_seconds` (900) is wiped;
  the next call reveals it again.
- **A limit.** A process holds at most `max_sessions` (8, at most 64) at
  once; a first call past it returns `HKDFGUARD_ERR_SESSION_LIMIT_REACHED`.

Successful refreshes, idle evictions and session ends are not audited.
Refresh failures are, once per attempt, as the failures of the calls they
repeat (2000, 2003, 2004, 2005), with `op=session_refresh` and the
session's identity as `session_euid` and `session_egid`: the refresher's
own `uid` and `euid` are the process's.

**The library is never unloaded.** Once a process encrypts or decrypts,
the library's own threads run its code, so `libhkdfguard.so` is linked with
`-z nodelete` ([ADR-0003](docs/adr/0003-native-aead-sessions.md) decision
10): `dlclose`, or .NET's `NativeLibrary.Free`, leaves it mapped.

**Encryption budget.** Both algorithms use random 96-bit nonces, so a key
may encrypt at most 2^31 values per process (event 1011 at 2^28, then
`HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED` and event 2010). The count is per
key and algorithm, and shared by every session with that DEK. It starts at
the key's first encryption, so decryption never uses it, and it lasts for
the life of the process, across idle evictions and releases: releasing a
session after each operation doesn't reset it. So that a process using one
key per object doesn't accumulate a count for every key it has seen, a count
below 2^16 moves, when the key's last session ends, into a fixed table of
4096 slots that the key's next session starts from. Keys that share a slot
share what it holds, so a key can be charged for another's encryptions but
never escapes its own; that can refuse a little-used key only after about
2^43 encryptions in one process. The count is not kept across processes or hosts:
rotate the DEK well before the total gets near the limit.

### Encrypt and decrypt with a wrapped key

`hkdfguard_encrypt_wrapped` and `hkdfguard_decrypt_wrapped` are
`hkdfguard_encrypt` and `hkdfguard_decrypt` with the key passed as a
*payload* -- a wrapped DEK, as `hkdfguard_generate_and_wrap_dek` returns it
-- in place of a key file path
([ADR-0005](docs/adr/0005-wrapped-key-sessions.md); the spec's section 16).
Use them for keys an application makes and keeps itself: per-tenant or
per-job keys, keys stored beside the data in a database row, or keys that
need never touch disk. A key a deployment provisions for the application
belongs in a key file.

```c
uint8_t payload[HKDFGUARD_WRAPPED_MAX_LEN];
int payload_len = sizeof payload;
int rc = hkdfguard_generate_and_wrap_dek("com.company.orders", payload, &payload_len);

char value[HKDFGUARD_AEAD_VALUE_LEN(sizeof secret - 1) + 1];
int value_len = sizeof value;
rc = hkdfguard_encrypt_wrapped("com.company.orders", payload, payload_len,
                               HKDFGUARD_AEAD_AES_256_GCM,
                               (const uint8_t*)aad, (int)strlen(aad),
                               secret, (int)(sizeof secret - 1),
                               value, &value_len);

uint8_t plain[256];
int plain_len = sizeof plain;
rc = hkdfguard_decrypt_wrapped("com.company.orders", payload, payload_len,
                               HKDFGUARD_AEAD_AES_256_GCM,
                               (const uint8_t*)aad, (int)strlen(aad),
                               value, value_len, plain, &plain_len);

/* Done with the key for now: wipe its cached copy. */
hkdfguard_wrapped_key_release("com.company.orders", payload, payload_len);
```

[examples/wrapped_key.c](examples/wrapped_key.c) is a complete program,
rotation included. Everything above holds -- the value format, the two
algorithms, refresh, suspension, idle eviction, fork, the encryption budget
-- with these differences:

- **The payload is the session.** A session is identified by the caller's
  identity, the service and the payload's bytes, so a copy of the payload
  in another buffer finds the same session. The library keeps its own copy;
  the caller's buffer may be freed as soon as a call returns, and is never
  written. Two payloads of one DEK (re-wrapped, or wrapped under a rotated
  KEK) are two sessions that share the DEK's encryption budget.
- **Refresh re-reveals the stored payload**, re-checking the KEK and the
  policy, and reads no file: a revoked KEK suspends the session within
  `refresh_seconds × (max_refresh_failures + 1)`.
- **A separate limit.** At most `max_wrapped_sessions` (16, at most 256)
  per process, counted apart from `max_sessions`.
- **Release is not destruction.** `hkdfguard_wrapped_key_release` wipes the
  cached DEK now instead of at the idle timeout; the next call with the
  payload reveals it again.
- **Rotation is the caller's.** Make a new payload, encrypt with it, keep
  the old one for as long as its values must decrypt, then release it and
  drop every copy. `HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED` and
  `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` both mean: make a new payload.
- **The payload's codes replace the key file's.** A payload that fails
  opens no session and returns what `hkdfguard_unwrap_dek` would:
  `PAYLOAD_MALFORMED`, `PAYLOAD_UNSUPPORTED`, `PAYLOAD_AUTH_FAILED`, or
  `KEK_FINGERPRINT_MISMATCH` for the wrong service or a KEK since rotated.

A value encrypted with a payload decrypts with `hkdfguard_decrypt` given a
key file holding the same DEK, and the reverse.

**How long the data lives.** The payload is not secret -- it opens only
through the service's KEK, on this host -- but it is the key: anyone on the
host who can call the library as you and has a copy can decrypt what it
encrypted, for as long as the KEK exists. Data encrypted under a payload
kept only in memory is unrecoverable once every copy is gone; a payload
written anywhere keeps it recoverable until the KEK is retired. For keys
that must end with the process, use a service whose KEK is the ephemeral
provider's.

Status codes are those of encrypt and decrypt ([docs/usage.md](docs/usage.md#the-c-api));
audit records are events 1008 to 1012 and 2009 to 2011 as for a key file,
with `key_source=payload payload_sha256=<hex>` in place of `key_file`,
and 2014 for the age limits below. The policy settings are the
[`[session]`](#policy-file-reference) table's, `max_wrapped_sessions`
included.

### DEK age and re-wrapping

Every DEK payload carries `dek_created_at`: when the DEK was first wrapped
on this host, set by the library from the wall clock and authenticated with
the rest of the payload. No caller can set it, and changing it fails
authentication. It is an authenticated claim from this host's clock, not a
trusted timestamp: a host whose clock is wrong records a wrong time, and
nothing outside the host vouches for it.

The policy's `[payloads]` table can limit a DEK's age
([docs/configuration.md](docs/configuration.md#dek-age-limits)):

- past `encrypt_max_age_seconds`, encrypt returns
  `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` (-119) and decrypt still works:
  encrypt with a new DEK;
- past `max_age_seconds`, unwrap, encrypt and decrypt all return
  `HKDFGUARD_ERR_PAYLOAD_EXPIRED` (-120), and an open session is ended.

While either is set, a payload dated more than 300 seconds ahead is refused
as expired. Refusals are audited as event 2014. Secret payloads are never
limited.

**What the limits bind, and what they don't.** They bind payloads: a key
file or wrapped key past its limit can't be used through the library, so
an application that keeps its DEKs wrapped, as it should, is held to them.
They don't bind a process holding the plaintext DEK. Any process that may
unwrap under the service's KEK can call `hkdfguard_unwrap_dek` (before
`max_age_seconds`, or at any age under `encrypt_max_age_seconds` alone)
and hand the DEK to `hkdfguard_wrap_dek`, which stamps a new
`dek_created_at` as every first wrap does. So the limits are a rotation
schedule that cooperating applications follow, not a control against the
application the KEK serves.

**Rotating or moving a KEK.** `hkdfguard_rewrap_dek`, and the CLI's
`hkdfguard rewrap` for a key file, unwrap a payload and wrap the same DEK
under the KEK the service resolves to now, without the DEK leaving the
library and keeping its `dek_created_at`. Event 1016 records each re-wrap
with both fingerprints.

A service has one KEK per provider, and the TPM and PKCS#11 providers hold
one KEK per service, so a KEK is not rotated in place. What can be done is
moving a service to a new KEK on another provider:

1. Provision the new KEK on that provider. `provision` leaves a service
   whose KEK already exists where it is, so run it once under a policy that
   requires the new provider (`[selection] mode = "require"`,
   `provider = "<new>"`). Record the fingerprint it prints.
2. Put the new provider first in `preferred_order`, and set
   `selection.allow_unwrap_from_lower_provider = true` so that payloads
   under the old KEK can still be unwrapped. The setting is for this
   migration only. It lets through any payload under the old provider,
   including one made by someone who holds only that provider's key. The
   first payload it lets through logs a warning.
3. Re-wrap every key file, naming the new KEK, and every payload stored
   elsewhere with `hkdfguard_rewrap_dek`. With `--fingerprint`, a file
   already moved is reported unchanged and the command can be run again;
   without it, a file already under the current KEK is an error, which is
   what a new KEK that was never created looks like.
4. Review the 1016 events: each re-wrap that moved a payload between
   providers is logged as a warning, with `old_provider` and `provider`.
   Every one should be a payload you meant to move.
5. Turn `allow_unwrap_from_lower_provider` off again.

```sh
sudo hkdfguard rewrap -kf /var/lib/hkdfguard/keys/orders/key.bin -sn com.company.orders -fp <new fingerprint>
# re-wrapped /var/lib/hkdfguard/keys/orders/key.bin (service "com.company.orders"): old KEK 5d0e..., new KEK 3f1c..., ...
```

The two fingerprints `rewrap` prints must differ. Deleting a KEK makes
every payload still under it unrecoverable, and [`retire`](#retiring-a-kek)
deletes only the KEK the service resolves to now: the one the files were
just moved to. It cannot reach the old KEK on the provider the service left;
removing that takes the provider's own tools, once every payload under it
has been re-wrapped.

**Re-wrapping is not DEK rotation.** The DEK is the same: values encrypted
before still decrypt, the encryption budget carries on (once it has
counted 2^16; see "Encryption budget"), and the age limits
still count from the DEK's first wrap. To rotate the DEK, wrap a new one
and encrypt with it.

### Memory protection

Each session's keys live in one slab of dedicated pages, mapped once per
process and never moved:

| Property | How | When it can't be had |
|---|---|---|
| Locked in RAM | `mlock` | `RLIMIT_MEMLOCK` too low: `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`, unless `require_locked_memory = false`, which opens unlocked and writes event 1012 once per process. The slab is 24 KiB plus two guard pages: raise the limit (`LimitMEMLOCK=` in a systemd unit, `ulimit -l`) rather than turn the requirement off. The library never raises it itself. |
| Out of core dumps | `MADV_DONTDUMP` | always |
| Not inherited by `fork()` | `MADV_WIPEONFORK` (Linux 4.14+), or `MADV_DONTFORK` for secretmem | always |
| Guard pages | a `PROT_NONE` page each side | always |
| Out of the kernel's ordinary reach | `memfd_secret(2)`, only with `use_secretmem = true` | `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`. Secretmem stops the machine from hibernating while it is mapped, and before Linux 6.5 needs the `secretmem.enable` boot parameter: opt-in. |
| Wiped | volatile zeroing (`zeroize`) when a session ends, a region is swapped out, or a reveal fails | always |

What a session actually got is recorded in its event 1008 as
`memory_protection`: locked 0x01, no-dump 0x02, no-fork 0x04, isolated
0x08, guard pages 0x10. The slab also holds two per-process keys: one
for a commitment to each session's DEK, and one that names encryption
budgets without fingerprinting the keys.

**Fork.** A child created with `fork()` never uses its parent's sessions:
the slab arrives zeroed, the child abandons it without touching any lock
the parent may have held, and its first call reveals its own session. A
`vfork()` child, or a `clone(CLONE_VM)` thread, shares the parent's memory
and its sessions.

### Encrypt and decrypt: reveal path

A cached key is protected for its whole life, so the moment it is made is
too. Every reveal, the first and each refresh, works in a *staging* region
of the session's slot: the provider's PRF writes the wrapping key straight
into it, the DEK is decrypted in place there, the wrapping key is wiped as
soon as the decryption returns, the DEK is checked against the session's
commitment and the ChaCha subkey derived, and only then is staging swapped
with the active region under the session's write lock and the old region
wiped. A failed or abandoned reveal wipes staging. Nothing on the way goes
through an ordinary heap buffer of this library's.

Some libraries keep copies in memory they allocate themselves, which
HKDFGuard can't place or wipe. These are all of them:

| Provider | Library | What it holds | For how long | Wiped? |
|---|---|---|---|---|
| TPM | tss-esapi `Digest` | the `TPM2_HMAC` output (the wrapping key) | until it is copied into staging, within the call | Yes: tss-esapi 7's `Digest` is a zeroizing buffer, dropped at once |
| TPM | tss-esapi and libtss2 (tpm2-tss) | the same output in the response buffer and the unmarshalled `TPM2B_DIGEST` | until the allocator reuses the memory | No. Session parameter encryption keeps it off the bus; process memory is the libraries' |
| TPM | tss-esapi `Auth` | the key's authValue, read from its authValue file | the call | Yes: read into a zeroizing buffer, and `Auth` is one too |
| TPM | tss-esapi | the authValue converted to a `TPM2B_AUTH`, passed by value to `Esys_TR_SetAuth` | the call | No: a plain C struct in tss-esapi's frames |
| TPM | libtss2 ESAPI (tpm2-tss) | the authValue stored with the key's object handle, and the session keys and HMACs it computes from it for the authorization session | until the per-call ESAPI context is closed, then until the allocator reuses the memory | Not by HKDFGuard: ESAPI owns that memory and frees it with the context |
| PKCS#11 | cryptoki | the `C_Sign` output in a heap `Vec` | until it is copied into staging, within the call | Yes: wrapped in a zeroizing buffer as it is returned, and wiped as it drops |
| PKCS#11 | the PKCS#11 module | whatever the module keeps of the `C_Sign` output | the module's choice | Unknown: the module is opaque |
| External secret, ephemeral | RustCrypto `hmac` | the HMAC pad blocks derived from the KEK, on the stack | the PRF call | Yes, here: `hmac` 0.13 has no zeroize support, but the stack beneath the call is zeroed as it returns (`src/stack_scrub.rs`) |
| All | RustCrypto `hmac` | the HMAC pad blocks derived from the DEK (deriving the ChaCha subkey) and from the process's commitment keys, and the DEK as their message, on the stack | the derivation | Yes, here: `hmac` 0.13 has no zeroize support, but the stack beneath the call is zeroed as it returns (`src/stack_scrub.rs`) |
| All | RustCrypto `aes-gcm`, `chacha20poly1305` | the per-call cipher's expanded key, on the stack | the call | Yes: their `zeroize` feature wipes it on drop |

**Envelope delivery.** `hkdfguard wrap --dek-envelope-*` (see "Delivering a
DEK in an envelope") opens no session, but its decryption step is held to
the same standard. It runs in one mapping made for the call: locked,
excluded from core dumps, wiped on fork, between guard pages. That mapping
holds the two PRF outputs of the delivery key seed's unwrap, the 64-byte
seed, the 32-byte ML-KEM shared secret, the envelope key `K`, and the DEK
until it is wrapped. Each is wiped as soon as it has been used, and the
mapping is wiped and unmapped before the library returns, whatever the
outcome. If it can't be locked the call fails with
`MEMORY_PROTECTION_FAILED`: there is no unlocked mode here. `delivery-key
create` and `rotate` hold a new seed in the same kind of mapping.

The RustCrypto crates the delivery uses pass secrets through their own
stack frames: `ml-kem` takes the seed and returns the shared secret by
value, and `hmac` keeps key-dependent blocks in local variables. So every
call that hands one of them a seed, a shared secret, `K`, a DEK or a
signing key -- on the host and in `seal-dek` and `signer-key create` alike
-- runs on a stack of the library's own: a second mapping made for the
call, excluded from core dumps, wiped on fork, between guard pages, locked
into RAM, and wiped and unmapped as soon as the call returns. The caller's
stack never holds them. If that stack can't be made the call fails with
`MEMORY_PROTECTION_FAILED`. It is 2 MiB, so it needs that much of
`RLIMIT_MEMLOCK`. If it can't be locked, the call fails the same way,
unless the policy sets `[session] require_locked_memory = false`. In that
case the stack is used unlocked, with a warning logged once per process,
and is still wiped when the call returns. With no policy file (`seal-dek`
and `signer-key create` on a machine that has none), the lock is required.

These are the copies made outside the first mapping:

| Step | Library | What it holds | For how long | Wiped? |
|---|---|---|---|---|
| Decapsulation | RustCrypto `ml-kem` | the expanded ML-KEM-1024 decapsulation key, which the crate builds on the heap | the decapsulation | Yes: its `zeroize` feature wipes it when dropped, at once |
| Decapsulation | RustCrypto `ml-kem` | the copies of the seed and of the shared secret it passes by value through its stack frames | the call | Yes: they are on the library's own stack, wiped and unmapped when the call returns |
| Deriving `K` | RustCrypto `hmac` | the HMAC pad blocks derived from the shared secret, on the stack | the KDF call | Yes, here: `hmac` 0.13 has no zeroize support, but the call runs on the library's own stack, wiped when it returns (the SHA-256 states keyed with them are wiped by `sha2`) |
| Decrypting the DEK | RustCrypto `aes-gcm` | the AES-256-GCM key schedule built from `K` | the decryption | Yes: its `zeroize` feature wipes it when the cipher is dropped |
| Wrapping the DEK | as for every wrap | the existing wrap code runs unchanged, and makes the copies every wrap makes (the rows above) | the wrap | as above |

## Provider chain

`hkdfguard_create_kek` walks the policy-allowed providers in this order and
creates the `service`'s KEK on the first one that is available.
`hkdfguard_wrap_dek` walks the same order but only ever *loads*: it uses
the first provider that already holds a KEK for `service`, and never
creates one. `hkdfguard_unwrap_dek` uses the exact provider that
wrapped the payload (recorded in the payload itself, never in `service`)
-- and refuses the payload if a provider earlier in the order holds a KEK
for `service` now (see `selection.allow_unwrap_from_lower_provider`). Providers are constructed fresh on
every call; no session or device connection is kept open between calls,
and a PKCS#11 login ends when the call's session closes -- provided this
library's sessions are the only ones the process has on the token: a
PKCS#11 login belongs to the application, not the session, so a host that
keeps a session of its own open on the same token stays logged in through
it once the library has logged in. (The one cache, of DEKs for `hkdfguard_encrypt` and
`hkdfguard_decrypt`, is under "Encrypt and decrypt".) (A PKCS#11 *module* stays loaded and initialized for the life of
the process -- see "Nothing is cached between calls" under "Design
decisions worth knowing".)

The walk moves past a provider only when it is **absent** -- not on this
host, or not set up for use here -- or has **no key for this service**.
A provider that is present but failing ends the call with its error
instead: a secret file with the wrong owner or mode, a TPM that fails its
self-test or whose configured TCTI can't be opened, a PKCS#11 module that
won't load, a token label that matches nothing, a wrong PIN, a configured
secret mount that isn't there. Falling through in those cases would
quietly wrap every new DEK under a weaker KEK -- or, with Ephemeral, one
lost at the next restart -- with nothing reporting a problem.
`hkdfguard_kek_exists` fails the same way rather than answering 0, so a
caller isn't steered into creating a key somewhere weaker.

| Provider | Absent (the walk moves on) | Present but failing (the call fails) |
|---|---|---|
| TPM2 | no TPM device, or the default device exists but this process can't open it (not in `tss`) -- and, either way, the service has no TPM key file | the default device is missing or can't be opened but the service *has* a key file (a TPM driver that didn't load, a detached vTPM, a container without the device, lost `tss` membership, a missing TCTI plugin); leaky `TSS2_LOG`; unusable policy TCTI, or a configured one that can't be opened; a service's key file present but untrusted or unreadable (a missing one is "not provisioned" for that service: the walk moves on); a policy-named owner authorization file that is missing or untrusted, or a wrong owner password; failed or unrunnable self-test |
| PKCS#11 | no module configured; under the developer security model, a configured module whose PIN file doesn't exist | a configured module whose PIN file doesn't exist (production model); untrusted PIN file; module refused or won't load; no matching token; `C_Initialize`/session/login failure; a PIN the token rejected (no further login from this process until the PIN file changes); a token reporting its user PIN locked or on its final attempt; a session that is no longer logged in when the service's key is looked up (something else in the process logged out of the token, which hides the key) |
| External secret | no mount found, and policy pins no key for the service | configured `external_secret.dir` missing; a service's secret file present but untrusted; a service with a key pinned in `external_secret.pinned_keys` but no secret mounted |
| (any) | -- | policy present but unusable |

| # | Provider | Module | Feature flag | Built by default |
|---|----------|--------|---------------|-------------------|
| 1 | TPM2 | [`src/provider/tpm2.rs`](src/provider/tpm2.rs) | `tpm2` | no |
| 2 | PKCS#11 | [`src/provider/pkcs11.rs`](src/provider/pkcs11.rs) | `pkcs11` | no |
| 3 | External Secret | [`src/provider/external_secret.rs`](src/provider/external_secret.rs) | `external-secret` | yes |
| 4 | Ephemeral | [`src/provider/ephemeral.rs`](src/provider/ephemeral.rs) | `ephemeral` | yes |

There is deliberately no software-backed (locally-generated,
filesystem-encrypted-at-rest) provider: a deployment without TPM2 or
PKCS#11 hardware is expected to provision a KEK via external-secret
instead.

Ephemeral is compiled in by default but **never used unless a policy file
explicitly names it** -- either as the sole provider under `require`, or
by name in `preferred_order` (e.g. `preferred_order: [external-secret,
ephemeral]`). Qualifying by assurance tier under `require-level` is not
enough on its own; it must be named. Its keys live only in process
memory, so every DEK wrapped under one is lost on restart; without a
policy (or a policy that never names it), a missing secret mount or
unavailable TPM makes `hkdfguard_create_kek` fail rather than silently
degrade to it.

An ephemeral key's only protection is the process's memory, so the library
hardens the process (as `hkdfguard_harden_process` does) before it creates
the first one, and refuses to create it if that fails. The keys are kept in
pages excluded from core dumps and, where `RLIMIT_MEMLOCK` allows, locked
into RAM. The `hkdfguard` CLI refuses ephemeral keys outright: one it
created would vanish when it exits.

The policy file (`/etc/hkdfguard/policy.toml`) must be owned by root and
not writable by group or others, and so must `/etc/hkdfguard` and every
directory above it -- sticky directories like `/tmp` included; only a
sticky directory on a read-only mount (a Kubernetes Secret or projected
volume) is exempt, and POSIX ACL entries count as the mode bits do. The service's own user is deliberately not accepted: any
process running as that user could otherwise rewrite the policy, or
delete it to switch policy off. The file is **required**: one that is
missing, unreadable, too broadly writable, wrongly owned, or malformed --
or one in a directory someone untrusted could change, or on a FUSE mount a
non-root user serves -- makes every operation fail closed with
`HKDFGUARD_ERR_POLICY_INVALID` (`-9`). A policy that never arrived (an
unmounted volume, an image built without it) is thereby an error, not a
silent return to defaults; the defaults themselves are the two lines
`[selection]` / `mode = "prefer"`.
(Only test builds -- see "Testing against scratch configuration" -- also accept the process's own user.)

### Security model

The policy's top-level `security_model` decides who may do what, as the
Windows build's `SecurityModel` policy value and the macOS build's
production mode do. **Production is the default**: under a policy that
doesn't set it, this is a production install.

| Role | Production | May |
|---|---|---|
| Security admin | root | `hkdfguard provision`, `hkdfguard retire` |
| Deployment admin | root, or a deployer | `hkdfguard wrap`: key files `hkdfguard_open_file` will trust |
| Application | anyone else the provider admits | unwrap (and wrap in memory) only |

- Under production, `hkdfguard_create_kek` creates a KEK only for root;
  anyone else gets the existing KEK, or `HKDFGUARD_ERR_KEK_ACCESS_DENIED`
  (`-18`, which Linux now returns). An ephemeral KEK is exempt.
- A **deployer** is a direct member of `hkdfguard-deployers` (the packages
  create it) or of a group in the policy's `deployer_groups`. Only key files
  owned by root or a deployer, in folders owned by root or a deployer and
  group-writable only through a deployer group, are trusted; others are
  `HKDFGUARD_ERR_FILE_UNTRUSTED` (`-39`). So an application cannot persist a
  key file its own service would accept.
- Under either model, a key file must also be beneath a folder the policy
  allows key files in (`key_files.roots`; by default `/etc/hkdfguard/keys`
  and `/var/lib/hkdfguard/keys`), or it is
  `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` (`-40`) and never opened.
- A deployer group that doesn't exist, is over-broad or can't be looked up
  fails every key-file read with `HKDFGUARD_ERR_LINUX_GROUP_INVALID`
  (`-80`), which refines `POLICY_INVALID` (`-9`).
- `security_model = "developer"` restores the earlier rule: anyone who can
  reach the provider creates KEKs, and key files owned by root or the
  calling user are trusted. Audit event 1005 marks it.
- Wrapping and unwrapping are the same in both: the provider's own access
  control decides who may use a KEK.
- `hkdfguard_security_model(int* out_model, int* out_may_write_key_files)`
  reports the model (`HKDFGUARD_SECURITY_MODEL_PRODUCTION` 0,
  `HKDFGUARD_SECURITY_MODEL_DEVELOPER` 1) and whether this process's key
  files would be trusted; `hkdfguard_key_file_principal_trusted(principal,
  out_trusted)` answers for `"uid:<n>"` or `"gid:<n>"`.

Upgrading changes the default: key files owned by an application's own
account become untrusted until redeployed by root or a deployer (or until
the policy says `security_model = "developer"`). Setup, migration and the
deployers' shared folder are in
[docs/configuration.md](docs/configuration.md#security-model-who-may-provision-wrap-and-unwrap);
`scripts/verify-roles.sh` checks the split end to end, as root, against a
release build.

### Audit trail

The library writes one syslog record per security-relevant event, whatever
the host does about logging. The records use facility `authpriv` and tag
`hkdfguard`, sent straight to `/dev/log`: as a datagram, or, where
`/dev/log` is a stream socket (syslog-ng's `unix-stream()` source, some
container log relays), over a new connection per record, NUL-terminated.
On systemd hosts they land in the
journal (`journalctl -t hkdfguard`); elsewhere in `/var/log/secure` or
`/var/log/auth.log`. These are the Windows build's Event Log events, with the
same IDs, meanings and severities (1004, 1006 and 1007 aside), so one set of alerts covers both:

| ID | Severity | When |
|---|---|---|
| 1000 | info | A KEK was created (not merely found). If whether one already existed couldn't be checked first, the record carries `existed_before=unknown` and says it may have been found instead. |
| 1001 | warning | A KEK was created on a provider other than the policy's first choice, which was unavailable or declined. |
| 1002 | info | A DEK was wrapped (`hkdfguard_wrap_dek` or `hkdfguard_generate_and_wrap_dek`). |
| 1003 | info | A DEK was unwrapped. |
| 1004 | warning | A KEK was retired (`hkdfguard retire`): deleted for good, after its fingerprint was confirmed. Names the fingerprint. Every DEK wrapped under it can no longer be unwrapped. |
| 1005 | warning | A key file was read under the developer security model, which trusts files the calling account owns. Logged once per process; names the file. |
| 1006 | warning | A provider later in the policy order served a service, because the ones before it were absent or held no key for it; `passed_over` names each and why. Logged once per process for each service. Expected where the policy order lists providers the host doesn't have (trim `preferred_order` to silence it); anywhere else, keys are landing under a weaker provider than intended. One cause is a TPM-backed service that lost its `tss` and `hkdfguard` group memberships; pinning it in `[tpm.pinned_names]` makes that an error instead. |
| 1007 | warning | A TPM key was provisioned with no storage root key Name pinned, which `tpm.allow_unpinned_provisioning = true` allowed. Harmless on a TPM with no bus; on a discrete TPM, someone rewriting bus traffic at that moment could have learned the key's authValue. |
| 2000 | warning | `KEK_ACCESS_DENIED`: under the production security model, a non-root caller tried to create a KEK that doesn't exist, or to retire one. Also a `retire` refused because the fingerprint given was not the KEK's (`KEK_FINGERPRINT_MISMATCH`): nothing was deleted. |
| 2002 | error | `KEK_INVALID`. |
| 2003 | warning | Unwrap rejected a tampered, corrupted, misdirected or unknown-version payload: `PAYLOAD_AUTH_FAILED`, `KEK_FINGERPRINT_MISMATCH`, `PAYLOAD_MALFORMED`, `PAYLOAD_UNSUPPORTED`. Or `hkdfguard_open_file` refused a key file someone else could have replaced (`FILE_UNTRUSTED`), one outside every folder the policy allows key files in (`FILE_OUTSIDE_ROOTS`), or one that isn't a well-formed payload (`FILE_MALFORMED`, `FILE_TOO_SHORT`, `FILE_TOO_LONG`); names the file. |
| 2004 | error | `POLICY_INVALID`: every call fails closed until the policy is fixed. |
| 2005 | error | `PROVIDER_UNAVAILABLE`, `PROVIDER_ERROR`, `CRYPTO_ERROR` or `INTERNAL_ERROR`. |
| 2006 | error | `hkdfguard_open_file` refused a file that looks like an unwrapped DEK; names the file. |
| 2007 | warning | A process made more than 10 setup calls (see above). Logged once per process. |
| 1008 | info | An encrypt/decrypt session was opened (see "Encrypt and decrypt"): `key_file`, `provider`, `kek_fingerprint`, `payload_sha256`, `dek_created_at`, the session settings, and `memory_protection` (locked 0x01, no-dump 0x02, no-fork 0x04, isolated 0x08, guard pages 0x10). |
| 1009 | info | A suspended session was resumed by a successful refresh; `failures` before it. |
| 1010 | warning | A session was opened fail-open (`max_refresh_failures = 0`). Fields as 1008. Also written, with `op=session_refresh` and `was=<the old limit>`, when a policy change makes an open session fail-open at its next refresh. |
| 1011 | warning | A key reached 2^28 encryptions in this process: rotate the DEK. `algorithm`, `count`, `limit`. |
| 1012 | warning | Session key memory could not be locked, and `require_locked_memory = false` allowed it; `reason`. Logged once per process. |
| 2009 | error | A session was suspended: `reason=refresh_failures` or `expired`, `failures`, and `last_result` (a code name, or `TIMEOUT` for an attempt that outlived its deadline). |
| 2010 | error | A key reached its encryption limit (2^31) in this process; encrypt refuses it from now on. Once per key per process. |
| 2011 | warning | `hkdfguard_decrypt` authentication failures: the first in a session, then at most one record a minute, counting those since the last. |
| 1013 | info | A delivery key was created (`hkdfguard delivery-key create`; not written when the service already had one): `delivery_key_id`, `provider`, `kek_fingerprint`. See "Delivering a DEK in an envelope". |
| 1014 | warning | A delivery key was rotated or a previous one retired: `action=rotated` or `retired`, `delivery_key_id` (the new current key, or the one retired) and, for a rotation, `previous_delivery_key_id`. |
| 1015 | info | A DEK was wrapped from an envelope, written once the key file is written and the envelope recorded: `delivery=envelope`, `envelope_id`, `signer` (the signer's fingerprint), `delivery_key_id`, `created_at`, `expires_at`, then `provider`, `kek_fingerprint` and `payload_sha256` as 1002 has them. An envelope delivery writes this and not 1002. |
| 1017 | info | A secret was wrapped from a sealed secret (`hkdfguard protect --secret-envelope-*`): 1015's fields, and `secret`. Written instead of 1002. |
| 2012 | warning or error | An envelope or sealed secret was refused: `reason` (the reason code's name) and every public field that parsed: `envelope_service`, `envelope_id`, `signer`, `delivery_key_id`, `created_at`, `expires_at`. Error for `ENVELOPE_SIGNER_UNTRUSTED`, `ENVELOPE_SIGNATURE_INVALID`, `ENVELOPE_REPLAYED` and `ENVELOPE_AUTH_FAILED`; warning for the other reasons. It carries the signer's fingerprint even when that signer is not pinned, so an attempt by an unknown signer is visible. Until the signature has verified, these fields are whatever the sender wrote. For a sealed secret (`op=protect_envelope`), also `secret`, the name asked for, and `envelope_secret`, the name it was sealed under. |
| 2013 | warning | `hkdfguard wrap` refused a plaintext DEK because the policy's `require_signed_delivery` covers the service (`SIGNED_DELIVERY_REQUIRED`), or `hkdfguard protect` a plaintext secret because `require_signed_secrets` does (`op=protect_plaintext_refused`, with `secret`). It was not read. |
| 1016 | info; warning on a move | A DEK was re-wrapped under its service's current KEK (`hkdfguard_rewrap_dek`, or `hkdfguard rewrap`): `old_payload_sha256`, `payload_sha256`, `old_kek_fingerprint`, `kek_fingerprint`, `old_provider`, `provider`, `dek_created_at` (unchanged), and `key_file` when the CLI re-wrapped one. Logged as a warning when `old_provider` and `provider` differ: a payload moved between providers, which only `selection.allow_unwrap_from_lower_provider` allows. Check that each was meant to move. |
| 2014 | warning | A DEK refused, or an open session ended, by a `[payloads]` age limit (docs/configuration.md "DEK age limits"): `result` (`PAYLOAD_EXPIRED` or `KEY_ROTATION_REQUIRED`), `dek_created_at`, `limit=max` or `limit=encrypt`, `future=true` for a payload dated ahead, and the key file or `payload_sha256`. Once per payload and limit per process. |

Each record is `key=value` fields followed by a sentence:

```text
hkdfguard[4242]: event=1002 op=hkdfguard_wrap_dek result=OK service="com.company.orders" provider=TPM2
  kek_fingerprint=3f9c... payload_sha256=a01b... delivery=plaintext uid=990 euid=990 pid=4242 exe="/usr/bin/orders" msg="DEK wrapped"
```

A 1002 record for a DEK the caller supplied (`hkdfguard_wrap_dek`, whether
the caller is the CLI or an application: `exe` tells them apart) ends its
own fields with `delivery=plaintext`. A DEK delivered in an envelope is
recorded as 1015, with `delivery=envelope`, so the audit trail shows which
way each key file's DEK arrived. Records for generated DEKs
(`hkdfguard_generate_and_wrap_dek`) carry no `delivery` field. The
delivery records use `op=wrap_envelope`, `delivery_key_create`,
`delivery_key_rotate`, `delivery_key_retire` and `wrap_plaintext_refused`,
and those of sealed secrets `op=protect_envelope` and
`protect_plaintext_refused`.
A delivery command that fails for a reason that is not an envelope's (a
caller who is not root, the policy, the provider, a delivery key or replay
state file that can't be trusted) is recorded with the existing failure
events (2000, 2003, 2004, 2005) under the same `op`.

A record about a key file names it in a `path` field (`key_file` in
the session records), after the caller's fields: a long path can't push them past the length a syslog receiver cuts
a record at. A relative path is followed by `cwd`, the directory it was
resolved in. A policy the library can't use is recorded (event 2004) for
every call it fails, the ones that take no service name included:
`hkdfguard_open_file`, `hkdfguard_open_secret_file`,
`hkdfguard_security_model` and `hkdfguard_key_file_principal_trusted`.

The fields identify the caller (`uid`, `euid`, `pid`, `exe`) and the service
by name: service names are public identifiers and are never redacted. Wrap
and unwrap records also carry the KEK's fingerprint and a SHA-256 of the
wrapped payload. Both are public, and the same payload hashes the same in its
wrap record and in every unwrap record, which ties each unwrap back to the
wrap that made it. That also makes a substituted older payload visible (see
"Design decisions worth knowing"). To hash a key file for comparison, run
`sha256sum <file>`.

The records never contain DEKs, KEKs, wrapping keys or other derived keys,
plaintext, AAD or encrypted values, nor a delivery key's seed, an
envelope's shared secret or key, or a signing key. Caller mistakes (`INVALID_ARGUMENT`,
`BUFFER_TOO_SMALL`, `INVALID_SERVICE_NAME`, `ALGORITHM_UNSUPPORTED`,
`CIPHERTEXT_MALFORMED`) and `KEK_NOT_FOUND` aren't recorded. Records for
encrypt and decrypt carry `op=hkdfguard_encrypt` or `op=hkdfguard_decrypt`,
and the background refresher's `op=session_refresh`; `algorithm` is
`aesgcm256` or `chachapoly`. Delivery is
best effort: non-blocking, and a missing `/dev/log` (as in a minimal
container), a full queue or a stream socket's full backlog never changes or
delays a call. A record that could not be sent
is counted: the next record that is delivered ends with
`audit_dropped=<count>`, and the first failure is logged once through `log`.
`openlog(3)` is never called, so
the host's own syslog tag and facility are left alone. Anything on the host
can write to `/dev/log` under any tag, so these records are an audit aid,
not tamper-proof evidence.

For a caller that legitimately unwraps often, the policy file can turn off
the unwrap-success record (1003) alone:

```toml
[audit]
unwrap_success = false   # default true
```

Only an explicit `false` in a valid policy turns it off. A missing policy,
or one that is present but invalid, keeps it on. Wrap records and every
failure record are always written.

### Setup calls are deliberately slow

`hkdfguard_create_kek`, `hkdfguard_kek_exists` and
`hkdfguard_kek_fingerprint` are meant to run once per application startup, so each takes **at least one second** of
wall-clock time whatever its outcome (found, not found, or error), and
they are serialized with each other across threads. This bounds how fast
a buggy or hot-looping caller can drive the TPM/HSM (every call is a
fresh connection plus a key lookup) and caps Ephemeral key-map growth.
Argument errors (bad pointer, invalid service name) still return
immediately since they never reach a provider. The library logs a warning
once a process has made more than 10 setup calls.

The floor is about load, not secrecy. It does not hide which services
have a key: `hkdfguard_wrap_dek` is not rate-limited — it is the hot path
— and answers `KEK_NOT_FOUND` (`-17`) at once for a service with none, so
anything that can call the library can find out quickly. Treat service
names as public identifiers, never as secrets.

The floor is set by the policy file and can be tuned per host (up to
60 000 ms; `0` disables it):

```toml
[startup_behavior]
setup_min_delay_ms = 1000   # default when absent
```

A policy file that is present but invalid keeps the 1 s default (the
gated call fails closed on that same policy anyway). There is no
environment-variable override.

### The TPM key and its key file

Each service's KEK on the TPM is an ordinary TPM key: a keyedHash
object with the HMAC-SHA-256 scheme (attributes `fixedTPM`, `fixedParent`,
`sensitiveDataOrigin`, `userWithAuth`, `noDA` and `sign`; not `decrypt`,
not `restricted`) that `TPM2_Create` generates under the Owner hierarchy's
storage root key (SRK), the TCG's standard ECC P-256 storage key. The
result is saved as a **key file**, `/var/lib/hkdfguard/tpm/<service>.tpmkey`,
in the TPM 2.0 key file format (`-----BEGIN TSS2 PRIVATE KEY-----`, parent
`0x40000001`) that the OpenSSL tpm2 provider and tpm2-tss-engine also use.
The key has a random 32-byte authValue, kept beside it in
`<service>.tpmauth`. Every wrap and unwrap re-creates the SRK from its
template, loads the key file under it with `TPM2_Load`, runs one one-shot
`TPM2_HMAC` per input in a session keyed by the authValue, and flushes
everything, so nothing stays on the TPM and no persistent handle is
needed. The provider never uses the `TPM2_HMAC_Start`/`TPM2_SequenceUpdate`
sequence commands: on an Intel PTT firmware TPM that sequence put the TPM
into failure mode until the next reboot. When the provider connects, its
self-test checks that the SRK re-derives identically and runs a
known-answer `TPM2_HMAC` test, so a TPM whose HMAC disagrees with
HMAC-SHA-256 is refused before it wraps anything. A key file holding an ECC key
(from the pre-release ECDH format), or an HMAC key with an empty password
(from before authValues), is refused with a message saying to delete it
and provision again.

What the TPM guarantees:

- **The HMAC key never leaves the TPM.** The key file's private half is
  encrypted and integrity-protected under the SRK, whose seed the TPM
  generated and never exports. The file is useless on any other TPM, and
  `TPM2_Load` refuses a file whose halves don't belong together.
- **The TPM generated it.** The library refuses a key file whose key lacks
  `fixedTPM`, `fixedParent` or `sensitiveDataOrigin`, or differs in any
  other attribute or parameter from the keys it creates. The TPM refuses to
  import an object with `fixedTPM` set, so such a key was generated inside
  this TPM and never duplicated out: no key file can hold an HMAC key
  anyone knows.

What it does not: **anyone who can read a key file and its authValue file,
and open the TPM, can use that KEK.** Read access to the two files is the
access control, as the PIN file is for PKCS#11. The packages create the
directory as `root:hkdfguard 0750`, so the members of `hkdfguard` may reach
TPM key files. Without the packages, create the directory as root:

```sh
install -d -m 0750 -o root -g hkdfguard /var/lib/hkdfguard/tpm
```

`provision` (root only, under the production security model) creates both
files there, owned by root. The key file takes the directory's group, mode
`0440`. The authValue file is readable by the service alone: it takes the
group `tpm.auth_groups` names for the service, mode `0440`, or with no entry
stays `root:root 0400`, for a service that runs as root. So name each
non-root service's own group before provisioning it:

```toml
[tpm.auth_groups]
"com.company.orders" = "orders"
```

A group that covers essentially every account (`users`, `nogroup`, `root`
and the like) is refused. `tpm.key_dir` moves the directory. The library refuses a key file that is
group- or world-writable, readable by others, a symlink, owned by anyone
but root (or, under the developer model, the calling user), or in a
directory chain someone else could change -- never as "not provisioned",
so a damaged or planted key file can't hand the service to a weaker
provider. A service with *no* key file has no KEK on the TPM, and `retire`
deletes the file.

> **Back up the key files.** A lost key file is a lost KEK: every DEK
> wrapped under it is unrecoverable. A copy is useless on any other TPM, so
> backups are low-risk; on this TPM a copy can still be used, so give
> backups the same access control. A backup recovers from losing the
> *file*, not the *TPM*: a replaced motherboard or discrete TPM, or
> `TPM2_Clear` (which a firmware reset or OS reinstall can trigger), resets
> the Owner hierarchy's seed, the SRK changes, and no key file made before
> it loads again. If DEKs must survive the hardware, keep a copy of each
> somewhere other than this host, wrapped under a key that isn't tied to it.

**1. Pinned TPM Names.** Record the Name of each service's key and the
provider will refuse any key file whose key has a different Name. The
library's own check, that the Name the TPM reports for a loaded key matches
the key file's public area, catches a non-conformant stack; a pin, held in
the root-owned policy file, catches a key file someone replaced.

```toml
[tpm.pinned_names]
"com.company.orders" = "000b<64 hex chars>"   # quote service names: unquoted dots make nested tables
```

With `require_pinned_names`, the pins are also the provisioning allowlist:

```toml
[tpm]
require_pinned_names = true            # only services listed below exist on the TPM
```

Under it, a service with no pinned Name has no KEK, whatever key file
exists: `kek_exists` returns 0, and wrap and unwrap fail. `provision` for
such a service creates its key file, then fails and prints the exact entry
to add:

```text
$ hkdfguard provision -sn com.company.orders
error: hkdfguard: create_kek failed for service "com.company.orders": provider error: TPM2:
tpm.require_pinned_names is set and service "com.company.orders" has no pinned TPM Name. Its key file is
created; to provision it, add this to the policy file and run provision again:
  [tpm.pinned_names]
  "com.company.orders" = "000b..."
error: hkdfguard_create_kek failed for service "com.company.orders": the selected KEK provider failed (see the
messages above for the provider's reason)
```

Add the entry as root and run `provision` again; it then reports "already
provisioned". `scripts/native-tpm-test.sh` shows how to read a key file's
Name directly. A policy file that exists but can't be parsed applies the
allowlist rather than dropping it, and pinning errors rather than reporting
"nothing pinned".

This gates the *TPM* provider. Under `mode = "prefer"`, wrap and unwrap
treat an unpinned service like one the TPM has no key for, so a weaker
provider later in the order that *does* hold a key for it can still serve
it; pair the allowlist with `mode = "require"`, `provider = "tpm2"` (or
`mode = "require-level"`, `level = "hardware"`) if that matters.

**2. Session parameter encryption (bus protection).** On a *discrete*
TPM — a separate chip on the LPC/SPI bus — an interposer can read
`TPM2_HMAC`'s response, the payload's wrapping key, or replace it while a
DEK is wrapped, sealing the payload under a key they chose. The service
key's authValue is what stops both. ESAPI and the TPM key a session's
parameter encryption, and its response HMAC, with the session key followed
by the authValue of the entity the session authorizes (TPM 2.0 Part 1
§19.6 and §21; tpm2-tss's `iesys_compute_session_value`). Every
`TPM2_HMAC` runs in such a session for the service key, so without the
`.tpmauth` file nobody can read `outHMAC` off the bus or forge one. It is a
symmetric secret: no public key has to be trusted for it to hold, and a
quantum computer gains nothing against it. Nothing read over the bus can
prove a TPM has no bus, so every TPM is treated alike.

```toml
[tpm]
session_encryption = "on"             # "on" (default) | "off" (test harnesses only)
pinned_session_salt_key_name = "000b<64 hex chars>"   # required to provision, unless allow_unpinned_provisioning
```

The session cipher is AES-256-CFB where the TPM implements it, and
AES-128-CFB (the only size the PC Client profile requires) where it
doesn't; the fallback is logged once. An interposer can force the
fallback by refusing the AES-256 request, but nothing lower: there is no
fallback to an unencrypted session.

The session is also salted to the SRK, as a second layer: someone who has
read a `.tpmauth` file but can't man-in-the-middle the SRK still sees
nothing. The salt is one-pass ECDH, the specification's mechanism, and it
stands alone at one moment: `provision`, whose `TPM2_Create` sends the new
key's authValue and so can't be protected by it. `TPM2_Create` therefore
always runs in a salted, encrypting session, whatever `session_encryption`
says, and `pinned_session_salt_key_name` makes it refuse an SRK whose Name
isn't the pinned one. With no Name pinned, `provision` creates nothing: it
fails with the Name the TPM reports, as the policy line to add. Only
`allow_unpinned_provisioning = true` (for a TPM with no bus, and test
harnesses) lets it go ahead, and each key created that way is audited
(event 1007). The pin is checked against what `TPM2_CreatePrimary`
returned, because that is the public area ESAPI encrypts the salt to. The
SRK is a *restricted* storage key, so the TPM uses it only for its children
and to unwrap session salts: someone who can send the TPM commands and
recreate it still can't run ECDH with it.

What's left that is classical: someone who records a discrete TPM's bus
at provisioning, and later breaks P-256, recovers that key's authValue,
and with it the wrapping keys in every session they also recorded.
Re-provisioning gives a key a new authValue. Firmware and virtual TPMs
have no bus to record.

**3. Protect the hierarchy the keys live under.** Every key file is loaded
under the SRK, which is re-created on demand from the Owner hierarchy's
seed, and by default the provider authorizes with an empty owner password.
Two TPM commands are therefore dangerous in the hands of anyone who can
open the device, whether or not they can read a key file:

- `TPM2_Clear` regenerates the seed. Every key file on the host becomes
  unloadable and every DEK wrapped on it unrecoverable. With the default
  empty lockout password, `tpm2_clear -c l` from any `tss`-group shell
  does it.
- `TPM2_HierarchyChangeAuth` on the Owner hierarchy sets a password the
  provider does not know. Every `CreatePrimary` then fails, the self-test
  cannot run, and the TPM is refused on every call until the password is
  cleared again.

Set a lockout-hierarchy password and, where the platform allows, disable
`TPM2_Clear`, so `TPM2_Clear` is not available to an unprivileged device
user:

```sh
LOCKOUT_PW="$(head -c 32 /dev/urandom | base64)"   # keep it with the key files' backup
tpm2_changeauth -c lockout "$LOCKOUT_PW"
tpm2_clearcontrol -C l -P "$LOCKOUT_PW" s          # disableClear; only platform authorization can re-enable it
```

Neither step stops `TPM2_HierarchyChangeAuth` on the Owner hierarchy: that
command needs only the current Owner authorization, which by default is the
empty password. Only an Owner password does. (If someone sets one behind a
running service and clears it again, the service resumes by itself: the
provider reads the TPM's `ownerAuthSet` flag, which needs no authorization,
and tries once more when it changes.)

Then, optionally, give the Owner hierarchy a password too, and name a
file holding it in the policy. With a password, re-creating the SRK -- and
so loading any key file -- needs it as well, and `TPM2_HierarchyChangeAuth`
needs the current one. The password is not an input to the SRK, so setting
it changes no KEK and needs no re-wrapping.

```sh
( umask 077; head -c 32 /dev/urandom > /etc/hkdfguard/tpm.owner-auth )
# For a service that doesn't run as root, let its group read it:
chgrp <service-group> /etc/hkdfguard/tpm.owner-auth && chmod 0440 /etc/hkdfguard/tpm.owner-auth
tpm2_changeauth -c o file:/etc/hkdfguard/tpm.owner-auth   # bytes used verbatim, as hkdfguard reads them
```

```toml
[tpm]
owner_auth_file = "/etc/hkdfguard/tpm.owner-auth"
```

The file must hold at least 16 bytes, and they must be random, as above,
not a passphrase. The password itself never crosses the TPM's bus, but
each use puts an HMAC keyed by it alone there, and anyone who records one
(an interposer on a discrete TPM's bus) can test guesses against it
offline, with no dictionary-attack limit in the way. A shorter file is
refused.

Set the policy entry in the same change as the password: with a password
and no entry (or the reverse), every TPM call is refused. Each process
tries a rejected password once, then sends nothing Owner-authorized again
until the file or the policy entry changes: every wrong attempt counts
toward the TPM's dictionary-attack limit, which is TPM-wide (a Hyper-V
vTPM allows 3 per 1000 s), so a service retrying would otherwise lock the
whole TPM within seconds. After fixing the file, the next call tries again;
nothing needs restarting. Back the file up with the key files.

Every process that uses a TPM key re-creates the SRK on each call, so every
service using TPM keys must read this file -- and with it holds the Owner
hierarchy's password itself, not only access to its own key: it can create
and evict objects under the Owner hierarchy and change its password. Give
the file a group only those services share, and count the password as
exposed to each of them. The per-service authValue files, not the owner
password, are what keep one service from using another's key. The owner
password applies to the whole Owner hierarchy, so anything else on the
host that creates keys under it with an empty password --
`systemd-cryptenroll --tpm2-device`, tpm2-tss FAPI, `tpm2_createprimary -C o`
scripts -- stops working until it is given the password as well; check
before setting it on a shared host. The provider presents it through an
HMAC session, so it never crosses the bus in the clear.

Note also that dictionary-attack lockout is TPM-wide: failed
authorizations by any other local user of the TPM can put it in lockout,
during which commands that need authorization fail with `TPM_RC_LOCKOUT`
until the lockout interval passes or the lockout password resets it. The
SRK and service keys are `noDA`, so their use is never refused for it, and
Owner-hierarchy authorization failures are not counted towards it.

Callers never see which provider is active. Every provider implements the
identical `HMAC-SHA-256 (SP 800-108 block) -> AES-256-GCM` protocol
([`src/crypto.rs`](src/crypto.rs)); the only difference is where the
persistent HMAC-SHA-256 KEK lives and who computes the HMAC.

### Build & verification matrix

All of the below has actually been run, in Docker on Ubuntu 24.04 (glibc
2.39, tpm2-tss 4.0.1; `docker/run-tests.sh` -- see that section below),
not just reasoned about. Because the release binaries are built in that
same image, they need glibc 2.39 or newer: Ubuntu 24.04+, Debian 13, RHEL
10. Debian 12 is not a target -- its tpm2-tss is 3.2.1, even in backports.
The `tpm2` feature itself does build and pass against tpm2-tss 3.2: the
TPM row's RHEL 9.8 run (tpm2-tss 3.2.3) was a source build on that guest,
not the release binaries.

| Feature | Builds on macOS (this repo's dev env) | Builds & links natively on Linux | Hardware/module test |
|---|---|---|---|
| `external-secret`, `ephemeral` (default) | yes | yes -- verified | unit tests pass; full wrap/unwrap round trip through the compiled C ABI (`examples/wrap_unwrap.c`) verified |
| `pkcs11` | yes (build-only; no module to talk to) | yes -- verified, linked against real `cryptoki` 0.12.1 + `libsofthsm2.so` | `#[ignore]`d tests pass against a real SoftHSM2 token: `C_GenerateKey` (`CKM_GENERIC_SECRET_KEY_GEN`) + `C_Sign` with `CKM_SHA256_HMAC` executed for real, the token's output matching software HMAC-SHA-256, the same key reused for a service, and imported or weakly protected keys refused |
| `tpm2` | **no** -- `tss-esapi-sys` ships pregenerated bindings only for specific Linux target tuples and hard-fails on macOS/aarch64 | yes -- verified, linked against real `libtss2-esys` 4.0.1 (Ubuntu 24.04) and 3.2.3 (RHEL 9.8) | The `#[ignore]`d conformance suite -- key files created, reloaded across connections and refused when spliced, the storage root key's determinism, the client-side Name formula matching the TPM's own, `TPM2_HMAC` matching software HMAC-SHA-256 for every input length, retiring, pins, and salted/parameter-encrypted sessions producing the same HMAC output as plain ones -- plus the reboot-persistence check, passes against `swtpm` (`docker/run-tests.sh`) and, via `scripts/native-tpm-test.sh`, against a real firmware TPM, **Intel PTT**, on Ubuntu 24.04 (tpm2-tss 4.0.1); against a **discrete TPM chip**, an **STMicroelectronics** (`STM`, firmware 71.12.17568.4100) in a ThinkPad T470 on Zorin OS 18 (tpm2-tss 4.0.1), via both `scripts/native-tpm-test.sh` and the hardware-test bundle, with session encryption on and both Names pinned (the reboot-persistence check has not been run on it yet); and, via the hardware-test bundle (`scripts/hardware-tests/`), against **Hyper-V's vTPM** (`MSFT`, firmware 8213.275.21.18467) in RHEL 9.8 (tpm2-tss 3.2.3, bundle built on the guest), AlmaLinux 10.2 (tpm2-tss 4.1.3) and Ubuntu 24.04.5 (tpm2-tss 4.0.1) guests -- the last two from the `--docker` bundle -- the C ABI, CLI-to-C and PKCS#11 suites and the reboot-persistence check included (in the last two across a full VM power cycle, `Stop-VM`/`Start-VM`). The earlier derived-key design also passed against **AMD fTPM**; the key-file design has not been run there yet |

The TPM provider's key-file design has been verified against `swtpm`, a
real firmware TPM (Intel PTT), a discrete TPM chip (STMicroelectronics,
not yet across a reboot) and Hyper-V's virtual TPM (in RHEL 9.8,
AlmaLinux 10.2 and Ubuntu 24.04.5 guests, each surviving a reboot); its
earlier derived-key design was also verified against AMD
fTPM. It has **not** been
exercised against other discrete chips (e.g. Infineon
or Nuvoton), against other hypervisors' vTPMs (VMware, Google Cloud,
AWS NitroTPM), or against a hardware HSM/YubiHSM -- the PKCS#11 provider
has only ever been run against SoftHSM2. `scripts/native-tpm-test.sh`
(next section) exists precisely so you can run the same matrix on your
own hardware, including a discrete chip, before depending on it.

On the Hyper-V vTPM the *packages* of the earlier derived-key design were
verified too, not just the test builds: the Ubuntu 24.04 `.deb`s and the EL10 `.rpm`s from
`packaging/build-packages.sh` (see "Packages"), installed and configured
only through a root-owned `/etc/hkdfguard/policy.toml` that requires the
TPM, with a `0440` derivation secret, and run as an unprivileged service
account in the `tss` group. `hkdfguard provision` and
`wrap` followed by an unwrap through the installed library succeeded; a
group-writable policy, a world-readable derivation secret, `TSS2_LOG` at
`debug`, and the service losing access to `/dev/tpmrm0` were each refused
with no fallback to another provider -- the policy as
`HKDFGUARD_ERR_POLICY_INVALID` (`-9`), the other three as
`HKDFGUARD_ERR_PROVIDER_ERROR` (`-4`); an unwrap under the wrong service
was refused as `HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH` (`-16`); and a DEK
wrapped before a guest reboot unwrapped after it.

> **Dictionary-attack lockout on Hyper-V vTPMs.** A new Hyper-V vTPM
> allows only **3** failed authorizations, forgives one every **1000 s**,
> and has no lockout password. One test guest came up already in lockout,
> before any hkdfguard code had run, and every service-key operation, so every
> wrap and unwrap, failed until it was cleared with
> `tpm2_dictionarylockout --clear-lockout`. The most likely cause is
> Hyper-V's **Reset**, used several times on that guest during
> installation: it restarts the vTPM without an orderly shutdown, which a
> TPM counts as a failed authorization. (Not proven; a **Turn Off**, by
> contrast, was tested and left the counter at 0, the vTPM reporting an
> orderly shutdown.) hkdfguard itself left the counter at 0 through the
> whole suite, including its deliberately failing cases. On Hyper-V
> guests, restart from inside the guest rather than with Reset, raise the
> lockout parameters to suit the host
> (`tpm2_dictionarylockout --setup-parameters`), and set a lockout
> password as described under "Protect the hierarchy" -- without one, any
> `tss`-group user can clear the lockout, as was done here.

Run the ignored hardware/module tests yourself once you have the real backend:

```sh
cargo test --features tpm2 -- --ignored     # needs a TPM or swtpm, on Linux
cargo test --features pkcs11 -- --ignored   # needs SoftHSM2 or another PKCS#11 module
```

The tests make their temp directories under `<target>/tmp/hkdfguard-tests`
(mode `0700`), not under `/tmp`: the library refuses key files, policies
and secrets anywhere under a sticky, world-writable directory. Every
directory above it must be
owned by root or you and not group/other-writable; the tests clear group
and other write on what they own inside the target directory, and stop
with a message naming any other offending directory (a checkout in a shared
folder, or one made under a `002` umask). Set `HKDFGUARD_TEST_TMPDIR` to
another private directory to use that instead.

### Testing on a native Linux TPM (Intel PTT / AMD fTPM / discrete)

Docker proves the code against `swtpm`. This repo's maintainers have run
the scripts below to completion, including reboot persistence, on real
**Intel PTT** and **AMD fTPM** firmware TPMs, and on **Hyper-V's vTPM**
in Ubuntu 24.04 and AlmaLinux 10 guests, and the hardware-test bundle
(below), reboot check included, in RHEL 9.8, AlmaLinux 10.2 and Ubuntu
24.04.5 guests. On a **discrete** TPM, an STMicroelectronics chip,
both the full matrix and the hardware-test bundle have passed, with every
`TPM2_HMAC` in the pinned run going through a salted, encrypted session;
its reboot check has not been run yet, and no other vendor's chip (e.g.
Infineon, Nuvoton) has been tested. To prove it against the hardware you
will actually deploy on:

```sh
scripts/native-tpm-preflight.sh   # read-only: device access, tpm2-tools, libtss2-esys, vendor
scripts/native-tpm-test.sh        # the full matrix, on the real TPM
```

The preflight identifies the TPM from `TPM2_PT_MANUFACTURER`, and says
whether it is a discrete chip whose storage root key should be pinned
before provisioning. The full run then does everything
`docker/entrypoint-test.sh` does, against the real device: the
conformance suite (key files, the storage root key's determinism, the
Name formula, `TPM2_HMAC` against software HMAC-SHA-256, encrypted-session correctness),
a C ABI round trip with the KEK on the TPM with session encryption off
and with both Names pinned, and the CLI-to-C-consumer
cross-process check. It learns the Names to pin from the TPM itself via
two operator-helper tests (`hkdfguard provision` also prints the storage
root key's Name when it refuses to provision without the pin):

```sh
cargo test --features tpm2 --lib print_session_salt_key_name_for_pinning -- --ignored --nocapture
HKDFGUARD_PIN_SERVICE=com.company.orders \
cargo test --features tpm2 --lib print_service_key_name_for_pinning -- --ignored --nocapture
```

Nothing under `/etc/hkdfguard` is touched and no state is left on the
TPM. Every conformance test runs on every kind of TPM, discrete chips
included; none is skipped.

The one property `swtpm` can only approximate is survival of a real
reboot. For that:

```sh
scripts/native-tpm-test.sh reboot capture   # provisions a key file, wraps a DEK on the TPM, saves state
# reboot the machine
scripts/native-tpm-test.sh reboot verify    # the same storage root key must come back, and the key file unwrap it
```

To qualify other machines -- another laptop's TPM, a Hyper-V guest's
vTPM -- without a Rust toolchain on each, build the same matrix once as a
bundle and run it there, by hand or over SSH. It first records the host,
its TPM stack and the TPM's capabilities, and checks the TPM has
everything the provider uses ([scripts/hardware-tests/README.md](scripts/hardware-tests/README.md)):

```sh
scripts/hardware-tests/make-bundle.sh --docker
scripts/hardware-tests/run-remote.sh user@guest1 user@guest2   # logs come back to build-hardware-tests/logs/
```

### Testing in Docker (recommended if you're not already on Linux)

```sh
docker/run-tests.sh
```

Builds a real Linux environment with `tpm2-tss`, `swtpm`, and `SoftHSM2`
and runs the full matrix end-to-end, in this order: the default-feature
unit, CLI, and integration tests; a real link against `libtss2-esys` and
the PKCS#11 loader; the `tpm2`-feature unit tests; the `#[ignore]`d TPM
conformance suite against swtpm; the `#[ignore]`d PKCS#11 tests against a
fresh SoftHSM2 token; a C ABI round trip through the release `.so`; and the
CLI flow (`provision`, then `wrap` via stdin and `--dek-file`, with an
unprovisioned `wrap` asserted to be refused)
unwrapped by a separate C consumer. Every change in this repo is expected
to pass it. See [`docker/README.md`](docker/README.md).

```sh
docker/run-distro-tests.sh
```

Runs the PKCS#11 (SoftHSM2) and Ephemeral provider tests, plus release
builds of the library and CLI configured through a root-owned policy, on
AlmaLinux 9 and 10, Debian 12 and 13, Ubuntu 24.04 and 26.04, SLES 15 SP7
and 16.0, Red Hat UBI 9 and 10 Micro, Amazon Linux 2023 and Alpine 3.24
(musl), each in its own container. See "Test across distributions" in
[`docker/README.md`](docker/README.md). `docker/run-all-tests.sh` runs both
suites, which every change is expected to pass before it is merged; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Packages (.deb / .rpm)

```sh
packaging/build-packages.sh     # needs Docker; DISTROS="debian sles16" ARCHES=amd64 for a subset
```

Builds packages on amd64/x86_64 and arm64/aarch64 for:

| `DISTROS` key | Distribution | Format | Built on |
|---|---|---|---|
| `debian` | Debian 13 | `.deb` | `debian:13` |
| `ubuntu24.04` | Ubuntu 24.04 LTS | `.deb` | `ubuntu:24.04` |
| `el10` | RHEL 10, AlmaLinux 10, Rocky Linux 10 | `.rpm` | `almalinux:10` |
| `al2023` | Amazon Linux 2023 | `.rpm` | `amazonlinux:2023` |
| `sles16` | SUSE Linux Enterprise Server 16, openSUSE Leap 16.0 | `.rpm` | SUSE's `bci/bci-base:16.0` |

Packages land in `dist/packages/<distro>-<arch>/`. Each build runs on its
own distribution, built against that distribution's glibc and tpm2-tss.
It runs the test suite with the default features and with every provider
(the features the packages are built with), then installs into a
clean container of that distribution, where
[`packaging/smoke-test.sh`](packaging/smoke-test.sh) exercises it. The base
images are pinned by digest in one table in `build-packages.sh`. CI does
the same in the `packages` job of
[`.github/workflows/build.yml`](.github/workflows/build.yml), one job per
distribution and architecture, each on a native runner; releases publish
what it builds (see "Releases and verifying downloads").

Every target ships tpm2-tss 4.x. Debian 12, RHEL 9 and SLES 15 / Leap 15.6
ship tpm2-tss 3.x and Amazon Linux 2 older still, so none of them is a
target.

One `debian/` directory serves both Debian-family targets. Built on
Ubuntu, `packaging/build-deb.sh` adds the customary backport changelog
entry, so the Ubuntu packages are versioned `0.9.5-1~ubuntu24.04.1` for
release `noble`. One spec serves all three RPM targets. On SUSE it follows
SUSE's naming policy and runs `ldconfig` from scriptlets:

| Debian, Ubuntu | EL10, Amazon Linux | SUSE | Contents |
|---|---|---|---|
| `libhkdfguard1` | `hkdfguard-libs` | `libhkdfguard1` | `libhkdfguard.so.1`, an empty `/etc/hkdfguard` (root, `0755`), the example policy `/usr/share/hkdfguard/policy.toml.example`, README, third-party licenses |
| `libhkdfguard-dev` | `hkdfguard-devel` | `hkdfguard-devel` | `hkdfguard.h`, `libhkdfguard.so`, `hkdfguard.pc` |
| (in `libhkdfguard-dev`) | `hkdfguard-static` | `hkdfguard-devel-static` | `libhkdfguard.a` |
| `hkdfguard` | `hkdfguard` | `hkdfguard` | The `hkdfguard` command and its man page |

All are built with every provider enabled, so the library depends on
tpm2-tss's libraries even on hosts without a TPM. The PKCS#11 module is
only ever loaded at run time, from the policy file. The packages install
no policy file or PIN, and an empty TPM key directory
(`/var/lib/hkdfguard/tpm`, `root:hkdfguard 0750`): those are per-host decisions
(see "Configuration"). The library needs a policy file: until one exists,
every call fails with `HKDFGUARD_ERR_POLICY_INVALID` (`-9`). To write one,
start from the annotated example:

```sh
install -m 0644 -o root -g root /usr/share/hkdfguard/policy.toml.example \
    /etc/hkdfguard/policy.toml
```

Copied unedited, it is the defaults: every setting in it is commented out
at its default, and a unit test
(`shipped_example_policy_is_the_defaults`) keeps it that way. Under the
production model those defaults serve only pinned services from PKCS#11
and external secrets, so add each service's pin (`provision` prints the
line). It is
installed under `/usr/share`, not `/usr/share/doc`, so it survives
container base images that drop documentation.

The version lives in three places -- `Cargo.toml`, `debian/changelog` and
`packaging/rpm/hkdfguard.spec` (`Version` and `%changelog`) -- and
[`packaging/check-version.sh`](packaging/check-version.sh) fails every
package build, and any release tag, where they disagree. The library's
SONAME major (`.1`, in `build.rs`) is separate: it changes only with an
incompatible C ABI change, together with the Debian package name
`libhkdfguard1`.

## Continuous integration

[`.github/workflows/build.yml`](.github/workflows/build.yml) runs on every
push to `main` and `develop` and on every pull request:

| Job | What it runs |
|---|---|
| `lint` | `packaging/check-version.sh`; `cargo clippy --all-targets --all-features -- -D warnings` |
| `deny` | `cargo deny check advisories bans sources` ([`deny.toml`](deny.toml)) |
| `test` | `docker/run-tests.sh` -- the full matrix against swtpm and SoftHSM2 -- on amd64 and arm64 |
| `packages` | `packaging/build-packages.sh` for each distribution and architecture: build, both test suites, lintian, clean-container smoke test |
| `binaries` | `docker/build-dist.sh` for each architecture |
| `overlay` | `packaging/build-overlay.sh` for each architecture: both container overlay targets, each tested in a consumer image, where the Go binding must load the library too (see "Container overlay image") |

Each architecture runs on its own native runner (`ubuntu-24.04`,
`ubuntu-24.04-arm`), not under QEMU. Every third-party action is pinned
to a commit SHA, and Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml))
proposes updates to those pins weekly.

## Releases and verifying downloads

A release is cut from `main` by
[`.github/workflows/release.yml`](.github/workflows/release.yml), started
by hand, never by pushing a tag: the workflow creates the tag itself. Each
release carries:

1. the release assets
   ([`packaging/release-assets.sh`](packaging/release-assets.sh)):
   - `hkdfguard-<version>-<distro>-<arch>.tar.gz` -- one target's `.deb`
     or `.rpm` packages;
   - `hkdfguard-<version>-linux-<arch>.tar.gz` -- the standalone library
     (`lib/libhkdfguard.so.1`, with the `libhkdfguard.so` link for
     `-lhkdfguard`, and the static `lib/libhkdfguard.a`), CLI (`bin/`),
     header (`include/`), `LICENSE` and `THIRD-PARTY-LICENSES.txt`;
   - `hkdfguard-pipeline-<version>-linux-<arch>.tar.gz` -- the pipeline tool
     (`bin/hkdfguard-pipeline`), for build machines, never for hosts
     ([ADR-0006](docs/adr/0006-pipeline-sealing-package.md));
   - `SHA256SUMS`;
2. a [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance)
   attestation for every asset, **and for every package and binary inside
   the tarballs**, signed with a short-lived Sigstore certificate issued to
   this repository's release workflow (the public-good Sigstore instance;
   the signature is recorded in its public transparency log, Rekor), and
   its Sigstore bundle, `hkdfguard-<version>.sigstore.json`;
3. `release-manifest.json` (attested too): the version, the commit, the
   run that built it, and every asset's SHA-256;
4. `release-record.json`: the signed tag, the release branch, who approved
   the run, and the digest each overlay image was pushed as.

From 0.9.5 the RPMs inside are also signed with the project's package
signing key ([`packaging/repo/hkdfguard-signing-key.asc`](packaging/repo/hkdfguard-signing-key.asc)),
before anything is attested, so the attested RPM is the signed one.

### Cutting a release

1. Open a pull request to `main` that bumps the version everywhere
   `packaging/check-version.sh` looks (`Cargo.toml`, `pipeline/Cargo.toml`
   and its `hkdfguard` dependency, a new top entry in `debian/changelog`,
   and the RPM spec's `Version` and `%changelog`). Those changelog entries
   are the release notes. Merge it once CI passes.
2. Start the release from `main`, on GitHub (Actions > release > Run
   workflow) or with:

   ```sh
   gh workflow run release.yml --ref main -f version=0.9.5
   ```

3. Approve the `release` environment when asked. Check the version and the
   commit first: nothing after this can be undone.

Never create a `v<version>` tag or a `release/<version>` branch by hand;
the workflow creates both. The version is `MAJOR.MINOR.PATCH` (the Debian
and RPM changelogs have no place for a semver pre-release suffix). The run
refuses a version other than the one the repository is at, and one that
already has a tag or an overlay image. Then:

| Job | What it does |
|---|---|
| `version` | The checks above. |
| `build` | The whole build workflow above (`build.yml`, the same one CI runs). No environment, no OIDC token, no secrets. |
| `sign-rpms` | In the `package-signing` environment, the only job that can read the package signing key: signs the RPMs ([`packaging/sign-rpms.sh`](packaging/sign-rpms.sh)) and runs nothing else. |
| `candidate` | Checks every build artifact against its digest, and that each signed RPM differs from the built one only by its signature ([`packaging/check-signed-rpms.sh`](packaging/check-signed-rpms.sh)); assembles the assets; writes the manifest ([`packaging/release_manifest.py`](packaging/release_manifest.py)); attests the assets, the manifest, the files inside the tarballs and the library each overlay image will hold, and verifies each attestation. Runs nothing that was built. |
| `overlay-image` | Builds both overlay images, both architectures, into OCI archives. Image build logic runs here, so it holds no environment, no OIDC token and no secrets, and pushes nothing. |
| `publish` | In the `release` environment, after approval: checks the candidate again, against its digest, the manifest and its attestations; creates the signed tag and the `release/<version>` branch in one push ([`scripts/release-tag.sh`](scripts/release-tag.sh)); pushes each image exactly as built (`skopeo copy --preserve-digests`), never over an existing tag; attests and cosign-signs each image. |
| `github-release` | Writes `release-record.json` from what the jobs reported and publishes the GitHub Release. |
| `verify-published` | Checks the GitHub Release and ghcr.io serve exactly what was built, signed and attested. |
| `package-repositories` | Starts [`package-repos.yml`](.github/workflows/package-repos.yml), which rebuilds the apt, dnf and zypper repositories (see "Package repositories"). |

Jobs hand artifacts on by id, never by name, and each download is checked
against a SHA-256 digest the uploading job computed, so no job can replace
another's output under the same name.

The tag is signed with [gitsign](https://github.com/sigstore/gitsign): a
Sigstore certificate issued to the release workflow's own run, so no
signing key is stored. GitHub may show it as "Unverified", because it
doesn't check Sigstore signatures. Check it with:

```sh
gitsign verify-tag v0.9.5 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main
```

The `release/<version>` branch marks what was released, and is a place to
prepare a fix for it. Releases are only ever cut from `main`, so bring the
fix there to publish it.

#### If a release fails

Use **Re-run failed jobs** on the same run. That keeps what was already
built and approved. Don't start a new run for the same version once its tag
exists; it is refused.

| Failed in | What exists | What to do |
|---|---|---|
| version, build, sign-rpms, candidate, overlay-image | Nothing public | Re-run the failed jobs, or fix `main` and start a new run. |
| publish, before the tag | Nothing public | The same. If GitHub refuses the tag because `main`'s workflows changed after the run started, start a new run. |
| publish, after the tag | The tag, the branch, perhaps one image; the run's summary lists each | Re-run the failed jobs and approve again. A tag, branch or image already there is checked and kept, never replaced. |
| github-release | The tag and both images | Re-run the failed jobs. A draft left by a failed attempt is deleted first; a published release is never touched. |
| verify-published | Everything | Investigate: what is served differs from what was built. Nothing is undone automatically. |
| package-repositories | Everything but the repositories | Start `package-repos.yml` from `main` by hand. |

A run's failed jobs can be re-run for 30 days. If a tagged version can't be
completed, leave its tag and release a new version.

### One-time setup

These are GitHub settings, not code. Until they are in place the release
workflow fails closed (the release app sign-in, the tag push or an
environment refuses it):

1. **`release` environment** (Settings > Environments): deployment branches
   limited to **`main`** (no tags), you as a **required reviewer**, and
   administrators not allowed to bypass.
2. **`package-signing` environment**: deployment branches limited to
   `main`, with the secret `PACKAGE_SIGNING_KEY` (see `package-repos.yml`
   for making the key). Required reviewers are optional: this job publishes
   nothing, and `publish` waits for approval anyway.
3. **Main ruleset** (Settings > Rules > Rulesets) for `main`: require a
   pull request and the build workflow's status checks, block force pushes
   and deletion, with an empty bypass list. The environments and the
   release app trust the workflow *file name* on `main`, not its contents;
   that is safe only because `main` takes only reviewed pull requests.
4. **Release app.** In the organization's settings (Developer settings >
   GitHub Apps), register an app installable only on this account, with no
   webhook and one repository permission: Contents, read and write.
   Install it on this repository only. Under Credentials > Workload
   federation, add a policy for this repository, workflow file
   `.github/workflows/release.yml`, branch `main`, event
   `workflow_dispatch`, and the extra claim `environment` = `release`. Set
   the repository variable `RELEASE_APP_CLIENT_ID` to its client ID. Don't
   create a private key. (The same app as `hkdfguard-dotnet`'s may be
   reused, with a second federation policy.)
5. **Tag rulesets.** Two, for `v*` tags: one that restricts creations,
   with the release app alone on its bypass list; one that restricts
   updates and deletions and blocks force pushes, with an empty bypass
   list. (A bypass covers a whole ruleset, so with one ruleset the app
   could also move or delete a tag.)
6. **Release branch ruleset** for `release/**`: block force pushes and
   deletion, with an empty bypass list.
7. **Immutable releases**: Settings > General > Releases > **Enable
   release immutability**.
8. **Package repositories**: the environments, secrets and variables
   listed at the top of `package-repos.yml`.

**With a sole maintainer**, GitHub doesn't let you approve your own pull
requests. Leave the main ruleset's required approvals at 0 and **Prevent
self-review** off on the environments. That still stops a mistake, a stray
tag, an unmerged workflow edit and a replaced artifact, but not someone who
takes over the maintainer's account: protect it with a passkey or hardware
key. When a second maintainer joins, require one approval and code owner
review ([`.github/CODEOWNERS`](.github/CODEOWNERS)) on `main`, add them as
a reviewer on `release`, and turn on **Prevent self-review**.

### Verifying a download

To verify a download -- a release tarball, or a `.deb`, `.rpm` or binary
taken out of one -- with the [GitHub CLI](https://cli.github.com/):

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify hkdfguard_0.9.5-1_amd64.deb \
    --repo runsecure/hkdfguard-native-linux \
    --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
    --source-ref refs/heads/main
```

Without network access to GitHub, pass the bundle from the release:
`--bundle hkdfguard-<version>.sigstore.json`. `--signer-workflow` and
`--source-ref` pin the attestation to the release workflow run from
`main` (`--repo` alone would accept one from any workflow, on any branch).
Add `--source-digest <commit>`, the commit `v<version>` points at, to pin
it to that version's commit. A successful verification proves the file was
built by this repository's release workflow from the commit the
attestation names; it says nothing about whether that code is correct.

Releases up to 0.9.4 were made from their pushed tag: for those, use
`--source-ref refs/tags/v<version>`, and the certificate identity
`.../release.yml@refs/tags/v<version>` below.

Or with cosign (2.4+), which needs no GitHub account, naming the exact
workflow and branch:

```sh
cosign verify-blob-attestation --new-bundle-format \
    --bundle hkdfguard-0.9.5.sigstore.json \
    --type https://slsa.dev/provenance/v1 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main \
    hkdfguard_0.9.5-1_amd64.deb
```

[docs/installation.md](docs/installation.md#download-and-verify) has a
Dockerfile that verifies a release this way before installing it.

The attestations prove provenance. For installing with apt, dnf or zypper,
see "Package repositories" below.

## Package repositories

After each release, [`.github/workflows/package-repos.yml`](.github/workflows/package-repos.yml)
rebuilds signed apt (Debian 13, Ubuntu 24.04), dnf (EL10, Amazon Linux 2023)
and zypper (SLES 16) repositories from the published releases' package
tarballs ([`packaging/build-repos.sh`](packaging/build-repos.sh)), and
deploys them as one static site to Cloudflare Pages. The site's front page
has the install commands for each distribution.

Nothing is rebuilt for the repositories: each tarball is checked against the
release workflow's attestation, and the packages in it are published byte
for byte; only the repository indexes are made, and signed, there. The
indexes and the RPMs are signed with the package signing key
([`packaging/repo/hkdfguard-signing-key.asc`](packaging/repo/hkdfguard-signing-key.asc)),
which the RPMs carry from the release itself. After each deployment the
workflow installs from the live site on every target and architecture
([`packaging/repo-install-test.sh`](packaging/repo-install-test.sh)), with
signature checking on.

It runs in three environments: `package-repos` (signs the indexes; holds
the key), `package-deploy` (runs wrangler; holds only the Cloudflare Pages
token and the already-signed site, so the key and the token never meet),
and the install tests, which hold neither. Its setup is at the top of the
workflow file.

## Container overlay image

For containers, each release also publishes a `FROM scratch` image that
holds only HKDFGuard's binaries, at the paths the Ubuntu 24.04 packages
install them to, for copying into another image
([`packaging/overlay/Dockerfile`](packaging/overlay/Dockerfile)):

```
/usr/lib/<multiarch>/libhkdfguard.so.1
/usr/lib/<multiarch>/libhkdfguard.so.1.sigstore.json
/usr/bin/hkdfguard
```

They are taken from the tested `libhkdfguard1` and `hkdfguard` packages,
not rebuilt; nothing else from the packages is copied. The
`.sigstore.json` file is the release workflow's Sigstore build-provenance
bundle for that exact library file (see below); only released images have
it. `packaging/build-overlay.sh` fails if the image holds anything more. About
6 MB, for `linux/amd64` and `linux/arm64`.

| Image | Policy |
|---|---|
| `ghcr.io/runsecure/hkdfguard-overlay:<version>` | None: the library's defaults (TPM2, PKCS#11 if configured, external secret; never ephemeral). Add your own `/etc/hkdfguard/policy.toml`. |
| `ghcr.io/runsecure/hkdfguard-overlay-dev:<version>` | A separate image, so a mistyped tag can never select it. Adds `/etc/hkdfguard/policy.toml` from [`packaging/overlay/policy.dev.toml`](packaging/overlay/policy.dev.toml): SoftHSM2 when `/etc/hkdfguard/pkcs11.pin` exists, otherwise **ephemeral** keys that are lost when the process exits. Development and tests only. |

```dockerfile
FROM ubuntu:24.04
# The library's runtime dependencies (libhkdfguard1's Depends).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libtss2-esys-3.0.2-0t64 libtss2-mu-4.0.1-0t64 libtss2-tctildr0t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/runsecure/hkdfguard-overlay:0.9.5 / /
```

- **Debian-family images only**, with glibc 2.39 or newer: Ubuntu 24.04+
  or Debian 13. The library sits in Debian's multiarch directory, which
  their dynamic loader searches without `ldconfig`. RPM-family images
  (`/usr/lib64`) and musl-based ones (Alpine) need the packages instead.
- **License notices aren't in the image.** The binaries statically link
  crates under permissive open-source licenses,
  which require their notices to accompany the binaries. An image you
  distribute with the overlay in it should carry `LICENSE` and
  `THIRD-PARTY-LICENSES.txt` from the release's `linux-<arch>` tarball.
- **dpkg doesn't know about these files.** `apt` won't upgrade them, and
  installing the `libhkdfguard1` package later in the same image conflicts
  with them; update by changing the overlay tag.
- **The language bindings read the version from the library itself.** Each
  refuses a library older than it supports. From 0.9.5 on the library states
  its version in an ELF note
  ([`src/version_note.rs`](src/version_note.rs)), so a binding that reads the
  note loads this copy like a package's. Earlier libraries have no note, and
  a binding refuses one that no package installed.
- **To use SoftHSM2 with the `hkdfguard-overlay-dev` image**, install `softhsm2`, initialize
  a token labelled `hkdfguard`
  (`softhsm2-util --init-token --free --label hkdfguard ...`), and write
  its user PIN to `/etc/hkdfguard/pkcs11.pin` (root-owned, `0400`, or
  `0440` with the service's group). From then on a problem with the module
  or token fails every call rather than falling back to ephemeral. Keep
  the token directory (`/var/lib/softhsm/tokens`) on a volume so its keys
  outlive the container.

The release workflow's `overlay-image` job builds both architectures from
the packages the build workflow tested, into OCI archives, without pushing
them. Only after the release is approved does the `publish` job push each
archive exactly as built (its digest unchanged), never over an existing
tag, then attest each image with Sigstore and sign it with cosign (keyless,
as the release workflow; the job fails unless the signature then verifies).
To verify one (for 0.9.4 and earlier, use the tag's identity, as above):

```sh
gh attestation verify oci://ghcr.io/runsecure/hkdfguard-overlay:0.9.5 \
    --repo runsecure/hkdfguard-native-linux \
    --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
    --source-ref refs/heads/main
# or the cosign signature, with cosign 3.0+:
cosign verify ghcr.io/runsecure/hkdfguard-overlay:0.9.5 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main
```

In a build, verify the image's digest and copy from that digest, not the
tag; see [docs/installation.md](docs/installation.md).

Before the images are built, the `candidate` job attests the library file
each one holds, and that bundle is put beside it, failing the release unless
the bundle verifies the file. The deployed library, in your image or after
copying it out, then verifies against its own bundle:

```sh
lib=/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1
gh attestation verify "$lib" --bundle "$lib.sigstore.json" \
    --repo runsecure/hkdfguard-native-linux \
    --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
    --source-ref refs/heads/main
# or, with cosign 2.4+:
cosign verify-blob-attestation --new-bundle-format --bundle "$lib.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main \
    --type slsaprovenance1 "$lib"
```

To build and test locally, from `dist/packages/ubuntu24.04-<arch>/`
(`DISTROS=ubuntu24.04 packaging/build-packages.sh`):

```sh
packaging/build-overlay.sh    # hkdfguard-overlay:local and hkdfguard-overlay-dev:local for this architecture
```

Set `GO_BINDING` to a checkout of `hkdfguard-go` to test, as CI does, that the
Go binding loads the library from each consumer image.

## External-secret file requirements

For the external-secret provider the mounted file *is* the KEK, so it is
held to the same standard as the PKCS#11 PIN and the TPM owner password.
`<mount>/<service>` must:

- hold **exactly 32 raw random bytes**, used directly as the HMAC-SHA-256
  key: not base64 or hex text, no trailing newline, not PEM or DER. Any
  other length is refused with an error saying so, and so is an all-zero
  file. Generate one with `head -c 32 /dev/urandom > <file>` or
  `openssl rand -out <file> 32`;

- be **owned by root**, with **no group or other
  access** — `0400` or `0600`. A file owned by the process's own user is
  accepted only under the developer security model, or when policy pins
  the service's key (`external_secret.pinned_keys`): under the production
  model only root creates a KEK, and a file in the mount is one. A root-owned file may also be readable by
  its group (`root:<group> 0440`), which is how a non-root service reads
  it; never by others, and never by the group of a file the service owns
  itself;
- be a **regular file** (not a directory, device, or FIFO);
- **resolve to a path inside the mount.** Symlinks are followed —
  Kubernetes Secret volumes present every key as a symlink into `..data/`,
  and refusing that would refuse the most common delivery mechanism — but
  only while the resolution stays within the mount directory. A link
  leading anywhere else is refused;
- sit in a **mount nobody else can write to**: the mount directory and
  every directory above it must be owned as the file must be, and
  not writable by group or others -- sticky or not, so a mount anywhere
  under `/tmp`, `/var/tmp` or `/dev/shm` is refused, however private the
  directories beneath it; so must the directory the resolved file sits in,
  and every one above it. The one exception is a sticky directory on a
  read-only mount: a Kubernetes Secret volume is `1777` but read-only, and
  is fine. A `0777` directory (a disk-backed `emptyDir`'s root) is refused
  even mounted read-only. A mount
  another user could write to would let them plant a KEK for a service
  that isn't provisioned yet, which `create_kek` would then adopt.

A file that is present but fails a check is reported as an **error**,
never as "not provisioned": a misconfigured mount must not silently fall
through to a weaker provider. `hkdfguard_kek_exists` surfaces it the same
way. So is a name that is there but leads to nothing. A Secret volume
being updated briefly looks like that, as `..data` moves to the new
version, so the library opens the name again, up to three times, before
reporting the error.

Every common mechanism meets the mode requirement with one setting:

| Mechanism | Setting |
|---|---|
| Kubernetes `Secret` volume | `defaultMode: 0400` on the volume (files are root-owned); a non-root pod also sets `fsGroup` |
| Vault Agent template/sink | `perms = "0400"` |
| Docker Swarm secret | `mode: 0400` (the default `0444` is refused) |
| CSI Secrets Store | `defaultMode`/file permission in the `SecretProviderClass` |
| systemd `LoadCredential=` | already `0400`, root-owned — works as-is |

> **Non-root pods:** the kubelet always writes Secret files as root, so a
> pod running as another user can only read them through `fsGroup`. With
> `fsGroup` set, the kubelet makes each file `root:<fsGroup> 0440` and
> adds the group to the pod's processes, and the provider accepts it.
> Without `fsGroup`, a non-root pod is refused the file by the kernel.
> Keep the KEK in a Secret of its own, so that only pods meant to hold it
> mount it.

## Wrapping a key with the CLI (`hkdfguard`)

Because a wrapped payload can only be produced on the host that holds the
KEK, a deployment pipeline delivers the *plaintext* DEK to the host and
wraps it there. This CLI is that step, in two deliberately separate
commands. Under the production security model (the default), `provision` of
a new KEK and `retire` need root, and `wrap` needs root or a deployer (a
member of `hkdfguard-deployers`, or of a policy `deployer_groups` group);
anyone else's `wrap` is refused before the DEK is read ("may not persist key
files ... Nothing was written"). See "Security model".

```sh
# 1. Once, at deployment time: ensure the service has a KEK, and print its
#    fingerprint. With `retire`, the only command that makes the
#    (deliberately slow) setup calls.
hkdfguard provision --service-name com.company.orders

# 2. Wrap a DEK under it. Never creates a KEK: if none is provisioned it
#    fails and names the command above. --fingerprint (optional) writes
#    nothing unless the DEK was wrapped under the KEK provision reported.
printf '%s' "$DEK_B64" | hkdfguard wrap \
    --key-file-path /var/lib/hkdfguard/keys/app/key.bin \
    --service-name com.company.orders --dek-stdin \
    --fingerprint <fingerprint from provision>

# ...or from a file: a Kubernetes/Vault secret mount, or a systemd credential
hkdfguard wrap \
    --key-file-path /var/lib/hkdfguard/keys/app/key.bin \
    --service-name com.company.orders \
    --dek-file "$CREDENTIALS_DIRECTORY/dek"
```

`provision` is idempotent and never changes an existing KEK, but it
always verifies one: it loads the KEK through the provider (on a TPM,
loading its key file into the TPM and checking it against any pinned
Name; on PKCS#11, finding the HMAC key on the token) and reports "already
provisioned ... verified". So a KEK that is missing or wrong on the
provider fails at deployment, not at the first wrap. On a TPM it creates
the service's key file; on PKCS#11, its HMAC secret key; for `external-secret`
the mounted file *is* the provisioning.

`provision` prints the KEK's fingerprint, and `wrap` prints the
fingerprint of the KEK it actually wrapped under, read from the payload it
is about to write. `wrap --fingerprint` checks the two match before
writing: `wrap` is the step that commits a secret to a KEK, and if the
service's KEK had been replaced since provisioning, the DEK would
otherwise be sealed to that key, and the mistake found only at unwrap
(`KEK_FINGERPRINT_MISMATCH`, `-16`). On a mismatch nothing is written, and
with `--force` the existing key file is left as it was. The check reads
the fingerprint from the finished payload rather than asking for the KEK's
fingerprint first, so the KEK can't change between the check and the
wrap.

The DEK is base64 of exactly 32 bytes, read from stdin or a file — never
from a command-line argument or an environment variable, both of which are
readable by any process running as the same user (`/proc/<pid>/cmdline`,
`/proc/<pid>/environ`). `printf` is a shell builtin, so the DEK never
reaches any argv.

`wrap` never writes a key file in place. It completes the wrap in memory,
writes the payload to a hidden temporary file in the same folder, syncs
it, and only then gives it the key file's name. With `--force` that last
step is a `rename(2)` over the existing file, so the path holds the old
key file or the new one at every moment. Whatever fails before then (no
KEK, provider unavailable, bad input, a full disk, a folder that refuses
the write) leaves the existing key file exactly as it was, and no
temporary file behind. So does Ctrl-C, or a `SIGTERM` or `SIGHUP`: the
temporary file is removed before the signal ends the run. Only `SIGKILL`
or a power cut can leave one, a hidden `.<name>.hkdfguard-<hex>` file
holding the wrapped payload, which is ciphertext and safe to delete.

The replaced file is then securely overwritten through a descriptor
opened before the rename. `--force` only ever replaces a regular file at
that exact path: a symlink there is refused rather than followed, as are a
directory, FIFO, or device, any file far larger than a wrapped key, and a
file with more than one hard link (overwriting it would also destroy the
file at its other name). A replaced file that still turns out to have a
name, because something moved it during the wrap, is left alone, with a
warning. The overwrite is best-effort: on copy-on-write or
log-structured filesystems (btrfs, ZFS) and on flash storage, old blocks
can survive it.

A process that opened the old key file just before the rename is still
reading that file while it is overwritten. Its `hkdfguard_open_file` then
fails (the bytes are no longer a payload) rather than returning the old
key file; calling it again opens the new one. Treat one such failure
during a rotation as a retry, not as tampering.

The key file's folder must be a real folder at the path spelled: a
`--key-file-path` that goes through a symbolic link anywhere above the file
is refused, with or without `--force`, so a link planted where the operator
writes can't redirect a `wrap --force` into another folder. Spell the real
path (`/run/...`, not `/var/run/...`). This is checked before the DEK is
read, and again on the open file before anything is overwritten or written.

Nor may the key file's folder, or any folder above it up to `/`, be
writable by group or others -- **sticky folders such as `/tmp`, `/var/tmp`
and `/dev/shm` included**, however private the folder inside them. The
library refuses to read a key file under such a folder
(`HKDFGUARD_ERR_FILE_UNTRUSTED`, `-39`), so `wrap` refuses to write one
there, before the DEK is read or a provider is reached, naming the folder
and its mode. Under the developer security model only the folders' modes
are checked, not who owns them: `wrap` often runs as root into a folder the
application's account owns, which the library, running as that account,
accepts. Under production the rule doesn't depend on the reader, so `wrap`
checks it exactly, through `hkdfguard_key_file_principal_trusted`: every
folder must be owned by root or a deployer, and may be group-writable only
through a deployer group. Put key files somewhere like
`/var/lib/hkdfguard/keys/<app>/` (`0755`, owned by root), or in a folder the
deployers share, `root:hkdfguard-deployers 2775`.

And the key file must be beneath a folder the policy allows key files in:
`key_files.roots`, by default `/etc/hkdfguard/keys` and
`/var/lib/hkdfguard/keys`. The library opens no key file anywhere else
(`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`, `-40`), so `wrap` refuses to write one
there, before the DEK is read. See
[Where key files may be](docs/configuration.md#where-key-files-may-be).

The key file is written `0600`, owned by whoever runs the command. It is
ciphertext, but anyone who can read it *and* reach the provider — on a TPM
host, any member of `tss` — can unwrap it, so nothing beyond its owner is
granted by default. If the service that reads it runs as a different user,
pass `--group <name|gid>`. The file then goes to that group and becomes `0640`
(owner read/write, the group read-only), the same as the Windows tool's
`--group`. The group is set on the open file before anything is written, so the
payload is never readable by any other group. Only root, or a member of the
group, can give a file to it. Over-broad groups are refused: `root`, `users`,
`nogroup`, `nobody`, `wheel`, `sudo`, `adm`, `staff`, and gids 0 and 65534,
matched by name and by gid. `hkdfguard_open_file` accepts the result, since
group read is never a reason to refuse a key file.

A `--dek-file` must be reached through real folders (no symbolic link anywhere
above it, as for the key file), and must be a regular file, not a symlink, owned by root or by
the invoking user, with no group or other access (e.g. `0400`/`0600`). Its
folder, and every folder above it up to `/`, must be owned by root or the
invoking user and not writable by group or others -- sticky folders such as
`/tmp` included, unless sticky and on a read-only mount -- and no
POSIX ACL entry may give anyone else access, or someone else could put a
DEK of their choosing there. These are the rules the library applies to the
PKCS#11 PIN and the TPM owner password. On both paths the input is strict standard base64 (`+/`, padded), at
most 64 bytes: one trailing newline (LF or CRLF) is ignored, and no other
whitespace is accepted. A leading UTF-8 byte-order mark (some Windows tools
add one) is skipped, and UTF-16 input is refused with a message saying so.
The Windows tool applies the same rules, so the same input works on both.
Decoding uses RustCrypto's `base64ct`, constant time with respect to the DEK
text, and any malformed input gets one fixed message that names no character
or offset, so a mistyped DEK never ends up in a log. `--dek-stdin` refuses
an interactive terminal: pipe the DEK in rather than typing or pasting it,
so it isn't echoed or kept in the scrollback.

> The remaining exposure is upstream of this tool: don't put the DEK in an
> environment variable, and don't pipe it with an `echo` that resolves to
> `/bin/echo` (argv again). `printf` as a shell builtin is safe.

### Delivering a DEK in an envelope

`wrap` has a second way to receive a DEK, beside `--dek-stdin` and
`--dek-file`: an *envelope*. The pipeline encrypts the DEK to an
ML-KEM-1024 (FIPS 203) *delivery key* that the host holds for the service,
and signs the result with an ML-DSA-87 (FIPS 204) key that the host's
policy pins. The host verifies the signature before it touches any private
key, decrypts in protected memory, and wraps the DEK exactly as it wraps a
plaintext one: the same code, the same key file format, the same atomic
write, and `--force`, `--group` and `--fingerprint` mean what they always
do. Nothing that reads the key file can tell, or needs to know, how the DEK
arrived. The channel, and whatever store or mount carries the envelope,
hold only ciphertext, and writing to them is not enough to plant a DEK:
that takes a pinned signer's private key. The decision is
[ADR-0004](docs/adr/0004-signed-ml-kem-dek-delivery.md), and the normative
rules, the envelope format included, are in
[the spec](docs/specs/dek-delivery-v1.md).

Both ways are supported, side by side. Plaintext delivery works as it
always has, with the same flags, rules and output, and installing a version
with envelope delivery enables nothing and disables nothing: a service
accepts envelopes once a signer is pinned for it, and only the policy's
`require_signed_delivery` can turn plaintext delivery off for a service.
Envelope delivery is a feature of the `hkdfguard` command alone. The C ABI
is unchanged and gains no function, so no application linking the library
can create a delivery key or open an envelope.

**On the host**, once per service:

```sh
# 1. As root, once the service has a KEK: make its delivery key. Writes the
#    public key (1568 raw bytes, mode 0644) and prints only the key's
#    fingerprint on stdout. Run again, it makes nothing and returns the same
#    key. To read the public key again later, without root or the KEK:
#      hkdfguard delivery-key show -sn com.company.orders --public-key-out orders.ek
#    (or --stdout, for base64 on stdout; --previous for the key before a rotation).
sudo hkdfguard delivery-key create --service-name com.company.orders \
    --public-key-out orders.ek

# 2. Pin the pipeline's signer. This prints the line to add to the policy's
#    [delivery.pinned_signers] table; the library never writes the policy.
hkdfguard delivery-signer fingerprint --public-key signer.pub \
    --service-name com.company.orders
# "com.company.orders" = ["<64 hex>"]
```

Send the public key file to the pipeline, and the fingerprint by another
channel than the one that carries the file: the fingerprint is what the
pipeline pins. Then, for each DEK, as root or a deployer:

```sh
hkdfguard wrap --key-file-path /var/lib/hkdfguard/keys/app/key.bin \
    --service-name com.company.orders \
    --dek-envelope-file dek.envelope \
    --fingerprint <fingerprint from provision>

# ...or on stdin (a pipe or a file, never a terminal)
hkdfguard wrap -kf /var/lib/hkdfguard/keys/app/key.bin -sn com.company.orders \
    --dek-envelope-stdin < dek.envelope
```

**In the pipeline**, which needs no policy file, provider, KEK or delivery
directory:

```sh
# Once: a signer key pair, unless a KMS or HSM signs (docs/usage.md). The
# signing key is written 0600, the public key 0644. Use this key for
# delivery envelopes and nothing else.
hkdfguard signer-key create --private-key-out signer.key --public-key-out signer.pub

# For each DEK: seal it to the host's delivery key, checked against the
# fingerprint the host printed, and sign it.
printf '%s' "$DEK_B64" | hkdfguard seal-dek --service-name com.company.orders \
    --to orders.ek --to-fingerprint <fingerprint from delivery-key create> \
    --expires-in 15m --dek-stdin --sign-key signer.key --out dek.envelope
```

An envelope is 8920 to 9047 raw bytes, depending on the length of the
service name: binary, never base64, and no trailing newline is stripped.
`--dek-envelope-file` must be a regular file and not a symlink. Its owner
and mode are not checked: it holds ciphertext, and the signature is what
authenticates it. [docs/usage.md](docs/usage.md) has every command and
flag, and signing with a KMS or HSM through `seal-dek --unsigned` and
`attach-signature`.

**What the host checks, in order.** The first failure ends the call with
its reason code and one audit record, and nothing is written:

| Step | Check | Refused with |
|---|---|---|
| 1 | The bytes are an envelope: length, magic, version, suite, a valid lower-case service name, times in order | `ENVELOPE_MALFORMED` |
| 2 | It was sealed for the service named by `--service-name` | `ENVELOPE_WRONG_SERVICE` |
| 3 | The service has a delivery key, and the envelope was sealed to its current or previous one | `DELIVERY_KEY_NOT_FOUND`, `ENVELOPE_WRONG_DELIVERY_KEY` |
| 4 | The SHA-256 of the signer's public key is pinned for this service, in the policy as it reads now | `ENVELOPE_SIGNER_UNTRUSTED` |
| 5 | The ML-DSA-87 signature verifies | `ENVELOPE_SIGNATURE_INVALID` |
| 6 | It is not from the future (beyond `clock_skew_seconds`), has not passed the sender's `expires_at`, and was created less than `max_envelope_lifetime_seconds` ago | `ENVELOPE_EXPIRED` |
| 7 | It has not been accepted before, and is not older than the newest envelope accepted for the service | `ENVELOPE_REPLAYED` |
| 8 | Only now: unwrap the delivery key's seed under the service's KEK, decapsulate, derive the envelope key, decrypt the DEK | `ENVELOPE_AUTH_FAILED`, or the unwrap's own code |
| 9 | Wrap the DEK under the service's KEK, with the existing wrap code | the wrap's own code |
| 10 | Write the key file, as `wrap` always does | the write's own error |
| 11 | Record the envelope as accepted, and write audit event 1015 | reported, exit status 1 |

Steps 1 to 7 use no secret and reach no provider, so an envelope refused
there never causes the delivery key to be unwrapped. A damaged ML-KEM
ciphertext under a valid signature surfaces at step 8 as
`ENVELOPE_AUTH_FAILED`, never as a wrong DEK. If the key file can't be
written, or the process dies before step 11, the envelope is not recorded
and may be delivered again. The plaintext DEK never leaves the library:
the CLI receives only the wrapped payload. The memory step 8 runs in is
described under "Encrypt and decrypt: reveal path".

**Delivery keys.** A delivery key's private form is a 64-byte seed, wrapped
under the service's KEK with a label of its own, so it can never open as a
DEK or a secret, and stored with the public key as `<service>.dk` in the
delivery directory (`[delivery] key_dir`, default
`/var/lib/hkdfguard/delivery`). It is therefore exactly as host-bound as
the KEK: whoever can unwrap for the service can also open its envelopes,
no more and no less. `delivery-key create`, `rotate` and `retire` are setup
calls like `provision`: root only under the production security model
(`KEK_ACCESS_DENIED` otherwise), deliberately slow, and the service's KEK
must already exist (`KEK_NOT_FOUND`).

```sh
# A new current key. The old one stays accepted as the "previous" key, so
# envelopes in flight survive. Prints the new fingerprint on stdout, and on
# stderr the previous key's fingerprint and the command that removes it.
sudo hkdfguard delivery-key rotate -sn com.company.orders --public-key-out orders-2.ek

# Once the pipeline seals to the new key:
sudo hkdfguard delivery-key retire -sn com.company.orders -fp <previous key's fingerprint>
```

A service has at most two accepted delivery keys: `rotate` is refused while
a previous key exists, and `retire` removes only the previous key and
refuses the current key's fingerprint. `hkdfguard retire`, which deletes
the KEK, also removes the service's delivery keys and replay state.

The delivery directory holds, per service, the current key
(`<service>.dk`), the previous one after a rotation (`<service>.dk-prev`),
and under `state/` the replay state (`<service>.state`), which whoever ran
`wrap` writes. The packages create `/var/lib/hkdfguard/delivery`
(`root:hkdfguard-deployers 0750`) and its `state/`
(`root:hkdfguard-deployers 2770`); the library never creates either.
Whoever delivers an envelope must be in the directory's group.
[docs/configuration.md](docs/configuration.md) has the files, their modes
and the `[delivery]` settings.

**Requiring envelopes.** `require_signed_delivery` in the policy's
`[delivery]` table (a list of services, or `true` for all) makes `wrap`
refuse `--dek-stdin` and `--dek-file` for those services with
`SIGNED_DELIVERY_REQUIRED` and audit event 2013: exit status 1, before the
DEK is read, a provider reached, or the key file or its folder looked at.
It is off by default. A policy that requires signed delivery for a service
with no pinned signer, or sets `true` with no pinned signer at all, is
invalid, and every call then fails (`POLICY_INVALID`), since nothing could
be delivered.

**Sealed secrets.** A password or other secret of 1 to 256 bytes can be
delivered the same way. `hkdfguard-pipeline seal-secret`, the pipeline
package's command, seals one secret to every host it is given, each file on
its own: there is no bundle, and no order between different secrets.
`hkdfguard protect` opens it on the host:

```sh
# In the pipeline. Needs no agent, policy or provider. Writes
# release/hosts/<host>/ssl.certificate.sealed for each host in hosts.toml.
printf '%s' "$CERT_PASSWORD" | hkdfguard-pipeline seal-secret \
    --service-name com.company.orders --secret-name ssl.certificate \
    --hosts hosts.toml --expires-in 15m --out release \
    --value-stdin --sign-key signer.key

# On each host, as root or a deployer.
hkdfguard protect -sn com.company.orders -sid ssl.certificate \
    --secret-envelope-file ssl.certificate.sealed \
    -kf /var/lib/hkdfguard/keys/app/cert.pass -g app
```

It uses the service's delivery key and pinned signers, and the checks
above, with one more after step 2: it must have been sealed under the name
given as `--secret-name` (`ENVELOPE_WRONG_SECRET`). The result is what
`protect` makes from a plaintext secret, and the application reads it with
the same calls. Audit event 1017 records it. Replay is tracked per secret
name. `require_signed_secrets`, in the policy's `[delivery]` table, makes
`protect` refuse a plaintext secret for the services it names, as
`require_signed_delivery` does for DEKs. Larger data, such as a private
key, is encrypted under the DEK instead (`hkdfguard-pipeline encrypt`).
[docs/usage.md](docs/usage.md#delivering-a-sealed-secret) has a worked
example and the limits;
[docs/specs/secret-delivery-v1.md](docs/specs/secret-delivery-v1.md) the
format.

**Limits.** What envelope delivery does not do:

- **`require_signed_delivery` does not bind applications.** It is a rule of
  the CLI's `wrap` and of nothing else. The C ABI never consults it:
  `hkdfguard_wrap_dek` called by an application keeps working for every
  service. It governs the deployment workflow; it is not a security
  boundary against a local process allowed to call the library.
- **A deployer can reset the replay state.** Deployers write the state
  file, so one can delete or rewrite it, and restoring it from a backup has
  the same effect. What bounds the damage is the envelope's own expiry:
  only an envelope that has not yet expired can then be replayed, one hour
  at most by default.
- **Envelopes for a service must be delivered in the order they were
  sealed.** Only those sealed in the same second may arrive in any order.
  The state is per service, not per key file: a service with several key
  files shares one sequence.
- **A signer key must be used for delivery envelopes and nothing else**, and
  a key with any other use must not be pinned. What separates an envelope's
  signature from any other is a label at the front of the signed bytes,
  which holds only while the key signs no other kind of message.
- **A signer given `mu` signs blind.** A KMS or HSM that signs the 64-byte
  `mu` in place of the message can't see the service, the delivery key or
  anything else it is signing for, so access to that signer is as sensitive
  as the signing key itself.
- **The delivery directory must be on persistent storage.** A container
  without a volume loses its delivery keys and replay state on restart, and
  the pipeline must then pin a new key.

**Reason codes.** These are in the shared status table and in
`hkdfguard.h` (`HKDFGUARD_ERR_*`) so that the CLI's messages and the audit
records use the same names and numbers on every platform. No C function
returns any of them. A refused envelope's message ends with the code's
name in parentheses.

| Code | Name | Meaning |
|---|---|---|
| -128 | `DELIVERY_UNSUPPORTED` | This build cannot do envelope delivery |
| -129 | `DELIVERY_KEY_NOT_FOUND` | The service has no delivery key on this host (or, for `delivery-key retire`, no such previous key) |
| -130 | `ENVELOPE_MALFORMED` | Not an envelope this version understands |
| -131 | `ENVELOPE_WRONG_SERVICE` | Sealed for another service |
| -132 | `ENVELOPE_WRONG_DELIVERY_KEY` | Sealed to a key that is not this service's current or previous one |
| -133 | `ENVELOPE_SIGNER_UNTRUSTED` | The signer is not pinned for this service |
| -134 | `ENVELOPE_SIGNATURE_INVALID` | The signature does not verify |
| -135 | `ENVELOPE_EXPIRED` | Past the sender's expiry, not yet valid, or older than the policy allows |
| -136 | `ENVELOPE_REPLAYED` | Already accepted, or older than one already accepted |
| -137 | `ENVELOPE_AUTH_FAILED` | The DEK or secret failed AES-GCM authentication after decapsulation |
| -138 | `SIGNED_DELIVERY_REQUIRED` | A plaintext DEK was refused by `require_signed_delivery`, or a plaintext secret by `require_signed_secrets` |
| -139 | `ENVELOPE_WRONG_SECRET` | A sealed secret was sealed under another secret name |

**Build.** The code is behind a Cargo feature, `delivery`, which is on by
default and in every package. It brings in RustCrypto `ml-kem` 0.3.8 and
`ml-dsa` 0.1.3, each pinned to that exact version, and checked against the
NIST ACVP known-answer vectors in the test suite. A build without the
feature still recognises every command and flag above and fails them with
`DELIVERY_UNSUPPORTED` (exit status 1); plaintext `wrap` works, and a
policy that requires signed delivery is invalid there.

### Decrypting a value

`decrypt` decrypts one value, as `hkdfguard_encrypt` or a port writes it,
and prints the plaintext. It calls `hkdfguard_decrypt` like any
application, so it needs only what the application needs (to read the key
file and reach the provider, no deployer role), and its audit trail is the
library's: event 1008 with the CLI as `exe`, 2011 on an authentication
failure.

```sh
# A value from encrypted configuration: strip the port's prefix first.
hkdfguard decrypt -kf /var/lib/hkdfguard/keys/orders/key.bin -sn com.company.orders \
    -alg aesgcm256 -sid ConnectionStrings:Db -v "${VALUE#enc::v*::}"

# Straight into the program that needs it, as exact bytes.
printf '%s' "$VALUE" | hkdfguard decrypt -kf /var/lib/hkdfguard/keys/orders/key.bin \
    -sn com.company.orders -alg chachapoly --purpose none --value-stdin --raw | consumer
```

- `--algorithm` is `aesgcm256` (the ports' format) or `chachapoly`.
- The value comes from `--value`, `--value-stdin` or `--value-file`
  (a regular file, not opened through a symlink); it is ciphertext, so an
  argument is acceptable. One trailing newline on stdin or in a file is
  ignored; input is at most 1 MiB.
- The AAD is the ports' own: `"HkdfGuard.EncryptedConfiguration:"`
  (`--purpose configuration`, the default) or `"HkdfGuard.Cache:"`
  (`--purpose cache`) followed by `--secret-name` with ASCII letters
  upper-cased. `--purpose none` binds nothing, and `--aad-hex` gives it
  outright.
- The output is the plaintext and a newline (it must be UTF-8 and, on a
  terminal, free of control characters that could rewrite it), `--raw` for
  the exact bytes, or `--base64`. Exit status 0 on success, 1 on any
  failure (nothing is written to stdout), 2 for a usage error.

> Capturing the plaintext in a shell variable (`X=$(hkdfguard decrypt …)`),
> and above all exporting it, hands the secret to every child process and to
> `/proc/<pid>/environ`. Prefer piping `--raw` straight into the consumer.

### Retiring a KEK

`retire` permanently deletes a service's KEK, so that nothing wrapped under
it can be unwrapped again. It takes the fingerprint `provision` printed for
that KEK, and deletes nothing unless the service's current KEK has exactly
that fingerprint:

```sh
hkdfguard provision -sn com.company.orders
# KEK provisioned for service "com.company.orders"
# fingerprint: 3f1c...e09a -- record this; retire requires it

hkdfguard retire -sn com.company.orders -fp 3f1c...e09a   # all 64 hex characters
```

The fingerprint is checked twice: against the KEK the service resolves to
(the one every wrap uses), and again on the exact token objects about to be
deleted. A wrong fingerprint, a missing KEK, or a token holding anything
other than the one secret key `provision` made (a duplicate, or a key
without hkdfguard's protections) deletes nothing. On success it writes audit
event 1004, naming the fingerprint. Running `provision` afterwards creates
a new, different KEK.

Once the KEK is retired, `retire` also removes the service's envelope
delivery files (`<service>.dk`, `<service>.dk-prev`,
`state/<service>.state` and `state/<service>@<secret name>.state` in the delivery directory): the delivery keys were
sealed under that KEK and can never be opened again. A file that can't be
removed is reported in the log, and does not undo the retirement. The
state file is removed only under the service's delivery lock, which
`retire` does not wait for: while a delivery to the service holds it, the
state file is left and reported, for you to delete once that delivery
has finished. The lock file itself (`state/<service>.lock`) is never
removed.

`retire` exists only in the CLI. It is not part of the C API, so no
application linking the library can delete a KEK. Under the production
security model it also takes root.

What can be retired depends on the provider:

| Provider | `retire` |
|---|---|
| PKCS#11 | Deletes the service's HMAC secret key from the token. |
| TPM | Deletes the service's key file, then its authValue file. The TPM keeps no copy, so the KEK is gone -- unless copies of both files survive (a backup), which still load on this TPM: destroy those too. |
| External secret | Refused: the KEK is the mounted secret. Remove it where it is managed (the Kubernetes Secret, Vault entry, systemd credential). |
| Ephemeral | Refused: an ephemeral KEK ends with its process. |

## Configuration

Every setting -- which TPM, which key directory, which secret mount,
which PKCS#11 module, token and PIN file -- comes from one root-owned file,
the policy at `/etc/hkdfguard/policy.toml` (see "Policy file reference"), or
a built-in default. Nothing in the environment can redirect any of it, in
any build that ships -- release or debug. The environment is often set by
lower-trust configuration than `/etc/hkdfguard` (a unit drop-in, a pod
spec), and whoever picks the TPM picks who knows its seed. A build that
finds `HKDFGUARD_POLICY_FILE` set ignores it and logs a warning.

The only environment variable the library acts on:

| Env var | Purpose |
|---|---|
| `TSS2_LOG` | tpm2-tss's own log level. If it sets `debug` or `trace` for any module, the TPM provider **refuses to run**: at those levels tpm2-tss logs raw TPM commands and responses (including `TPM2_HMAC` outputs, i.e. wrapping keys), session keys, and plaintext parameters, and `TSS2_LOGFILE` can send that to any path. `info` and below are fine. |

### Testing against scratch configuration

Tests need their own policies, pointing at simulators, scratch secrets and
SoftHSM2. They get them without anything being redirectable in a real
build:

- **This crate's unit tests** use `policy::test_support::TestPolicy`, which
  exists only under `cfg(test)`. Each test writes its own policy into a
  private temp directory -- layered over the harness's, below -- and the
  library reads it through exactly the production path (ownership,
  location, and parse checks included). It is removed when the test ends.
  With no harness policy, unit tests read *no* policy, so a real
  `/etc/hkdfguard` on the machine never leaks in.
- **Everything run as a separate process** -- the CLI's own tests, the
  integration tests, the C examples -- uses a library built with
  `RUSTFLAGS="--cfg hkdfguard_test_paths"`. Only such a build reads
  `HKDFGUARD_POLICY_FILE` (and accepts config owned by the invoking user
  rather than root), and it says so in its log. No ordinary build setting
  -- a cargo feature, a profile, `--all-features` -- can turn it on, and
  nothing that ships is built with it: `build.rs` refuses the release
  profile with this cfg (fuzzing builds, `--cfg fuzzing`, aside), so one
  leaked into a release job fails the build. Build test harnesses in the
  debug profile. Without it, the tests that need it are reported as
  ignored, naming the flag.

`scripts/native-tpm-test.sh`, `docker/entrypoint-test.sh` and CI build these
into `target/test-paths`, write a harness policy naming the TPM, a scratch
key directory and the SoftHSM2 token, and point
`HKDFGUARD_POLICY_FILE` at it. To do the same by hand:

```sh
RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths \
  HKDFGUARD_POLICY_FILE=/path/to/scratch-policy.toml \
  cargo test --features tpm2 -- --ignored --test-threads=1
```

Secrets are never read from environment variables (`/proc/<pid>/environ`
is readable by same-user processes and inherited by children); every
secret is a file named in the policy, and every such file is checked on the
opened descriptor for ownership, mode, and type before its contents are
trusted.

### Policy file reference

Everything the policy file (`/etc/hkdfguard/policy.toml`) accepts, in one
place. It is [TOML](https://toml.io). Unknown keys are rejected. Every
field is optional except `[selection]`; the values shown are the defaults
where one exists.

Two TOML rules matter here. Top-level keys (`preferred_order`) must come
before the first `[table]` header: written below one, they belong to that
table and the file is rejected. And service names in `[tpm.pinned_names]`
must be quoted: an unquoted `com.company.orders` is a dotted key meaning
nested tables, which is also rejected.

```toml
preferred_order = ["tpm2", "pkcs11", "external-secret"]
                                    # with `prefer`: try in this order; omitted providers are excluded.
                                    # This is also the ONLY way Ephemeral is ever used: it must be named here
                                    # (or be the `require` provider). Omitted altogether, the order is
                                    # tpm2, pkcs11, external-secret -- and never ephemeral.

[key_requirements]
minimum_protection = "external"     # ephemeral | software | external | hardware; providers below this tier are excluded

[selection]
mode = "prefer"                     # require | require-level | prefer
provider = "tpm2"                   # with `require`: exactly this provider (tpm2 | pkcs11 | external-secret | ephemeral)
level = "hardware"                  # with `require-level`: any provider at this tier or above
allow_unwrap_from_lower_provider = false  # true: unwrap payloads from a provider below the one holding the service's KEK (while re-wrapping)

[startup_behavior]
setup_min_delay_ms = 1000           # floor on create_kek/kek_exists latency; 0 disables, max 60000
fail_if_requirement_unmet = true    # accepted for schema parity; the library always fails closed regardless

[tpm]
key_dir = "/var/lib/hkdfguard/tpm"  # absolute path; a <service>.tpmkey and <service>.tpmauth per service, created by provision
require_pinned_names = false        # true: only services in pinned_names exist on the TPM (provisioning allowlist)
session_encryption = "on"           # on | off (test harnesses only)  (see "Session parameter encryption")
pinned_session_salt_key_name = "000b<64 hex>"   # the storage root key's Name; provision refuses until set, and prints it
allow_unpinned_provisioning = false # true: provision without that pin (a TPM with no bus; test harnesses)
tcti = "device:/dev/tpmrm0"         # which TPM: device:<path> | tabrmd:<conf> | mssim:<conf> | swtpm:<conf>
                                    # mssim/swtpm are for testing only: no resource manager, so another client of
                                    # the same simulator can swap a key handle between its Name check and its use
owner_auth_file = "/etc/hkdfguard/tpm.owner-auth"  # unset: empty owner password. Absolute path; root-owned, 0400 (or 0440 with the service's group); see "Protect the hierarchy"

[tpm.pinned_names]                  # per-service expected TPM Name; refuse any other key
"com.company.orders" = "000b<64 hex>"

[tpm.auth_groups]                   # per-service group that may read its .tpmauth file (root:<group> 0440);
"com.company.orders" = "orders"     # a service with none gets root:root 0400. Over-broad groups are refused

[external_secret]
dir = "/var/run/secrets/hkdfguard"  # where <service> KEK files live; when set, the only place looked
                                    # (default: first existing of the four conventional mounts)
require_pinned_keys = true          # only services in pinned_keys have a KEK here (provisioning allowlist);
                                    # default: true under the production model, false under developer

[external_secret.pinned_keys]       # per-service expected KEK fingerprint (or a list, while rotating); refuse any other key
"com.company.orders" = "<64 hex>"

[audit]
unwrap_success = true               # false: no audit record (1003) for a successful unwrap; see "Audit trail"

[session]                           # hkdfguard_encrypt / hkdfguard_decrypt; see "Encrypt and decrypt". Read when a
                                    # session opens and by every refresh; out of range makes the policy invalid
refresh_seconds = 60                # 1..300: re-read the key file and re-reveal the DEK this often
max_refresh_failures = 3            # 0..100: failures in a row before the keys are wiped (suspended); 0 = fail open
allow_fail_open = false             # must be true for max_refresh_failures = 0
idle_seconds = 900                  # 1..86400: wipe a session unused this long
max_sessions = 8                    # 1..64: most key files with a session in one process
max_wrapped_sessions = 16           # 1..256: most wrapped-key sessions (hkdfguard_encrypt_wrapped), counted apart
require_locked_memory = true        # false: open unlocked (event 1012) when RLIMIT_MEMLOCK won't allow mlock
use_secretmem = false               # true: keep session keys in memfd_secret(2) memory, or fail; blocks hibernation

[payloads]                          # DEK age limits from dek_created_at; see "DEK age and re-wrapping". None by default
encrypt_max_age_seconds = 7776000   # 60..315360000, at most max_age_seconds: older DEKs no longer encrypt (-119)
max_age_seconds = 63072000          # 60..315360000: older DEKs can't be used at all (-120)

[pkcs11]
module = "/usr/lib/vendor/libhsm-pkcs11.so"   # PKCS#11 is used only when this is set (no default search); root-owned
pin_file = "/etc/hkdfguard/pkcs11.pin"        # root-owned 0400, or 0440 with the service's group; this is the default
pin_state_dir = "/run/hkdfguard/pkcs11"       # optional: a rejected PIN is recorded here for every process, so a stale
                                    # PIN file costs one login attempt in total, not one per worker or restart
token_label = "hkdfguard-prod"      # choose the token by label and/or serial; exactly one must match.
token_serial = "0123456789abcdef"   # with neither, exactly one initialized token must be present
require_pinned_keys = true          # only services in pinned_keys have a key on the token;
                                    # default: true under the production model, false under developer

[pkcs11.pinned_keys]                # the fingerprint each service's key must have (provision prints it), or a list.
"com.company.orders" = "<64 hex>"   # any PIN holder can delete or regenerate a key on the token: a pin makes a
                                    # replaced key refused and a missing one an error (docs/configuration.md)

[delivery]                          # envelope delivery; see "Delivering a DEK in an envelope". Every key is optional
key_dir = "/var/lib/hkdfguard/delivery"   # absolute path; delivery keys and replay state. Never created by the library
max_envelope_lifetime_seconds = 3600      # 60..86400: the age from which a delivery is refused, whatever its own expiry
clock_skew_seconds = 300                  # 0..3600: how far in the future an envelope's created_at may be
require_signed_delivery = ["com.company.orders"]   # true | false | a list of services: `wrap` refuses a plaintext DEK
                                    # for them. Default: nobody. Each service named must have a pinned signer,
                                    # and `true` needs at least one pinned signer, or the policy is invalid
require_signed_secrets = false      # the same, for `protect` and plaintext secrets

[delivery.pinned_signers]           # per service: 1 to 16 SHA-256 fingerprints (64 hex characters each) of the
"com.company.orders" = ["<64 hex>"] # ML-DSA-87 keys that may sign its envelopes; a service with none accepts no envelope.
                                    # `hkdfguard delivery-signer fingerprint --service-name` prints the line
```

A library older than envelope delivery refuses a policy with a `[delivery]`
table, as it refuses any table it doesn't know: upgrade the library on a
host before adding the table to its policy.

The policy file must be owned by root and not writable by group or
others, in directories only root can change. So must the PIN file, which
additionally may be read by nobody but root and, optionally, the
service's group: a PIN file the service could write would let any process
running as that user write a wrong PIN and lock the HSM user out. The
PKCS#11 module, its directory, and every directory above it must be
root-owned and not group/other-writable, so nothing on the module's path
can be swapped before it is `dlopen`ed. "Directories only root can
change" means every one up to `/`, sticky directories such as `/tmp`
included: nothing here may live anywhere under `/tmp`, `/var/tmp` or
`/dev/shm`. Only a sticky directory on a read-only mount (a Kubernetes
Secret or projected volume) is exempt. A plain ConfigMap volume is `0777`,
not sticky, and is refused: mount a ConfigMap through a `projected:`
volume instead.

A missing, unreadable, too-broadly-writable, or malformed file makes
every operation fail closed with `HKDFGUARD_ERR_POLICY_INVALID` (`-9`) -- and resolves
each hardening knob to its strictest setting
(`session_encryption = "on"`, the pinned-names and pinned-keys allowlists
on) rather than its default.

## Design decisions worth knowing

- **Wire format is hand-rolled, not `serde`+`bincode`.** The wrapped
  payload ([`src/payload.rs`](src/payload.rs)) is security-critical: it
  is the AAD input as well as the on-disk layout, so every field width
  and order is pinned explicitly rather than left to a serialization
  library's derive output, which could silently change across a
  dependency bump. 
- **Pure-Rust crypto (`hmac`/`sha2`/`aes-gcm`), not OpenSSL**, for the
  protocol itself. No system OpenSSL version skew across distros, trivial
  static linking (`libhkdfguard.a`), and RustCrypto's HMAC-SHA-256 and
  AES-256-GCM implementations satisfy the mandated algorithm list exactly.
  They are not a FIPS 140 validated module, so the library uses only
  NIST-approved functions but is not itself FIPS validated.
  TPM2 and PKCS#11 still, necessarily, link against their respective
  native libraries.
- **TPM2 KEKs are key files, not persistent handles or derived
  primaries.** Rather than using `EvictControl` to persist a key into the
  TPM's limited persistent-handle range (which needs an owner-auth session
  and a local `service -> handle number` mapping to protect and never
  lose), each service's key is created once with `TPM2_Create` under the
  standard storage root key and saved as a key file the TPM encrypted; each
  use re-creates the storage root key with `TPM2_CreatePrimary` (it is
  deterministic for a fixed hierarchy and template) and loads the key file
  under it. No persistent-handle bookkeeping, no exhaustion risk, and
  provisioning is real: a service has a TPM KEK only once `provision` has
  created its key file. An earlier design derived each service's key as a
  primary, with a host secret folded into the template's `unique` field;
  that secret crossed a discrete TPM's bus in cleartext with every
  re-derivation, which a key file never does. See "The TPM key and its key
  file" and the module doc in [`src/provider/tpm2.rs`](src/provider/tpm2.rs).
- **The external-secret provider never creates keys, only loads them**,
  and declines per-service (not globally) when nothing is provisioned for
  a given `service`. `hkdfguard_create_kek` then continues down the
  policy-allowed chain; if nothing there can create one -- and Ephemeral
  is never a candidate unless the policy names it -- the call fails with
  `HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` rather than quietly producing a key
  that would be lost on restart.
- **Nothing is cached between calls, except encrypt/decrypt sessions.**
  `hkdfguard_encrypt` and `hkdfguard_decrypt` keep each key file's DEK in
  locked, dump-excluded, fork-wiped memory between calls, refreshed from
  the key file and KEK every `refresh_seconds` and wiped when refreshes
  fail, the file changes or it goes unused (see "Encrypt and decrypt" and
  [ADR-0003](docs/adr/0003-native-aead-sessions.md)): bulk encryption
  can't afford a provider round trip per value. Everything else is as
  before. Providers are constructed fresh on
  every call and dropped after it; there are no standing TPM or PKCS#11
  sessions, no memoized provider selection, and the policy file is re-read
  from disk each time. The only per-process state is a handful of facts
  about the *hardware* (each TPM's conformance verdict, and whether it
  refused AES-256 session encryption, both kept per TCTI)
  that cannot change underneath a
  running process, and the PKCS#11 module's library handle: `C_Initialize`
  and `C_Finalize` act on the whole process, and finalizing while another
  thread is mid-call is undefined behavior, so a module is initialized once
  and never finalized. That handle is not authority -- every PKCS#11
  session is still opened per call and closed with it, and the login ends
  with the last of them (unless the host keeps a session of its own on the
  token: see "Provider chain"). A module the host had already initialized
  is used as it is, with a warning: it runs under the locking its
  initializer asked for, so unless that was `CKF_OS_LOCKING_OK` the host
  must not call the library from several threads at once. This is
  deliberate: the most secret parts of the system are re-authenticated on
  every use rather than held open.
- **Unwrap uses the provider recorded in the payload**, not whichever
  provider is currently strongest. That tag is authenticated only under
  the key of the provider it names, so by itself it proves nothing about
  which provider *should* hold the service's key: whoever holds a weaker
  allowed provider's key for a service (a sidecar that can write the
  external-secret mount, say) could make a payload naming that provider.
  So a payload naming a provider later in the order than one that holds a
  KEK for the service now is refused (`KEK_FINGERPRINT_MISMATCH`, event
  2003): every wrap since the service moved up names the earlier
  provider. Payloads left over from before the move are re-wrapped under
  `selection.allow_unwrap_from_lower_provider = true`, set for as long as
  that takes. The check asks the earlier providers whether they hold a
  key, so such an unwrap costs what a wrap does; an unwrap naming the
  first provider in the order asks nothing extra. `require`,
  `minimum_protection` and pinned keys narrow the set further.

## Security properties

- **No Rust type, TPM handle, OpenSSL structure, or PKCS#11 object crosses
  the C ABI.** Only `int`/`uint8_t*`/`char*`.
- **No panic ever unwinds across the ABI.** Every exported function is
  wrapped in `catch_unwind`; a caught panic returns `HKDFGUARD_ERR_INTERNAL_ERROR`.
  That needs the panic strategy `unwind` (`Cargo.toml` sets it for release,
  and every package is built that way). A Rust program linking the crate
  into a binary built with `panic = "abort"` aborts on a panic instead --
  never undefined behavior, but not a status code either.
- **DEK plaintext is stack-only, never heap, during wrap/unwrap.**
  `crypto.rs` uses `AeadInOut::{encrypt,decrypt}_inout_detached`, in place, on a
  stack-allocated `[u8; 32]` instead of the more convenient
  `Aead::{encrypt,decrypt}`, which internally allocates a heap `Vec<u8>`
  for exactly this data.
- **Key material never leaves the TPM or the PKCS#11 token.**
  `Pkcs11Handle` holds no key bytes at all -- only the object handle for
  the HMAC key and the open session. `Tpm2Handle` holds the service's key
  file as read once per wrap/unwrap -- its public half, and its private half
  encrypted under the storage root key, which only this TPM can use -- so
  the fingerprint and the wrapping key come from the same key even if the
  file is replaced in between. `prf()` asks the device/token to compute
  HMAC-SHA-256 and only the (non-reversible) outputs cross back.
- **Every secret file is checked on its opened descriptor, never by path.**
  The policy file, the PKCS#11 PIN, TPM key files and the owner password,
  an external-secret KEK, and the CLI's `--dek-file` all go through the same
  discipline (`src/secure_file.rs`): open, then `fstat` the descriptor for
  regular-file type, ownership, and mode, so nothing can be swapped between
  the check and the read. The policy, PIN, and owner password must be
  root-owned (in every build but the test ones), and TPM key files owned by
  whoever may create KEKs, in directories only they can change, so
  the service's own uid can't rewrite (or delete) them. Secret contents are read into a single fixed
  allocation that is never grown (so no partially-filled buffer is ever
  freed un-wiped) and zeroed on every exit path.
- **Nothing the library reads is trusted under a shared directory.**
  The policy file, the PKCS#11 module and PIN file, TPM key files and the
  owner password, external-secret KEKs, and key files opened
  with `hkdfguard_open_file` must each sit in a directory that, with every
  directory above it up to `/`, is owned by root (or, where the file may
  be, the calling user) and not writable by group or others. For the
  policy, PIN, TPM and `hkdfguard_open_file` paths that holds for every
  directory the path is looked up in -- symlinks followed the way the
  kernel follows them, and the directory each link lives in checked like
  the rest. All of it applies with no exception for sticky directories, so nothing under `/tmp`, `/var/tmp` or
  `/dev/shm` is accepted, however private the directory beneath. The one
  exception is a sticky directory on a read-only mount: a Kubernetes
  Secret or projected volume is `1777`, nothing in the container can write
  to it, and the sticky bit stops whatever writes it elsewhere from
  renaming or deleting entries it doesn't own. It doesn't stop them adding
  entries, so in such a directory a symbolic link is followed only if its
  owner is one the file's own owner check would accept (the volume's own
  links are root's). A plain ConfigMap or
  disk-backed `emptyDir` volume is `0777`, not sticky, and is refused even
  read-only; mount a ConfigMap through a `projected:` volume. POSIX
  ACL entries are judged
  as the mode bits are: write for anyone untrusted is refused, and on a
  secret, read for anyone but root. The refusal names the directory
  and says when it was a sticky one. The CLI holds its own files to the
  same rule: `wrap` refuses to write a key file where it would be refused,
  and to read a `--dek-file` from such a directory.
- **Service names can never name a file outside their mount.** The C ABI
  rejects a `service` that starts with `.` or contains `..`, and the
  external-secret provider enforces the same rule again where the name
  becomes a path -- plus a containment check that any symlink it follows
  resolves inside the mount directory.
- **Every other point a secret transits a heap buffer is explicitly
  zeroized**, not left to an incidental `Drop`: every HMAC output,
  including the wrapping key (`Zeroizing<[u8; 32]>` throughout), the AES
  key schedule built from it (aes-gcm's `zeroize` feature), the SHA-256
  states keyed with a software KEK (sha2's `zeroize` feature), and the
  external-secret and ephemeral providers' copies of their KEKs. None of
  these is returned or moved by value on its way: a DEK being unwrapped,
  the wrapping key and a software-held KEK are each written through a
  reference into the one self-wiping buffer that holds them, because a
  value returned by value is copied, and the bytes it was copied from stay
  in a dead stack frame nothing wipes
  (`tests/security_review_2026_12.rs` scans the stack for them). `hmac`
  0.13, which has no zeroize support, leaves the block it pads a key into
  on the stack; the stack beneath each call keyed with a software-held KEK
  or a DEK is zeroed as the call returns (`src/stack_scrub.rs`). What stays
  out of reach is what the other RustCrypto crates leave of their
  temporaries on the stack.
- **On any `hkdfguard_unwrap_dek` failure, the caller's entire declared
  output buffer is zeroed** before returning -- no partial or stale key
  material is ever left behind.
- **KEKs are always cryptographically random**, generated by the provider
  (TPM RNG, PKCS#11 token RNG, or the OS CSPRNG via `getrandom`) -- never derived from hostname,
  machine ID, MAC address, container ID, or any other host fingerprint.
  The one necessary exception is the Ephemeral provider, whose whole
  design requires keeping generated keys in a heap-resident map for the
  life of the process; each call's copy still zeroizes on drop
  (`Zeroizing<[u8; 32]>`), and the keys themselves sit in locked,
  dump-excluded pages, but by definition can't be stack-only across calls.
- **DEK age limits bind payloads and cooperating callers, not a process
  holding the DEK.** A process that may unwrap can unwrap a DEK and wrap it
  again with `hkdfguard_wrap_dek`, which records a new creation time (see
  "DEK age and re-wrapping"). The limits make applications rotate; they
  don't stop the application itself keeping a DEK.
- **Logging** comes in two kinds. The audit trail (see "Audit trail") is
  syslog `authpriv` records, written whatever the host does. Diagnostics go
  through the `log` crate: provider selection, provider initialization,
  migration events and error reasons, seen only by a host that installs a
  logger (the CLI logs to stderr). Neither ever carries DEKs, KEKs,
  wrapping keys or other HMAC outputs (bar the public fingerprint),
  plaintext or ciphertext. Both name the service.

## Layout

```
src/
  lib.rs                    C ABI: hkdfguard_create_kek / hkdfguard_kek_exists /
                             hkdfguard_wrap_dek / hkdfguard_unwrap_dek /
                             hkdfguard_generate_and_wrap_dek /
                             hkdfguard_harden_process(_with_flags) / hkdfguard_open_file /
                             hkdfguard_security_model / hkdfguard_key_file_principal_trusted /
                             hkdfguard_encrypt / hkdfguard_decrypt (and the secret functions);
                             the setup-call gate
  security_model.rs         production/developer: who creates KEKs, whose key files are trusted
  error.rs                  Internal error type <-> C status codes
  payload.rs                Wrapped-payload wire format (version 1)
  crypto.rs                 HMAC-SHA-256 SP 800-108 block -> AES-256-GCM protocol; KEK fingerprint
  policy.rs                 /etc/hkdfguard/policy.toml parsing and evaluation
  secure_file.rs            Descriptor-checked secret-file reads, self-wiping buffer
  secure_pages.rs           Locked, dump-excluded, fork-wiped key pages (optionally memfd_secret)
  aead/                     hkdfguard_encrypt / hkdfguard_decrypt (docs/specs/aead-sessions-v1.md)
    mod.rs                  The two calls, in the spec's check order
    format.rs               The value format: nonce | ciphertext | tag, strict base64; both ciphers
    cache.rs                Implicit sessions: one per (caller identity, service, key file), single-flight opens, fork
    refresh.rs              The background refresher: re-reveal, suspend, resume
    slab.rs                 The session key slab: active and staging regions per session
    keys.rs                 DEK commitment and encryption budgets
    clock.rs                CLOCK_BOOTTIME
  delivery/                 Envelope delivery (feature `delivery`, default; docs/specs/dek-delivery-v1.md)
    mod.rs                  What the CLI calls: delivery keys, wrap from an envelope, sealing, signer keys
    format.rs               The envelope format and its parser
    sealed_secret.rs        The sealed secret format and its parser (docs/specs/secret-delivery-v1.md)
    seal.rs                 ML-KEM-1024, the envelope key, AES-256-GCM, ML-DSA-87 signing and verification
    files.rs                The delivery key file and the replay state file
    host.rs                 The delivery directory, the delivery-key lifecycle, the host's check order
    acvp.rs                 NIST ACVP known answers for ML-KEM-1024 and ML-DSA-87 (tests/data/acvp/)
  key_dir.rs                Key directories: the checked directory, its lock, the never-replacing writer
  provider/
    mod.rs                  KekProvider/KekHandle traits, selection chain
    tpm2.rs                 Provider 1 (feature `tpm2`): key files, Name
                             pinning, session encryption, conformance suite
    tpm_key_file.rs         The TPM key file format (TSS2 PRIVATE KEY), strictly parsed
    pkcs11.rs                Provider 2 (feature `pkcs11`)
    external_secret.rs      Provider 3 (feature `external-secret`, default)
    ephemeral.rs             Provider 4 (feature `ephemeral`, default)
  bin/
    hkdfguard.rs            CLI: `provision`, `wrap`, `rewrap`, `protect`, `retire` and `decrypt`;
                             envelope delivery: `delivery-key`, `delivery-signer`,
                             `signer-key`, `seal-dek` and `attach-signature`
include/hkdfguard.h          C header
examples/
  wrap_unwrap.c              Minimal C consumer (create_kek -> wrap -> unwrap)
  cli_unwrap_check.c         Unwraps a CLI-written key file through the .so
  encrypt_decrypt.c          hkdfguard_encrypt / hkdfguard_decrypt with a key file
  wrapped_key.c              hkdfguard_encrypt_wrapped / _decrypt_wrapped, with rotation
  bench_aead.rs              Encrypt/decrypt benchmark against the ciphers called directly
tests/
  cli_round_trip.rs          Drives the CLI as a real subprocess (decrypt's vectors included)
  aead_sessions.rs           Encrypt/decrypt concurrency soak; the slab's mapping in smaps
  aead_fork.rs               Sessions across fork() and clone(CLONE_VM)
  harden_process.rs              hkdfguard_harden_process, in its own process
  ephemeral_hardening.rs         Creating an ephemeral key hardens the process, in its own process
scripts/
  build-release.sh           cargo build --release, then links libhkdfguard.so.1
                              (the SONAME) to Cargo's libhkdfguard.so
  native-tpm-preflight.sh    Read-only check of a real Linux TPM host
  native-tpm-test.sh         Full matrix on a real TPM; `reboot capture|verify`
  tpm-reboot-test.sh         swtpm-restart approximation of reboot persistence
  hardware-tests/            The native matrix as a prebuilt bundle, plus a
                              read-only TPM probe, for other machines and
                              Hyper-V guests (run over SSH: run-remote.sh)
docker/                      Dockerfile + entrypoint running the full matrix
                              against swtpm and SoftHSM2 (run-tests.sh)
  distros/                   Per-distribution SoftHSM2 + Ephemeral test images:
                              AlmaLinux, Debian, Ubuntu, SLES, UBI Micro,
                              Amazon Linux, Alpine (run-distro-tests.sh)
  run-all-tests.sh           Every containerized suite (see CONTRIBUTING.md)
build.rs                     Sets the shared library's SONAME (libhkdfguard.so.1)
debian/                      Debian packaging (dpkg-buildpackage)
.github/
  workflows/build.yml        CI: lint, cargo deny, test matrix, packages, binaries
  workflows/release.yml      From main, by hand: build, sign RPMs, attest, approve, signed tag, images, release
  workflows/package-repos.yml  Signed apt/dnf/zypper repositories on Cloudflare Pages
  CODEOWNERS                 Who reviews the release, build and packaging files
  dependabot.yml             Weekly updates to the pinned action SHAs
packaging/
  build-packages.sh          Builds and smoke-tests the .deb and .rpm packages
  Dockerfile.debian, .dnf, .suse   Package build images (apt, dnf, zypper targets)
  build-deb.sh, build-rpm.sh In-container package builds
  smoke-test.sh              Installs packages into a clean container and uses them
  release-assets.sh          Release tarballs, SHA256SUMS and attestation subjects from CI artifacts
  release_manifest.py        Artifact digests, release-manifest.json and release-record.json
  image-digest.sh            An image's digest in a registry or an OCI archive
  sign-rpms.sh, check-signed-rpms.sh   Signs the RPMs; checks only a signature was added
  build-repos.sh             The apt, dnf and zypper repositories, as one static site
  repo-install-test.sh       Installs from the live repositories in a clean container
  build-overlay.sh           Builds the scratch overlay images and tests them in consumer images
  overlay/Dockerfile         FROM scratch overlay: the library and CLI from the packages
  overlay/policy.dev.toml    The dev overlay image's policy: SoftHSM2, else ephemeral
  overlay/consumer-test.sh   Uses the overlay from a consumer image
  check-version.sh           Cargo.toml / debian/changelog / spec version agreement
  rpm/hkdfguard.spec         RPM packaging
  hkdfguard.pc.in            pkg-config template
  policy.toml.example        Annotated policy, installed to /usr/share/hkdfguard
  hkdfguard.1                Man page
  third-party-licenses.py    License notices of the statically linked crates
```

## License

HKDFGuard is licensed under the [Mozilla Public License 2.0](LICENSE)
(`MPL-2.0`).

MPL-2.0 is file-level copyleft: if you distribute modified versions of
this project's source files, those files must stay under MPL-2.0 and
their source must be made available. Programs that only link against
`libhkdfguard` (dynamically or statically) may use any license for their
own code; distributing a binary that includes this library only requires
telling recipients where its source can be obtained (MPL-2.0 §3.2).

The release binaries statically link Rust crates under their own
permissive open-source licenses; their notices ship as
`THIRD-PARTY-LICENSES.txt` (see `packaging/third-party-licenses.py`).
