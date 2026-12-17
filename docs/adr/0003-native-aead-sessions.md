# ADR-0003: Native encrypt and decrypt with a key file's DEK cached in protected memory

**Status:** Proposed; decisions 1 and 2 amended by
[ADR-0005](0005-wrapped-key-sessions.md) (wrapped-key sessions)
**Date:** 2026-12-13, revised 2026-12-14 (decisions 9 and 10)
**Deciders:** HKDFGuard maintainers
**Specification:** [docs/specs/aead-sessions-v1.md](../specs/aead-sessions-v1.md)

## Context

The native libraries (Linux, macOS, Windows) wrap and unwrap 32-byte DEKs
under a KEK the host protects. They stop there: `hkdfguard_unwrap_dek`
hands the DEK to the caller, and everything after that happens in the
caller's process and language. In .NET, `HkdfGuard.CryptoProvider.AesGcm256`
does it:

- it unwraps the DEK through `NativeHkdfKeyWrapperV1`, so the plaintext DEK
  crosses the C ABI into managed memory on every refresh;
- it keeps the DEK in a GC-pinned `byte[]`, and the AES key schedule lives
  inside the platform crypto library (OpenSSL, CNG, CommonCrypto), in memory
  nobody locks or excludes from dumps;
- it re-reveals the DEK every 1–300 s on a background timer, suspends key
  access after N refresh failures in a row ("fail closed"), counts
  encryptions per key against a 2^31 limit, and encrypts with AES-256-GCM
  as `nonce(12) || ciphertext || tag(16)`, written as
  `enc::v<keyVersion>::<base64>`.

Every other binding (Go, Java, Node, Python) needs the same thing and would
have to rebuild it, each with its own language runtime's weaker memory
guarantees.

The native libraries can do better than any managed runtime. Native code
can put key material in pages that are locked against swap, kept out of
core dumps, and wiped in a forked child. On Linux 5.14+ the pages can also
be removed from the kernel's direct map (`memfd_secret`). The Linux
ephemeral provider already does most of this for its own keys.

This conflicts with one stated design rule: "Nothing is cached between
calls … the most secret parts of the system are re-authenticated on every
use rather than held open" (README, "Design decisions worth knowing").

## Decision

1. **Two new C functions, and nothing else: `hkdfguard_encrypt` and
   `hkdfguard_decrypt`.** Each takes a service name and a key file path, and
   the key file decides which DEK is used. There is no session handle,
   no open or close, and no other new export. The DEK never crosses the ABI.
   The KEK stays where it is today (in the TPM, HSM or keychain) and is
   used, exactly as `hkdfguard_unwrap_dek` uses it, to derive the wrapping
   key that reveals the DEK. The existing calls are unchanged and still
   cache nothing.

2. **One key file, one session, held implicitly by the library.** The
   first call for a (service, key file path) pair, from a given caller
   identity (decision 9), reads the key file with
   `hkdfguard_open_file`'s trust checks, reveals its DEK into protected
   memory, and keeps it there as that key file's session. Later calls with
   the same pair use it without touching the file or the provider. The
   wrapping key and the DEK are produced in the protected slab, not only
   stored there (spec §7.4). The only exceptions are copies inside libraries
   the platform cannot direct, and each platform lists them. A session the
   process stops using is wiped after an idle timeout set by policy, and
   the next call opens it again.

3. **The cache is re-authenticated on a timer, not held open.** Every
   session re-reads its key file and re-unwraps its DEK through the
   provider chain every `refresh_seconds` (1–300, set by policy). After
   `max_refresh_failures` consecutive failures the keys are wiped and calls
   fail with `HKDFGUARD_ERR_SESSION_SUSPENDED` until a refresh succeeds. A
   revoked KEK, a removed key file, a rotated PIN or a tightened policy
   stops a session within `refresh_seconds × (max_refresh_failures + 1)`.
   A key file whose contents change ends its session, and the next call
   opens a new one from the new contents. Fail-open (keep the last good key
   forever) exists for parity with .NET but is refused unless the policy
   allows it. All of these settings are policy, not call arguments.

4. **Text in, text out: bare base64.** `hkdfguard_encrypt` writes the sealed
   value as standard padded base64, and `hkdfguard_decrypt` takes exactly
   that. Neither writes nor accepts the ports' `enc::v<n>::` prefix: the
   key-ring version is the caller's business, and the caller strips or adds
   it.

5. **Two algorithms, named by the caller on both calls:** AES-256-GCM
   (`HKDFGUARD_AEAD_AES_256_GCM`, the CLI's `aesgcm256`) and
   ChaCha20-Poly1305 (`HKDFGUARD_AEAD_CHACHA20_POLY1305`, `chachapoly`).
   Both use one headerless layout, `nonce(12) || ciphertext || tag(16)`,
   with the caller's AAD:
   - AES-256-GCM is keyed by the DEK itself. That is exactly the .NET
     format, so every value the five ports have written decrypts, and every
     value this writes, they read.
   - ChaCha20-Poly1305 is keyed by a subkey derived from the DEK with the
     wrapping suite's SP 800-108 / HMAC-SHA-256 construction, so one key is
     never used by two different ciphers.

   Nothing in a value says which algorithm made it, so the caller must say
   so, and the library never guesses. A value decrypted under the wrong
   algorithm fails authentication. XChaCha20-Poly1305 and AES-GCM-SIV are
   left for later: CryptoKit and CNG ship neither.

6. **No crypto is hand-written.** Linux uses RustCrypto (`aes-gcm`,
   `chacha20poly1305`), macOS CryptoKit, Windows CNG. ChaCha20-Poly1305 is
   available on every supported platform, Windows Server 2022 included.
   CNG is expected to lack it on Windows 10 22H2 (build 19045) and LTSC
   2021 (build 19044), so Windows 10 is outside the support matrix for
   encrypt and decrypt, for both algorithms: AES-256-GCM calls are not
   refused there, but they are neither tested nor supported. The Windows
   implementation must confirm the missing provider on a Windows 10 host
   (spec §4.6).

7. **Isolated key memory wherever the OS offers it, opt-in by policy.**
   Linux uses `memfd_secret`, which removes the pages from the kernel's
   direct map. Windows uses a VBS enclave: keys and ciphers live in VTL1,
   beyond the process and the normal kernel. It needs Windows 11
   26100.2314+ or Server 2025+ and a separately signed enclave DLL, and
   lands as a second Windows milestone. macOS has no equivalent: there is
   no public API that hides user pages from the kernel, and the Secure
   Enclave can't hold symmetric keys for bulk AEAD. Both modes are opt-in
   because each has a cost (no hibernation; enclave transitions and OS
   requirements), and both fail closed when asked for and unavailable.

8. **Linux is the reference implementation and lands first.** The
   known-answer vectors come from an independent implementation (Node's
   OpenSSL, `docs/specs/aead-sessions-v1-vectors.mjs`), not from any
   platform's own code.

9. **A session belongs to the identity that opened it.** Who may use a KEK
   and trust a key file depends on the caller's account: the effective
   uid, gid and groups on Linux (key-file trust, `.tpmauth` group
   permissions), and on Windows the thread's effective token, which is the
   impersonated client's when a service acts on someone's behalf (the KEK's
   DACL, `KeyUseGroups`, key-file trust). A cached DEK must not let one
   identity skip the checks another identity passed. So a session's key is
   (caller identity, service, key file path), not just (service, path).
   A call from a different identity never finds another identity's
   session: it opens its own, with every check run for it. Each refresh
   re-runs the checks *as the session's identity*: on Windows the refresher
   impersonates a duplicate of the opener's token. On Linux the refresher
   runs with the process's credentials, and an attempt that finds them
   different from the session's identity fails, so a process that drops
   privileges stops using sessions opened before the drop within the
   suspension bound of decision 3.

10. **The library cannot be unloaded once it has background work.** The
   refresher runs library code on threads the caller never sees. A host
   that unloads the library (`dlclose`, `FreeLibrary`, .NET's
   `NativeLibrary.Free`) while one is pending would crash the process. So
   the library pins itself: Linux links with `-z nodelete`, so `dlclose`
   never unmaps it, and Windows pins the DLL
   (`GET_MODULE_HANDLE_EX_FLAG_PIN`) when the first session opens. A
   process that never encrypts or decrypts keeps today's unload behaviour
   on Windows. Threadpool callback-library binding alone is not enough: it
   protects a callback that is already running, not a timer still pending.

## Consequences

- The "Nothing is cached between calls" rule is narrowed, not dropped: it
  still holds for every call except `hkdfguard_encrypt` and
  `hkdfguard_decrypt`. The README's design-decisions section is updated to
  say so and point here.
- A key file's DEK sits in this process's memory while the process keeps
  using it, up to the idle timeout after the last call. That is already
  true today, in less protected memory, wherever the managed provider is
  used; for a caller that only ever wraps and unwraps, nothing changes.
- The ABI stays stateless for callers: there are no handles to leak, misuse
  or carry across `fork()`. The library owns all of the state, including
  the lifetime, concurrency and fork handling, and a forked child simply
  opens its own sessions on first use.
- Callers cannot tune a session's refresh interval, failure limit or memory
  requirements per call. Those are the administrator's, in the policy.
- Each call identifies its session by the caller's identity and the key
  file path as given, with no filesystem access while the session is
  cached. Two spellings of one path are two sessions: callers should use
  one spelling.
- A service that impersonates many clients (Windows), or a process that
  switches credentials, holds one session per identity, each counted
  against `max_sessions`. Such hosts may need a higher limit, up to the
  ceiling of 64; beyond that, new identities get `SESSION_LIMIT_REACHED`
  until older sessions go idle.
- On Windows a session holds a duplicate of its opener's token until the
  session ends. That keeps the client's logon session referenced for up to
  the idle timeout after its last call. Group changes to that account are
  seen at its next logon, as for any token today.
- Once a process has opened a session, the library stays loaded for the
  life of the process (Windows), or is never unmapped (Linux).
- Each library gains a background refresher (a thread, dispatch source or
  threadpool timer). Encrypt and decrypt never call a provider once the
  session is open, so a slow TPM or HSM adds latency only to the first call
  for a key file.
- Encryption budgets are per process. Two processes using the same DEK
  each count their own encryptions; deployments that encrypt more than
  2^31 times per key across a fleet must rotate by policy, as today.
- Ciphertext depends only on the DEK and the algorithm, not on the service
  or the provider, so a value opens under any wrapper of the same DEK, and
  AES-256-GCM values open in every port.
- New error band (`-112..-127`), new audit events, a new policy table
  (`[session]` or its platform equivalent), new fuzz targets and interop
  vectors on all three platforms.

## Alternatives considered

- **Keep it in each language binding.** Rejected: N implementations of the
  refresh and fail-closed policy, none of them able to lock or wipe memory
  the way native code can, and the DEK crosses the ABI on every refresh.
- **Explicit session handles (open, encrypt, decrypt, refresh, info,
  close).** The first draft of this ADR. Rejected: it hands callers a
  stateful object whose lifetime, threading and fork rules they must get
  right, and settings (refresh interval, failure limit) that belong to the
  administrator. One key file is one DEK, so the key file is already the
  natural identity of a session.
- **Unwrap per operation, no cache.** Keeps the old rule intact, but a TPM
  unwrap costs tens to hundreds of milliseconds; unusable for bulk data.
- **Hand the caller a locked buffer holding the DEK.** Moves the problem
  instead of solving it: the caller still runs the cipher, and its key
  schedule ends up in unprotected memory anyway.
- **A self-describing format with a version and algorithm header.** Would
  let decrypt work without being told the algorithm. Rejected for now: it
  is a second format beside the one every port already writes, and a bare
  value can't be told apart from a headerless one by its bytes (a random
  nonce begins with any header 1 time in 65,536). The caller names the
  algorithm instead.
- **Accept the `enc::v<n>::` prefix.** Rejected: the key-ring version is
  the ports' concept, not this library's. Callers strip it.
- **Key sessions by (service, path) alone, and rely on refresh failures.**
  Rejected: until the refresh catches up, any identity in the process uses
  a DEK another identity revealed, and on Windows a refresh running under
  the process token re-checks the wrong account entirely.
- **Refuse encrypt and decrypt while the thread is impersonating.**
  Simpler, but it breaks a deployment the Windows library already supports
  (a service acting for its clients), and does nothing for Linux
  credential changes.
- **Bind the service name into the ChaCha20-Poly1305 subkey.** Rejected: it
  would tie data to one wrapper. The same DEK may be wrapped by several
  KEKs (a native one and a cloud KMS) during a migration, and the data must
  open under all of them.
