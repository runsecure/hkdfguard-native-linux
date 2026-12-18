# ADR-0005: Encrypt and decrypt with a caller-held wrapped DEK

**Status:** Accepted; implemented in 0.9.4
**Date:** 2026-12-16, revised 2026-12-16 (caller-held wrapped keys replace
library-owned ephemeral keys; payloads record when their DEK was created;
re-wrapping), amended 2026-12-18 (budget entries below 2^16, decision 8;
event 1016, decision 12)
**Deciders:** HKDFGuard maintainers
**Amends:** [ADR-0003](0003-native-aead-sessions.md) decisions 1 and 2;
the wrapped-payload format (version 1, changed in place, decision 11)
**Specification:** [docs/specs/aead-sessions-v1.md](../specs/aead-sessions-v1.md)
§16 (wrapped-key sessions) and §17 (DEK age and re-wrapping)

## Context

ADR-0003 lets an application encrypt and decrypt without its DEK ever
crossing the C ABI, but only with a DEK that lives in a key file: the key
file path is the session's identity, and every refresh re-reads it.

The .NET, Go, Java, Node and Python libraries also need DEKs that aren't
provisioned as files: a fresh key per process, per job, per tenant or per
connection, created by the application at run time and rotated on the
application's own schedule. Today they have two options, and neither is
good:

- **`hkdfguard_generate_and_wrap_dek`, then `hkdfguard_unwrap_dek`.** The
  plaintext DEK crosses the ABI into managed memory, which nobody locks or
  keeps out of dumps, swap and crash reports. A heap captured in any of
  those then holds both the ciphertext and its key. This is the weakness
  ADR-0003 was written to remove.
- **Write the wrapped DEK to a key file, then use `hkdfguard_encrypt`.**
  The key file must be provisioned and pass `hkdfguard_open_file`'s trust
  checks, which a key made per job or per connection can't reasonably do.

Two earlier versions of this ADR had the library own the key: first as
caller-created keys named by a random identifier, then as keys the library
rotated and retired by itself. Both kept the only copy of the key inside
the library, so the library had to decide when it ended, and data
encrypted under it died with it. The calling applications need to know,
and to decide, how long a key lives. A key the caller holds in wrapped form
gives them that, and is a smaller change to the library.

## Decision

1. **The caller holds the key, wrapped; the library holds it unwrapped.**
   The application gets a key from the existing
   `hkdfguard_generate_and_wrap_dek(service, …)`, which returns only the
   wrapped payload: the DEK never crosses the ABI. It keeps the payload
   wherever it likes, and passes it to every encrypt and decrypt. The
   payload is safe in managed memory, in a dump, or on disk: it opens only
   through the service's KEK. Any valid DEK payload for the service works,
   including one made by `hkdfguard_wrap_dek` or read from a key file.

2. **Three new C functions.**

   ```c
   int hkdfguard_encrypt_wrapped(const char* service,
       const uint8_t* payload, int payload_len,
       int algorithm,
       const uint8_t* aad, int aad_len,
       const uint8_t* plaintext, int plaintext_len,
       char* out, int* out_len);
   int hkdfguard_decrypt_wrapped(const char* service,
       const uint8_t* payload, int payload_len,
       int algorithm,
       const uint8_t* aad, int aad_len,
       const char* value, int value_len,
       uint8_t* out, int* out_len);
   int hkdfguard_wrapped_key_release(const char* service,
       const uint8_t* payload, int payload_len);
   ```

   The first two are `hkdfguard_encrypt` and `hkdfguard_decrypt` with the
   payload in place of the key file path. The value format is ADR-0003's,
   unchanged. `hkdfguard_encrypt` and `hkdfguard_decrypt` are unchanged.

3. **The payload's fingerprint names the session.** A wrapped-key session
   is identified by (caller identity, service, payload), and found by the
   SHA-256 of the payload, then confirmed by comparing the payload bytes in
   full. The first call with a payload reveals its DEK into protected
   memory on ADR-0003's protected reveal path, running every check
   `hkdfguard_unwrap_dek` runs; later calls with the same bytes use the
   session without reaching a provider. A different payload, even one
   wrapping the same DEK, is a different session. The identity rule is
   ADR-0003 decision 9's: another identity presenting the same payload
   opens its own session, with every check run for it.

4. **Refresh, suspension, idle eviction and fork are ADR-0003's.** The
   session keeps a copy of the payload (it isn't secret) and every
   `refresh_seconds` unwraps it again through the provider chain, as a
   key-file session re-reads its file. Failures, suspension, the DEK
   commitment, hard expiry and fail-open behave as ADR-0003 and the
   specification write them. A revoked KEK, removed TPM key or tightened
   policy therefore stops a wrapped-key session within
   `refresh_seconds × (max_refresh_failures + 1)`, as it does a key-file
   session. There is no file, so there is no change detection.

   **Eviction loses nothing.** An idle session is wiped after
   `idle_seconds`, and a forked child never uses its parent's sessions; the
   next call with the payload reveals it again. The caller still has the
   key, so no eviction, suspension or restart of the library's state can
   destroy data.

5. **The caller decides how long a key lives, within the policy's age
   limits.** The payload records when its DEK was created, and the policy
   may bound how old a DEK may be (decision 11); otherwise the lifetime is
   the application's. To rotate, the application generates a new payload
   and uses it for new values; it keeps old payloads for as long as it needs to
   decrypt values sealed under them, and discards them after. A key is
   ephemeral when the application keeps its payload only in memory, and
   ends when the last copy is discarded and its session released or
   evicted. Where the key must not be recoverable after the process ends
   even from a copied payload, the service's KEK should use the ephemeral
   provider, whose KEK ends with the process.

6. **Release ends a session early.** `hkdfguard_wrapped_key_release` wipes
   the caller's session for the payload at once, if there is one, and
   returns `HKDFGUARD_OK` whether there was or not. It is optional: idle
   eviction ends every session eventually. It lets an application that uses
   many short-lived keys free their places promptly instead of waiting
   `idle_seconds`, and wipe a key as soon as it's done with it. A later
   call with the same payload simply reveals it again.

7. **A separate session limit.** Wrapped-key sessions are counted against
   a new `[session] max_wrapped_sessions` (default 16, 1 to 256), not
   against `max_sessions`, so per-job keys can't starve an application's
   key files, or the reverse. Administrators set it in `policy.toml` (on
   macOS and Windows, the matching policy value); the ceiling of 256 leaves
   room for a key per tenant or per connection. At the limit, after
   evicting idle sessions, an open returns
   `HKDFGUARD_ERR_SESSION_LIMIT_REACHED`. The wrapped-key part of the
   protected slab is not reserved in full: it grows in locked chunks as
   sessions open, so a process locks memory only for the sessions it
   actually holds.

8. **The encryption budget is ADR-0003's.** Budgets are counted per DEK
   and algorithm in the process-wide registry, and shared with any other
   session holding the same DEK. A payload's count survives eviction,
   release and reopening only once it has reached 2^16: below that, an
   entry no other session holds is dropped when its session ends, so a
   process using one wrapped key per object doesn't grow the registry for
   its whole life (amended 2026-12, `aead-sessions-v1.md` §8, which bounds
   what can go uncounted). At the limit, encrypt returns
   `HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED`; the remedy, a new key, is what
   the application's rotation already does.

9. **No new policy gate.** These functions grant
   nothing `hkdfguard_unwrap_dek` doesn't already grant: a caller who can
   use them could unwrap the same payload into its own memory. The KEK
   checks of the reveal are the access control, as for unwrap. Every
   failure uses an existing code: the payload's structural and
   authentication errors are `hkdfguard_unwrap_dek`'s
   (`PAYLOAD_MALFORMED`, `PAYLOAD_UNSUPPORTED`, `PAYLOAD_AUTH_FAILED`), and
   the rest mean what they mean for `hkdfguard_encrypt` and
   `hkdfguard_decrypt`. The only new codes are decision 11's age-limit
   codes, which apply to key files too.

10. **Audit uses the session events.** A wrapped-key session writes events
    1008–1012 and 2009–2011 as a key-file session does, with
    `key_source=payload` and the payload's `payload_sha256` (already a 1008
    field) in place of `key_file`. Release, like other session ends, is not
    audited. Refresh failures are audited with `op=session_refresh`, as for
    key files.

11. **Every payload records when its DEK was created, authenticated.** The
    library is pre-release, so the version 1 payload format changes in
    place, with no version 2 and no reading of the old layout. Payloads
    made by earlier builds fail with `PAYLOAD_MALFORMED` and must be
    wrapped again.

    - **The field.** `dek_created_at`, an unsigned 64-bit count of seconds
      since the Unix epoch (little-endian), placed after the nonce and
      before `ciphertext_len`. Like every header field it is bound into the
      wrapping key's derivation and authenticated as the AEAD's associated
      data, so changing it makes unwrap fail with `PAYLOAD_AUTH_FAILED`.
      Payloads grow by 8 bytes: `HKDFGUARD_WRAPPED_MAX_LEN` becomes 284 and
      `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` 510, and the smallest DEK payload
      140 bytes. Secret payloads (`hkdfguard_wrap_secret`) carry the field
      too, since they share the format; there it records when the secret
      was first wrapped.
    - **Set only internally, only on first wrap.** The library writes it
      from the host's wall clock (`CLOCK_REALTIME`; macOS and Windows,
      their equivalents) when a DEK is first wrapped, and at no other
      time. No function argument, CLI flag, policy setting or envelope
      field supplies it:
      - `hkdfguard_generate_and_wrap_dek`, `hkdfguard_wrap_dek`, the CLI's
        `wrap`, and a DEK wrapped from a delivery envelope are first wraps,
        and take the current time. A delivery envelope's `created_at` is
        not used. The library can't know how old a plaintext DEK handed to
        it really is, so a plaintext DEK always starts at "now"; a caller
        holding a plaintext DEK is outside the library's protection anyway.
      - `hkdfguard_rewrap_dek` (decision 12) is not a first wrap: it copies
        the value from the authenticated original payload unchanged.
      So the field is the DEK's age, and re-wrapping a DEK never resets
      it. A wrap whose clock reads before 2026-01-01 fails rather than
      stamp a DEK with a nonsensical age (an unset clock at boot).
    - **What it proves.** Nobody can change the time on an existing
      payload without the KEK. It is only as true as the host's clock when
      the payload was made, and a caller who can use the KEK outside the
      library (for example, one who can read an external-secret file) can
      forge a payload with any time. It is an authenticated claim from the
      host, not a trusted timestamp, and the docs say so. Nor does it bind
      a caller holding the plaintext DEK: one that may unwrap can unwrap
      the DEK and pass it to `hkdfguard_wrap_dek`, a first wrap, which
      stamps "now" (above). The limits below therefore bind stored payloads
      and cooperating callers, not a process that holds the DEK (amended
      2026-12).
    - **The age limits below measure `dek_created_at`,** so only a new DEK
      resets them. Re-wrapping a DEK under a new KEK leaves its age as it
      was.
    - **Two optional age limits,** in a new policy table, for DEK payloads
      (key files, wrapped-key sessions and `hkdfguard_unwrap_dek`):

      ```toml
      [payloads]
      # A DEK older than this can no longer encrypt; it still
      # decrypts. Prompts rotation without making data unreadable.
      encrypt_max_age_seconds = 2592000     # 30 days
      # A DEK older than this can't be used at all.
      max_age_seconds = 31536000            # 365 days
      ```

      Both are absent by default (no limit), and take 60 to 315360000 (ten
      years). Setting `encrypt_max_age_seconds` above `max_age_seconds`
      makes the policy invalid. Secret payloads are not limited: a
      password's rotation belongs to whatever issued it.
    - **Enforcement.**
      - Past `encrypt_max_age_seconds`, `hkdfguard_encrypt` and
        `hkdfguard_encrypt_wrapped` return the new
        `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` (-119). Decrypt continues.
        `hkdfguard_unwrap_dek` can't apply this limit, since the library
        doesn't know what the caller does with the DEK; the docs say so.
      - Past `max_age_seconds`, every use returns the new
        `HKDFGUARD_ERR_PAYLOAD_EXPIRED` (-120): `hkdfguard_unwrap_dek`,
        opening a session of either kind, and every encrypt and decrypt on
        an open one. An open session past the limit is ended and its keys
        wiped.
      - Sessions compute both deadlines when they open and at every
        refresh, and every encrypt and decrypt compares the wall clock
        with them, so a limit takes effect on time, not at the next
        refresh. A policy change applies from the next refresh.
      - With either limit set, a `dek_created_at` more than 300 seconds in the
        future is refused as `PAYLOAD_EXPIRED`, so a payload dated ahead
        can't escape the limits. With no limit set, `dek_created_at` is
        recorded and reported, never checked.
    - **Audit.** Event 1008 (and 1010) adds `dek_created_at`. A new event 2014
      (warning) records a payload refused or ended by an age limit:
      `service`, `key_file` or `payload_sha256`, `dek_created_at`, `limit`
      (`encrypt` or `max`), and `future=true` for a future-dated payload;
      written once per payload and limit per process.
    - **Rollback.** The limits bound how old a genuine payload can be when
      it is put back; they do not stop an older genuine payload from being
      used within them. The decision to have no rollback protection stands.

12. **Re-wrapping moves a DEK to the current KEK without exposing it or
    changing its age.**

    ```c
    int hkdfguard_rewrap_dek(const char* service,
        const uint8_t* payload, int payload_len,
        uint8_t* out, int* out_len);
    ```

    - It unwraps the payload on the protected reveal path, with every check
      `hkdfguard_unwrap_dek` makes, then wraps the same DEK under the
      service's current KEK, with the provider selection and checks of
      `hkdfguard_wrap_dek`, a new salt and a new nonce. It copies
      `dek_created_at` from the original. The DEK never crosses the ABI and
      never leaves protected memory.
    - The new payload differs from the old in every byte but the header's
      fixed fields, as every wrap does, and opens to the same DEK. Values
      encrypted under the DEK are unaffected.
    - Its purpose is KEK rotation and provider migration: moving DEKs to a
      new KEK, a replacement TPM or a new HSM so the old KEK can be retired
      (`retire_kek`), after which copies of the old payload stop opening.
      Re-wrapping under the same KEK changes nothing that matters, and the
      docs say so. It is not DEK rotation: that is a new DEK from
      `hkdfguard_generate_and_wrap_dek` and re-encrypting the data.
    - A payload past `max_age_seconds` returns `PAYLOAD_EXPIRED`; one past
      only `encrypt_max_age_seconds` can be re-wrapped, keeping its age.
    - `out` is sized with `HKDFGUARD_WRAPPED_MAX_LEN` and MUST NOT overlap
      `payload`. Every failure leaves `out` zeroed.
    - **For key files, a CLI command for deployers:**
      `hkdfguard rewrap --key-file|-kf <path> --service-name|-sn <name>`.
      It runs with the same hardening and role rules as `wrap` (under the
      production model, root or a deployer), reads the file with every
      check `hkdfguard_open_file` makes, calls `hkdfguard_rewrap_dek`, and
      replaces the file atomically with the same ownership, mode and
      directory rules `wrap` applies. Open key-file sessions see the new
      bytes at their next refresh and reopen to the same DEK; the
      encryption budget, counted per DEK, carries on once it has reached
      2^16 (decision 8).
    - **For in-memory payloads** the application calls the function
      itself, uses the new payload, and releases the old one's session
      (`hkdfguard_wrapped_key_release`). The two payloads share one budget
      while both sessions are open, and for good once it has reached 2^16.
    - **Audit.** A new event 1016 (info), DEK re-wrapped: `service`,
      `old_payload_sha256`, `payload_sha256`, `old_kek_fingerprint`,
      `kek_fingerprint`, `old_provider`, `provider`, `dek_created_at`, and
      `key_file` when the CLI did it, written only once the file is
      replaced. A re-wrap across providers is a warning (amended 2026-12,
      `aead-sessions-v1.md` §17.7). Failures are audited as the matching unwrap or wrap
      failure, with `op=hkdfguard_rewrap_dek`.

13. **Linux first, then macOS and Windows, as ADR-0003.** Each platform
    keeps wrapped-key sessions wherever it keeps key-file sessions: the
    protected slab (or `memfd_secret`) on Linux, and on Windows the VBS
    enclave when isolated mode is on.

## Consequences

- **ADR-0003 decision 1** ("two new C functions, and nothing else") now has
  three more beside it. The existing two are unchanged.
- **ADR-0003 decision 2** ("one key file, one session") gains a second
  session source: a payload passed in memory, identified by its bytes
  instead of a path.
- **ADR-0003 decision 3** applies unchanged, with the held payload in place
  of the file.
- **The ABI stays stateless for callers.** The payload is a value, not a
  handle: passing it again after an eviction just works, and nothing is
  ever closed. `release` is an optimisation.
- **The bindings own rotation.** Each binding offers a wrapped-key object
  holding the payload, with generate, encrypt, decrypt and a dispose that
  calls `release`, and leaves the rotation schedule to the application.
  Two earlier designs put that schedule in the library; this one doesn't.
- **Data lives as long as the payload and the KEK,** or until the
  payload passes `max_age_seconds` if the policy sets it. A value stays
  decryptable while any copy of its payload exists, the service's KEK can
  unwrap it, and the payload is within its age limit. An application
  that stores payloads makes its data durable; one that keeps them only in
  memory makes it ephemeral. The bindings' docs must say which they
  encourage.
- **Revocation reaches every key.** Every session re-checks its KEK each
  refresh, so revocation behaves exactly as for key files.
- **Provider load.** One unwrap per new payload, plus one per session per
  `refresh_seconds`. At the ceiling, 256 wrapped-key sessions refreshing
  every 60 seconds are about four TPM operations a second, continuously;
  most applications hold a few. A host that raises the limit should raise
  `refresh_seconds` with it if its provider is slow. An application that
  churns through payloads faster than it reuses them pays one provider
  call per payload.
- **Every call hashes its payload.** SHA-256 over at most 276 bytes is a
  fraction of a microsecond, small beside the AEAD, but measured in the
  benchmarks.
- **Per-object keys are possible** (a payload per job, tenant or
  connection) up to `max_wrapped_sessions` in use at once.
- **The payload is visible to the process.** Anyone who copies it from
  managed memory and can use the KEK as the same identity can unwrap it.
  That was already true of every payload the libraries handle; the DEK
  itself is never in managed memory.
- **Payloads are 8 bytes longer, and earlier test payloads must be
  wrapped again.** Bindings that size buffers with the header's constants
  pick up the new sizes; any that hard-coded 276 or 502 must change.
- **KEK rotation no longer strands DEKs.** `hkdfguard_rewrap_dek` and the
  CLI's `rewrap` move every DEK to a new KEK without the DEK leaving the
  library, after which the old KEK can be retired. The DEK's age goes with
  it.
- **Rotation can be enforced by policy** for key files and wrapped keys
  alike: `encrypt_max_age_seconds` makes applications rotate without
  losing data, and `max_age_seconds` retires keys outright. Both rely on
  the host's clock, and both bind stored payloads and the applications
  that follow them: a process that may unwrap can wrap the same DEK again
  as new (decision 11), so the limits schedule rotation rather than
  prevent an application from keeping a DEK.
- New behaviour tests (session identity by payload, release, the separate
  limit, refresh and revocation without a file, budget sharing across
  sessions of one DEK) and fuzz targets for the three functions.

## Alternatives considered

- **Caller-owned ephemeral keys named by a random identifier**, with create
  and destroy calls and an optional wrapped mode. The first version of this
  ADR. The only copy of the key was in the library, so the caller had to
  manage its lifetime through handles, and data died with the key.
- **Library-owned rotating keys**: one key set per identity and service,
  rotated every T and retired at 2T, with encrypt returning a key
  identifier. The second version. Simple for callers that don't care about
  key lifetimes, but the calling applications need to know and control
  them, and the library would have needed its own rotation, retirement and
  scheduler. Revocation reached existing keys only through an extra option.
- **Keep ephemeral DEKs in the language libraries.** No native work, but
  the DEK sits in unlocked, dumpable managed memory beside the data it
  protects. Acceptable only where dumps, swap and crash reports are outside
  the threat model.
- **Identify the session by SHA-256 alone, without comparing the bytes.**
  A collision is infeasible, but the comparison costs nothing measurable
  and removes the question.
- **A keyed fingerprint (HMAC under a per-process key) instead of
  SHA-256.** It would hide which payload a session holds from anyone who
  sees the index, but the payload is not secret and `payload_sha256` is
  already in the audit trail.
- **Count wrapped-key sessions against `max_sessions`.** One fewer setting,
  but an application using per-job keys could exhaust the places its key
  files need.
- **A version 2 payload format for `dek_created_at`,** with version 1 still
  read. Unnecessary: the library is pre-release, and the only payloads in
  existence are test payloads, which can be wrapped again.
- **A trusted timestamp** (a TPM-attested clock, or an RFC 3161
  timestamp authority). Stronger against a wrong or hostile host clock,
  but it adds an attestation or network step to every wrap, and the host's
  clock is already trusted for everything else the library times.
- **The application stores the creation time beside the payload.** No
  format change, but the time is unauthenticated, and the library could
  not enforce a limit on it.
- **One age limit that stops encrypt and decrypt together.** Simpler, but
  a limit meant to force rotation would also make existing data
  unreadable. Two limits separate "rotate now" from "retire".
- **Let callers supply `dek_created_at`** (from a delivery envelope's
  `created_at`, or to keep a plaintext DEK's age when wrapping it again).
  Rejected by the maintainers: the time is set only by the library, only
  on first wrap, so no caller can make a DEK look younger or older than
  the library observed.
- **A re-wrap that resets the time.** It would let anyone allowed to
  re-wrap reset a DEK's age, and the age limits would measure the last
  re-wrap instead of the DEK.
- **Separate re-wrap functions for key files and in-memory payloads.**
  A key file is a payload on disk, so one library function serves both;
  the file handling belongs to the CLI, under the deployer rules that
  already govern writing key files.
- **Read-only age functions** (`hkdfguard_wrapped_key_info` and
  `hkdfguard_key_file_info`, each returning a payload's authenticated
  `dek_created_at` through an open session), so an application could
  rotate on its own schedule before a limit refuses it. Considered and
  not adopted at this time: the maintainers are undecided between
  exposing a DEK's age to applications through the ABI and recording it
  only in the audit trail, where event 2014 already records a DEK refused
  or ended by an age limit. Until that is decided, applications learn
  that a DEK has aged out from `KEY_ROTATION_REQUIRED` and
  `PAYLOAD_EXPIRED`. Adding the functions later is additive.
- **Age limits for secret payloads.** Left out: a secret's lifetime is set
  by whatever issued the password, and refusing an old one would lock an
  application out of a vault or certificate it still needs.
- **A policy list of services allowed to use wrapped-key sessions**, as the
  earlier versions had for ephemeral keys. Dropped: these functions grant
  no capability beyond `hkdfguard_unwrap_dek`, and the earlier reason, data
  lost when the library's key ended, no longer applies.
- **No release function.** Simpler, but an application using many short
  keys would hold every place for `idle_seconds` after it finished, and
  could not wipe a key when it chose to.
- **A ceiling of 64, as for key files.** Too low for an application that
  keeps a key per tenant or per connection.
- **Let the CLI's `decrypt` take a payload (`--payload-file`,
  `--payload-stdin`).** Rejected by the maintainers: the CLI decrypts with
  key files only. A payload held by an application is that application's
  to use through the library.
- **Name the session through `hkdfguard_encrypt`'s path argument.**
  Rejected: the path's trust checks, caching rules and relative-path
  handling would all need exceptions.
