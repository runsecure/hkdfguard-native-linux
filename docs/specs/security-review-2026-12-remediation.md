# Specification: resolving the December 2026 security review findings

**Status:** Draft for maintainer decision, then implementation · **Date:** 2026-12-17
**Source:** the read-only security review of branch `feature/AddEphemeralKeys` at commit `e0789e1` (2026-12-17)
**Applies to:** hkdfguard-native-linux. Three items amend the shared specs (§9); the Mac and Windows copies follow the canonical copy as usual.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

The review found nothing Critical, High or Medium. It found 17 Low findings (F1–F17) and a
set of informational notes (N1–N14). This document says what changes to make for each one,
how to prove the change, and which documents to update.

Every finding was established by reading the code. None has been reproduced by a test.
So each item below starts with a reproduction: a test that fails on the current code. If
the reproduction cannot be made to fail, stop and report it; do not make the change.

In scope:

- a required behaviour for each of F1–F17 (§4–§7);
- the informational notes that warrant a code or documentation change (§8);
- amendments to `aead-sessions-v1.md` and `dek-delivery-v1.md` (§9);
- test conventions for this host (§10).

Out of scope, by earlier decision, and not to be reopened here:

- rollback protection for payloads (declined 2026-10-29);
- cross-platform payload parity or compatibility;
- a payload "version 2". The library is unreleased: formats change in place.

Six items need a maintainer decision before work starts. They are collected in §3, each
with a recommendation. The rest of the document is written as if each recommendation is
accepted.

---

## 2. Order of work

The work is grouped by the code it touches, so that each group is one coherent change
and one commit. The informational notes that need code changes (§8) are placed in the
group that already touches their code. Sections 4–8 keep describing each item on its
own; this table says which group carries it.

| Group | Area | Items | Decisions needed | Depends on |
|---|---|---|---|---|
| A | CLI key-file handling (`src/bin/hkdfguard.rs`, `src/rewrap.rs`) | F1, F9, N5, F17, N9 | D1, D2 | none |
| B | Provider chain and policy choice (`src/provider/external_secret.rs`, `src/provider/tpm2.rs`, `src/provider/mod.rs`, `src/policy.rs`) | F2, F3, F4, F7, N4, N6, N7 | D3, D6 | A (for F7) |
| C | AEAD sessions (`src/aead/`) | F5, F6 | D4 | none |
| D | Delivery and audit transport (`src/delivery/`, `src/audit.rs`, `src/crypto.rs`) | F8, F10, N2, N3 | D5 | none |
| E | Secure memory and PKCS#11 (`src/secure_pages.rs`, `src/provider/pkcs11.rs`) | F11, F16, N10 | none | none |
| F | File trust (`src/key_dir.rs`, `src/secure_file.rs`, `src/security_model.rs`) | F12, N8; F13, F14, F15 only if reproduced | §11 Q2 (F15) | none |
| G | Documents, release and shared specifications | N1, N11, N12, §9 amendments, the Mac and Windows ports of F5–F8 | none | A, B, C, D |

**Why the notes sit where they do.**

- A: F17 rewrites `publish_key_file`, after which F9 commits event 1016, so the two
  belong in one change. N9 is another unsafe cleanup of a file the CLI just created.
- B: F7 changes `for_unwrap`, where N4 reorders the policy refusals. N6 and N7 are TPM
  and provider-logging changes in the files F3 touches.
- D: N2 and N3 keep delivery's secrets in protected memory, beside F8's replay change.
- E: F11 and F16 are both lock state that outlives the event it guarded: a lock
  inherited locked across `fork`, and a latch cleared by a stale PIN. N10 is the other
  PKCS#11 change.
- F: N8 is a lock-file defect in key directories, the area of F12.

**Order.**

1. A first: the `rewrap` command is the only finding that can lose keys with no
   attacker.
2. B after A. F7 adds a field to event 1016, which F9 moves from the library into a
   pending value the CLI commits; F7 is done after A has landed, so the field is added
   where 1016 is finally written.
3. C, D and E are independent of A and B and of each other, and may run alongside B.
4. F once its reproductions are settled. F13, F14 and F15 were not checked against the
   source by the lead reviewer and may not reproduce (§11 Q3).
5. G last, since it documents the behaviour the other groups change.

A group may start once the decisions in its row are settled: D1 and D2 for A; D3 to D6
are needed only by their own groups. Within a group each item still starts with a
reproduction that fails on the current code (§1, §10).

---

## 3. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| D1 | The README and `docs/usage.md` describe rotation as "provision the new KEK, re-wrap, retire the old KEK". `retire` deletes only the KEK the service resolves to now (`src/lib.rs:173-190`), and TPM2 and PKCS#11 hold one KEK per service. So the procedure cannot be followed on one provider, and after a move between providers `retire` cannot reach the old KEK. Should `retire` learn to delete a KEK on a named, non-current provider? | Not in this work. Correct the documents to what the commands do today (F1), and treat "retire a KEK on a provider the service has moved off" as a separate feature request. |
| D2 | Should a same-KEK `rewrap` with no `--fingerprint` exit 1 (F1)? It makes a loop over key files fail loudly when the new KEK was never created, but it also fails a re-run over files already done unless the caller passes `--fingerprint`. | Yes, exit 1. A caller who wants idempotent re-runs passes `--fingerprint`. |
| D3 | Should a TPM key directory, or a conventional secret mount, that this process may not look into (`EACCES`) stop the chain instead of reading as "not this service's" (F2, F3)? The TPM code chose the current behaviour deliberately. | Keep `EACCES` as absent for an unpinned service, but say so in the README and raise the log line from debug to a once-per-process warning. Every other error stops the chain. |
| D4 | May a budget entry be dropped when its last session ends and it has counted fewer than 2^16 encryptions (F5)? This relaxes "the counter outlives the sessions" in `aead-sessions-v1.md` §8. | Yes. F5 gives the bound on what can go uncounted. |
| D5 | Should the delivery replay check also refuse an envelope older than the newest one accepted (F8)? A sender whose clock runs ahead, within S, would then shut out correctly dated envelopes for at most S seconds. `dek-delivery-v1.md` §5.3 chose the current rule to avoid exactly that. | Yes. The lockout is bounded by S and ends by itself; the alternative is that an older, never-delivered envelope can replace a newer DEK. If declined, document the exception in §5.3 instead. |
| D6 | Should the policy file require an end marker so that a truncated file cannot parse (F4)? | No. Require a stable read (F4) and document atomic replacement. An end marker in a hand-edited file causes more outages than it prevents. |

Group B went ahead on the recommendations for D3 and D6.

---

## 4. The `rewrap` command (group A)

### F1. `rewrap` succeeds when nothing changed, and the destination cannot be named

**Where:** `src/bin/hkdfguard.rs:2248-2290` (`run_rewrap`), `:668-692` (`parse_rewrap`).

**Problem.** `rewrap` wraps under whatever KEK the service resolves to, prints both
fingerprints and exits 0 without comparing them. `--fingerprint` is refused. If the new
KEK was never created, the command is a no-op that looks like success, and the operator's
next step is `retire`.

**Required behaviour.**

1. `rewrap` MUST accept `--fingerprint | -fp <64 hex>`, at most once: the KEK the key
   file must be under when the command returns.
2. Before calling the library's re-wrap, the CLI MUST read the service's current KEK
   fingerprint (`hkdfguard_kek_fingerprint`) and the fingerprint in the key file's
   payload.
3. If `--fingerprint` is given and differs from the current KEK's, the CLI MUST exit 1
   without calling the provider to unwrap or wrap, and without touching the file.
4. If the payload's fingerprint equals the current KEK's, the CLI MUST NOT re-wrap, MUST
   NOT touch the file and MUST NOT cause event 1016. It prints one line saying the file
   is unchanged and already under that KEK. It exits 0 if `--fingerprint` was given (and
   so matched), and 1 otherwise, with a message that names `provision` and
   `--fingerprint`.
5. After the library returns the new payload, and before publishing, the CLI MUST check
   that the new payload's fingerprint equals the one read in step 2, and `--fingerprint`
   if given. A difference (the KEK changed between the two calls) is exit 1 with the file
   untouched.
6. `hkdfguard_rewrap_dek` is unchanged: a same-KEK re-wrap through the C ABI stays
   allowed (`aead-sessions-v1.md` §17.5).

**Tests.**

- Same KEK, no `--fingerprint`: exit 1, file bytes and inode unchanged, no event 1016.
- Same KEK, matching `--fingerprint`: exit 0, "unchanged", file untouched, no event 1016.
- `--fingerprint` naming another KEK: exit 1, no provider unwrap (count provider calls
  through the existing seam), file untouched.
- A real move between two providers with and without `--fingerprint`: exit 0, new
  fingerprint in the file and in the printed line.
- `-fp` given twice, or with a value that is not 64 hex characters: exit 2.

**Documents.** README "Rotating or moving a KEK", `docs/usage.md` `rewrap`, the man page
and the usage text: describe `--fingerprint`, say that `rewrap` refuses a no-op, and
replace the rotation procedure with one that matches D1. State plainly that retiring the
current KEK makes every payload under it unrecoverable, and that the two fingerprints in
`rewrap`'s output line must differ before any `retire`.

### F9. Event 1016 is written before the key file is replaced

**Where:** `src/rewrap.rs:141-143`; `src/bin/hkdfguard.rs:2269-2277`, `:2543-2548`.

**Problem.** The library emits 1016 with `result=OK` and the key file's path, then the
CLI stages and publishes the file. Any failure in between leaves an audit record for a
payload that exists nowhere. A non-root deployer re-wrapping a root-owned key file is
expected to fail at `fchown` every time, after a provider unwrap and wrap.

**Required behaviour.**

1. `admin::rewrap_key_file_payload` MUST NOT emit 1016. It returns the new payload with a
   value that emits 1016 when committed, as `PendingDelivery::commit` does for event
   1015. The CLI commits it only after `publish_key_file` has returned success.
2. If staging or publishing fails after the library re-wrapped, the CLI MUST write the
   existing operation-failed event for the re-wrap operation, naming the key file.
3. Before any provider call, the CLI MUST check that it can give the new file the old
   file's owner and group: the caller is root, or both the old file's owner is the
   caller's euid and the old file's gid is the caller's egid or one of its supplementary
   groups (`getgroups`). Staging changes the group as well as the owner
   (`stage_key_file_owned`, the second `fchown`), and a non-root owner outside the
   file's group fails there after the provider unwrap and wrap. Otherwise exit 1 with a
   message saying who must run the command.
4. `hkdfguard_rewrap_dek` called through the C ABI keeps emitting 1016 where it does now:
   the library cannot know what the caller does with the payload.

**Tests.** Force a publish failure through the existing staging seam (or a full
filesystem in a temp mount): no 1016, one failure event, file unchanged. These need a
real KEK move, since a same-KEK `rewrap` now stops before the library (F1); the CLI
tests move a service from an external secret to a SoftHSM2 token. The owner and group
pre-check cannot be driven end to end without root, which is needed to make a file owned
by another uid or group; it is unit-tested on the decision itself. Non-root caller,
file owned by another uid: exit 1 and zero provider calls. Non-root caller who owns the
file, file's gid a group the caller is not in: exit 1 and zero provider calls.

### N5. `rewrap` does not keep the file's mode as documented

**Where:** `src/bin/hkdfguard.rs:2264-2266`.

**Problem.** This is a behaviour defect, not only a documentation one. The new mode is
chosen between two constants by the old file's group-read bit: `KEY_FILE_GROUP_MODE`
(`0640`) if set, `KEY_FILE_MODE` (`0600`) otherwise. So a `0400` file comes back `0600`
and a `0440` file comes back `0640`: `rewrap` grants the owner write access the
administrator had removed.

**Required behaviour.** The new file's mode MUST be the old file's permission bits
restricted to owner read/write and group read (`old & 0o640`, with owner read always
set). So `0400` stays `0400` and `0440` stays `0440`; bits for "other" and group write
are dropped, never added. Documents that say "keeps its owner, group and mode" MUST say
which bits are dropped. `aead-sessions-v1.md` §17.6 step 4 is amended to match (§9).

**Tests.** One case per starting mode: 0400, 0440, 0600, 0640, 0644, 0660. A `0660` file
never reaches the mode rule: `hkdfguard_open_file` refuses a group-writable key file as
`FILE_UNTRUSTED`, so its case asserts that refusal and an untouched file.

---

## 5. Outages that weaken a choice (group B)

The provider chain's rule is that only a provider that truly holds no key for the service
moves the walk on. F2 and F3 are places where an error is read as "holds no key".

### F2. External secret: an error is read as "not provisioned"

**Where:** `src/provider/external_secret.rs:277-281`, `:464-470`, `:552-556`.

**Required behaviour.**

1. `read_key` MUST return `Ok(None)` only when `<mount>/<service>` itself does not exist
   (`ENOENT` or `ENOTDIR` from `symlink_metadata`).
2. When the entry exists but opening the resolved target fails with `ENOENT`, the
   provider MUST resolve the path again and retry, up to three attempts in total. This
   covers a Kubernetes Secret update that removed the old `..<timestamp>` directory
   between resolution and open. If the last attempt still fails, the result is
   `Error::Provider`, never `Ok(None)`. Each retry MUST repeat the whole resolution and
   every check on it (`check_dir_chain` on the target's directory, `open_checked`,
   `verify_opened`), not only the open: the new target is a different directory and has
   not been judged.
3. `resolve_dir` MUST treat a conventional mount as absent only for `ENOENT` and
   `ENOTDIR`, and for `EACCES` per D3. Any other `stat` error (`ENOTCONN`, `EIO`,
   `ESTALE`, …) is `Backend::Refused` with the path and the error.

**Tests.**

- A seam between resolution and open that unlinks the target and repoints the `..data`
  link: the read succeeds with the new key.
- The same seam with the entry left dangling: `Error::Provider`, `kek_exists` is an
  error, and `create_kek` creates nothing on a later provider.
- `resolve_dir` given a path whose `stat` fails with an error other than the three named
  (injected through a seam; a real dead FUSE mount is not available on this host):
  `Refused`.

**Reproduction result (2026-12-17).** All four failed on the old code. With the target
swapped between resolution and open, `read_key` said the service had no key. A dangling
entry was `Ok(None)`, and `create_kek` then made a key on Ephemeral. `EIO` on a
conventional mount was skipped as absent. The tests are in
`src/provider/external_secret.rs`.

### F3. TPM: a key directory that can't be seen reads as "not this service's"

**Where:** `src/provider/tpm2.rs:167-178`, `:888-899`.

**Required behaviour (per D3).**

1. `NotFound` and `ENOTDIR` keep their meaning.
2. `EACCES` keeps its meaning for an unpinned service, but the log line becomes a
   once-per-process warning naming the directory, and the fallback audit event that
   follows MUST carry the reason.
3. README (near line 561) and `docs/configuration.md` MUST state both cases, say that an
   unpinned service then uses the next provider in the order, and recommend
   `tpm.pinned_names` for any service whose key must stay in the TPM.

**Tests.** Key directory removed, service unpinned: the wrap uses the next provider and
the fallback event is written. Same with the service pinned: the call fails and nothing
is created elsewhere. (Both exist in part; extend them to assert the audit record.)

**Reproduction result (2026-12-17).** The tests make the key directory unreadable
(`EACCES`) rather than removing it, because that is the case D3 keeps as absent. In the
unpinned case, the old fallback record said only `TPM2: not present`; it now names the
directory and the error. The pinned case already failed closed, as expected, and is kept
as a regression test. Both tests use the no-device TPM provider, so they never open the
host's TPM.

### F4. A policy file caught mid-write can parse as a weaker policy

**Where:** `src/policy.rs:1605-1668` (`read_from_disk`), `:176-218` (`PolicyFile`).

**Problem.** Only `[selection]` is required. A prefix of a valid file is often a valid
file without its pins or age limits.

**Required behaviour (per D6).**

1. `read_from_disk` MUST take the opened file's device, inode, size, mtime and ctime
   before reading and again after, and MUST accept the contents only if all five are
   equal and the number of bytes read equals the size. Otherwise it reads again, up to
   three attempts, then fails as `POLICY_INVALID`.
2. This narrows the window; it does not close it for a writer that pauses between two
   writes, nor on a filesystem with coarse timestamps, where a rewrite to the same size
   within one timestamp tick leaves all five values equal. The documents MUST say that
   the policy file is to be replaced atomically (write a temporary file in
   `/etc/hkdfguard`, `fsync`, rename), and SHOULD show the commands.

**Tests.** A seam that appends to the file during the read: the first read is rejected
and the second accepted. A seam that changes it on every read: `POLICY_INVALID`.

**Reproduction result (2026-12-17).** Both failed on the old code. The appended-to file
was parsed from its prefix, without its age limit (1 s where the whole file says 7 ms).
The file that changed on every read was accepted.

---

## 6. Sessions, age limits and re-wrapping (groups B and C)

### F5. The encryption-budget registry grows without bound

**Where:** `src/aead/keys.rs:81-98` (`Budgets`); `reveal_new` in `src/aead/cache.rs`.

**Problem.** Opening a session adds two entries (AES-256-GCM and ChaCha20-Poly1305) that
are never freed. A process that uses one wrapped key per object grows by two entries per
object for its whole life.

**Required behaviour (per D4).**

1. A budget entry MUST be created at the first encryption with that key and algorithm,
   not when a session opens. A session that only decrypts creates none.
2. When a session ends, each of its entries MUST be removed from the registry if no other
   live session shares it and its count is below 2^16.
3. An entry at or above 2^16 is kept for the life of the process, as now.
4. The limit, the warning threshold and events 1011 and 2010 are unchanged.

#### Design note

Entries are keyed by `budget_id(budget_key, dek)` (`src/aead/cache.rs:935-936`), not by
session, so sessions with the same DEK share one entry; "no other live session shares
it" therefore means no other holder of the entry's `Arc`. With step 1 a session holds,
per algorithm, a slot filled on its first encryption (for example a `OnceLock<Arc<Budget>>`)
instead of an `Arc` taken at open. Removal at session end MUST be decided under the
registry lock, from the `Arc`'s strong count and the entry's count, so that no other
session can be taking the same entry at that moment. The registry lock is taken once
per session and algorithm, at the first encryption, not on every encryption.

#### Bound on what goes uncounted

An entry is dropped only with fewer than 2^16 encryptions counted. To leave 2^31
encryptions uncounted for one key, a process must open and end sessions for it more than
2^15 times, each just under the threshold. The limit of 2^31 keeps a further factor of
two below the SP 800-38D bound. `aead-sessions-v1.md` §8 is amended to say this (§9).

**Tests.**

- Open, decrypt and release 100,000 distinct wrapped keys: the registry is empty at the
  end.
- Encrypt once with each of 100,000 keys and release: empty.
- One key, 2^16 encryptions (lowered through the budget seam), released and reopened: the
  count carries on.
- Two sessions sharing a DEK, one ended: the entry stays.

**Reproduction result (2026-12-17).** Both size tests failed on the old code. 10,000
wrapped keys, decrypted or encrypted once and released, left 20,000 entries: two per
session, from the open. The tests now use 2,000 keys rather than 100,000. The test
build's audit capture keeps every record in memory, and 100,000 keys made the four tests
take 50 seconds; any growth shows as well with 2,000. The keep threshold is lowered
through a new seam (`keys::seam::set_keep_at`). Two older tests relied on a small count
outliving its session, and now set it explicitly. The tests are in
`src/aead/tests/budgets.rs`.

### F6. A tightened age limit never reaches a session whose refresh is failing

**Where:** `src/aead/refresh.rs:215-290` (`finish`).

**Problem.** `refresh_ns`, `idle_ns` and `max_failures` are applied from the policy the
attempt read, whatever its outcome. `k.ages` is applied only when the DEK was revealed.
With `max_refresh_failures = 0` a session whose provider is down keeps its old age limits
for ever.

**Required behaviour.**

1. When an attempt read the policy (`settings` is `Some`), `k.ages` MUST be set from it
   for every outcome, in the same block as the other settings.
2. After setting it, the session's own `dek_created_at` MUST be checked against the new
   limits with `dek_age::check`. Past `max_age_seconds` ends the session exactly as
   `Outcome::Expired` does, with event 2014. Past `encrypt_max_age_seconds` needs nothing
   more, provided the encrypt path reads `k.ages` on each call; confirm that it does.
3. When the policy could not be read, the old limits stay, as the other settings do.

**Tests.** A fail-open session with refresh failures injected: lower `max_age_seconds`
below the DEK's age, step the refresher once, and the next encrypt and decrypt return
`PAYLOAD_EXPIRED`. The same for `encrypt_max_age_seconds` and `KEY_ROTATION_REQUIRED`,
with decrypt still working.

**Reproduction result (2026-12-17).** Both failed on the old code. After the failed
refresh, the session was still active and its encrypt succeeded. With the fix, the
lowered `max_age_seconds` ends the session at the refresh, with event 2014
`op=session_refresh`. The encrypt path was confirmed to read `k.ages` on every call
(`src/aead/mod.rs`, `with_key`). The tests are in `src/aead/tests/ages.rs`.

### F7. Re-wrapping can make a forged lower-provider payload genuine

**Where:** `src/rewrap.rs`; `src/provider/mod.rs:788-815` (`for_unwrap`);
`src/audit.rs:334-345`.

**Problem.** While `selection.allow_unwrap_from_lower_provider = true`, a payload made
with only the lower provider's key is accepted. Re-wrapping one turns it into a payload
under the stronger KEK, with its chosen DEK and `dek_created_at`, which stays valid after
the flag is turned off. Accepting such payloads is the flag's purpose; what is missing is
a record and a warning.

**Required behaviour.**

1. Event 1016 MUST carry `old_provider=` as well as `provider=`. When they differ, its
   severity MUST be Warning.
2. While the flag is on, the library MUST log one warning per process the first time a
   lower-provider payload is unwrapped or re-wrapped, saying that the flag is a migration
   aid and should be turned off.
3. README and `docs/configuration.md` MUST say: turn the flag on only for the migration,
   review every 1016 with differing providers against the list of key files that were
   meant to move, and turn it off.

**Tests.** A re-wrap across providers writes 1016 with both fields at Warning; one on the
same provider writes it at Info.

**Reproduction result (2026-12-17).** On the old code, 1016 had no `old_provider` and was
Info on a move, and no warning was logged when the flag let a lower-provider payload
through. A third test checks that the warning is logged once, not once per payload.

---

## 7. Remaining findings (groups A, D, E and F)

### F8. Delivery: an older envelope is accepted after a newer one

**Where:** `src/delivery/files.rs:193-218` (`accept`); `dek-delivery-v1.md` §5.3.

**Problem.** The floor rises to `min(created_at, now)`. If envelope B, dated up to S
ahead of the host's clock, is accepted, the floor stops at `now`. An older envelope A,
never delivered and dated between that floor and B's `created_at`, is still accepted
afterwards and replaces B's DEK. §5.3 states the floor rule and its reason but not this
consequence.

**Required behaviour (per D5).** An envelope MUST also be refused, as
`ENVELOPE_REPLAYED`, when its `created_at` is earlier than the latest `created_at` in
`entries`. Equal times are accepted (the ID check still applies). Nothing else in the
state or its file format changes: the newest accepted envelope is always in `entries`
until the floor passes it.

**Tests.** Unit tests on `accept`: A after B as above is refused; an envelope dated after
B is accepted; a correctly dated envelope is refused until the host clock passes B's
time and accepted after. Extend the delivery vectors if they cover replay state.

**Reproduction result (2026-12-17).** Both unit tests failed on the old code. After B
(dated 300 seconds ahead), an envelope dated 1,200 was accepted above the floor of
1,000. The new refusal is its own reason, `Replay::BeforeANewerOne`, still
`ENVELOPE_REPLAYED`. Its message names the time at which deliveries resume. The earlier
review's R4 regression test (`delivery::review`) asserted the behaviour D5 reverses: a
correctly dated envelope accepted after a fast one. It now asserts the bounded lockout,
and keeps R4's other checks. The delivery vectors do not cover replay state.

### F10. Audit records are lost on a stream-type log socket

**Where:** `src/audit.rs:1152-1159` (`send_to`).

**Required behaviour.**

1. When the datagram send fails with `EPROTOTYPE`, the record MUST be sent over a
   `SOCK_STREAM` connection to the same path: non-blocking connect, one write of the
   frame followed by a NUL byte, close. No connection is kept between records, so there
   is nothing to inherit across `fork`.
2. The socket type that worked is remembered per process and tried first.
3. Nothing here may block the audited call. A connect or write that would block counts
   as a dropped record, reported by `audit_dropped` as now.

**Tests.** `send_to` against a stream listener the test binds: the record arrives, NUL
terminated. Against a listener whose backlog is full: returns `false` at once.

**Reproduction result (2026-12-17).** The stream test failed on the old code: `send_to`
returned `false`. The full-backlog test passes either way, and guards the fix. The
connection uses `libc` directly, because `std` has no non-blocking connect. Its `unsafe`
blocks are listed in `docs/unsafe-audit.md`.

### F11. A fork during a secretmem mapping leaves stale state in the child

**Where:** `src/secure_pages.rs:292-349`.

**Problem.** A child forked inside the window inherits non-zero `PENDING_SECRETMEM_*`
and a locked `SECRETMEM_MAPPING`. The handler unmaps the range but leaves both. A child
of that child unmaps the same address again, which may by then be another mapping, and
the first child's next secretmem mapping waits for ever on the mutex.

**Required behaviour.**

1. The `pthread_atfork` child handler MUST store zero to both pending statics after its
   `munmap`.
2. The one-at-a-time lock MUST be one the child handler can reset: an atomic flag, taken
   with compare-and-swap and a yield loop, which the handler stores as free. A
   `std::sync::Mutex` copied locked into a child cannot be released there.
3. The handler stays async-signal-safe: atomic loads and stores and at most one `munmap`.

**Tests.** Extend the existing `fork_in_secretmem_window` seam: the child asserts both
statics are zero, makes a secretmem mapping of its own with a timeout, and forks again;
the grandchild's mappings are intact. Run only where `memfd_secret` is available; skip
with a message otherwise.

**Reproduction result (2026-12-17).** The test failed on the old code, and `memfd_secret`
is available on this host. The child hung on the mapping lock it inherited held, and its
10-second alarm killed it. A second check proved that the pending-range clearing is also
required, not only the lock reset. With the lock reset but the range left pending, the
child reported the range still pending, and a grandchild's fork handler unmapped a
mapping the child had made at that address (report `0xa`). The grandchild check runs
before the child's own secretmem mapping, which would otherwise clear the stale range
and hide it.

### F12. Key and delivery directories are canonicalized, then checked

**Where:** `src/key_dir.rs:69-86` (`checked`); callers in `src/provider/tpm2.rs:463` and
the delivery directory.

**Required behaviour.** `checked` MUST resolve the configured path with
`secure_file::resolve_trusted` under the key owner's trust, as `check_location` does for
reads, and then apply `check_dir_chain` to the result. `std::fs::canonicalize` MUST NOT
be used on a path whose components have not been judged. Error messages keep their
present wording.

**Tests.** A configured path with a symbolic link owned by an untrusted uid in a shared
ancestor is refused for writes as it already is for reads. An absent directory still
gives the "does not exist" message with the how-to-create text.

### F13. Hard links in a shared sticky directory (not verified by the lead reviewer)

**Where:** `src/secure_file.rs:242-266` (`judge_dir`), `:373-406`
(`check_link_in_shared_dir`).

**Claim to reproduce first.** In a sticky directory on a read-only mount that other users
write through another mount, a user can hard-link a file that passes the owner and mode
checks into the directory under the name this library opens. The symbolic-link case is
handled; a hard link has the target's own owner. `fs.protected_hardlinks=1` prevents it
for files the user cannot read and write; the reproduction needs it off, or a file the
user may link.

**Required behaviour, if reproduced.** A regular file opened directly in a directory for
which `check_link_in_shared_dir`'s `shared` test is true MUST have a link count of 1,
taken from the opened descriptor. Files reached through a trusted-owner link into a
directory that is not shared (a Kubernetes Secret's `..<timestamp>` directory) are
unaffected.

**Tests.** The reproduction, then the refusal; a normal Secret-volume layout still opens.

**Result: not reproduced; closed (§11 Q3).** With `fs.protected_hardlinks=1`, the
default here and on every supported distribution, the kernel lets a user link only a
file they own or can both read and write. A file they own fails the owner check, and
one they can write fails the mode or ACL check, so no file that passes can be planted.
On the test host `ln` of root's `0644` files on the same filesystem fails with `EPERM`.
Turning the sysctl off, and making the two mounts, need root. No change was made.

### F14. The FUSE check covers the file but not its directories (not verified)

**Where:** `src/secure_file.rs:573-612` (`check_filesystem`) and the directory walk in
`resolve_trusted` / `check_dir_chain`.

**Required behaviour.** Every directory the walk judges MUST pass the same rule as the
final file: if `statfs` says FUSE, its server (from `self/mountinfo`) must be a uid the
trust accepts, or the hypervisor. `mountinfo` is read at most once per walk, and not at
all when no component is on FUSE.

**Tests.** `fuse_server` already has table tests. Add a walk test with an injected
`statfs` result for one ancestor. The real-mount test that exists for files (it needs
`fusermount`) is extended to a directory where the host allows it.

**Result: reproduced and fixed.** `judge_dir` never asked which filesystem a directory
was on. With a seam reporting an ancestor as FUSE served by an untrusted uid, the walk
accepted it. Every directory judged now gets the file rule first, as `DirProblem::Fuse`.
`mountinfo` is read once per walk, and not at all off FUSE. The real-mount test also
judges the mount's own directory; the test host has no readable FUSE file, so it skips
there.

### F15. Deployer membership trusts the account databases unexamined (not verified)

**Where:** `src/security_model.rs:144-152`, `:296-307`, `:360-386`.

**Claim to reproduce first.** Under the production model a uid is a deployer if
`getpwuid_r` and the group lookups say so. In a container whose `/etc/passwd` or
`/etc/group` is group-writable (a common pattern for arbitrary-uid images), a process
that can write them can make itself a deployer.

**Required behaviour, if confirmed.** Before the production model accepts any uid as a
deployer, `/etc/passwd`, `/etc/group` and `/etc/nsswitch.conf` MUST each pass the
configuration-file rule (`config_owner()` trust: root-owned, not writable by group or
others, no ACL grant), and so must `/etc`. If one fails, nobody is a deployer in that
process: root keeps its rights, and one warning is logged naming the file. Sources other
than `files` in `nsswitch.conf` are the administrator's choice and are documented as
trusted.

**Tests.** With the three paths redirected through a test seam to files in a temp
directory: a group-writable `passwd` makes `is_deployer` false for a uid it would
otherwise accept.

**Result: reproduced in those terms and fixed.** A group-writable `passwd` left the uid
a deployer. The check runs once per `Trust`, the first time a deployer is asked about.
While it fails, group-writer trust is withdrawn as well as owner trust, since group
membership comes from the same files. The warning is logged once per process.

### F16. PKCS#11: a caller holding a stale PIN can clear the rejected-PIN latch

**Where:** `src/provider/pkcs11.rs:504-512`, `:968-971`, and the shared record at
`:675-691`.

**Required behaviour.** Under `PIN_LOGIN_GATE`, and again under the shared login lock,
the caller MUST take the PIN file's identity afresh and compare it with the identity of
the PIN it holds. If they differ it MUST discard the PIN (wiped) and read the file again
before consulting the latch. So the only PIN that reaches `C_Login` is the file's present
one, and a latch is cleared only by the file as it is now.

**Tests.** A seam between `read_pin_file` and the gate that replaces the PIN file and
latches the new identity: the stalled caller performs no `C_Login` with the old PIN
(count logins against SoftHSM, or through the login seam).

**Reproduction result (2026-12-17).** On the old code, the stalled caller cleared the
latch on the new file and made one `C_Login` with the old PIN. The fix re-reads the PIN
file when its identity has changed, under the gate and again under the shared lock,
before either latch is consulted. The library's SoftHSM tests need a harness policy
(`HKDFGUARD_POLICY_FILE`) naming the module, PIN file and token. Without one they fail
before reaching the token, so these tests had not run against SoftHSM in groups A to D.
With one, all 50 `provider::pkcs11` tests pass.

### F17. Developer model: root publishes into an application-owned folder by path

**Where:** `src/bin/hkdfguard.rs:2613-2631` (`publish_key_file`), `:2663-2670`.

**Required behaviour.** The CLI MUST open the target folder once, after its checks, and
create, link, rename and remove relative to that descriptor (`openat`, `linkat`,
`renameat`, `unlinkat`). Before publishing, the staged name MUST still be the inode the
CLI wrote (`fstatat` without following links against the open descriptor's device and
inode). A mismatch before or after publishing is exit 1, not a warning.

**Tests.** A seam after staging that replaces the temporary file: exit 1 and the
attacker's bytes are not published. A seam that swaps the folder's path for a link to
another directory: nothing is created there.

**Reproduction result (2026-12-17).** The replaced-temporary-file case failed on the
current code: the replacement was published under the key file's name. The
folder-swap case did not show a redirection: both `link` and `rename` need the
temporary file to exist in the target folder, which the swap moves away, so nothing was
created in the other directory. It did leave the temporary file behind in the moved
folder. The change was made on the strength of the first case; the second stays as a
regression test.

---

## 8. Informational notes

Changes:

| # | Note | Required change |
|---|---|---|
| N1 | Age limits do not bind the calling process: it can unwrap and call `hkdfguard_wrap_dek`, which stamps a new `dek_created_at`. | Documents only. README "Security properties" and ADR-0005 (decisions 11–12, Consequences) say what the limits do: they bind stored payloads and cooperating callers, not a process that holds the DEK. |
| N2 | The wiped stack ignores an `mlock` failure (`src/delivery/wiped_stack.rs:72`). | Follow `require_locked_memory`: when it is true, a failed lock fails the operation with `MEMORY_PROTECTION_FAILED`; when false, log one warning. README's "no unlocked mode" stays true. |
| N3 | A new delivery seed is copied to the caller's stack in `crypto::seal` (`src/crypto.rs:256-258`). | `wrap_delivery_seed` seals in place from the caller's protected buffer (`seal_in_place`), or runs on the wiped stack. README 505-515 and `dek-delivery-v1.md` §7.2 then hold. |
| N4 | `for_unwrap` constructs the provider before the policy refusals (`src/provider/mod.rs:788-802`). | Evaluate `allowed_types` and `bound_elsewhere` first; construct the provider only if they pass. |
| N6 | The TPM session downgrade to AES-128 latches process-wide on one error (`src/provider/tpm2.rs:1649`, `:1688-1699`). | Key the latch by TCTI string, as the conformance verdict is. Log the downgrade once as a warning. |
| N7 | `log_once` calls the host logger while holding its mutex (`src/provider/mod.rs:418-427`). | Record the message, release the mutex, then log. |
| N8 | `remove_service_files` can unlink a per-service lock file that another process holds. | Take the lock before removing the service's files, and leave the lock file in place. Done: the lock is taken without waiting, to keep the first review's R5 (no deployer can stall a retirement). While a delivery holds it, the `.state` file is left and reported; the `.dk` files are root's and are removed either way. |
| N9 | `signer-key create` removes a failed signing-seed file with a plain unlink (`src/bin/hkdfguard.rs:3227`). | Use `remove_created_file`: overwrite, then remove, after checking it is the inode just created. |
| N10 | `check_protections` re-checks fewer attributes than `generate_key` sets (`src/provider/pkcs11.rs:1528-1545`, `:1590-1609`). | Re-check `Verify`, `Encrypt`, `Decrypt`, `Wrap` and `Unwrap` are false, where the token reports them. |
| N11 | The release workflow's attestation self-check omits `--source-ref`. | Add it, matching the README's consumer command. |
| N12 | Stale text. | `docs/unsafe-audit.md` lines 135-161, 212-222, 476-479, 535-552, and add `stat_without_links`; `src/policy.rs:1-2` (the path is not overridable in ordinary builds); `src/audit.rs:613-618` ("Event 2002" where 2004 is emitted); README's secret-copies table gains the authValue copies inside tss-esapi and ESAPI. |

No change:

| # | Note | Why |
|---|---|---|
| N13 | `execute_with_nullauth_session` drops a successful result if its trailing flush fails. | Upstream tss-esapi behaviour; the context is per call and its drop flushes everything. |
| N14 | Packages are not GPG-signed; the wrapped-session limit of 16 can block opens; sessions use a DEK up to the hard expiry after a KEK is revoked; `parse_secret_key` accepts some degenerate keys; the conformance verdict is cached per process. | Documented design, or a provisioning mistake with no attacker. Revisit packaging signatures at release. |

Group B results (2026-12-17):

- N4 failed first: a refused payload constructed a provider (32 against 31 expected).
- N7 failed first: a logger that logs again deadlocked `log_once`. Run that test on its
  own, because on the old code it leaves the mutex held.
- N6 could not be made to fail without a TPM that refuses AES-256. It was confirmed by
  reading the code (one process-wide flag). The fix has a unit test showing that one
  TPM's refusal does not apply to another.

Group D results (2026-12-17):

- N2 failed first: with `mlock` failing and the default policy, the operation ran on an
  unlocked stack. With no policy file, the lock is required, as the default is. That
  covers the pipeline commands on a machine with no policy. The test seam that makes
  `mlock` fail was process-wide, and it failed the wiped-stack tests running in parallel
  (one hung). It is now per thread: every lock it governs is taken on the calling thread.
- N3 failed first: the probe found the new seed sealed at a stack address outside the
  delivery mapping. `wrap_delivery_seed` now seals in place in the mapping, as
  `rewrap_seal` does.

Group E, N10 (2026-12-17): failed first. A key planted with every protection checked
before, but with `CKA_VERIFY` on, was used. Verify, Encrypt, Decrypt, Wrap and Unwrap are
now refused where the token reports them on. The derived-key test's template gained the
five, so that it still isolates `CKA_LOCAL`.

---

## 9. Amendments to the shared specifications

Change the canonical copy first, then copy it to the Mac and Windows repositories.

| Document | Section | Change |
|---|---|---|
| `aead-sessions-v1.md` | §8 | Entries are created at first encryption and may be dropped under 2^16 when the last session ends; state the bound given under F5 here. |
| `aead-sessions-v1.md` | §16.9 | Point to the amended §8. |
| ADR-0005 | Decision 8; the re-wrap consequences | A payload's count survives release and reopening only once it reaches 2^16 (F5). ADR-0003's per-process note is unaffected. |
| `aead-sessions-v1.md` | §17.4 | Age limits from every policy read by a refresh attempt apply at once, whatever the attempt's outcome (F6). |
| `aead-sessions-v1.md` | §17.6 | `--fingerprint`; the no-op rule; the owner check before provider calls; the mode rule; event 1016 after the file is replaced (F1, F9, N5). |
| `aead-sessions-v1.md` | §17.7 | `old_provider` in event 1016 and its severity (F7). |
| `aead-sessions-v1.md` | §11.2, §17.8 | The tests named in this document. |
| `dek-delivery-v1.md` | §5.3 | The second refusal rule and the bounded lockout it causes (F8). Rewrite the paragraph beginning "Raising the floor only to". |

The Mac and Windows libraries need F5, F6, F7 and F8 as behaviour changes. The rest of
this document is Linux only.

**Done (2026-12-18).** Every amendment above is made in the canonical copies. §17.6 and
§17.8 also no longer promise that a re-wrapped key file's budget count always carries
on: the session ends at the refresh, so the count carries on only from 2^16 (F5).
ADR-0005 decision 12 records the 1016 changes, and decision 11 and the Consequences the
N1 limits. The amended `aead-sessions-v1.md` is copied to the Mac and Windows
repositories. The Windows copy was the canonical text as of `e36006e`, with no text of
its own, and is now current. The amended `dek-delivery-v1.md` is copied to Windows,
which keeps an identical copy. The Mac repository's `dek-delivery-v1.md` is its own
macOS specification, sharing §4, §6, §10 and §11 only, so its §5.3 changes with the Mac
port of F8.

---

## 10. Test conventions on this host

- **TPM.** Use one-shot `TPM2_HMAC` only. Never start an HMAC sequence (`tpm2_hmac` with
  sequences, `HMAC_Start`): it has put this host's fTPM into failure mode. Wrong-auth
  tests run only against `noDA` keys.
- **Running tests.** The development host is a Flatpak sandbox without root or Docker.
  Run `cargo test` through `flatpak-spawn --host` with `umask 077` and
  `HKDFGUARD_TEST_TMPDIR` under `~/.cache`. Tests that need root, a dead mount or
  `fusermount` are written against seams and marked ignored where the real thing is
  unavailable.
- **Seams.** New seams are compiled only under `cfg(any(test, hkdfguard_test_paths))`,
  as the existing ones are, so that `packaging/check-shipped-binary.sh` keeps refusing
  them in a shipped binary.
- **Evidence.** Each item is done when its reproduction failed before the change and
  passes after, and the full suite, `cargo clippy` and the Miri subset still pass.

---

## 11. Open questions

1. D1's follow-up: how an operator deletes a KEK on a provider the service has moved off.
   Today that needs the provider's own tools (`tpm2_evictcontrol` does not apply to these
   keys; removing the key file and authValue does) and is not documented.
2. F15: whether any supported deployment resolves deployer groups from a directory
   service, where the three-file check says nothing about the real source.
3. F13 and F14 may not reproduce. If they do not, record that here and close them.
   Answer: F13 did not reproduce under `fs.protected_hardlinks=1` and is closed (see
   F13). F14 did reproduce and is fixed. F12, N8 and F15 reproduced and are fixed.
