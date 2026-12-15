# Agent brief: implement encrypt and decrypt (ADR-0003) in hkdfguard-native-linux

You are implementing a new feature in this repository (Rust, `cdylib` + `staticlib` +
`rlib`, C ABI in `include/hkdfguard.h`). **This platform is the reference
implementation and lands first.** The macOS and Windows libraries will copy its header
constants, and the Mac ABI drift test reads this repository's header as the source of
record.

The C ABI gains exactly two functions, `hkdfguard_encrypt` and `hkdfguard_decrypt`. Each
takes a service and a key file path; the library keeps one implicit session per (service,
path), holding that key file's DEK in protected memory. There are no handles and no
other new exports.

## Read these first, in order

1. `docs/specs/aead-sessions-v1.md`: **the spec. It is normative.** Every MUST in it is
   a requirement of this task. When this brief and the spec disagree, the spec wins.
   Stop and report the conflict.
2. `docs/adr/0003-native-aead-sessions.md`: why this exists.
3. `docs/specs/aead-sessions-v1-vectors.json` (and its generator `.mjs`): the
   known-answer vectors. **Never edit the vectors to make a test pass.**
4. Existing code you will reuse or imitate:
   - `src/lib.rs`: the FFI pattern. Every export is `#[no_mangle] pub extern "C"`, wrapped
     in `catch_unwind`, with an `_impl` function that validates every pointer before use,
     the `out_len` capacity conventions, and zeroing on failure (`hkdfguard_unwrap_dek` is
     the model for decrypt). `cstr_to_service` and `cstr_to_path` are the bounded string
     readers to reuse.
   - `src/key_file.rs` and `open_file_impl` in `src/lib.rs`: what reading a key file
     checks. Sessions read key files through the same code, with the same codes and
     audit records.
   - `src/crypto.rs`: `kdf_block` (the SP 800-108 framing §3.2 reuses), `unwrap` (which
     returns `Zeroizing<[u8; 32]>`), and the `Zeroizing` discipline.
   - `src/provider/ephemeral.rs`: **the protected key store.** It already does `mmap`,
     `mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, fork detection (`forget_if_forked`,
     `intact`), and documents the caveats.
   - `src/policy.rs`: `PolicyFile` with `#[serde(deny_unknown_fields)]`,
     `snapshot_for_call`, and how a table is added (see `AuditPolicy`), with defaults and
     the "strictest setting when invalid" rule.
   - `src/audit.rs`: event constants, the `Op` enum, record formatting, and the test
     capture hook.
   - `src/error.rs`: `status` constants and `Error` → code mapping.
   - `fuzz/`: target layout, `fuzz/Cargo.toml` `[[bin]]` entries, `campaign.sh`, and
     `.github/workflows/fuzz.yml`.
   - `docs/unsafe-audit.md`: the format your new `unsafe` blocks must be recorded in.
   - `CONTRIBUTING.md`: the Docker fleet you must run before calling this done.

## Work already in the tree (uncommitted, from a first pass)

A first pass started on the earlier handle-based design and was stopped when the design
changed. Check each piece against the spec before relying on it:

- `include/hkdfguard.h` and `src/error.rs`: the §4.1 constants, the §4.2 band
  (`-112..-118`) and both function declarations with doc comments. The shared-table test
  in `error.rs` covers the new codes.
- `Cargo.toml` / `Cargo.lock`: version 0.9.3, and `chacha20poly1305` 0.11 (the same
  `aead` 0.6 traits as `aes-gcm` 0.11), `default-features = false`, `zeroize`.
- `src/secure_pages.rs`: the protected-pages module, with guard pages, optional
  `memfd_secret` (`MADV_DONTFORK` for it, since `MADV_WIPEONFORK` doesn't apply to shared
  mappings), and test seams for `mlock` failure and missing secretmem. The ephemeral
  provider now uses it. Its tests have not been run yet. `src/lib.rs` does not declare the
  module yet (`mod secure_pages;`).
- `KekHandle::prf_into` in `src/provider/mod.rs`, implemented by every provider, with
  `prf` as a wrapper over it. `collect_outputs` is gone. The test mocks in `src/crypto.rs`
  (`RecordingKek`, `Short`) still implement `prf` and must move to `prf_into` (keep
  `Short` overriding `prf` too, so its wrong-count test still means something).
- Calls to `crate::reveal_probe::record` in the providers: that module does not exist
  yet. Write it (test builds record addresses into a thread-local; other builds compile it
  to nothing).
- Nothing else: `crypto::open_into`, sessions, policy, audit, exports, CLI, tests and docs
  are still to do. The tree does not compile until the items above are finished.

## What to build

### 1. Header and constants

- Check the header against spec §4.1 and §4.2 (already drafted). Write the size
  assertions as Rust tests: `HKDFGUARD_AEAD_VALUE_LEN` matches `base64ct`'s encoded length
  for every n in 0..=1000 and at the maximum, and the maximum's value plus NUL fits
  `c_int` while one byte more does not.
- `debian/libhkdfguard1.symbols`: add the two functions as `@Base 0.9.3`.
- Add a `debian/changelog` entry for 0.9.3.

### 2. Dependencies

- Already added: `chacha20poly1305`. Run `cargo deny check` (see `deny.toml`).
- No other new crypto dependency. `hmac`, `sha2`, `getrandom`, `zeroize` and `base64ct`
  (already a dependency; use its strict standard `Base64` engine, which refuses
  whitespace, missing padding and non-canonical trailing bits) cover the rest.

### 3. Module layout (suggested; keep files focused)

| File | Contents |
|---|---|
| `src/secure_pages.rs` | Shared protected pages (drafted). |
| `src/reveal_probe.rs` | The test-only reveal-path probe (§11.3). |
| `src/aead/mod.rs` | `encrypt_impl` / `decrypt_impl`: the normative check order of spec §4.4. |
| `src/aead/format.rs` | §3: the ChaCha20-Poly1305 key, seal and open, base64, the test-only nonce seam. Pure functions. |
| `src/aead/cache.rs` | The session cache: (caller identity, service, path) → session (spec §5.1), find-or-open with single-flight, idle eviction, fork reset. |
| `src/aead/slab.rs` | Key slots (active and staging regions) in `SecurePages` chunks. |
| `src/aead/keys.rs` | The commitment, the budget registry (§8). |
| `src/aead/refresh.rs` | Scheduler thread, attempts, state machine (§5.4). |
| `src/lib.rs` | The two `extern "C"` exports, each `catch_unwind`-wrapped like the others. |

Key points the spec leaves to you, decided here:

- **The protected reveal path (spec §7.4) is mandatory, not a preference.** Today
  `crypto::open` builds `K_wrap` from a provider's `Vec<PrfOutput>` on the heap and
  decrypts the DEK in a stack array. For sessions, both must happen in the session's
  staging region:
  - `KekHandle::prf_into` (drafted) writes each PRF output into caller-supplied memory:
    software providers finalize the HMAC straight into it; TPM2 copies the `TPM2_HMAC`
    digest and drops tss-esapi's `Digest` at once (confirm in the tss-esapi 7 source that
    `Digest` zeroizes on drop, and record the answer in the README table); PKCS#11 copies
    the `C_Sign` result and zeroizes the returned `Vec` at once.
  - Add `crypto::open_into(label, service, wrapped, prf_out: &mut [[u8; 32]; 2], dek: &mut [u8; 32])`.
    `prf_out` receives the fingerprint and `K_wrap` (one PRF call, as today). It runs every
    check `open` runs, in the same order with the same errors, decrypts in place in `dek`,
    and wipes both on failure. Make `open` a thin wrapper over the same core so the two
    cannot drift, and add a test that feeds both the same corpus of good and bad payloads
    and gets identical results.
  - Every remaining copy outside the slab goes in the README's "Encrypt and decrypt:
    reveal path" table (spec §7.4).
  - Implement the reveal-path probe (spec §11.3) and the reveal-path tests (spec §11.2).
- **Reading the key file.** The open and every refresh read the key file through
  `key_file`'s checked open (the code behind `hkdfguard_open_file`), into a copy the
  session keeps for change detection, together with the file's `st_dev` and `st_ino`.
  Audit refusals exactly as `hkdfguard_open_file` does, with the session's `op`.
- **Cipher instances** are built per call on the stack from the key in the slot
  (`Aes256Gcm::new`, `ChaCha20Poly1305::new`), with the `zeroize` feature so they wipe on
  drop. Do not cache cipher instances outside the slot.
- **Encrypt** writes `nonce || plaintext` into a scratch buffer, encrypts in place, and
  base64-encodes into `out`. Use a `Zeroizing` scratch buffer (it holds plaintext until
  encrypted), or encrypt in place in the tail of `out` and encode forwards, if you can do
  so without overlap; either way, no plaintext may remain anywhere but the caller's input.
- **Decrypt** validates and decodes the base64 before touching the session, decodes into
  a scratch buffer, then decrypts in place into `out` with `decrypt_inout_detached`, which
  checks the tag before writing plaintext. On any failure, zero `out`'s whole declared
  capacity.
- **Cache:** a `RwLock<HashMap<(String, Vec<u8>), Arc<Session>>>` (path bytes as given)
  for lookup, plus a per-key "opening" entry (a `Mutex` + `Condvar`, or a `OnceLock` in an
  `Arc`) so concurrent first calls open once. Each `Session` has its own `RwLock` around
  its key state. Encrypt and decrypt take the read side; a refresh swap, a suspension or
  an end takes the write side. Nothing process-wide is held across a cipher call.
  `last_used` is an `AtomicU64` updated on every call.
- **Refresher:** one lazily spawned thread named `hkdfguard-refresh`, per spec §5.9. It
  sleeps on a `Condvar` until the earliest `next_due` or idle deadline and spawns a
  `std::thread` per attempt. Restart it after a fork (spec §6.3).
- **Fork:** the drafted `SecurePages` supports both a `pthread_atfork` count and the
  `MADV_WIPEONFORK` marker of spec §6.3. In the child, forget the inherited cache with
  `mem::forget` (never run destructors that touch inherited key pages), abandon each
  mapping with `SecurePages::abandon_in_forked_child`, and start empty.
- **Clock:** `CLOCK_BOOTTIME` through `libc::clock_gettime`, behind a test seam.
- **Policy:** add a `SessionPolicy` table, `[session]`, with the seven keys of spec §9,
  `deny_unknown_fields`, and range checks (and F = 0 without `allow_fail_open`) that make
  the policy invalid. Add `"session"` to `test_support::MERGED_TABLES` so tests can layer
  it.
- **Audit:** add `Op` variants `Encrypt`, `Decrypt` and `SessionRefresh` (named
  `session_refresh`, as `RetireKek` is `retire_kek`), constants 1008–1012 and 2009–2011,
  and record builders with the fields in spec §10. Extend `operation_failed` so payload
  codes are audited for these ops as they are for `Unwrap`, and add the new codes to
  `code_name`. Extend the test that checks code → event IDs. Implement the 2011 rate limit
  per session.

### 3b. CLI: `hkdfguard decrypt` (spec §15)

Do this after the exports work. It lives in `src/bin/hkdfguard.rs`:

- `parse_decrypt`, modelled on `parse_protect`: `set_once`, `take_value` (with its
  no-leading-`-` rule) and `set_flag`, plus a refusal message for other commands' flags.
  `--algorithm` takes `aesgcm256` or `chachapoly` only.
- A `Command::Decrypt` variant and a `run_decrypt` function.
- `decrypt` in the subcommand list, in the "missing subcommand" message and in the usage
  text, with examples (including stripping an `enc::v<n>::` prefix in the shell).

`run_decrypt` calls `hkdfguard_decrypt` through the exported C function, as the other
commands call `hkdfguard_create_kek` and the rest, so the CLI tests the real ABI. It does
not read the key file itself.

`main` already hardens, locks memory and refuses ephemeral keys before parsing; keep
`decrypt` behind that. Use the existing bounded-read helpers (`read_bounded_into`) for
`--value-stdin` and `--value-file`, and strip one trailing LF or CRLF from those only. Do
**not** apply `--dek-file`'s ownership and mode rules to `--value-file` (spec §15.2).
Hold the value, the AAD and the plaintext in `Zeroizing` buffers allocated once at full
size, and check `isatty(STDOUT_FILENO)` for the terminal rule.

Tests:

- parse tests in the file's existing `#[cfg(test)]` module;
- end-to-end cases from `cli` in the vectors, in `tests/cli_round_trip.rs`, driving the
  built binary as that file already does;
- a pty test with `libc::openpty`;
- the new flags added to `fuzz/cli.dict`, and `decrypt` added to `fuzz/cli_blackbox.py`.

Docs:

- the README "Wrapping a key with the CLI" section, with a "Decrypting a value" subsection;
- the man page installed through `debian/hkdfguard.manpages`.

### 3c. Caller identity and unloading (spec revision of 2026-12-14)

ADR-0003 decisions 9 and 10 were added after the first pass. Both are now implemented
on Linux, as listed below. The identity code is in `CallerIdentity` and `LookupKey`
(`src/aead/cache.rs`) and the refresh check in `src/aead/refresh.rs`. The unloading
work is the `build.rs` link argument, the ELF check in `packaging/check-shipped-binary.sh`
(run by `docker/entrypoint-test.sh`, cross-checked with `readelf`), and the tests
`tests/aead_identity.rs` (root, in CI), `tests/aead_unload.rs` and the unit tests in
`src/aead/tests.rs`:

- **Caller identity (spec §5.1, §5.4).** `LookupKey` in `src/aead/cache.rs` holds only
  the service and the path. Add the caller identity, `(geteuid(), getegid(), sorted
  getgroups())`, read on every call and included in the key's bytes and hash. Store it in
  the `Session`. In `refresh.rs`, an attempt first compares the process's credentials
  with the session's; a mismatch is a failed attempt (`KEK_ACCESS_DENIED`, `last_result`
  `IDENTITY_CHANGED`) that reads nothing. Add `session_euid` and `session_egid` to
  `op=session_refresh` records. Keep the hit path allocation-free: read the groups into a
  fixed-size stack array (fall back to a heap buffer only past `NGROUPS_MAX`).
- **Unloading (spec §5.10).** Add `cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete` to
  `build.rs`, and a build or CI check that the shipped `.so` carries `DF_1_NODELETE`
  (`readelf -d`).
- The tests are in spec §11.2 under "Caller identity" and "Unloading".

### 4. Tests

Implement every item of spec §11 that applies to Linux:

- Unit tests next to the code: format, the ChaCha key, the vectors, base64 strictness,
  budget, the state machine with the clock and failure seams, idle eviction, key file
  change, single-flight open. Audit assertions must be unit tests: the capture hook
  (`audit::captured_containing`) exists only under `cfg(test)`.
- Integration tests in `tests/aead_*.rs` through the C ABI. Follow
  `tests/security_guarantees.rs` and `tests/abi_panic_boundary.rs` for style.
- The fork test: follow `tests/ephemeral_hardening.rs`.
- `/proc/self/smaps` `VmFlags` check: `lo` (locked), `dd`, `wf`.
- For the KEK in the KAT test, use the external-secret provider with a test secret, the
  way existing tests do under `--cfg hkdfguard_test_paths`, or the ephemeral provider
  named in a test policy. Key files must live where the security model trusts them (see
  `test_tmp.rs` and `secure_file::private_tempdir`), never under `/tmp`.
- Miri: run the cache and format modules' tests under Miri where they can run (see how
  `docs/unsafe-audit.md` records it).

### 5. Fuzzing

Add `decrypt`, `encrypt_round_trip` and `aead_threads` under `fuzz/fuzz_targets/`,
register them in `fuzz/Cargo.toml`, add seeds generated from the vectors, and add them to
`fuzz/campaign.sh` and the CI fuzz workflow, the way `unwrap_secret` was added.

### 6. Docs

Spec §12, specifically:

- the `README.md` "Encrypt and decrypt" section;
- the narrowed "Nothing is cached between calls" bullet, linking ADR-0003;
- the "Encrypt and decrypt: reveal path" table;
- the status-code, audit and policy reference tables;
- `docs/configuration.md` and `docs/usage.md`;
- `docs/unsafe-audit.md` (a new dated section for 0.9.3 covering every new `unsafe`
  block, including `secure_pages.rs` and the moved ephemeral code);
- `examples/encrypt_decrypt.c`;
- ADR-0003 status set to "Accepted, implemented (0.9.3)" when merged.

## Rules

- Never weaken an existing check, test or default to make something pass. Ephemeral's
  behaviour and tests MUST stay unchanged by the move onto `secure_pages`.
- No `unwrap()`, `expect()` or panicking indexing on any path reachable from a C call,
  except where a panic is provably impossible and commented as such, matching the
  crate's current practice. `catch_unwind` is the backstop, not the plan.
- Every `unsafe` block gets a `// SAFETY:` comment stating the invariant and where it is
  established.
- Keep the comment density and tone of the surrounding code: explain *why*.
- `cargo clippy --locked --all-targets --all-features -- -D warnings` must be clean.
- Do not commit to `main` or `develop`. Work on the current feature branch
  (`feature/NativeDecrypt`) and do not push unless the user asks.

## Definition of done

- [ ] All of spec §11 that applies to Linux is implemented and passing.
- [ ] `cargo test --all-features` passes, and so does the `--cfg hkdfguard_test_paths` build.
- [ ] `JOBS=3 docker/run-all-tests.sh` passes on the host architecture. Say which in the PR.
- [ ] Fuzz smoke run of the three new targets for at least 10 min each with no findings.
- [ ] `cargo deny check` is clean.
- [ ] The unsafe audit is updated.
- [ ] Docs from spec §12 are updated.
- [ ] `hkdfguard decrypt` passes every spec §15.8 test, including the `cli` vectors.
- [ ] Benchmark numbers (spec §11.6) are in the PR description.
- [ ] The PR description lists any spec ambiguity you hit and how you resolved it.

When this lands, tell the user the header is ready. The macOS and Windows agents copy
its new constants exactly.
