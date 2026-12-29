# Audit of `unsafe` code

**Date:** 2026-12-16 · **Version:** 0.9.4 · **Scope:** every `unsafe` block in `src/` and `src/bin/`

First done for 0.9.1 (2026-10-29). Re-reviewed for 0.9.2: the secret ABI
functions, the ephemeral provider's fork handling, the TPM key directory
lock and the POSIX ACL calls are new; the rest was re-checked against
the same invariants. Re-reviewed for 0.9.3: `hkdfguard_encrypt` and
`hkdfguard_decrypt`, their session cache and key slab (`src/aead/`), and
`src/secure_pages.rs`, the protected-page mapping they share with the
ephemeral provider, whose own page code moved onto it, are new; so is
the CLI's `isatty` check for `decrypt`. See "Encrypt and decrypt (0.9.3)".
Updated on 2026-12-15 for the changes the December security review led to:
see "After the 0.9.3 security review". Re-reviewed for 0.9.4: envelope
delivery (`src/delivery/`) adds three blocks -- the cast that lays its
secrets out in a protected mapping, and the thread that runs its key
operations on a stack of the library's own -- the CLI reads an envelope from descriptor 0 as
it reads a DEK; and the key directory's lock moved, unchanged, from the
TPM provider to `src/key_dir.rs`. See "Envelope delivery (0.9.4)".
Also in 0.9.4: wrapped-key sessions (ADR-0005) add three blocks
and one `unsafe fn` -- the payload argument's slice, and the wrapped-key
slab's chunks, abandoned in a forked child as the key-file slab is. See
"Wrapped-key sessions (0.9.4)".
Updated on 2026-12-18 for the second December 2026 review's fixes, which
add 25 blocks and remove none: see "After the second December 2026
review".

This records what each kind of `unsafe` code relies on, how that was
checked, and what the checks could not reach. Re-run it after any change
to the code listed here.

## Result

No undefined behaviour was found in the library. Every `unsafe` block
states the invariant it relies on, and each invariant was checked against
the code that establishes it. Miri, Rust's undefined-behaviour checker,
ran every test it can execute in the modules that hold pointer or memory
logic. For 0.9.2 it found one aliasing error in a test's own call (see
"Miri results"), since fixed, and nothing in the library. For 0.9.4 every
module was run again, with three modules added; it found nothing.

The 0.9.1 audit changed no behaviour. It added four missing safety
comments, corrected one, and added `cfg(miri)` accommodations that exist
only when Miri runs (listed below). The 0.9.2 code arrived with its safety
comments and its own accommodations.

## Method

1. **Inventory.** Every `unsafe` block, `unsafe impl` and `unsafe fn` in
   the crate. At 0.9.4: 247 blocks (222 before the second December 2026
   review, 212 with envelope delivery alone, 188 at 0.9.3, 176 before the
   first December review, 129 at 0.9.2), seven `unsafe fn`s and three
   `unsafe impl`s: two in the 0.9.3 code and one, the fork gate's, in
   0.9.4, all listed below.
2. **Documentation.** `cargo clippy -- -W clippy::undocumented_unsafe_blocks`
   reports no block without a safety comment.
3. **Review.** Each comment's claim checked against the surrounding code:
   who guarantees the pointer, length, alignment or lifetime, and whether
   every path into the block establishes it.
4. **Miri.** `cargo +nightly miri test --lib`, module by module, with
   isolation off so tests can use the filesystem (see "Re-running").

## The `unsafe` code, by kind

### C ABI entry points (`src/lib.rs`)

The twenty `extern "C"` functions read and write caller memory through
raw pointers. 0.9.2 added `hkdfguard_wrap_secret`,
`hkdfguard_unwrap_secret` and `hkdfguard_open_secret_file`, which follow
the DEK functions' pattern line for line; 0.9.3 added `hkdfguard_encrypt`
and `hkdfguard_decrypt` (see "Encrypt and decrypt"); since then
`hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped`,
`hkdfguard_wrapped_key_release` and `hkdfguard_rewrap_dek` were added.

| Invariant | Where it is established |
|---|---|
| A pointer is dereferenced only after a null check | The first lines of every `*_impl` function; `out_len` and `out` are checked before any read or write. The one read outside an `*_impl` is `declared_capacity`, in each wrapper that zeroes on a caught panic: it reads `*out_len` once, after its own null check, before `catch_unwind` |
| A length is used as `usize` only once known non-negative | `capacity < 0` and `wrapped_len < 0` refused first |
| A C string is read only up to its bound | `cstr_to_service`, `cstr_to_secret_name`, `cstr_to_principal` and `cstr_to_path` scan byte by byte and stop at 129, 65, 16 and 4096 bytes |
| A service or secret name is validated as the bytes that are then used | `CallerName::read` (an `unsafe fn`: its contract is a non-NULL, readable, NUL-terminated string) copies it onto the stack, each byte read once and volatile, and everything after reads the copy. A caller whose buffer changes mid-call gets one consistent string or a refusal, never a name that passed the check as one thing and was used as another |
| A caller's buffer is read only for its declared length | `secret` is read for `secret_len` only after `1 <= secret_len <= 256` is checked; `wrapped` for `wrapped_len` only after `wrapped_len >= 0` |
| `out` is written only within the declared capacity | Every copy follows a `capacity >= len` check; `zero_caller_buffer` writes exactly `capacity` bytes |
| A panic never crosses into C | Every entry point runs its body under `catch_unwind`; `report_caught_panic` is itself wrapped |

**In-place unwrap.** `hkdfguard_unwrap_dek` allows `out` to be the
caller's `wrapped` buffer. The function borrows `wrapped` as a slice only
long enough to take its own copy of the payload (`copy_of_payload`), and
works from that copy: the caller's buffer is not read again, so nothing
written through `out`, on success or failure, invalidates a live shared
reference. Miri confirmed this:
`unwrap_in_place_recovers_the_dek_and_audits_the_payload_not_the_dek`
passes under it. `hkdfguard_unwrap_secret` allows the same and is built
the same way. In both, the DEK or secret is decrypted in a self-wiping
buffer in the function's own frame (through `crypto::unwrap_into` and
`unwrap_secret_into`, which contain no `unsafe` code), so the final
`copy_nonoverlapping` never overlaps.
`hkdfguard_wrap_secret` reads `secret` only inside `crypto::wrap_secret`,
before anything is written to `out`.

### System calls with out-parameters

`getgrnam_r`, `getgrgid_r`, `getpwuid_r` and `getpwnam_r`
(`src/security_model.rs`, `src/bin/hkdfguard.rs`), and `statvfs`, `statfs`
and `fstatfs` (`src/secure_file.rs`).

- **Out-parameters are zeroed structs.** All-zero is valid for these:
  their fields are integers and null pointers.
- **Results are read only on success.** That means `rc == 0` and, for the
  lookups, a non-null `result`.
- **Pointers returned into the caller's buffer are used before it drops.**
  The group's member list is walked with `read_unaligned`, which doesn't
  rely on the C library aligning pointers inside a byte buffer. Every
  string is copied out before the buffer is freed.
- **Buffer growth is bounded.** `ERANGE` doubles the buffer up to 1 MiB,
  then reports the error.

### POSIX ACLs (`src/secure_file.rs`)

`fgetxattr`, `getxattr` and `fremovexattr` on `system.posix_acl_access`,
new in 0.9.2.

- **The buffer passed is the buffer sized.** `read_xattr` asks for the
  size with a null buffer and size 0, allocates exactly that, and passes
  that allocation's pointer and length; the kernel writes at most that
  many bytes. If the attribute grew in between (`ERANGE`), it asks again.
  Only the returned length is kept (`truncate`).
- **Descriptors and names outlive the call.** The descriptor belongs to a
  `File` borrowed for the call; the path is a `CString` local; the
  attribute name is a `c"..."` literal.
- **The bytes are parsed by safe code.** `parse_acl` takes a `&[u8]` and
  refuses anything that isn't a version-2 header followed by whole 8-byte
  entries.

### File locking (`src/key_dir.rs`)

`flock` on a key directory's lock file (`key_dir::Lock`), new in 0.9.2 as
the TPM provider's `KeyDirLock` and moved in 0.9.4, unchanged, so that the
delivery directory takes the same lock. It takes a descriptor the `Lock`
owns for as long as the lock is held, and integer flags. `EINTR` is
retried.

### Ephemeral key pages (`src/provider/ephemeral.rs`)

Since 0.9.3 each `KeyPage` is a `SecurePages` mapping (see "Encrypt and
decrypt (0.9.3)"), which does the mapping, the advice, the wipe and the
unmap. What is left here:

- **`block(i)` asserts `i < len / 32`** before forming `&mut [u8; 32]` at
  `base + i * 32`, where `base` and `len` are the mapping's. The alignment
  needed is 1, and `&mut self` behind the store's mutex makes it the only
  reference. Block 0 holds the page's marker, which `intact()` reads to
  recognise a page the kernel wiped in a forked child; `slot(i)`, safe
  code over it, is block `i + 1` and asserts `i < slots()`.
- **`discard`** (for a forked child that inherited its parent's pages)
  drops the `SecurePages`, whose `Drop` wipes and unmaps it. It takes
  `self` by value, so the borrow checker has already ended every `&mut`
  that `slot()` handed out.
- **`getpid`** (how the store notices it is in a forked child) and
  **`prctl(PR_GET_DUMPABLE)`** (`still_hardened`) take no pointers.

`KeyPage` has no `unsafe impl` of its own: it is `Send` through
`SecurePages`. (0.9.2's `unsafe impl Send for KeyPage` went with the move.)

### Process state (`src/lib.rs`, `src/bin/hkdfguard.rs`)

- **`prctl` and `setrlimit` in `harden_process_impl`** take only integers
  and a fully initialised struct. The order matters for the contract, not
  for safety: the reversible step first (see `harden_steps`).
- **`mlock` and `munlock` of the CLI's DEK scratch buffer** cover a `Box`
  allocation, whose address doesn't move between the two calls.
- **`File::from_raw_fd(STDIN_FILENO)` in the CLI** needs descriptor 0 to
  be open. Rust's runtime reopens `/dev/null` on any closed standard
  descriptor before `main`, so it can't be a file the program opened. It
  is wrapped in `ManuallyDrop`, so it is never closed.
- **`fchown`, `isatty`, `mlockall`, `getrlimit`** take a descriptor,
  integers, or a valid out-parameter.
- **The CLI's signal handler** (after 0.9.2, `remove_staged_temp`) removes
  the staged temporary key file when `SIGINT`, `SIGTERM` or `SIGHUP` ends
  a `wrap`. It calls only `unlink`, `signal` and `raise`, all
  async-signal-safe, and reads one atomic pointer: a `CString` leaked by
  `RemoveOnSignal::arm`, so it is never freed while the handler could be
  reading it. `sigaction` is given a zeroed struct with an empty mask and
  a handler of the plain `extern "C" fn(c_int)` form, which is what no
  `SA_SIGINFO` means. The test forks, and its child calls only `raise`
  and `_exit`.

### Encrypt and decrypt (0.9.3)

**The entry points** (`hkdfguard_encrypt`, `hkdfguard_decrypt` in
`src/lib.rs`, their bodies in `src/aead/mod.rs`) follow the other
functions' pattern, with these additions:

| Invariant | Where it is established |
|---|---|
| An input is read only through a slice of its declared length, and NULL only with length 0 | `aead::input` (an `unsafe fn` whose contract is the header's): NULL with length 0 is the empty slice, NULL with any other length or a negative length is `None`, refused as `INVALID_ARGUMENT` before anything else |
| `out` never overlaps an input | `aead::overlaps` compares the address ranges as integers, forming no reference, before any slice of `out` exists; an overlap returns with nothing written. So the `&mut` slice of `out` never aliases the shared slices of `aad`, `plaintext` or `value` |
| `BUFFER_TOO_SMALL` writes only `*out_len` | The capacity check precedes the creation of the `out` slice |
| Every other failure zeroes `out` exactly over its declared capacity | `zero_caller_buffer`, as for unwrap |
| The C strings are bounded | `cstr_service_bytes` (a stack copy: see `CallerName` above) and `cstr_path_bytes`, the scan `cstr_to_path` uses, borrowed rather than copied. The path is copied once, into the lookup key, and `LookupKey::path_is_whole` then refuses a copy that holds a NUL the scan didn't see |

**`src/secure_pages.rs`** maps the pages that hold keys: the session
slab, and (moved here from `provider/ephemeral.rs`) the ephemeral KEKs.

- **The reservation.** One anonymous private `mmap`, checked against
  `MAP_FAILED`. With guard pages it is two pages longer and starts
  `PROT_NONE`; `mprotect` opens exactly the usable middle, computed from
  the same page size. Any later failure unmaps the reservation, which
  nothing refers to yet.
- **`memfd_secret`.** A `syscall` with one flags argument; the descriptor
  is `ftruncate`d to the usable length and mapped `MAP_FIXED` over exactly
  the usable range of the reservation this call made, then closed on every
  path (the mapping keeps the file alive).
- **The secretmem fork window.** A shared mapping is neither copied nor
  wiped by `fork`, and is kept out of a child only once it is
  `MADV_DONTFORK`. Between the `mmap` and that advice, the range's address
  and length sit in two atomics, and a `pthread_atfork` child handler
  (`unmap_pending_secretmem_in_child`) unmaps it: the handler reads the
  two atomics and calls `munmap`, all async-signal-safe, on a range that
  is this process's own reservation either way (the inaccessible pages, or
  the secretmem mapping). It then stores zero to both atomics and frees
  the one-mapping-at-a-time flag (second December 2026 review, F11), so a
  child of the child never unmaps the same address again, by then perhaps
  another mapping, and the child's own next secretmem mapping doesn't
  wait for ever. That flag is an atomic, not a `Mutex`, because only an
  atomic can be set free in the child by the handler. One secretmem
  mapping is made at a time, so one pending range is enough; if the
  handler can't be registered, secretmem is refused. A test forks in the
  window and has the child report whether the range is still mapped,
  whether anything is still pending, whether it can map again, and,
  first, whether a grandchild keeps a mapping the child made at the old
  range's address.
- **`madvise`, `mlock`** take the usable range of the object's own
  mapping. `locked` is set only after `mlock` succeeds; `munlock` in
  `Drop` runs only if it is set.
- **`Drop`** zeroes the usable range through a slice of exactly its
  length, then unlocks and unmaps the whole reservation. Nothing refers to
  the range afterwards: every user's pointers derive from the
  `SecurePages`, and it is dropped last.
- **`unsafe fn abandon_in_forked_child`.** Contract: called only in a
  forked child, on an object the child then leaks and never uses. A
  private range was replaced with zeroes by the kernel
  (`MADV_WIPEONFORK`), so writing and unmapping it touches only the
  child's copy; a secretmem range (`MADV_DONTFORK`) is not mapped in the
  child at all, so only its two guard pages, which were inherited, are
  unmapped, and the hole is never touched (the child may have reused it).
  Its callers (`Slab::abandon_in_forked_child`,
  `Cache::abandon_in_forked_child`) are `unsafe fn`s with the same
  contract, reached only from `cache()` after it has seen a new fork
  generation, and the cache they abandon is leaked.
- **`unsafe impl Send` and `Sync for SecurePages`.** It owns its mapping
  outright; the raw pointers are addresses, not borrows. A shared
  reference exposes only the addresses and the recorded protections; the
  bytes are read and written through the raw pointer, under the user's own
  lock (the ephemeral store's mutex, a session's key lock). This replaces
  0.9.2's `unsafe impl Send for KeyPage`.

**`src/aead/slab.rs`** lays the keys out in one `SecurePages`: 128 blocks
of 192 bytes, block 0 a header, each other block one session's slot.

- **The header** (a marker, `process_key`, `budget_key`) is written once,
  in `Slab::new`, before the slab is shared; afterwards it is only read,
  so `&` references to the keys are sound.
- **Slot addresses** are `base + index × 192` with `1 ≤ index ≤ 127`,
  inside the mapping. Fields are reached by `addr_of_mut!` projections,
  which form no reference to the whole slot.
- **Who may touch a region.** A slot has two key regions and a PRF
  scratch area. The active region is read only under the session's key
  `RwLock` held for reading (`Session::key`, an `unsafe fn` whose
  contract is exactly that, with `active` read under the same guard); the
  staging region and the scratch are written only by the one reveal in
  flight for the session (the first open, before the session is
  published, or a refresh attempt, at most one at a time per session as
  `in_flight` in the schedule mutex guarantees); regions swap, and the old
  one is wiped, only under the key lock held for writing. `Slot`'s `Drop`
  zeroes its whole block when the session's last reference goes, and
  returns the index to the free list.

**`src/aead/cache.rs`.**

- **`pthread_atfork`** registers a child handler that only increments an
  atomic counter. It runs in the child before any other code, with no
  lock taken.
- **The cache pointer.** Each cache is `Box::into_raw`ed and published
  with a compare-exchange; it is never freed. The loser of a race drops
  its unpublished box, which nothing has seen. `&*current` is therefore
  valid for `'static`, which is also what `Cache::slab` relies on to hand
  out `&'static Slab`.
- **After `fork()`** `cache()` sees a new generation, calls
  `abandon_in_forked_child` on the parent's cache (taking no lock: a
  parent thread may have held any of them at the fork), and publishes a
  fresh one. The ordinary slab's header marker, zeroed by
  `MADV_WIPEONFORK`, is a second check: it catches a child made with a
  raw `clone` syscall, which runs no atfork handler, and covers a failed
  `pthread_atfork` registration. A secretmem slab's marker can't serve,
  since the child has nothing mapped there; it doesn't need to, because
  the ordinary slab is always mapped first (its header holds the process
  keys) and it is that slab's marker `cache()` reads.
- **A relative path's key** (`working_directory_id`) calls `stat(".")`
  with a NUL-terminated literal and a zeroed `stat`, which is plain data;
  the two fields are read only when the call returns 0.
- **Reveal and DEK check.** `reveal_into` takes `&mut` to the scratch
  and the staging region (see the slab rules above for why nothing else
  holds a reference to them); the refresher's comparison of the fresh DEK
  with the active one reads both under the key lock held for writing.
- **The caller's identity** (`CallerIdentity::current`, ADR-0003 decision
  9). `geteuid` and `getegid` take nothing. `getgroups` is given a
  length and a pointer to a buffer of exactly that many `u32`s: first
  the struct's 64-entry inline array, then, if the kernel answers
  `EINVAL` (more groups than that), a `Vec` sized by a `getgroups(0,
  NULL)` count. A count that grew in between gives `EINVAL` again and
  the loop resizes and retries; any other error is `INTERNAL_ERROR`.
  Only the returned count is read, once known non-negative; the kernel
  never returns more entries than the length it was given.

**Elsewhere.** `clock_gettime` (`src/aead/clock.rs`) writes one local
`timespec`. The CLI's `decrypt` calls `isatty(STDOUT_FILENO)`, which
takes only a descriptor number; it `mlock`s its two plaintext buffers
over exactly the `Vec` allocations it has just made (never unlocked: the
process exits once they are wiped); and it, like every command's standard
output, writes with `write(2)` on descriptor 1, given a live slice's
pointer and length and advanced by the count returned. `reveal_probe` (tests only) records
addresses and lengths as integers and never dereferences them. The
providers' new `prf_into` and `crypto::unwrap_into` contain no `unsafe`
code: they write into `&mut` slices that point into the slab.

**Tests only.** `aead::tests::stack_residue` and
`tests/security_review_2026_12.rs` write and read the test thread's own
stack with volatile accesses, as `src/delivery/review.rs` does, to scan
its dead frames for key bytes. `src/stack_scrub.rs`, which they test, has
no `unsafe`: it zeroes an array in its own frame.

**Tests only.** The fork tests (`tests/aead_fork.rs`, `aead::tests`) call
`fork`, `waitpid` and `_exit`, and `clone(CLONE_VM | CLONE_VFORK)` with
a stack the parent allocates and keeps alive until the child has exited;
each runs serially, and the child reports through `_exit`. The smaps
tests read `/proc/self/smaps` with ordinary file I/O.
`tests/aead_identity.rs` runs as root in its own process, one thread
(`--test-threads=1`), and changes credentials with `setgroups`,
`setresgid` and `setresuid`, passing integers and a pointer to a live
local slice with its own length; it checks each return value and
switches back before it ends. `tests/aead_unload.rs` `dlopen`s the
built `libhkdfguard.so` through a NUL-terminated local path, checks the
handle and the `dlsym` result for null before `transmute`ing the symbol
to the `hkdfguard_encrypt` signature the header declares, and calls it
only with live local buffers. After `dlclose` it calls the function
again only through a fresh `dlopen(RTLD_NOLOAD)` handle, never through
the old pointer.

### Wrapped-key sessions (0.9.4)

`hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and
`hkdfguard_wrapped_key_release` (`src/lib.rs`, their bodies in
`src/aead/mod.rs`) are the 0.9.3 entry points with a payload in place of
the key file path, and keep every invariant listed there. In addition:

| Invariant | Where it is established |
|---|---|
| The payload is read only through a slice of its declared length | `KeyArg::argument_ok` refuses a NULL payload and a length below 1 in step 1, before anything is read; `check_key` refuses a length above `HKDFGUARD_WRAPPED_MAX_LEN` before forming the slice, so the one `slice::from_raw_parts` in it covers 1..=284 bytes the caller declared readable |
| `out` never overlaps the payload | `overlaps(out, cap, payload, payload_len)` joins the other two checks, before any slice of `out` exists; an overlap returns with nothing written |
| The caller's payload is read once | `LookupKey::wrapped` copies it into the lookup key; the session's stored copy, its SHA-256 and the reveal all read that copy, never the caller's buffer, which is never written |

**The wrapped-key slab** (`slab::Chunks`) is up to 26 `Slab`s of 20 slots
each, mapped one at a time as sessions open. Each chunk is a `Slab` like
the key-file one, with the same slot layout and rules; its header's
keys are never used. A chunk is published once, in a `OnceLock` inside
the cache, which is never freed, so `Chunks::alloc` hands out slots of a
`&'static Slab` as `Cache::slab` does (`Cache::this` is the same
`'static` extension, moved into a function both use). **`unsafe fn
Chunks::abandon_in_forked_child`** has `Slab::abandon_in_forked_child`'s
contract and forwards it to each published chunk; it reads only the
`OnceLock`s, taking no lock, and is called only from
`Cache::abandon_in_forked_child`, after the key-file slabs. A forked
child's fresh cache maps chunks of its own.

**Tests only.** `tests/aead_fork_wrapped.rs` forks as
`tests/aead_fork.rs` does, and in the child reads every inherited
`MADV_WIPEONFORK` range (key-file slab and chunks) through a slice of the
range `/proc/self/smaps` gave for it, before `_exit`.

### Re-wrapping (0.9.4)

**`hkdfguard_rewrap_dek`** (`src/lib.rs`, `rewrap_impl`) adds three
blocks to the C ABI entry points' kind:

| Invariant | Where it is established |
|---|---|
| `*out_len` is written only through a non-NULL pointer | step 1 refuses a NULL `out_len` before either write (the `BUFFER_TOO_SMALL` answer and the success length) |
| The payload is read once, through a slice of its declared length | step 1 refuses NULL and lengths below 1; step 4 refuses lengths above `HKDFGUARD_WRAPPED_MAX_LEN` before the one `slice::from_raw_parts`, which is copied at once; everything after reads the copy |
| `out` is written only within its capacity, and never over the payload | the copy happens only once capacity is at least `HKDFGUARD_WRAPPED_MAX_LEN`, and no payload is longer; `overlaps(out, cap, payload, payload_len)` refuses an overlap in step 1 with nothing written, and the panic handler zeroes `out` only when they don't overlap |

**The re-wrap's protected mapping** (`src/rewrap.rs`, `Protected`): one
`SecurePages` mapping per call, with guard pages, locked unless the policy
allows otherwise. Its one block forms `&mut Scratch` over the start of the
mapping: `Scratch` is `repr(C)` byte arrays (alignment 1, every bit pattern
valid, 96 bytes), the mapping is whole pages, zeroed when made and mapped
while the `Protected` lives, and the `&mut self` borrow is the only path to
it. `Drop` wipes the scratch, and `SecurePages` wipes the whole range again
before unmapping it.

**The CLI** (`src/bin/hkdfguard.rs`, `stage_key_file_owned`): one
`fchown` on the descriptor the function itself just opened, with gid -1,
as the existing group `fchown` beside it.

### Envelope delivery (0.9.4)

Signed, ML-KEM-encrypted DEK delivery (`src/delivery/`, ADR-0004) is safe
code but for three blocks, and adds two to the CLI. ML-KEM-1024 and
ML-DSA-87 are RustCrypto's `ml-kem` and `ml-dsa`, which this crate calls
through their safe interfaces only.

| Invariant | Where it is established |
|---|---|
| **`SecretMapping::secrets` (`src/delivery/host.rs`) turns the base of a `SecurePages` mapping into `&mut Secrets`.** The pointer is the mapping's own base: readable, writable, and mapped for as long as the `SecretMapping` lives. | `SecretMapping::new` makes the mapping and owns it; `secrets` takes `&mut self`, so the reference cannot outlive it. |
| The mapping is at least `size_of::<Secrets>()` bytes. | It is asked for by that size, and a mapping is whole pages; a `debug_assert` restates it. |
| Any bytes are a valid `Secrets`, at any address. | `Secrets` is `repr(C)` and holds only byte arrays: alignment 1, no padding, no invalid bit pattern. The mapping starts zero-filled. |
| No second reference to those bytes exists. | The `&mut self` borrow: one `&mut Secrets` at a time, and nothing else reads the mapping. `Drop` goes through the same method. |

**The wiped stack** (`src/delivery/wiped_stack.rs`), added after the
security review of this design: every call that hands a seed, a shared
secret, `K`, a DEK or a signing key to `ml-kem`, `ml-dsa`, `hmac` or
`aes-gcm` runs on a thread whose stack is a `SecurePages` mapping, wiped
and unmapped when the call returns, because those crates leave such
values in their own stack frames.

| Invariant | Where it is established |
|---|---|
| **`pthread_attr_setstack` is given a stack nothing else uses, mapped for as long as the thread lives.** | The mapping is made in `run` for this one call and dropped only after `spawn_and_join`, and so `pthread_join`, has returned. It is page-aligned and 2 MiB, above `PTHREAD_STACK_MIN`. |
| The `pthread_attr_t` is initialised before use and destroyed once. | `spawn_and_join`: `pthread_attr_init` first, `pthread_attr_destroy` on every path after it. |
| **`trampoline` turns its argument back into `&mut &mut (dyn FnMut() + Send)`.** The pointer is the one `spawn_and_join` passed, and its target outlives the thread. | The reference lives in `run`'s frame, which is blocked in `pthread_join` until the thread has ended; nothing else touches it meanwhile. The thread is always joined, never detached. |
| No panic unwinds out of the `extern "C"` entry point. | The closure `run` builds wraps the caller's in `catch_unwind` and stores the result; `run` re-raises it on the calling thread, after the wipe. |
| The closure's borrows are sound across threads. | `run` requires `Send` of the closure and its result, and returns only after the join, so the borrowed data is used by one thread at a time. |

**The fork gate** (the same file). A fork on another thread while such a
stack exists would give the child a C library that still lists a thread
whose control block, at the top of that stack, has been wiped
(`MADV_WIPEONFORK`). So every fork waits for the operation to finish:

| Invariant | Where it is established |
|---|---|
| **`pthread_mutex_lock` and `unlock` on `GATE`** take a mutex that is initialised and lives for the whole process. | A `static` holding `PTHREAD_MUTEX_INITIALIZER`. |
| It is unlocked only by the thread that locked it. | `run` locks it and unlocks it through a guard it owns. A fork locks it in its prepare handler and unlocks it in the parent and child handlers, which run on the forking thread and, in the child, on its only thread, the copy of that one. |
| **`unsafe impl Sync for Gate`**: the cell is touched only through the pthread calls. | The module is private and has no other access. |
| **`pthread_atfork`** is given three `extern "C" fn()` that only lock or unlock the gate and count waiting forks in an atomic. | Registered once (`Once`). They allocate nothing and call nothing else. |
| No deadlock: the thread holding the gate never forks, and never waits for one that does. | The closures `run` is given are calls into the crypto crates and this crate's own buffers. A waiting fork is let in before the next operation starts (`FORKS_WAITING`), so back-to-back operations cannot starve it. |

An overrun of that stack reaches a guard page and ends the process; it
cannot reach another mapping. Under Miri, which has no
`pthread_attr_setstack`, `run` calls the closure directly.

- **The CLI's `isatty(STDIN_FILENO)` and `File::from_raw_fd(STDIN_FILENO)`
  in `read_delivery`** (`read_envelope` in 0.9.4) are the two calls `load_dek` makes, for
  `--dek-envelope-stdin` and `--secret-envelope-stdin`: a descriptor number, and descriptor 0 wrapped
  in `ManuallyDrop` so that it is never closed (see "Process state").
- **`key_dir::running_as_root` and the `flock` in `key_dir::Lock`** are
  the TPM provider's, moved (see "File locking" and "Calls with no
  preconditions"). The two blocks left `src/provider/tpm2.rs` with them.

In tests only (`src/delivery/review.rs`), four more blocks: volatile
writes and reads of the test thread's own stack, to scrub it and then
scan its dead frames, and a `flock` on a descriptor the test owns.

What was not done: apart from `delivery::wiped_stack` (see "Miri
results"), the delivery tests were not run under Miri. They need
real files, locks and a clock, and an ML-DSA-87 signature takes Miri
minutes; the new blocks are covered by the review above and, natively,
by the tests in `src/delivery/tests.rs`, `src/delivery/wiped_stack.rs`
and `src/delivery/review.rs` (which scans the caller's dead stack frames
for what the wiped stack is there to keep off them).

### After the 0.9.3 security review

The December 2026 review's fixes added twelve `unsafe` blocks, each
described where its kind is above:

- `CallerName::read`, the stack copy of a service or secret name (C ABI
  entry points);
- the secretmem fork window's `pthread_atfork` handler and its `munmap`
  (`src/secure_pages.rs`), and the test seam that forks there;
- `stat(".")` for a relative path's lookup key (`src/aead/cache.rs`);
- the CLI's `write(2)` on descriptor 1 and its `mlock` of `decrypt`'s
  plaintext buffers;
- in tests, `setxattr` on a directory (the PKCS#11 PIN state directory's
  ACL check) and `setrlimit` in a child before `exec`
  (`tests/security_review_2026_12.rs`).

The same fixes removed by-value returns of key material (`crypto::unwrap`
and its relatives are now test-only); that code has no `unsafe` in it, and
its check is the stack scan in `tests/security_review_2026_12.rs`.

### After the second December 2026 review

Its fixes added 25 `unsafe` blocks and removed none:

- the audit trail's stream socket (F10): five, and `listen(2)` in its
  tests (below);
- `rewrap`'s owner and group check (F9): `geteuid` and `getegid`, and two
  `getgroups` calls made as `CallerIdentity::current` makes them (a
  count, then a `Vec` of that length, and only what the call reports is
  read);
- the CLI's key-folder descriptor (F17): ten, below;
- `key_dir::Lock::try_take` (N8): `flock` with `LOCK_EX | LOCK_NB` on a
  descriptor the `Lock` will own, `EINTR` retried, as `wait_for`'s;
- the FUSE check of directories (F14): `statfs` by path, with a zeroed
  out-parameter (see "System calls with out-parameters");
- in tests, `geteuid` twice and a `flock` that holds a service's delivery
  lock.

**Path walks by descriptor.** `secure_file::stat_without_links`, which
`verify_opened` uses to confirm an opened file is the one resolved,
walks a path from `/` with `openat(O_PATH | O_NOFOLLOW)`, one component
at a time. Each name is a `CString` (a NUL byte is refused first), each
descriptor comes from `openat` and is owned at once by a `File`, which
closes it, and the previous one is dropped only after the next `openat`
returned. The CLI's key-folder helpers (`open_key_folder`, `stat_at`,
`open_at`, `remove_created_at`, `link_opened_at`, and `renameat` in
`publish_key_file`) work the same way: the folder is opened once with
`O_DIRECTORY | O_NOFOLLOW` and confirmed by `verify_opened`, and every
later `fstatat`, `openat`, `linkat`, `unlinkat` and `renameat` takes that
descriptor, which lives for the whole command, and a NUL-terminated name.
`openat`'s mode is read only with `O_CREAT`; `fstatat` fills a zeroed
`stat`. The `/proc/self/fd/<n>` path given to `linkat` names a descriptor
the caller holds open.

### `rewrap`'s exchange of names (December 2026 review, L-2)

Five blocks in `src/bin/hkdfguard.rs`, and more in its tests.

| Invariant | Why it holds |
|---|---|
| **`exchange_at` (`renameat2`), and the `renameat` and `unlinkat` in `replace_only_over`, take a live descriptor and NUL-terminated names.** | The key folder's descriptor and names, as in the paragraph above. |
| **`SignalsHeld` reads no uninitialized signal set.** | Both sets start zeroed; `sigemptyset` initializes the one it blocks, and `pthread_sigmask` fills the one it restores. It can fail only for an unknown first argument, and these are constants. |
| **The mask is restored on the thread it was taken from.** | The guard is a local of one function, dropped when that returns. Blocking only defers the three signals, and changes no handler. |

### The audit trail's stream socket (December 2026 review, F10)

`send_stream` (`src/audit.rs`) sends a record over a new connection when
`/dev/log` is a stream socket, which `std` can't do without blocking.

| Invariant | Why it holds |
|---|---|
| **A zeroed `sockaddr_un` is a valid value**, and the path copied into `sun_path` leaves its terminating NUL. | The struct is integers and a byte array. Paths that are empty, hold a NUL, or don't fit with a terminator are refused before the copy. |
| **The descriptor from `socket(2)` is owned once.** | It is wrapped in an `OwnedFd` at once, after the error check, and closed when that drops, on every path. |
| **`connect(2)` reads only the address it is given.** | A live local, with its own size as the length. |
| **`send(2)` reads only the record.** | A live `Vec` and its length. `MSG_NOSIGNAL`: a peer that has gone raises no `SIGPIPE` in the host. |

The socket is `SOCK_NONBLOCK | SOCK_CLOEXEC`, so the call never waits,
and a forked or exec'd child inherits nothing. The tests (`audit::tests`)
call `listen(2)` again on a listener they own, to shrink its backlog.

### Pipeline package (ADR-0006, unreleased)

`src/pipeline.rs`, compiled only with the `pipeline` feature (which no
distribution package and not the `hkdfguard` CLI enables), adds eleven
blocks, two of them for `seal-secret` (ADR-0008). The `hkdfguard-pipeline` crate itself has none
(`#![forbid(unsafe_code)]`): every system call it needs is one of these.

| Invariant | Where it is established |
|---|---|
| **`ProtectedDek::slot` and `ProtectedSigningKey::slot` turn the base of a `SecurePages` mapping into `&mut Slot` / `&mut SeedSlot`; `ProtectedSigningKey::seed` into `&SeedSlot`.** The pointer is the mapping's own base, mapped for as long as the owner lives. | `locked_mapping` makes the mapping and the type owns it; the methods borrow `self`, so the reference cannot outlive it. |
| The mapping is at least the slot's size. | It is asked for by that size, and a mapping is whole pages; a `debug_assert` restates it. |
| **`ProtectedSecret::slot` and `ends_with_newline` turn such a base into `&mut SecretSlot` and `&SecretSlot`.** | As the rows around this one: its own `locked_mapping` of `size_of::<SecretSlot>()`, borrowed from `&mut self` and `&self`. |
| Any bytes are a valid slot, at any address. | `Slot`, `SeedSlot` and `SecretSlot` are `repr(C)` byte arrays: alignment 1, no padding, no invalid bit pattern. The mapping starts zero-filled. |
| No second reference to those bytes exists. | `slot` takes `&mut self`, `seed` `&self`, so the borrow checker keeps them apart. The `&mut Slot` that `encrypt_value`, `seal` and `export_plaintext` move into a wiped-stack closure lives no longer than that call, which joins the thread before returning. |
| **`peer_uid`: `getsockopt(SO_PEERCRED)` writes a `ucred` into a live local of the size passed.** | `len` is `size_of::<ucred>()`; the result is used only on success and only if the kernel wrote the whole structure. |
| **`effective_uid`, `memlock_limit`**: `geteuid` takes nothing; `getrlimit` fills a live local `rlimit`. | Read only on success. |
| **The termination signals**: `sigemptyset`/`sigaddset` initialize a zeroed local `sigset_t` before it is read; `pthread_sigmask` takes it and no old mask; `sigwait` fills a live local. | `termination_set` builds the set in one place. Blocking only defers the three signals to the waiting thread; it changes no handler, so no async-signal-safety question arises. |

Miri ran the module's tests that it can execute (8 of 15; the others do
ML-KEM and ML-DSA work it would take hours over, or system calls it does
not model: `SO_PEERCRED`, the file checks, `mlock`). It found nothing.
Under Miri the mappings are ordinary ones (no `memfd_secret`, no guard
pages), as elsewhere in the crate.

### Calls with no preconditions

`geteuid`, `getuid`, `getegid`, `getpid` and `sysconf` take no pointers
and can't fail. 35 of the 247 `unsafe` blocks under `src/` are only these. (`getpid` is how the ephemeral store and the PKCS#11 module
registry notice they are in a forked child.)

### Tests only

`setxattr` (to give a test file a real ACL), `mkfifo`, `flock` with
`LOCK_NB` (to show the key directory is locked), and `getgrgid` (one
lookup, read at once; the library itself uses only the reentrant `_r`
lookups). Each takes live, NUL-terminated locals. The PKCS#11 fork test
calls `fork`, `waitpid` and `_exit` as the ephemeral one does: it runs
serially, so no other thread holds a lock the child needs, and the child
reports through `_exit` rather than unwinding through a copy of the test
harness.

## Miri results

For 0.9.4 (2026-12-18, nightly `rustc 1.102.0-nightly (995a63205
2026-12-14)`), every module below was run again, with `key_dir`,
`provider::external_secret` and `delivery::wiped_stack` run under Miri
for the first time. Miri found nothing. Earlier runs: 0.9.3 (2026-12-14)
the modules whose `unsafe` code was new or moved, 0.9.2 (2026-11-19) the
modules whose `unsafe` code changed, and 0.9.1 the rest.

| Module | Under Miri (0.9.4) | Notes |
|---|---|---|
| C ABI (`ffi_tests`) | 66 passed | 4 ignored: 3 assert wall-clock speed, 1 needs the passwd database. About 15 minutes. Includes the secret functions and their in-place unwrap |
| `key_file` | 47 passed | 4 ignored: 2 need the passwd database, 1 makes a FIFO, 1 reads `/proc` and `/dev`. About two hours |
| `crypto` | 43 passed | 1 ignored: it prints the known-answer values and checks nothing. About two hours: AES-GCM and HMAC fully interpreted. No `unsafe` code of its own |
| `provider::external_secret` | 33 passed | First run under Miri. About 13 minutes |
| `secure_file` | 28 passed | 4 ignored: 2 set an extended attribute (a real ACL), 1 makes a FIFO, 1 needs real file ownership and the read-only-mount seam |
| `audit` | 15 passed | 4 ignored: they open Unix datagram or stream sockets. About 5 minutes |
| `provider::ephemeral` | 13 passed | The mapping, `block()` and `slot()`, the marker check, and the forked-child store's `discard`. About 5 minutes |
| `payload` | 10 passed | |
| `security_model` | 9 passed | 5 ignored: they look users or groups up through NSS |
| `provider::tpm_key_file` | 7 passed | |
| `aead::keys` | 2 passed | The budget counter and registry. `aead::format` has no `unsafe` code; the session tests (`aead::tests`) need `mlock`, `pthread_atfork`, `clock_gettime(CLOCK_BOOTTIME)`, threads and real key files, which Miri can't run: for `aead::cache` and `aead::slab` the review above is the check, with the fork, smaps and soak tests under the ordinary build |
| `key_dir` | 2 passed | First run under Miri. 2 ignored: the lock opens with flags Miri doesn't support, and the writer `fsync`s a directory. For `flock` and the atomic write the review above is the check |
| `delivery::wiped_stack` | 2 passed | First run under Miri: the closure's result and a panic come back. 4 ignored: 2 fork, and 2 test the protected stack failing, which under Miri `run` never builds (see "`cfg(miri)` accommodations") |
| `secure_pages` | 1 passed | The mapping, its zeroed start and `contains`; the 2 tests of advice, guard pages and locking need system calls Miri lacks and aren't built under it |

Six `cfg_attr(miri, ignore)` marks were added for this run, in
`key_dir` and `delivery::wiped_stack`, so that each module runs to the
end under Miri instead of stopping at the first unsupported call.

**What the 0.9.2 run found.** One Stacked Borrows violation, in a test,
not the library: `ffi_secret_round_trip_and_contract` passed one buffer
to `hkdfguard_unwrap_secret` as both `as_ptr()` and `as_mut_ptr()`, and
taking the mutable pointer invalidated the shared one the library then
read through. A C caller passes one pointer for both, as the DEK test
always did; the secret test now does the same. Three `security_model`
tests that look this user up through NSS, which Miri can't, now skip
under it like the other passwd-dependent tests.

**What Miri can't reach.** It interprets Rust, so calls into C are
outside it: the NSS lookups, `statvfs`, `statfs`, `fstatfs`, the xattr calls, `flock`,
`prctl`, `setrlimit`, `madvise`, `mlock`, `mprotect`, `memfd_secret`,
`pthread_atfork`, `mkfifo`, `fork`, Unix
sockets, and the TPM and PKCS#11 libraries. For
those, the review above is the check. Beyond what is listed above (the
key directory lock, `getpid`, the fork test), the TPM and PKCS#11
providers' `unsafe` code is `geteuid` in tests; their foreign calls go
through the `tss-esapi` and `cryptoki` crates, which are outside this
audit.

**`cfg(miri)` accommodations.** Present only when Miri runs, so no build
that ships has them:

- `secure_file::open_checked` opens without `O_NONBLOCK | O_NOCTTY`,
  which Miri doesn't support. Neither changes how a regular file opens.
- `harden_process_impl` runs `harden_steps` with no system calls.
- `SecurePages` uses a mapping as mapped: no guard pages, advice,
  locking or `memfd_secret`, none of which Miri supports, and `lock`
  reports success. The ephemeral store's `still_hardened` skips its
  `prctl` check. In a real build a failed `madvise` fails the mapping.
- `wiped_stack::run` calls its closure on the calling thread: Miri has
  no `pthread_attr_setstack`. The closure's own code is still checked.
- `stat_without_links` is `symlink_metadata`, the last component not
  followed: Miri has no `openat`.
- `security_model`'s lookups report no such user or group.
- `check_filesystem` skips `fstatfs` and passes every file, and the
  directory walk skips `statfs` and passes every directory: no test file
  or directory is on a FUSE mount except in the tests that look for one
  or pretend to, which Miri doesn't build.
- `on_read_only_mount` reports no read-only mount, the answer for every
  test directory.
- `acl_grants_of_file` and `acl_grants_of_path` report no ACL, and
  `strip_acl` does nothing: no test file has an ACL except in the tests
  that set one, which Miri skips.

## Re-running

From the repository root, with a private temporary directory as the tests
require (see `src/test_tmp.rs`):

```sh
rustup component add miri --toolchain nightly
export HKDFGUARD_TEST_TMPDIR=$HOME/.cache/hkdfguard-test-tmp   # 0700, private chain
export MIRIFLAGS=-Zmiri-disable-isolation
for m in ffi_tests payload:: crypto:: provider::ephemeral provider::tpm_key_file key_file:: secure_file:: security_model:: audit:: secure_pages:: aead::keys:: key_dir:: provider::external_secret delivery::wiped_stack; do
    cargo +nightly miri test --lib "$m" -- --test-threads=1
done
```

One Miri process per module, because Miri stops the whole test binary at
the first unsupported operation. A full pass takes several hours run one
after another. Modules can run in parallel, each with its own
`CARGO_TARGET_DIR`; don't copy one target directory to make another,
because build scripts record absolute paths in it. Every
directory above `HKDFGUARD_TEST_TMPDIR` must be writable by its owner
only (`~/.cache` included: a `002` umask leaves it group-writable, and
the tests then refuse to start).

To check documentation:

```sh
cargo clippy --all-features --all-targets -- -W clippy::undocumented_unsafe_blocks
```
