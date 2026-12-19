//! Dedicated pages for key material: the one place this crate keeps keys
//! that outlive a call.
//!
//! Two users share it:
//!
//! - the ephemeral provider (`provider::ephemeral`), whose KEKs live in it
//!   for the life of the process;
//! - encrypt and decrypt sessions (`aead`), whose DEKs and subkeys live in it for the
//!   life of a key file's session, and whose reveals happen in it
//!   (docs/specs/aead-sessions-v1.md §7).
//!
//! A [`SecurePages`] is an anonymous mapping, made once and never moved or
//! grown, so no reallocation ever leaves a copy of a key behind. What it
//! gets, and what each user insists on:
//!
//! | Property | How | Required |
//! |---|---|---|
//! | out of core dumps | `MADV_DONTDUMP` | always: a mapping that can't have it is unmapped and refused |
//! | not in a forked child | `MADV_WIPEONFORK` (Linux 4.14+): the child sees zeroes; `MADV_DONTFORK` for secretmem, where the child has no mapping at all | always, as above |
//! | locked in RAM | `mlock` ([`SecurePages::lock`]) | the caller decides: ephemeral warns, sessions follow `[session] require_locked_memory` |
//! | guard pages | a `PROT_NONE` page each side | optional ([`Options::guard_pages`]) |
//! | out of the kernel's direct map | `memfd_secret(2)` | optional ([`Options::secretmem`]); then required |
//!
//! `memfd_secret` pages are removed from the kernel's direct map, so not
//! even the kernel reads them through it; they are implicitly locked and
//! never dumped. They are shared mappings of a file, which `MADV_WIPEONFORK`
//! does not apply to, so they are `MADV_DONTFORK` instead: a forked child has
//! nothing mapped there at all, and must never touch the range (see
//! [`SecurePages::abandon_in_forked_child`]). While any secretmem is mapped,
//! the kernel refuses to hibernate; kernels before 6.5 also need the
//! `secretmem.enable` boot parameter.
//!
//! Under Miri, which runs the ephemeral provider's tests to check the
//! `unsafe` code here and supports none of advice, locking, `mprotect` or
//! `memfd_secret`, a mapping is used as mapped.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

/// What a mapping should have beyond the required protections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    /// A `PROT_NONE` page before and after the usable range, so a linear
    /// overrun out of (or into) the keys faults instead of reading them.
    pub guard_pages: bool,
    /// Back the usable range with `memfd_secret(2)`.
    pub secretmem: bool,
}

/// Why a mapping could not be made. Each user words its own message.
#[derive(Debug)]
pub(crate) enum MapError {
    /// `mmap` (or `mprotect`, for guard pages) failed.
    Map(io::Error),
    /// A required `madvise` failed: `advice` names it.
    Advise { advice: &'static str, err: io::Error },
    /// `memfd_secret` was asked for and isn't available (or failed).
    Secretmem(io::Error),
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MapError::Map(e) => write!(f, "mmap: {e}"),
            MapError::Advise { advice, err } => write!(f, "madvise {advice}: {err}"),
            MapError::Secretmem(e) => write!(f, "memfd_secret: {e}"),
        }
    }
}

// What a mapping got, as event 1008's `memory_protection` bits record it
// (docs/specs/aead-sessions-v1.md §10).
pub(crate) const MEMPROT_LOCKED: u32 = 0x01;
pub(crate) const MEMPROT_NO_DUMP: u32 = 0x02;
pub(crate) const MEMPROT_NO_FORK: u32 = 0x04;
pub(crate) const MEMPROT_ISOLATED: u32 = 0x08;
pub(crate) const MEMPROT_GUARD_PAGES: u32 = 0x10;

/// The system page size.
pub(crate) fn page_size() -> usize {
    // SAFETY: sysconf takes only a name constant.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok().filter(|&n| n > 0).unwrap_or(4096)
}

/// One mapping of protected pages. See the module docs.
pub(crate) struct SecurePages {
    /// The usable range: readable and writable, `len` bytes.
    base: *mut u8,
    len: usize,
    /// The whole reservation, guard pages included (equal to the usable
    /// range without them).
    reservation: *mut u8,
    reservation_len: usize,
    guard_pages: bool,
    secretmem: bool,
    /// Set once `mlock` has succeeded; never cleared.
    locked: AtomicBool,
    no_dump: bool,
}

// SAFETY: a `SecurePages` owns its mapping outright; the raw pointers are
// addresses of that mapping, not borrowed data, and every user reaches the
// bytes only under its own lock (the ephemeral store's mutex, a session's
// key lock).
unsafe impl Send for SecurePages {}
// SAFETY: as above. Shared references expose only the addresses and the
// recorded protections; reading or writing the bytes goes through the raw
// pointer under the user's own synchronization.
unsafe impl Sync for SecurePages {}

impl SecurePages {
    /// Maps at least `min_len` bytes (rounded up to whole pages), with the
    /// required protections and those in `options`. Not locked yet: see
    /// [`SecurePages::lock`]. The bytes start zeroed.
    pub(crate) fn new(min_len: usize, options: Options) -> Result<Self, MapError> {
        let page = page_size();
        let len = min_len.max(1).div_ceil(page) * page;
        let guard = options.guard_pages && !cfg!(miri);
        let reservation_len = if guard { len + 2 * page } else { len };
        // A private anonymous reservation: the whole range when there are
        // no guard pages and no secretmem; otherwise inaccessible to start
        // with, the usable middle opened up (or replaced) below.
        let initial_prot = if guard || options.secretmem { libc::PROT_NONE } else { libc::PROT_READ | libc::PROT_WRITE };
        // SAFETY: an anonymous private mapping with no address hint; the
        // result is checked against MAP_FAILED before use.
        let reservation = unsafe {
            libc::mmap(std::ptr::null_mut(), reservation_len, initial_prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        if reservation == libc::MAP_FAILED {
            return Err(MapError::Map(io::Error::last_os_error()));
        }
        let reservation = reservation.cast::<u8>();
        // SAFETY: `page` < `reservation_len` when there are guard pages, so
        // the offset stays inside the mapping just made.
        let base = if guard { unsafe { reservation.add(page) } } else { reservation };
        // Until the range is usable and advised, a failure unmaps the
        // reservation here: nothing has been written to it.
        let opened = if options.secretmem {
            // Mapped and advised as one step: see `map_and_advise_secretmem`.
            #[cfg(all(target_os = "linux", not(miri)))]
            {
                map_and_advise_secretmem(base, len)
            }
            #[cfg(not(all(target_os = "linux", not(miri))))]
            {
                map_secretmem(base, len)
            }
        } else if guard {
            // SAFETY: `base..base+len` lies inside the reservation.
            if unsafe { libc::mprotect(base.cast(), len, libc::PROT_READ | libc::PROT_WRITE) } != 0 {
                Err(MapError::Map(io::Error::last_os_error()))
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
        .and_then(|()| if options.secretmem { Ok(()) } else { advise(base, len, false) });
        if let Err(e) = opened {
            // SAFETY: the reservation just made, which nothing refers to.
            unsafe { libc::munmap(reservation.cast(), reservation_len) };
            return Err(e);
        }
        Ok(SecurePages {
            base,
            len,
            reservation,
            reservation_len,
            guard_pages: guard,
            secretmem: options.secretmem,
            locked: AtomicBool::new(false),
            no_dump: cfg!(all(target_os = "linux", not(miri))),
        })
    }

    /// Locks the usable range into RAM. On failure (`RLIMIT_MEMLOCK`, most
    /// often), the mapping stays usable and unlocked; the caller decides
    /// whether that will do, and may try again later. Never raises the
    /// limit itself.
    pub(crate) fn lock(&self) -> io::Result<()> {
        if self.locked.load(Ordering::Acquire) || cfg!(miri) {
            return Ok(());
        }
        #[cfg(any(test, hkdfguard_test_paths))]
        if test_seams::mlock_fails() {
            return Err(io::Error::from_raw_os_error(libc::ENOMEM));
        }
        // SAFETY: `base..base+len` is this object's own mapping.
        if unsafe { libc::mlock(self.base.cast(), self.len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.locked.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether [`SecurePages::lock`] succeeded, or the kernel locks the
    /// pages itself (secretmem).
    pub(crate) fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire) || (self.secretmem && !cfg!(miri))
    }

    /// The `memory_protection` bits (spec §10) this mapping actually has.
    pub(crate) fn protection_bits(&self) -> u32 {
        let mut bits = 0;
        if self.is_locked() {
            bits |= MEMPROT_LOCKED;
        }
        if self.no_dump {
            bits |= MEMPROT_NO_DUMP | MEMPROT_NO_FORK; // both advices are applied together, or the mapping is refused
        }
        if self.secretmem {
            bits |= MEMPROT_ISOLATED;
        }
        if self.guard_pages {
            bits |= MEMPROT_GUARD_PAGES;
        }
        bits
    }

    /// The usable range's first byte. Valid, readable and writable for
    /// [`SecurePages::len`] bytes for the life of this object.
    pub(crate) fn base(&self) -> *mut u8 {
        self.base
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether `addr..addr+len` lies wholly inside the usable range.
    #[cfg_attr(not(test), allow(dead_code))] // the reveal-path probe's check
    pub(crate) fn contains(&self, addr: usize, len: usize) -> bool {
        let start = self.base as usize;
        addr >= start && addr.checked_add(len).is_some_and(|end| end <= start + self.len)
    }

    /// In a child created with `fork()`: lets go of what was inherited
    /// without using any of it. A private mapping was replaced with zeroes
    /// by the kernel (`MADV_WIPEONFORK`) and is wiped again and unmapped;
    /// a secretmem range was never mapped in the child, so only its guard
    /// pages (ordinary private memory the child did inherit) are unmapped,
    /// never the hole between them, which the child may since have reused.
    ///
    /// # Safety
    ///
    /// Only in a forked child, and `self` must never be used or dropped
    /// afterwards (it is part of an inherited structure the child leaks):
    /// its addresses no longer name its mapping.
    pub(crate) unsafe fn abandon_in_forked_child(&self) {
        let this = self;
        if this.secretmem {
            if this.guard_pages {
                let page = page_size();
                // SAFETY: the two guard pages, one page at either end of the
                // reservation, are inherited private mappings that nothing
                // refers to.
                unsafe {
                    libc::munmap(this.reservation.cast(), page);
                    libc::munmap(this.base.add(this.len).cast(), page);
                }
            }
            return;
        }
        // SAFETY: the usable range is mapped (inherited), readable and
        // writable; by this function's contract `this` is never used again.
        unsafe {
            std::slice::from_raw_parts_mut(this.base, this.len).zeroize();
            libc::munmap(this.reservation.cast(), this.reservation_len);
        }
    }
}

impl Drop for SecurePages {
    /// Wipes the usable range, unlocks it, and unmaps the reservation.
    /// Wiped first: an unmapped page goes back to the kernel with whatever
    /// it held.
    fn drop(&mut self) {
        // SAFETY: the usable range is this object's own readable and
        // writable mapping (a `SecurePages` exists only once it is), and
        // nothing refers to it once `self` is dropped.
        unsafe {
            std::slice::from_raw_parts_mut(self.base, self.len).zeroize();
            if *self.locked.get_mut() {
                libc::munlock(self.base.cast(), self.len);
            }
            libc::munmap(self.reservation.cast(), self.reservation_len);
        }
    }
}

// A secretmem range that is mapped but not yet `MADV_DONTFORK`: its
// address and length, or zeroes. A shared mapping is not copied or wiped
// by `fork`, so a child forked in that window (by another thread) would
// keep the very pages the parent then writes its session keys into -- for
// the child's whole life, since nothing there knows of them. The
// `pthread_atfork` child handler below unmaps the range instead.
#[cfg(all(target_os = "linux", not(miri)))]
static PENDING_SECRETMEM_ADDR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(all(target_os = "linux", not(miri)))]
static PENDING_SECRETMEM_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
// One secretmem mapping is made at a time, so one pending range is enough.
// The lock is an atomic flag, not a `Mutex`: a child forked while it is
// held gets a copy that is held by a thread the child doesn't have, and
// only a flag can be set free again there, by the fork handler.
#[cfg(all(target_os = "linux", not(miri)))]
static SECRETMEM_MAPPING: AtomicBool = AtomicBool::new(false);

/// Holds [`SECRETMEM_MAPPING`] until dropped.
#[cfg(all(target_os = "linux", not(miri)))]
struct OneSecretmemMapping;

#[cfg(all(target_os = "linux", not(miri)))]
impl OneSecretmemMapping {
    /// Waits for the flag. A mapping takes microseconds, so a yield loop
    /// costs nothing a sleeping lock would save.
    fn take() -> Self {
        use std::sync::atomic::Ordering;
        while SECRETMEM_MAPPING.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            std::thread::yield_now();
        }
        OneSecretmemMapping
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
impl Drop for OneSecretmemMapping {
    fn drop(&mut self) {
        SECRETMEM_MAPPING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Runs in a child created with `fork()`, before `fork` returns there.
/// Async-signal-safe: atomic loads and stores and, at most, one `munmap`.
/// Leaves the child with nothing pending and the mapping lock free: the
/// thread that held them is not in the child, and a child of this child
/// must not unmap the same address again, by then perhaps something else.
#[cfg(all(target_os = "linux", not(miri)))]
extern "C" fn unmap_pending_secretmem_in_child() {
    use std::sync::atomic::Ordering;
    let addr = PENDING_SECRETMEM_ADDR.load(Ordering::SeqCst);
    let len = PENDING_SECRETMEM_LEN.load(Ordering::SeqCst);
    if addr != 0 && len != 0 {
        // SAFETY: the range is this process's own reservation, inherited:
        // either still the inaccessible pages (unmapping them is harmless;
        // the child's copy of whatever was mapping them is abandoned or
        // fails cleanly), or the secretmem mapping that must not be kept.
        unsafe { libc::munmap(addr as *mut libc::c_void, len) };
    }
    PENDING_SECRETMEM_ADDR.store(0, Ordering::SeqCst);
    PENDING_SECRETMEM_LEN.store(0, Ordering::SeqCst);
    SECRETMEM_MAPPING.store(false, Ordering::SeqCst);
}

/// Maps secretmem over `base..base+len` and applies the required advice,
/// with the range registered for [`unmap_pending_secretmem_in_child`]
/// until `MADV_DONTFORK` is on it.
#[cfg(all(target_os = "linux", not(miri)))]
fn map_and_advise_secretmem(base: *mut u8, len: usize) -> Result<(), MapError> {
    use std::sync::atomic::Ordering;
    static ATFORK: std::sync::Once = std::sync::Once::new();
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    ATFORK.call_once(|| {
        // SAFETY: registers a handler that only reads atomics and unmaps.
        let rc = unsafe { libc::pthread_atfork(None, None, Some(unmap_pending_secretmem_in_child)) };
        REGISTERED.store(rc == 0, Ordering::SeqCst);
    });
    if !REGISTERED.load(Ordering::SeqCst) {
        // Without the handler the window can't be closed: refused, as
        // secretmem that can't be had always is.
        return Err(MapError::Secretmem(io::Error::from_raw_os_error(libc::ENOMEM)));
    }
    let _one_at_a_time = OneSecretmemMapping::take();
    PENDING_SECRETMEM_LEN.store(len, Ordering::SeqCst);
    PENDING_SECRETMEM_ADDR.store(base as usize, Ordering::SeqCst);
    let result = map_secretmem(base, len).and_then(|()| {
        #[cfg(test)]
        test_seams::fork_in_secretmem_window(base, len);
        advise(base, len, true)
    });
    PENDING_SECRETMEM_ADDR.store(0, Ordering::SeqCst);
    PENDING_SECRETMEM_LEN.store(0, Ordering::SeqCst);
    result
}

/// Replaces `base..base+len`, inaccessible pages of a reservation, with a
/// `memfd_secret(2)` mapping.
fn map_secretmem(base: *mut u8, len: usize) -> Result<(), MapError> {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        #[cfg(any(test, hkdfguard_test_paths))]
        if test_seams::secretmem_unavailable() {
            return Err(MapError::Secretmem(io::Error::from_raw_os_error(libc::ENOSYS)));
        }
        // SAFETY: memfd_secret takes one flags argument and returns a new
        // descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC as libc::c_ulong) };
        if fd < 0 {
            return Err(MapError::Secretmem(io::Error::last_os_error()));
        }
        let fd = fd as libc::c_int;
        // SAFETY: `fd` is the descriptor just created; the fixed mapping
        // replaces exactly `base..base+len`, which the caller reserved.
        // Closed on every path: the mapping keeps the file alive.
        let result = unsafe {
            if libc::ftruncate(fd, len as libc::off_t) != 0
                || libc::mmap(base.cast(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_FIXED, fd, 0)
                    == libc::MAP_FAILED
            {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        // SAFETY: `fd` is ours and is not used again.
        unsafe { libc::close(fd) };
        result.map_err(MapError::Secretmem)
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        let _ = (base, len);
        Err(MapError::Secretmem(io::Error::from_raw_os_error(libc::ENOSYS)))
    }
}

/// The required advice on `base..base+len`: out of dumps, out of forked
/// children.
fn advise(base: *mut u8, len: usize, secretmem: bool) -> Result<(), MapError> {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        // MADV_WIPEONFORK applies only to private anonymous memory; a
        // secretmem mapping is shared, so it is kept out of children
        // altogether instead.
        let fork_advice = if secretmem { (libc::MADV_DONTFORK, "MADV_DONTFORK") } else { (libc::MADV_WIPEONFORK, "MADV_WIPEONFORK") };
        for (advice, name) in [(libc::MADV_DONTDUMP, "MADV_DONTDUMP"), fork_advice] {
            // SAFETY: `base..base+len` is a mapping the caller owns.
            if unsafe { libc::madvise(base.cast(), len, advice) } != 0 {
                return Err(MapError::Advise { advice: name, err: io::Error::last_os_error() });
            }
        }
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    let _ = (base, len, secretmem);
    Ok(())
}

/// Test-only switches for the failures a host can't be made to produce on
/// demand: a memlock limit that refuses, and a kernel without secretmem.
/// Compiled only into test builds.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod test_seams {
    use std::sync::atomic::{AtomicBool, Ordering};

    std::thread_local! {
        /// Per thread: every lock the tests make fail is taken on the
        /// calling thread, and a process-wide switch reached tests running
        /// in parallel (their protected stacks, say) and failed them.
        static MLOCK_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    static SECRETMEM_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

    pub(crate) fn mlock_fails() -> bool {
        MLOCK_FAILS.with(std::cell::Cell::get)
    }

    pub(crate) fn secretmem_unavailable() -> bool {
        SECRETMEM_UNAVAILABLE.load(Ordering::SeqCst)
    }

    /// Makes every `mlock` on this thread fail (or not) from now on.
    pub(crate) fn set_mlock_fails(on: bool) {
        MLOCK_FAILS.with(|f| f.set(on));
    }

    pub(crate) fn set_secretmem_unavailable(on: bool) {
        SECRETMEM_UNAVAILABLE.store(on, Ordering::SeqCst);
    }

    /// Fork once, at the worst moment: after the next secretmem range is
    /// mapped and before it is `MADV_DONTFORK`.
    #[cfg(test)]
    pub(crate) static FORK_IN_SECRETMEM_WINDOW: AtomicBool = AtomicBool::new(false);
    /// What that child found, as the bits below: 0 if all was well,
    /// -1 if no child has reported, -2 if it was killed (it hung, and its
    /// alarm went off).
    #[cfg(test)]
    pub(crate) static CHILD_REPORT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

    // The child's findings, one bit each.
    /// The parent's secretmem range was still mapped in it.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const HAD_THE_RANGE: i32 = 1;
    /// The pending range was still recorded after the fork handler ran.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const RANGE_STILL_PENDING: i32 = 2;
    /// A secretmem mapping of its own failed.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const OWN_MAPPING_FAILED: i32 = 4;
    /// A grandchild lost a mapping the child made at the old range's address.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const GRANDCHILD_LOST_A_MAPPING: i32 = 8;
    /// The address could not be mapped again for that check.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) const COULD_NOT_REMAP: i32 = 16;

    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(super) fn fork_in_secretmem_window(base: *mut u8, len: usize) {
        if !FORK_IN_SECRETMEM_WINDOW.swap(false, Ordering::SeqCst) {
            return;
        }
        use super::{Options, SecurePages, PENDING_SECRETMEM_ADDR, PENDING_SECRETMEM_LEN};
        // SAFETY (test only): the child goes on to make mappings of its
        // own, which a child of a threaded process may do only because
        // glibc's malloc resets its locks at fork; it reports through
        // `_exit` and never returns into the test harness. A hang is cut
        // short by `alarm`. The parent waits for it.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                // msync fails with ENOMEM on a range that isn't mapped,
                // without touching it.
                let mut found = 0;
                if libc::msync(base.cast(), len, libc::MS_ASYNC) == 0 {
                    found |= HAD_THE_RANGE;
                }
                if PENDING_SECRETMEM_ADDR.load(Ordering::SeqCst) != 0 || PENDING_SECRETMEM_LEN.load(Ordering::SeqCst) != 0 {
                    found |= RANGE_STILL_PENDING;
                }
                // First, something new at the old range's address. A grandchild's
                // fork handler must leave it alone: the range it once
                // named is gone.
                let again = libc::mmap(
                    base.cast(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                );
                if again == base.cast() {
                    base.write(0x5a);
                    let grandchild = libc::fork();
                    if grandchild == 0 {
                        let intact = libc::msync(base.cast(), len, libc::MS_ASYNC) == 0 && base.read() == 0x5a;
                        libc::_exit(if intact { 0 } else { 1 });
                    }
                    let mut status = 0;
                    if !(grandchild > 0
                        && libc::waitpid(grandchild, &mut status, 0) == grandchild
                        && libc::WIFEXITED(status)
                        && libc::WEXITSTATUS(status) == 0)
                    {
                        found |= GRANDCHILD_LOST_A_MAPPING;
                    }
                } else {
                    found |= COULD_NOT_REMAP;
                }
                // A secretmem mapping of its own: must not wait for ever on
                // a lock the parent held at the fork. (After the grandchild:
                // a mapping of its own would clear a stale pending range.)
                libc::alarm(10);
                match SecurePages::new(1, Options { guard_pages: true, secretmem: true }) {
                    Ok(own) => drop(own),
                    Err(_) => found |= OWN_MAPPING_FAILED,
                }
                libc::alarm(0);
                libc::_exit(found);
            }
            let mut status = 0;
            if pid > 0 && libc::waitpid(pid, &mut status, 0) == pid {
                if libc::WIFEXITED(status) {
                    CHILD_REPORT.store(libc::WEXITSTATUS(status), Ordering::SeqCst);
                } else {
                    CHILD_REPORT.store(-2, Ordering::SeqCst);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapping_is_page_sized_zeroed_and_writable() {
        let pages = SecurePages::new(100, Options::default()).unwrap();
        assert_eq!(pages.len() % page_size(), 0);
        assert!(pages.len() >= 100);
        // SAFETY: the usable range of a live mapping.
        let bytes = unsafe { std::slice::from_raw_parts_mut(pages.base(), pages.len()) };
        assert!(bytes.iter().all(|&b| b == 0));
        bytes[0] = 1;
        assert!(pages.contains(pages.base() as usize, pages.len()));
        assert!(!pages.contains(pages.base() as usize + 1, pages.len()));
    }

    #[cfg(not(miri))]
    #[test]
    fn required_advice_and_guard_pages_are_reported() {
        let pages = SecurePages::new(1, Options { guard_pages: true, secretmem: false }).unwrap();
        let bits = pages.protection_bits();
        assert_eq!(bits & (MEMPROT_NO_DUMP | MEMPROT_NO_FORK), MEMPROT_NO_DUMP | MEMPROT_NO_FORK);
        assert_ne!(bits & MEMPROT_GUARD_PAGES, 0);
        assert_eq!(bits & MEMPROT_ISOLATED, 0);
    }

    // A shared secretmem mapping is not wiped or dropped by fork until it
    // is MADV_DONTFORK. A child forked in between must not keep it: the
    // parent goes on to write its session keys there.
    #[cfg(all(target_os = "linux", not(miri)))]
    #[test]
    fn a_child_forked_before_secretmem_is_dontfork_has_no_mapping_of_it() {
        use std::sync::atomic::Ordering;
        if SecurePages::new(1, Options { guard_pages: true, secretmem: true }).is_err() {
            eprintln!("skipping: memfd_secret is not available here");
            return;
        }
        test_seams::CHILD_REPORT.store(-1, Ordering::SeqCst);
        test_seams::FORK_IN_SECRETMEM_WINDOW.store(true, Ordering::SeqCst);
        let pages = SecurePages::new(1, Options { guard_pages: true, secretmem: true }).unwrap();
        // F11 of the December 2026 review: the child must also be left
        // with nothing pending, free to make secretmem mappings of its
        // own, and with nothing a fork of its own would unmap.
        let report = test_seams::CHILD_REPORT.load(Ordering::SeqCst);
        assert_ne!(report, -1, "no child reported");
        assert_ne!(report, -2, "the child hung making a secretmem mapping of its own (killed by its alarm)");
        use test_seams::{COULD_NOT_REMAP, GRANDCHILD_LOST_A_MAPPING, HAD_THE_RANGE, OWN_MAPPING_FAILED, RANGE_STILL_PENDING};
        for (bit, what) in [
            (HAD_THE_RANGE, "the child must have no mapping of the range"),
            (RANGE_STILL_PENDING, "the child must have no range pending"),
            (OWN_MAPPING_FAILED, "the child's own secretmem mapping failed"),
            (GRANDCHILD_LOST_A_MAPPING, "a grandchild lost a mapping at the old range's address"),
            (COULD_NOT_REMAP, "the test could not map the old range's address again"),
        ] {
            assert_eq!(report & bit, 0, "{what} (report {report:#x})");
        }
        // The parent's own mapping is untouched and usable.
        // SAFETY: the usable range of a live mapping.
        unsafe {
            pages.base().write(0x5a);
            assert_eq!(pages.base().read(), 0x5a);
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn locking_is_reported_only_once_it_succeeds() {
        let pages = SecurePages::new(1, Options::default()).unwrap();
        assert_eq!(pages.protection_bits() & MEMPROT_LOCKED, 0);
        if pages.lock().is_ok() {
            assert!(pages.is_locked());
            assert_ne!(pages.protection_bits() & MEMPROT_LOCKED, 0);
        }
    }
}
