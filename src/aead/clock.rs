//! The boot clock sessions are scheduled on (docs/specs/aead-sessions-v1.md
//! §5.8): `CLOCK_BOOTTIME`, which keeps counting while the machine sleeps,
//! so a laptop that wakes after an hour finds its sessions expired rather
//! than fresh. Test builds can replace it.

/// Nanoseconds in a second.
pub(crate) const NS_PER_SEC: u64 = 1_000_000_000;

/// The boot clock, in nanoseconds.
pub(crate) fn now_ns() -> u64 {
    #[cfg(any(test, hkdfguard_test_paths))]
    if let Some(t) = seam::get() {
        return t;
    }
    boottime_ns()
}

fn boottime_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec; CLOCK_BOOTTIME exists on
    // every kernel this crate supports (2.6.39+).
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        // Unreachable in practice (only EINVAL/EFAULT, neither possible
        // here). Falling back to the monotonic clock is still a clock that
        // never goes backwards.
        // SAFETY: as above.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    }
    (ts.tv_sec.max(0) as u64).saturating_mul(NS_PER_SEC).saturating_add(ts.tv_nsec.max(0) as u64)
}

/// The test clock (spec §11.3). Compiled only into test builds.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod seam {
    use std::sync::atomic::{AtomicU64, Ordering};

    const REAL: u64 = u64::MAX;
    static NOW: AtomicU64 = AtomicU64::new(REAL);

    pub(super) fn get() -> Option<u64> {
        match NOW.load(Ordering::SeqCst) {
            REAL => None,
            t => Some(t),
        }
    }

    /// Freezes the clock at `t` nanoseconds, or with `None` returns to
    /// the real one.
    pub(crate) fn set(t: Option<u64>) {
        NOW.store(t.unwrap_or(REAL), Ordering::SeqCst);
    }

    /// Moves the frozen clock forward by `secs` seconds.
    pub(crate) fn advance_secs(secs: u64) {
        let now = get().unwrap_or_else(super::boottime_ns);
        set(Some(now + secs * super::NS_PER_SEC));
    }
}
