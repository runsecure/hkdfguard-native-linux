//! The wall clock a payload's `dek_created_at` comes from
//! (docs/specs/aead-sessions-v1.md §17.1-17.2, ADR-0005 decision 11).
//!
//! `CLOCK_REALTIME`, in whole seconds since the Unix epoch. Unlike the boot
//! clock sessions are scheduled on (`aead::clock`), this is the time a
//! person would read: it is written into payloads, and compared with times
//! written into them. Test builds can replace it.

use crate::error::{Error, Result};

/// 2026-01-01T00:00:00Z. A first wrap whose clock reads earlier than this
/// is refused: the host's clock is not set (a machine without a working
/// RTC, before NTP), and a key stamped near 1970 would look decades old to
/// every age limit.
pub(crate) const CLOCK_FLOOR: u64 = 1_767_225_600;

/// The wall clock, in seconds since the Unix epoch. A clock before 1970
/// reads as 0.
pub(crate) fn now_secs() -> u64 {
    #[cfg(any(test, hkdfguard_test_paths))]
    if let Some(t) = seam::get() {
        return t;
    }
    realtime_secs()
}

fn realtime_secs() -> u64 {
    // `SystemTime::now` is `clock_gettime(CLOCK_REALTIME)` on Linux.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `dek_created_at` for a key being wrapped for the first time: now,
/// or [`Error::ClockNotSet`] when the clock reads before [`CLOCK_FLOOR`].
/// The only source of the field; no caller ever supplies it.
pub(crate) fn first_wrap_time() -> Result<u64> {
    let now = now_secs();
    if now < CLOCK_FLOOR {
        return Err(Error::ClockNotSet);
    }
    Ok(now)
}

/// The test wall clock (spec §11.3). Compiled only into test builds.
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

    /// Freezes the wall clock at `t` seconds since the epoch, or with
    /// `None` returns to the real one.
    pub(crate) fn set(t: Option<u64>) {
        NOW.store(t.unwrap_or(REAL), Ordering::SeqCst);
    }

    /// Freezes the wall clock at `t` until the returned guard drops, even
    /// when the test holding it panics. Tests that use it must be serial.
    #[must_use = "the clock returns to the real one when the guard drops"]
    pub(crate) fn freeze(t: u64) -> Frozen {
        set(Some(t));
        Frozen(())
    }

    pub(crate) struct Frozen(());

    impl Drop for Frozen {
        fn drop(&mut self) {
            set(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_clock_is_past_the_floor() {
        assert!(realtime_secs() >= CLOCK_FLOOR, "this host's clock reads before 2026-01-01");
    }

    // Serial: the seam is process-wide, and every test that wraps reads it.
    #[test]
    #[serial_test::serial]
    fn a_first_wrap_takes_the_clock_and_refuses_an_unset_one() {
        let _clock = seam::freeze(CLOCK_FLOOR + 42);
        assert_eq!(first_wrap_time().unwrap(), CLOCK_FLOOR + 42);
        seam::set(Some(CLOCK_FLOOR));
        assert_eq!(first_wrap_time().unwrap(), CLOCK_FLOOR, "the floor itself is set");
        for unset in [0, 86_400, CLOCK_FLOOR - 1] {
            seam::set(Some(unset));
            assert!(matches!(first_wrap_time(), Err(Error::ClockNotSet)), "clock at {unset}");
        }
    }
}
