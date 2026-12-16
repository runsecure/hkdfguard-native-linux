//! The reveal-path probe (docs/specs/aead-sessions-v1.md §11.3): in test
//! builds, records the address of every buffer this crate writes a
//! wrapping key or a revealed DEK into, so a test can check that a session's
//! reveal kept them all inside its protected slab (spec §7.4). In every
//! other build, [`record`] is an empty inline function and costs nothing.
//!
//! Recording is process-wide, not per thread: a refresh reveals on a
//! worker thread the test never sees. Tests that use it are serial.

#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
mod imp {
    use std::sync::Mutex;

    /// One buffer that held key material: its address, its length, and
    /// what it held.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Record {
        pub addr: usize,
        pub len: usize,
        pub what: &'static str,
    }

    /// `None` while nothing is recording.
    static RECORDS: Mutex<Option<Vec<Record>>> = Mutex::new(None);

    fn records() -> std::sync::MutexGuard<'static, Option<Vec<Record>>> {
        RECORDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn record(ptr: *const u8, len: usize, what: &'static str) {
        if let Some(list) = records().as_mut() {
            list.push(Record { addr: ptr as usize, len, what });
        }
    }

    /// Starts recording, discarding anything recorded before.
    pub(crate) fn start() {
        *records() = Some(Vec::new());
    }

    /// Stops recording and returns what was recorded.
    pub(crate) fn stop() -> Vec<Record> {
        records().take().unwrap_or_default()
    }
}

#[cfg(any(test, hkdfguard_test_paths))]
pub(crate) use imp::*;

/// Records that `ptr..ptr+len` held `what` (a wrapping key or a DEK). A
/// no-op outside test builds.
#[cfg(not(any(test, hkdfguard_test_paths)))]
#[inline(always)]
pub(crate) fn record(_ptr: *const u8, _len: usize, _what: &'static str) {}
