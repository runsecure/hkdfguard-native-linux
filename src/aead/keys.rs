//! DEK commitments (docs/specs/aead-sessions-v1.md §5.6) and encryption
//! budgets (§8).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// `HMAC-SHA-256(key, msg)`, whose result is not secret. What the call
/// leaves of `key` and `msg` on the stack is zeroed before this returns.
fn hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    crate::stack_scrub::run(|| {
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(msg);
        mac.finalize().into_bytes().into()
    })
}

/// `HMAC-SHA-256(process_key, dek)`: lets a suspended session, whose keys
/// are wiped, prove a refresh revealed the same DEK.
pub(crate) fn commit(process_key: &[u8; 32], dek: &[u8; 32]) -> [u8; 32] {
    hmac(process_key, dek)
}

/// A budget's registry index: `HMAC-SHA-256(budget_key, key)`, so the
/// index is no stable fingerprint of the key.
pub(crate) fn budget_id(budget_key: &[u8; 32], key: &[u8; 32]) -> [u8; 32] {
    hmac(budget_key, key)
}

/// Compares two keys in constant time (spec §7.3), with the same
/// comparison the AEAD crates check their tags with. Only the final
/// yes/no branches, and that answer is not secret.
pub(crate) fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use ctutils::CtEq;
    a.ct_eq(b).to_bool()
}

/// Encryptions before event 1011, and the most allowed (§8): .NET's
/// `EncryptionBudget` numbers.
const WARN_AT: u64 = 1 << 28;
const LIMIT: u64 = 1 << 31;

/// Encryptions from which a key's entry is kept for the process's life
/// (§8, as amended by the December 2026 review, F5). Below it, the entry
/// goes with the key's last session.
const KEEP_AT: u64 = 1 << 16;

/// [`KEEP_AT`], lowered by the test seam.
pub(crate) fn keep_at() -> u64 {
    #[cfg(any(test, hkdfguard_test_paths))]
    if let Some(k) = seam::keep_at() {
        return k;
    }
    KEEP_AT
}

/// (warning threshold, limit), lowered by the test seam.
pub(crate) fn limits() -> (u64, u64) {
    #[cfg(any(test, hkdfguard_test_paths))]
    if let Some(l) = seam::get() {
        return l;
    }
    (WARN_AT, LIMIT)
}

/// One key's encryption count in this process.
#[derive(Default)]
pub(crate) struct Budget {
    count: AtomicU64,
    limit_reported: AtomicBool,
}

/// What consuming a unit of budget found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Consumed {
    Ok,
    /// This encryption reached the warning threshold exactly (event 1011).
    Warning { count: u64, limit: u64 },
    /// At the limit: refused. `first` is true once per key (event 2010).
    Refused { first: bool, limit: u64 },
}

impl Budget {
    pub(crate) fn consume(&self) -> Consumed {
        let (warn, limit) = limits();
        let count = self.count.fetch_add(1, Ordering::AcqRel) + 1;
        if count > limit {
            self.count.fetch_sub(1, Ordering::AcqRel);
            return Consumed::Refused { first: !self.limit_reported.swap(true, Ordering::AcqRel), limit };
        }
        if count == warn {
            return Consumed::Warning { count, limit };
        }
        Consumed::Ok
    }
}

/// Budgets by registry index. An entry is made at its key's first
/// encryption, and shared by every session with that key. When the last
/// of them ends, the entry goes too, unless it has counted [`keep_at`]
/// encryptions: from there it is kept for the process's life, so an idle
/// eviction and a reopen don't reset the count. Dropping an entry below
/// that leaves fewer than 2^16 encryptions uncounted each time; leaving
/// 2^31 uncounted would take more than 2^15 sessions for one key, each
/// ended just under the threshold.
#[derive(Default)]
pub(crate) struct Budgets {
    map: Mutex<HashMap<[u8; 32], Arc<Budget>>>,
}

impl Budgets {
    /// The entry for `id`, made if there is none. Holding the returned
    /// `Arc` is what keeps the entry: give it back with [`Budgets::release`].
    pub(crate) fn get(&self, id: [u8; 32]) -> Arc<Budget> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(id).or_default().clone()
    }

    /// Gives back a session's hold on `id`'s entry, and drops the entry if
    /// nothing else holds it and it has counted fewer than [`keep_at`]
    /// encryptions. Decided under the registry lock: holds are only taken
    /// under it ([`Budgets::get`]), so no session can be taking this entry
    /// meanwhile, and of two sessions giving it back at once, the second
    /// sees the first's hold gone.
    pub(crate) fn release(&self, id: &[u8; 32], held: Arc<Budget>) {
        let mut map = self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(held);
        if map.get(id).is_some_and(|entry| Arc::strong_count(entry) == 1 && entry.count.load(Ordering::Acquire) < keep_at()) {
            map.remove(id);
        }
    }

    /// How many entries the registry holds.
    #[cfg(test)]
    pub(crate) fn len_for_tests(&self) -> usize {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }
}

/// The budget limit override (§11.3). Compiled only into test builds.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod seam {
    use std::sync::Mutex;
    static LIMITS: Mutex<Option<(u64, u64)>> = Mutex::new(None);
    static KEEP_AT: Mutex<Option<u64>> = Mutex::new(None);

    pub(super) fn get() -> Option<(u64, u64)> {
        *LIMITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn set(limits: Option<(u64, u64)>) {
        *LIMITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = limits;
    }

    pub(super) fn keep_at() -> Option<u64> {
        *KEEP_AT.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The count from which an entry outlives its sessions (`None`: 2^16).
    pub(crate) fn set_keep_at(keep_at: Option<u64>) {
        *KEEP_AT.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = keep_at;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_compares_every_byte() {
        let a = [3u8; 32];
        let mut b = a;
        assert!(ct_eq(&a, &b));
        b[31] ^= 1;
        assert!(!ct_eq(&a, &b));
    }

    #[test]
    #[serial_test::serial]
    fn a_budget_warns_once_and_refuses_past_its_limit() {
        seam::set(Some((4, 8)));
        let b = Budget::default();
        let results: Vec<_> = (0..10).map(|_| b.consume()).collect();
        seam::set(None);
        assert_eq!(results[3], Consumed::Warning { count: 4, limit: 8 });
        assert!(results[..8].iter().enumerate().all(|(i, r)| i == 3 || *r == Consumed::Ok));
        assert_eq!(results[8], Consumed::Refused { first: true, limit: 8 });
        assert_eq!(results[9], Consumed::Refused { first: false, limit: 8 });
    }
}
