//! DEK commitments (docs/specs/aead-sessions-v1.md §5.6) and encryption
//! budgets (§8).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

fn hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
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

/// Budgets by registry index. Entries outlive sessions, and are never
/// freed: an idle eviction and a reopen must not reset a key's count.
#[derive(Default)]
pub(crate) struct Budgets {
    map: Mutex<HashMap<[u8; 32], Arc<Budget>>>,
}

impl Budgets {
    pub(crate) fn get(&self, id: [u8; 32]) -> Arc<Budget> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(id).or_default().clone()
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

    pub(super) fn get() -> Option<(u64, u64)> {
        *LIMITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn set(limits: Option<(u64, u64)>) {
        *LIMITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = limits;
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
