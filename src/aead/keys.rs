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
/// (§8). Below it, the entry goes with the key's last session, and its
/// count moves to the key's slot in the carry table.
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
    /// What the key's slot had carried when this entry was made. Part of
    /// `total`; the entry's own encryptions are `total - base`.
    base: u64,
    total: AtomicU64,
    warning_reported: AtomicBool,
    limit_reported: AtomicBool,
}

/// What consuming a unit of budget found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Consumed {
    Ok,
    /// The first encryption at or past the warning threshold (event 1011).
    Warning { count: u64, limit: u64 },
    /// At the limit: refused. `first` is true once per key (event 2010).
    Refused { first: bool, limit: u64 },
}

impl Budget {
    /// An entry that starts from what its slot has carried.
    fn from_slot(slot: &Slot) -> Budget {
        Budget {
            base: slot.carried,
            total: AtomicU64::new(slot.carried),
            warning_reported: AtomicBool::new(slot.warning_reported),
            limit_reported: AtomicBool::new(slot.limit_reported),
        }
    }

    pub(crate) fn consume(&self) -> Consumed {
        let (warn, limit) = limits();
        // Counted only if it is within the limit, so a count at the limit
        // (or a slot saturated at u64::MAX) never moves or wraps.
        let count = match self.total.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < limit).then(|| n + 1)) {
            Ok(before) => before + 1,
            Err(_) => return Consumed::Refused { first: !self.limit_reported.swap(true, Ordering::AcqRel), limit },
        };
        // The load first: past the threshold, every call but one ends there.
        if count >= warn && !self.warning_reported.load(Ordering::Acquire) && !self.warning_reported.swap(true, Ordering::AcqRel) {
            return Consumed::Warning { count, limit };
        }
        Consumed::Ok
    }

    /// The encryptions counted by this entry itself.
    fn own(&self) -> u64 {
        self.total.load(Ordering::Acquire) - self.base
    }
}

/// What the removed entries of one slot's keys have counted.
#[derive(Clone, Copy, Default)]
struct Slot {
    carried: u64,
    warning_reported: bool,
    limit_reported: bool,
}

/// Slots in the carry table: one per value of an index's first 12 bits.
const SLOTS: usize = 1 << 12;

/// The slot of registry index `id`.
fn slot_of(id: &[u8; 32]) -> usize {
    usize::from(u16::from_be_bytes([id[0], id[1]]) >> 4)
}

struct Registry {
    entries: HashMap<[u8; 32], Arc<Budget>>,
    slots: Box<[Slot; SLOTS]>,
}

/// Budgets by registry index (§8). An entry is made at its key's first
/// encryption, and shared by every session with that key. When the last
/// of them ends, an entry that has itself counted [`keep_at`] encryptions
/// stays for the process's life. Any other goes, so that a process using
/// one key per object doesn't gather an entry for each, and its count is
/// added to its key's slot in a fixed table, which the key's next entry
/// starts from. Keys that share a slot share what it carries: one can be
/// charged for another's encryptions, but none escapes its own.
pub(crate) struct Budgets {
    registry: Mutex<Registry>,
}

impl Default for Budgets {
    fn default() -> Self {
        Budgets { registry: Mutex::new(Registry { entries: HashMap::new(), slots: Box::new([Slot::default(); SLOTS]) }) }
    }
}

impl Budgets {
    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The entry for `id`, made if there is none. Holding the returned
    /// `Arc` is what keeps the entry: give it back with [`Budgets::release`].
    pub(crate) fn get(&self, id: [u8; 32]) -> Arc<Budget> {
        let mut registry = self.lock();
        let Registry { entries, slots } = &mut *registry;
        entries.entry(id).or_insert_with(|| Arc::new(Budget::from_slot(&slots[slot_of(&id)]))).clone()
    }

    /// Gives back a session's hold on `id`'s entry. If nothing else holds
    /// it and it has itself counted fewer than [`keep_at`] encryptions, it
    /// is removed and its count carried to its slot. (On its own count: on
    /// the total, every later key of a slot past the threshold would be
    /// kept.) Decided under the registry lock: holds are only taken under
    /// it ([`Budgets::get`]), so no session can be taking this entry
    /// meanwhile, and of two sessions giving it back at once, the second
    /// sees the first's hold gone.
    pub(crate) fn release(&self, id: &[u8; 32], held: Arc<Budget>) {
        let mut registry = self.lock();
        drop(held);
        let Registry { entries, slots } = &mut *registry;
        if let Some(entry) = entries.get(id).filter(|e| Arc::strong_count(e) == 1 && e.own() < keep_at()) {
            let slot = &mut slots[slot_of(id)];
            slot.carried = slot.carried.saturating_add(entry.own());
            slot.warning_reported |= entry.warning_reported.load(Ordering::Acquire);
            slot.limit_reported |= entry.limit_reported.load(Ordering::Acquire);
            entries.remove(id);
        }
    }

    /// How many entries the registry holds.
    #[cfg(test)]
    pub(crate) fn len_for_tests(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let mut registry = self.lock();
        registry.entries.clear();
        registry.slots.fill(Slot::default());
    }

    #[cfg(test)]
    pub(crate) fn clear_slots(&self) {
        self.lock().slots.fill(Slot::default());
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

    /// Also empties the carry table: what earlier tests' keys left in a
    /// slot would count against a lowered limit.
    pub(crate) fn set(limits: Option<(u64, u64)>) {
        #[cfg(test)]
        crate::aead::cache::cache().budgets.clear_slots();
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

    /// Encrypts `n` times under `id`, opening and ending a session for each.
    fn one_session_each(budgets: &Budgets, id: [u8; 32], n: u64) -> Vec<Consumed> {
        (0..n)
            .map(|_| {
                let held = budgets.get(id);
                let consumed = held.consume();
                budgets.release(&id, held);
                consumed
            })
            .collect()
    }

    #[test]
    #[serial_test::serial]
    fn a_session_per_encryption_warns_once_and_meets_the_limit_where_one_session_would() {
        seam::set(Some((4, 8)));
        let budgets = Budgets::default();
        let results = one_session_each(&budgets, [7; 32], 10);
        seam::set(None);
        assert_eq!(results[3], Consumed::Warning { count: 4, limit: 8 });
        assert!(results[..8].iter().enumerate().all(|(i, r)| i == 3 || *r == Consumed::Ok));
        assert_eq!(results[8], Consumed::Refused { first: true, limit: 8 });
        assert_eq!(results[9], Consumed::Refused { first: false, limit: 8 });
        assert_eq!(budgets.len_for_tests(), 0, "every entry was removed");
    }

    #[test]
    #[serial_test::serial]
    fn an_entry_is_kept_on_its_own_count_not_its_slots() {
        seam::set_keep_at(Some(4));
        let budgets = Budgets::default();
        one_session_each(&budgets, [7; 32], 6);
        assert_eq!(budgets.len_for_tests(), 0, "six carried, one at a time");
        // Another key of that slot: its total starts past the threshold.
        let mut neighbour = [7; 32];
        neighbour[31] = 8;
        let held = budgets.get(neighbour);
        assert_eq!((held.base, held.own()), (6, 0));
        held.consume();
        budgets.release(&neighbour, held);
        assert_eq!(budgets.len_for_tests(), 0, "one of its own: not kept");
        // Four of its own: kept, and not added to the slot as well.
        let held = budgets.get(neighbour);
        for _ in 0..4 {
            held.consume();
        }
        budgets.release(&neighbour, held);
        seam::set_keep_at(None);
        assert_eq!(budgets.len_for_tests(), 1);
        assert_eq!(budgets.get([7; 32]).base, 7);
    }

    #[test]
    fn a_slot_is_the_first_twelve_bits() {
        let mut id = [0u8; 32];
        (id[0], id[1]) = (0xAB, 0xCD);
        assert_eq!(slot_of(&id), 0xABC);
        assert_eq!(slot_of(&[0xFF; 32]), SLOTS - 1);
        let budgets = Budgets::default();
        one_session_each(&budgets, id, 1);
        id[1] = 0xC0;
        assert_eq!(budgets.get(id).base, 1, "the same slot");
        id[1] = 0xD0;
        assert_eq!(budgets.get(id).base, 0, "the next slot");
    }

    #[test]
    fn a_saturated_slot_refuses_and_does_not_wrap() {
        let budgets = Budgets::default();
        budgets.lock().slots[0].carried = u64::MAX;
        assert!(matches!(one_session_each(&budgets, [0; 32], 1)[0], Consumed::Refused { first: true, .. }));
        assert_eq!(budgets.lock().slots[0].carried, u64::MAX);
    }
}
