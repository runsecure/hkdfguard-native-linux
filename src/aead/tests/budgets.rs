//! The encryption-budget registry's size (security review F5;
//! docs/specs/aead-sessions-v1.md §8): an entry is made at a key's first
//! encryption and removed with its last session unless it has counted
//! enough to be kept, its count carried on to the key's next session.

use super::wrapped::{dec, enc, release};
use super::*;
use format::Algorithm;

/// Distinct keys per test. Enough that a registry keeping two entries per
/// session would show it; the point is that it ends empty.
const KEYS: u32 = 2_000;

fn registry_len() -> usize {
    cache::cache().budgets.len_for_tests()
}

/// The `i`th test DEK: distinct for every `i`.
fn dek(i: u32) -> [u8; 32] {
    let mut d = [0x5Au8; 32];
    d[..4].copy_from_slice(&i.to_le_bytes());
    d
}

fn value_under(dek: &[u8; 32], plaintext: &[u8]) -> String {
    let mut out = vec![0u8; format::value_len(plaintext.len()) + 1];
    let len = format::encrypt_into(Algorithm::AesGcm256, dek, b"", plaintext, &mut out).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
}

#[test]
#[serial]
fn sessions_that_only_decrypt_leave_no_budget_entries() {
    let e = env("");
    let service = e.service("aead.budget.decrypt");
    for i in 0..KEYS {
        let dek = dek(i);
        let payload = e.wrapped(&service, &dek);
        let value = value_under(&dek, b"v");
        assert_eq!(dec(&service, &payload, AES, b"", value.as_bytes()).unwrap(), b"v");
        assert_eq!(release(&service, &payload), status::OK);
    }
    assert_eq!(registry_len(), 0, "{KEYS} decrypt-only sessions, all released");
}

#[test]
#[serial]
fn sessions_that_encrypt_once_leave_no_budget_entries_once_released() {
    let e = env("");
    let service = e.service("aead.budget.encrypt");
    for i in 0..KEYS {
        let payload = e.wrapped(&service, &dek(i));
        assert!(enc(&service, &payload, AES, b"", b"v").is_ok());
        assert_eq!(release(&service, &payload), status::OK);
    }
    assert_eq!(registry_len(), 0, "{KEYS} sessions that each encrypted once, all released");
}

#[test]
#[serial]
fn a_count_carries_on_after_release_at_the_keep_threshold_and_below_it() {
    let e = env("");
    keys::seam::set(Some((100, 6)));
    keys::seam::set_keep_at(Some(4));
    let service = e.service("aead.budget.keep");

    // Three, released: under the threshold, so the entry goes, but its
    // count doesn't.
    let below = e.wrapped(&service, &dek(1));
    for _ in 0..3 {
        enc(&service, &below, AES, b"", b"v").unwrap();
    }
    assert_eq!(release(&service, &below), status::OK);
    assert_eq!(registry_len(), 0);
    for _ in 0..3 {
        enc(&service, &below, AES, b"", b"v").unwrap(); // 4..6
    }
    assert_eq!(enc(&service, &below, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));
    assert_eq!(release(&service, &below), status::OK);
    assert_eq!(registry_len(), 0, "three of its own since it was reopened: not kept");
    assert_eq!(enc(&service, &below, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));
    assert_eq!(release(&service, &below), status::OK);

    // Four, released: at the threshold, kept, and the count carries on.
    let at = e.wrapped(&service, &dek(2));
    for _ in 0..4 {
        enc(&service, &at, AES, b"", b"v").unwrap();
    }
    assert_eq!(release(&service, &at), status::OK);
    assert_eq!(registry_len(), 1);
    enc(&service, &at, AES, b"", b"v").unwrap(); // 5
    enc(&service, &at, AES, b"", b"v").unwrap(); // 6
    assert_eq!(enc(&service, &at, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));
}

#[test]
#[serial]
fn an_entry_shared_by_two_sessions_stays_until_both_end() {
    let e = env("");
    keys::seam::set(Some((100, 5)));
    let service = e.service("aead.budget.shared");
    let (first, second) = (e.wrapped(&service, &dek(3)), e.wrapped(&service, &dek(3)));
    enc(&service, &first, AES, b"", b"v").unwrap(); // 1
    enc(&service, &second, AES, b"", b"v").unwrap(); // 2: the same key, the same entry
    assert_eq!(registry_len(), 1, "one key, one algorithm used");

    assert_eq!(release(&service, &first), status::OK);
    assert_eq!(registry_len(), 1, "the second session still holds it");
    enc(&service, &second, AES, b"", b"v").unwrap(); // 3
    enc(&service, &first, AES, b"", b"v").unwrap(); // 4: reopened, the count went on
    enc(&service, &second, AES, b"", b"v").unwrap(); // 5
    assert_eq!(enc(&service, &first, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));

    assert_eq!(release(&service, &first), status::OK);
    assert_eq!(release(&service, &second), status::OK);
    assert_eq!(registry_len(), 0, "both ended, five counted: under 2^16");
}
