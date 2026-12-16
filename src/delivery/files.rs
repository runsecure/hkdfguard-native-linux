//! The two files a host keeps per service in its delivery directory
//! (docs/specs/dek-delivery-v1.md §5.2, §5.3): the delivery key file and
//! the replay state file. Formats and their parsers only -- pure, and the
//! fuzz targets `delivery_key_file` and `delivery_state_file`. Reading and
//! writing them, under the directory's trust rules, is `super::host`.

use super::format::{EK_LEN, ENVELOPE_ID_LEN, FINGERPRINT_LEN};

/// `"HKDK"`: a delivery key file.
const KEY_FILE_MAGIC: [u8; 4] = *b"HKDK";
/// `"HKDS"`: a replay state file.
const STATE_FILE_MAGIC: [u8; 4] = *b"HKDS";
const FILE_VERSION: u8 = 1;
const KEY_FILE_SUITE: u8 = 1;

/// A delivery key file apart from the wrapped seed: magic, version, suite,
/// `created_at`, `ek`, `wrapped_len`.
pub(crate) const KEY_FILE_FIXED_LEN: usize = 4 + 1 + 1 + 8 + EK_LEN + 2;
const _: () = assert!(KEY_FILE_FIXED_LEN == 1584);
/// The largest delivery key file.
pub(crate) const MAX_KEY_FILE_LEN: usize = KEY_FILE_FIXED_LEN + crate::crypto::MAX_DELIVERY_SEED_WRAPPED_LEN;

/// A delivery key file's contents: the public encapsulation key, in the
/// clear, and the 64-byte seed sealed under the service's KEK. Nothing in
/// it is secret without that KEK.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeliveryKeyFile {
    /// Unix seconds: when the key was generated.
    pub created_at: u64,
    pub ek: Box<[u8; EK_LEN]>,
    /// `crypto::wrap_delivery_seed`'s output.
    pub wrapped_seed: Vec<u8>,
}

impl std::fmt::Debug for DeliveryKeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryKeyFile").field("created_at", &self.created_at).finish_non_exhaustive()
    }
}

impl DeliveryKeyFile {
    /// The delivery key ID: `SHA-256(ek)`.
    pub(crate) fn id(&self) -> [u8; FINGERPRINT_LEN] {
        super::seal::fingerprint(&self.ek[..])
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEY_FILE_FIXED_LEN + self.wrapped_seed.len());
        out.extend_from_slice(&KEY_FILE_MAGIC);
        out.push(FILE_VERSION);
        out.push(KEY_FILE_SUITE);
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.extend_from_slice(&self.ek[..]);
        out.extend_from_slice(&(self.wrapped_seed.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.wrapped_seed);
        out
    }

    /// Parses a delivery key file. `Err` says what is wrong with it: the
    /// sentence of a `FILE_MALFORMED` refusal.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < KEY_FILE_FIXED_LEN {
            return Err("it is shorter than a delivery key file");
        }
        if bytes[..4] != KEY_FILE_MAGIC {
            return Err("it does not start with \"HKDK\"");
        }
        if bytes[4] != FILE_VERSION {
            return Err("its version is not one this library understands");
        }
        if bytes[5] != KEY_FILE_SUITE {
            return Err("its suite is not one this library understands");
        }
        let created_at = u64::from_le_bytes(bytes[6..14].try_into().expect("8 bytes"));
        let ek: Box<[u8; EK_LEN]> = Box::new(bytes[14..14 + EK_LEN].try_into().expect("bounded above"));
        let wrapped_len = u16::from_le_bytes([bytes[KEY_FILE_FIXED_LEN - 2], bytes[KEY_FILE_FIXED_LEN - 1]]) as usize;
        if bytes.len() != KEY_FILE_FIXED_LEN + wrapped_len {
            return Err("its length is not the one its header declares");
        }
        let wrapped_seed = &bytes[KEY_FILE_FIXED_LEN..];
        if !crate::crypto::is_wrapped_delivery_seed(wrapped_seed) {
            return Err("its wrapped seed is not one this library produces");
        }
        if !super::seal::encapsulation_key_is_valid(&ek) {
            return Err("its encapsulation key is not a valid ML-KEM-1024 key");
        }
        Ok(DeliveryKeyFile { created_at, ek, wrapped_seed: wrapped_seed.to_vec() })
    }
}

/// Most envelope IDs one replay state file remembers: every envelope
/// accepted for the service with the latest `created_at`.
pub(crate) const MAX_STATE_IDS: usize = 255;
/// A replay state file apart from its IDs: magic, version, count, `created_at`.
const STATE_FIXED_LEN: usize = 4 + 1 + 2 + 8;
pub(crate) const MAX_STATE_FILE_LEN: usize = STATE_FIXED_LEN + MAX_STATE_IDS * ENVELOPE_ID_LEN;

/// What a host remembers of the envelopes it has accepted for one service:
/// the latest `created_at`, and the ID of every envelope accepted with
/// exactly that `created_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayState {
    pub created_at: u64,
    /// 1 to [`MAX_STATE_IDS`] of them.
    pub ids: Vec<[u8; ENVELOPE_ID_LEN]>,
}

impl ReplayState {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE_FIXED_LEN + self.ids.len() * ENVELOPE_ID_LEN);
        out.extend_from_slice(&STATE_FILE_MAGIC);
        out.push(FILE_VERSION);
        out.extend_from_slice(&(self.ids.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.created_at.to_le_bytes());
        for id in &self.ids {
            out.extend_from_slice(id);
        }
        out
    }

    /// Parses a replay state file; `Err` is the sentence of a
    /// `FILE_MALFORMED` refusal.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < STATE_FIXED_LEN {
            return Err("it is shorter than a replay state file");
        }
        if bytes[..4] != STATE_FILE_MAGIC {
            return Err("it does not start with \"HKDS\"");
        }
        if bytes[4] != FILE_VERSION {
            return Err("its version is not one this library understands");
        }
        let count = u16::from_le_bytes([bytes[5], bytes[6]]) as usize;
        if !(1..=MAX_STATE_IDS).contains(&count) {
            return Err("its count of envelope IDs is outside 1..=255");
        }
        if bytes.len() != STATE_FIXED_LEN + count * ENVELOPE_ID_LEN {
            return Err("its length is not the one its count declares");
        }
        let created_at = u64::from_le_bytes(bytes[7..15].try_into().expect("8 bytes"));
        let (ids, _) = bytes[STATE_FIXED_LEN..].as_chunks::<ENVELOPE_ID_LEN>();
        Ok(ReplayState { created_at, ids: ids.to_vec() })
    }
}

/// The replay check of §5.3: whether an envelope with this `created_at`
/// and `envelope_id` may still be accepted, given what was accepted before
/// (`None`: nothing). It passes when it is newer than everything accepted,
/// or exactly as new as the latest and not one of those already accepted
/// with that time -- while there is still room to remember it.
pub(crate) fn replay_check_passes(state: Option<&ReplayState>, created_at: u64, envelope_id: &[u8; ENVELOPE_ID_LEN]) -> bool {
    match state {
        None => true,
        Some(state) if created_at > state.created_at => true,
        Some(state) => created_at == state.created_at && !state.ids.contains(envelope_id) && state.ids.len() < MAX_STATE_IDS,
    }
}

/// The state after accepting an envelope that passed
/// [`replay_check_passes`] against `state`: a later `created_at` starts a
/// new list of one, an equal one appends.
pub(crate) fn state_after_accepting(state: Option<&ReplayState>, created_at: u64, envelope_id: &[u8; ENVELOPE_ID_LEN]) -> ReplayState {
    match state {
        Some(state) if state.created_at == created_at => {
            let mut ids = state.ids.clone();
            ids.push(*envelope_id);
            ReplayState { created_at, ids }
        }
        _ => ReplayState { created_at, ids: vec![*envelope_id] },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> [u8; ENVELOPE_ID_LEN] {
        [n; ENVELOPE_ID_LEN]
    }

    #[test]
    fn a_state_file_round_trips_and_every_other_length_is_malformed() {
        let state = ReplayState { created_at: 1_797_000_000, ids: vec![id(1), id(2), id(3)] };
        let bytes = state.to_bytes();
        assert_eq!(bytes.len(), 15 + 16 * 3);
        assert_eq!(ReplayState::from_bytes(&bytes).unwrap(), state);
        for len in 0..bytes.len() {
            assert!(ReplayState::from_bytes(&bytes[..len]).is_err(), "truncated to {len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(ReplayState::from_bytes(&longer).is_err());
    }

    #[test]
    fn a_state_file_must_have_its_magic_version_and_a_count_of_1_to_255() {
        let good = ReplayState { created_at: 5, ids: vec![id(9)] }.to_bytes();
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert!(ReplayState::from_bytes(&bad).is_err());
        let mut bad = good.clone();
        bad[4] = 2;
        assert!(ReplayState::from_bytes(&bad).is_err());
        // A count of zero, with the length that goes with it.
        let mut empty = good[..15].to_vec();
        empty[5..7].copy_from_slice(&0u16.to_le_bytes());
        assert!(ReplayState::from_bytes(&empty).is_err());
        // 256 IDs, well-formed otherwise.
        let mut many = good[..15].to_vec();
        many[5..7].copy_from_slice(&256u16.to_le_bytes());
        many.extend(std::iter::repeat_n(7u8, 256 * 16));
        assert!(ReplayState::from_bytes(&many).is_err());
        let full = ReplayState { created_at: 5, ids: (0..255).map(|n| id(n as u8)).collect() };
        assert_eq!(ReplayState::from_bytes(&full.to_bytes()).unwrap(), full);
        assert_eq!(full.to_bytes().len(), MAX_STATE_FILE_LEN);
    }

    #[test]
    fn the_replay_check_accepts_each_envelope_once_and_never_an_older_one() {
        // Nothing accepted yet.
        assert!(replay_check_passes(None, 100, &id(1)));
        let first = state_after_accepting(None, 100, &id(1));
        assert_eq!(first, ReplayState { created_at: 100, ids: vec![id(1)] });
        // The same envelope again; an older one.
        assert!(!replay_check_passes(Some(&first), 100, &id(1)));
        assert!(!replay_check_passes(Some(&first), 99, &id(2)));
        // Another of the same second: accepted once, in either order.
        assert!(replay_check_passes(Some(&first), 100, &id(2)));
        let second = state_after_accepting(Some(&first), 100, &id(2));
        assert_eq!(second.ids, vec![id(1), id(2)]);
        assert!(!replay_check_passes(Some(&second), 100, &id(2)));
        assert!(!replay_check_passes(Some(&second), 100, &id(1)));
        // A newer one starts a new list, and the earlier second is closed.
        assert!(replay_check_passes(Some(&second), 101, &id(1)));
        let third = state_after_accepting(Some(&second), 101, &id(1));
        assert_eq!(third, ReplayState { created_at: 101, ids: vec![id(1)] });
        assert!(!replay_check_passes(Some(&third), 100, &id(3)));
    }

    #[test]
    fn the_256th_envelope_of_one_second_is_refused() {
        let mut state = state_after_accepting(None, 7, &[0; 16]);
        for n in 1..255u16 {
            let mut next = [0u8; 16];
            next[..2].copy_from_slice(&n.to_le_bytes());
            assert!(replay_check_passes(Some(&state), 7, &next), "envelope {}", n + 1);
            state = state_after_accepting(Some(&state), 7, &next);
        }
        assert_eq!(state.ids.len(), 255);
        let mut one_more = [0u8; 16];
        one_more[..2].copy_from_slice(&255u16.to_le_bytes());
        assert!(!replay_check_passes(Some(&state), 7, &one_more));
        // The next second is open again.
        assert!(replay_check_passes(Some(&state), 8, &one_more));
    }
}
