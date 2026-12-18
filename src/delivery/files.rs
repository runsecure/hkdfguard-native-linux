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

/// Most envelopes one replay state file remembers.
pub(crate) const MAX_STATE_ENTRIES: usize = 255;
/// A replay state file apart from its entries: magic, version, count, floor.
const STATE_FIXED_LEN: usize = 4 + 1 + 2 + 8;
/// One remembered envelope: its `created_at`, then its ID.
const STATE_ENTRY_LEN: usize = 8 + ENVELOPE_ID_LEN;
pub(crate) const MAX_STATE_FILE_LEN: usize = STATE_FIXED_LEN + MAX_STATE_ENTRIES * STATE_ENTRY_LEN;

/// What a host remembers of the envelopes it has accepted for one service
/// (§5.3).
///
/// `floor` is the time before which no envelope is accepted any more: the
/// latest, over every accepted envelope, of the earlier of its
/// `created_at` and this host's clock when it was accepted. For a sender
/// whose clock is right that is simply the latest `created_at` accepted.
/// For one whose clock runs ahead it is the time of acceptance, so that
/// its envelope does not shut out envelopes sealed, correctly, after it
/// (the December 2026 review's R4).
///
/// `entries` is every accepted envelope whose `created_at` is not before
/// the floor: those are the ones the floor alone does not refuse, so each
/// is remembered by ID until the floor passes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayState {
    pub floor: u64,
    /// 1 to [`MAX_STATE_ENTRIES`] of them: `(created_at, envelope_id)`,
    /// each with `created_at >= floor`.
    pub entries: Vec<(u64, [u8; ENVELOPE_ID_LEN])>,
}

impl ReplayState {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE_FIXED_LEN + self.entries.len() * STATE_ENTRY_LEN);
        out.extend_from_slice(&STATE_FILE_MAGIC);
        out.push(FILE_VERSION);
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.floor.to_le_bytes());
        for (created_at, id) in &self.entries {
            out.extend_from_slice(&created_at.to_le_bytes());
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
        if !(1..=MAX_STATE_ENTRIES).contains(&count) {
            return Err("its count of envelopes is outside 1..=255");
        }
        if bytes.len() != STATE_FIXED_LEN + count * STATE_ENTRY_LEN {
            return Err("its length is not the one its count declares");
        }
        let floor = u64::from_le_bytes(bytes[7..15].try_into().expect("8 bytes"));
        let (raw, _) = bytes[STATE_FIXED_LEN..].as_chunks::<STATE_ENTRY_LEN>();
        let entries: Vec<(u64, [u8; ENVELOPE_ID_LEN])> = raw
            .iter()
            .map(|e| (u64::from_le_bytes(e[..8].try_into().expect("8 bytes")), e[8..].try_into().expect("16 bytes")))
            .collect();
        if entries.iter().any(|(created_at, _)| *created_at < floor) {
            return Err("it remembers an envelope created before its own floor, which this library never writes");
        }
        Ok(ReplayState { floor, entries })
    }

    fn remembers(&self, envelope_id: &[u8; ENVELOPE_ID_LEN]) -> bool {
        self.entries.iter().any(|(_, id)| id == envelope_id)
    }
}

/// Why the replay check refused an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Replay {
    /// Its ID is one the state remembers.
    AlreadyAccepted,
    /// It was created before the floor.
    BeforeTheFloor,
    /// It was created before the newest envelope accepted: accepting it
    /// would replace that envelope's DEK with an older one.
    BeforeANewerOne { newest: u64 },
    /// Accepting it would mean remembering more than
    /// [`MAX_STATE_ENTRIES`] envelopes.
    Full,
}

/// The replay check of §5.3 and the state after it: whether an envelope
/// with this `created_at` and `envelope_id`, checked when the host's clock
/// reads `now`, may still be accepted, given what was accepted before
/// (`None`: nothing). `Ok` is the state to record once the key file is
/// written.
///
/// An envelope passes when it is not one the state remembers, was not
/// created before the floor, and was not created before the newest
/// envelope accepted (equal times pass). Accepting it raises the floor to
/// the earlier of its `created_at` and `now`, if that is later, and
/// forgets the envelopes the new floor refuses by itself.
///
/// The floor stops at `now` so that an envelope sealed by a clock running
/// ahead doesn't raise it into the future; the newest-envelope rule still
/// keeps an older envelope from replacing that one's DEK. The newest
/// accepted envelope is always remembered until the floor passes it: the
/// floor never rises above the `created_at` of an envelope accepted. The
/// cost: after a fast-dated envelope, correctly dated ones are refused
/// until the host's clock reaches its time, at most the skew allowed.
pub(crate) fn accept(
    state: Option<&ReplayState>,
    created_at: u64,
    envelope_id: &[u8; ENVELOPE_ID_LEN],
    now: u64,
) -> Result<ReplayState, Replay> {
    let (floor, mut entries) = match state {
        None => (0, Vec::new()),
        Some(state) => {
            if state.remembers(envelope_id) {
                return Err(Replay::AlreadyAccepted);
            }
            if created_at < state.floor {
                return Err(Replay::BeforeTheFloor);
            }
            if let Some(newest) = state.entries.iter().map(|(t, _)| *t).max().filter(|&newest| created_at < newest) {
                return Err(Replay::BeforeANewerOne { newest });
            }
            (state.floor, state.entries.clone())
        }
    };
    let floor = floor.max(created_at.min(now));
    entries.retain(|(created_at, _)| *created_at >= floor);
    entries.push((created_at, *envelope_id));
    if entries.len() > MAX_STATE_ENTRIES {
        return Err(Replay::Full);
    }
    Ok(ReplayState { floor, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> [u8; ENVELOPE_ID_LEN] {
        [n; ENVELOPE_ID_LEN]
    }

    #[test]
    fn a_state_file_round_trips_and_every_other_length_is_malformed() {
        let state = ReplayState { floor: 1_797_000_000, entries: vec![(1_797_000_000, id(1)), (1_797_000_000, id(2)), (1_797_000_200, id(3))] };
        let bytes = state.to_bytes();
        assert_eq!(bytes.len(), 15 + 24 * 3);
        assert_eq!(ReplayState::from_bytes(&bytes).unwrap(), state);
        for len in 0..bytes.len() {
            assert!(ReplayState::from_bytes(&bytes[..len]).is_err(), "truncated to {len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(ReplayState::from_bytes(&longer).is_err());
    }

    #[test]
    fn a_state_file_must_have_its_magic_version_a_count_of_1_to_255_and_no_entry_before_its_floor() {
        let good = ReplayState { floor: 5, entries: vec![(5, id(9))] }.to_bytes();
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
        // 256 entries, well-formed otherwise.
        let mut many = good[..15].to_vec();
        many[5..7].copy_from_slice(&256u16.to_le_bytes());
        for _ in 0..256 {
            many.extend_from_slice(&good[15..]);
        }
        assert!(ReplayState::from_bytes(&many).is_err());
        let full = ReplayState { floor: 5, entries: (0..255).map(|n| (5, id(n as u8))).collect() };
        assert_eq!(ReplayState::from_bytes(&full.to_bytes()).unwrap(), full);
        assert_eq!(full.to_bytes().len(), MAX_STATE_FILE_LEN);
        // An entry older than the floor is nothing this library writes.
        assert!(ReplayState::from_bytes(&ReplayState { floor: 6, entries: vec![(5, id(9))] }.to_bytes()).is_err());
    }

    #[test]
    fn the_replay_check_accepts_each_envelope_once_and_never_an_older_one() {
        let now = 1_000;
        // Nothing accepted yet.
        let first = accept(None, 100, &id(1), now).unwrap();
        assert_eq!(first, ReplayState { floor: 100, entries: vec![(100, id(1))] });
        // The same envelope again; an older one.
        assert_eq!(accept(Some(&first), 100, &id(1), now), Err(Replay::AlreadyAccepted));
        assert_eq!(accept(Some(&first), 99, &id(2), now), Err(Replay::BeforeTheFloor));
        // Another of the same second: accepted once, in either order.
        let second = accept(Some(&first), 100, &id(2), now).unwrap();
        assert_eq!(second.entries, vec![(100, id(1)), (100, id(2))]);
        assert_eq!(accept(Some(&second), 100, &id(2), now), Err(Replay::AlreadyAccepted));
        assert_eq!(accept(Some(&second), 100, &id(1), now), Err(Replay::AlreadyAccepted));
        // A newer one raises the floor, and the earlier second is closed.
        let third = accept(Some(&second), 101, &id(1 + 100), now).unwrap();
        assert_eq!(third, ReplayState { floor: 101, entries: vec![(101, id(101))] });
        assert_eq!(accept(Some(&third), 100, &id(3), now), Err(Replay::BeforeTheFloor));
        // A remembered ID is refused whatever time the copy claims.
        assert_eq!(accept(Some(&third), 500, &id(101), now), Err(Replay::AlreadyAccepted));
    }

    // R4 of the December 2026 review: a sender whose clock runs ahead.
    #[test]
    fn an_envelope_dated_ahead_of_the_clock_raises_the_floor_only_to_now() {
        let now = 1_000;
        // Sealed by a clock 300 seconds fast, accepted now.
        let fast = accept(None, 1_300, &id(1), now).unwrap();
        assert_eq!(fast, ReplayState { floor: 1_000, entries: vec![(1_300, id(1))] });
        // An envelope sealed now by a correct clock is refused until the
        // clock reaches the fast one's time (F8, D5): it is older than an
        // envelope accepted, and could replace that one's DEK.
        assert_eq!(accept(Some(&fast), 1_000, &id(2), now), Err(Replay::BeforeANewerOne { newest: 1_300 }));
        // From then on, envelopes are accepted again.
        let later = accept(Some(&fast), 1_300, &id(3), 1_300).unwrap();
        assert_eq!(later, ReplayState { floor: 1_300, entries: vec![(1_300, id(1)), (1_300, id(3))] });
        // The fast one is remembered for as long as the floor does not
        // refuse it by itself: never accepted twice, at any time.
        for at in [1_000, 1_299, 1_300, 1_301, 9_999] {
            assert_eq!(accept(Some(&later), 1_300, &id(1), at), Err(Replay::AlreadyAccepted), "at {at}");
        }
        // Once the floor has passed it, it is forgotten -- and refused by the floor.
        let past = accept(Some(&later), 1_400, &id(4), 1_401).unwrap();
        assert_eq!(past, ReplayState { floor: 1_400, entries: vec![(1_400, id(4))] });
        assert_eq!(accept(Some(&past), 1_300, &id(1), 1_402), Err(Replay::BeforeTheFloor));
        // Anything sealed before the acceptance of the fast one stays shut
        // out: no rollback to an envelope older than one accepted.
        assert_eq!(accept(Some(&fast), 999, &id(5), now), Err(Replay::BeforeTheFloor));
    }

    // F8 of the December 2026 review (D5): no envelope dated before one
    // already accepted, even one the floor, held back at `now`, lets through.
    #[test]
    fn an_envelope_older_than_one_accepted_is_refused_even_above_the_floor() {
        let now = 1_000;
        // B, sealed by a clock 300 seconds fast, accepted now: the floor stops at now.
        let b = accept(None, 1_300, &id(1), now).unwrap();
        assert_eq!(b.floor, 1_000);
        // A, never delivered, dated between the floor and B: it would replace B's DEK.
        assert_eq!(accept(Some(&b), 1_200, &id(2), now), Err(Replay::BeforeANewerOne { newest: 1_300 }));
        assert_eq!(accept(Some(&b), 1_299, &id(2), 1_250), Err(Replay::BeforeANewerOne { newest: 1_300 }));
        // Dated with B, or after it: accepted.
        assert!(accept(Some(&b), 1_300, &id(3), now).is_ok(), "equal times are accepted");
        assert!(accept(Some(&b), 1_301, &id(3), now).is_ok());
    }

    #[test]
    fn a_correctly_dated_envelope_is_refused_until_the_clock_passes_a_fast_one() {
        let b = accept(None, 1_300, &id(1), 1_000).unwrap();
        // Sealed and delivered at once by a correct clock, before 1,300: refused.
        for at in [1_000, 1_150, 1_299] {
            assert_eq!(accept(Some(&b), at, &id(2), at), Err(Replay::BeforeANewerOne { newest: 1_300 }), "at {at}");
        }
        // From 1,300 on: accepted.
        let after = accept(Some(&b), 1_300, &id(2), 1_300).unwrap();
        assert_eq!(after.floor, 1_300);
        assert!(accept(Some(&after), 1_301, &id(3), 1_301).is_ok());
    }

    #[test]
    fn the_256th_envelope_of_one_second_is_refused() {
        let mut state = accept(None, 7, &[0; 16], 100).unwrap();
        for n in 1..255u16 {
            let mut next = [0u8; 16];
            next[..2].copy_from_slice(&n.to_le_bytes());
            state = accept(Some(&state), 7, &next, 100).unwrap_or_else(|e| panic!("envelope {}: {e:?}", n + 1));
        }
        assert_eq!(state.entries.len(), 255);
        let mut one_more = [0u8; 16];
        one_more[..2].copy_from_slice(&255u16.to_le_bytes());
        assert_eq!(accept(Some(&state), 7, &one_more, 100), Err(Replay::Full));
        // The next second is open again.
        assert_eq!(accept(Some(&state), 8, &one_more, 100).unwrap().entries.len(), 1);
    }
}
