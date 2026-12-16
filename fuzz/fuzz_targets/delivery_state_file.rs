//! The replay state file parser and the replay rule
//! (docs/specs/dek-delivery-v1.md §5.3): `"HKDS"`, version, a count of 1
//! to 255, the floor -- the time before which no envelope is accepted any
//! more -- and every accepted envelope not created before it, as
//! `created_at` and ID. Deployers write this file, so its parser reads
//! bytes someone other than root chose.
//!
//! Beyond "no crash", checks that a file the parser accepts is exactly
//! `15 + 24 * count` bytes, holds no envelope older than its floor, and
//! re-encodes to itself; and the rule itself, for an arbitrary accepted
//! state and an arbitrary sequence of envelopes delivered at arbitrary
//! times:
//!
//! - an envelope is accepted at most once, whatever happens in between;
//! - never when it was created before the floor;
//! - the floor never goes down, and is raised to the earlier of the
//!   envelope's `created_at` and the clock, never past either;
//! - an accepted envelope is remembered for as long as the floor does not
//!   refuse it by itself, and no remembered envelope is older than the
//!   floor;
//! - every state written is a well-formed file.
#![no_main]

use arbitrary::Arbitrary;
use hkdfguard::fuzz_support::{delivery_replay_step, delivery_state_file_parse};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    /// Arbitrary bytes as a state file (or no state file at all).
    state: Option<Vec<u8>>,
    /// Envelopes delivered in turn: how far `created_at` is from the
    /// floor, how far the clock is from `created_at`, and an ID from a
    /// small set, so that repeats happen.
    envelopes: Vec<(i8, i8, u8)>,
}

fuzz_target!(|input: Input| {
    let mut state: Option<Vec<u8>> = None;
    if let Some(bytes) = &input.state {
        if let Some((floor, entries, reencoded)) = delivery_state_file_parse(bytes) {
            assert_eq!(&reencoded, bytes, "an accepted state file re-encodes to itself");
            assert!((1..=255).contains(&entries.len()));
            assert_eq!(bytes.len(), 15 + 24 * entries.len());
            assert_eq!(&bytes[..5], b"HKDS\x01");
            assert!(entries.iter().all(|(created_at, _)| *created_at >= floor), "an entry older than the floor");
            assert!(delivery_state_file_parse(&bytes[..bytes.len() - 1]).is_none());
            state = Some(bytes.clone());
        }
    }

    // Every (created_at, id) this run has seen accepted.
    let mut accepted: Vec<(u64, [u8; 16])> = Vec::new();
    for (delta, clock, id) in input.envelopes.iter().take(300) {
        let before = state.as_deref().and_then(delivery_state_file_parse);
        let floor = before.as_ref().map(|(floor, _, _)| *floor);
        let created_at = floor.unwrap_or(1_000).saturating_add_signed(i64::from(*delta));
        let now = created_at.saturating_add_signed(i64::from(*clock));
        let id = [*id % 8; 16];
        let after = delivery_replay_step(state.as_deref(), created_at, &id, now);

        // What the rule says, spelled out independently.
        let remembered = before.as_ref().is_some_and(|(_, entries, _)| entries.iter().any(|(_, e)| *e == id));
        let too_old = floor.is_some_and(|floor| created_at < floor);
        if remembered || too_old {
            assert!(after.is_none(), "accepted: remembered={remembered} too_old={too_old}");
        }
        if after.is_some() {
            assert!(!accepted.contains(&(created_at, id)), "the same envelope was accepted twice");
        }

        let Some(next) = after else { continue };
        let (next_floor, next_entries, reencoded) = delivery_state_file_parse(&next).expect("the new state is a state file");
        assert_eq!(reencoded, next);
        assert!(next_floor >= floor.unwrap_or(0), "the floor went down");
        assert_eq!(next_floor, floor.unwrap_or(0).max(created_at.min(now)), "the floor is raised to min(created_at, now)");
        assert!(next_entries.contains(&(created_at, id)), "the accepted envelope is remembered");
        assert!(next_entries.iter().all(|(c, _)| *c >= next_floor));
        // Nothing the floor does not refuse by itself was forgotten.
        if let Some((_, entries, _)) = &before {
            for entry in entries.iter().filter(|(c, _)| *c >= next_floor) {
                assert!(next_entries.contains(entry), "an envelope the floor does not refuse was forgotten");
            }
        }
        // Accepted once: again, now or at any later time, it is a replay.
        for later in [now, now.saturating_add(1), u64::MAX] {
            assert!(delivery_replay_step(Some(&next), created_at, &id, later).is_none(), "accepted twice");
        }
        accepted.push((created_at, id));
        state = Some(next);
    }
});
