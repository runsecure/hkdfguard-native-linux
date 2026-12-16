//! The replay state file parser and the replay rule
//! (docs/specs/dek-delivery-v1.md §5.3): `"HKDS"`, version, a count of 1
//! to 255, the latest `created_at`, and every envelope ID accepted with
//! exactly that `created_at`. Deployers write this file, so its parser
//! reads bytes someone other than root chose.
//!
//! Beyond "no crash", checks that a file the parser accepts is exactly
//! `15 + 16 * count` bytes and re-encodes to itself, and the rule itself,
//! for an arbitrary accepted state and an arbitrary sequence of
//! envelopes: an envelope is accepted at most once; never when it is
//! older than the latest accepted; a newer one always is; one of the same
//! second is, unless it was accepted already or 255 are remembered; and
//! the state after each acceptance is a well-formed file that remembers it.
#![no_main]

use arbitrary::Arbitrary;
use hkdfguard::fuzz_support::{delivery_replay_step, delivery_state_file_parse};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    /// Arbitrary bytes as a state file (or no state file at all).
    state: Option<Vec<u8>>,
    /// Envelopes delivered in turn: how far `created_at` is from the
    /// latest accepted, and an ID.
    envelopes: Vec<(i8, [u8; 16])>,
}

fuzz_target!(|input: Input| {
    let mut state: Option<Vec<u8>> = None;
    if let Some(bytes) = &input.state {
        if let Some((_, ids, reencoded)) = delivery_state_file_parse(bytes) {
            assert_eq!(&reencoded, bytes, "an accepted state file re-encodes to itself");
            assert!((1..=255).contains(&ids.len()));
            assert_eq!(bytes.len(), 15 + 16 * ids.len());
            assert_eq!(&bytes[..5], b"HKDS\x01");
            assert!(delivery_state_file_parse(&bytes[..bytes.len() - 1]).is_none());
            state = Some(bytes.clone());
        }
    }

    for (delta, id) in input.envelopes.iter().take(300) {
        let before = state.as_deref().and_then(delivery_state_file_parse);
        let latest = before.as_ref().map(|(created_at, _, _)| *created_at);
        let created_at = latest.unwrap_or(1_000).saturating_add_signed(i64::from(*delta));
        let after = delivery_replay_step(state.as_deref(), created_at, id);

        // What the rule says, spelled out independently.
        let expected = match &before {
            None => true,
            Some((latest, _, _)) if created_at > *latest => true,
            Some((latest, ids, _)) => created_at == *latest && !ids.contains(id) && ids.len() < 255,
        };
        assert_eq!(after.is_some(), expected, "created_at {created_at} against {latest:?}");

        if let Some(next) = after {
            let (next_latest, next_ids, reencoded) = delivery_state_file_parse(&next).expect("the new state is a state file");
            assert_eq!(reencoded, next);
            assert_eq!(next_latest, created_at);
            assert!(next_ids.contains(id), "the accepted envelope is remembered");
            match &before {
                Some((latest, ids, _)) if *latest == created_at => {
                    assert_eq!(next_ids.len(), ids.len() + 1, "the same second: one more ID");
                    assert_eq!(&next_ids[..ids.len()], &ids[..], "and none forgotten");
                }
                _ => assert_eq!(next_ids, vec![*id], "a later second: a new list of one"),
            }
            // Accepted once: the same envelope again is a replay.
            assert!(delivery_replay_step(Some(&next), created_at, id).is_none(), "accepted twice");
            state = Some(next);
        }
    }
});
