//! The delivery envelope (docs/specs/dek-delivery-v1.md §4.4, §7.1):
//! arbitrary bytes to the parser, and then to steps 1 to 7 of `wrap` from
//! an envelope -- structure, service, delivery key, pinned signer,
//! signature, time, replay -- on a fixed host: the service, delivery key,
//! signer and clock of the spec's vectors, whose envelopes are the seeds
//! (`fuzz/make_seeds.py`). Those steps use no secret and reach no
//! provider, so neither does this target.
//!
//! Beyond "no crash", checks that:
//!
//! - the parser accepts only the lengths the spec names, and an envelope
//!   it accepts is its fields and nothing else: the input, byte for byte;
//! - an input the parser refuses is refused by the checks as
//!   `ENVELOPE_MALFORMED`, and no other input is;
//! - every refusal is one of the reasons steps 1 to 7 can give;
//! - the replay check never accepts an envelope the state already holds,
//!   and the state it was given never makes a refusal earlier than step 7
//!   turn into another one.
#![no_main]

use hkdfguard::fuzz_support::{envelope_check, envelope_host, envelope_parse, ParsedEnvelope};
use hkdfguard::status;
use libfuzzer_sys::fuzz_target;

const FIXED_LEN: usize = 8919;

// A replay state file holding exactly this envelope (§5.3).
fn state_holding(e: &ParsedEnvelope) -> Vec<u8> {
    let mut state = b"HKDS\x01".to_vec();
    state.extend_from_slice(&1u16.to_le_bytes());
    // The floor accepting it at the host's clock would have set.
    state.extend_from_slice(&e.created_at.min(envelope_host::NOW).to_le_bytes());
    state.extend_from_slice(&e.created_at.to_le_bytes());
    state.extend_from_slice(&e.envelope_id);
    state
}

fuzz_target!(|data: &[u8]| {
    let parsed = envelope_parse(data);
    let checked = envelope_check(data, None);

    match &parsed {
        None => assert_eq!(checked, Err(status::ENVELOPE_MALFORMED), "the parser refused it"),
        Some(e) => {
            assert!((1..=128).contains(&e.service.len()));
            assert_eq!(data.len(), FIXED_LEN + e.service.len(), "an envelope is exactly 8919 + n bytes");
            assert_eq!(&data[..6], b"HKDE\x01\x01");
            assert_eq!(u16::from_le_bytes([data[6], data[7]]) as usize, e.service.len());
            assert_eq!(&data[8..8 + e.service.len()], e.service.as_bytes());
            assert_eq!(&data[8 + e.service.len()..], &e.fields[..], "the fields are the input and nothing else");
            assert_eq!(e.service, e.service.to_ascii_lowercase(), "the service name is normalized");
            assert!(e.expires_at > e.created_at && e.expires_at <= i64::MAX as u64);
            assert_ne!(checked, Err(status::ENVELOPE_MALFORMED), "the parser accepted it");
        }
    }

    match checked {
        Ok(()) => {}
        Err(code) => assert!(
            matches!(
                code,
                status::ENVELOPE_MALFORMED
                    | status::ENVELOPE_WRONG_SERVICE
                    | status::ENVELOPE_WRONG_DELIVERY_KEY
                    | status::ENVELOPE_SIGNER_UNTRUSTED
                    | status::ENVELOPE_SIGNATURE_INVALID
                    | status::ENVELOPE_EXPIRED
            ),
            "steps 1 to 6 never refuse with {code}"
        ),
    }

    // Step 7, against a state that already holds this very envelope: one
    // that passed everything before it is now a replay; one refused
    // earlier is still refused for the same reason.
    if let Some(e) = &parsed {
        let replayed = envelope_check(data, Some(&state_holding(e)));
        match checked {
            Ok(()) => assert_eq!(replayed, Err(status::ENVELOPE_REPLAYED), "accepted twice"),
            earlier => assert_eq!(replayed, earlier, "replay state changed an earlier refusal"),
        }
        // A state file that is not one counts as none.
        assert_eq!(envelope_check(data, Some(b"not a state file")), checked);
    }
});
