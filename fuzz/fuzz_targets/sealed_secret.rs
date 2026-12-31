//! The sealed secret (docs/specs/secret-delivery-v1.md §4.5, §7.1):
//! arbitrary bytes to the parser, and then to steps 1 to 7 of `protect`
//! from a sealed secret, on the `envelope` target's fixed host, asked for
//! the secret most of the spec's vectors are sealed under. The vectors are
//! the seeds (`fuzz/make_seeds.py`). Like that target, no secret and no
//! provider.
//!
//! Beyond "no crash", checks that:
//!
//! - the parser accepts only the lengths the spec names, and what it
//!   accepts is its fields and nothing else: the input, byte for byte;
//! - an input the parser refuses is refused by the checks as
//!   `ENVELOPE_MALFORMED`, and no other input is;
//! - a DEK's envelope parser never accepts what this one does;
//! - every refusal is one of the reasons steps 1 to 7 can give, and
//!   nothing passes under another service or name;
//! - the replay check never accepts one the state already holds, and the
//!   state never changes an earlier refusal.
#![no_main]

use hkdfguard::fuzz_support::{envelope_host, envelope_parse, sealed_secret_check, sealed_secret_parse, ParsedEnvelope};
use hkdfguard::status;
use libfuzzer_sys::fuzz_target;

const FIXED_LEN: usize = 9146;

// A replay state file holding exactly this sealed secret (§5.3).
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
    let parsed = sealed_secret_parse(data);
    let checked = sealed_secret_check(data, None);

    match &parsed {
        None => assert_eq!(checked, Err(status::ENVELOPE_MALFORMED), "the parser refused it"),
        Some(e) => {
            let name = e.secret_name.as_deref().expect("a sealed secret has a name");
            let n = e.service.len();
            assert!((1..=128).contains(&n) && (1..=64).contains(&name.len()));
            assert_eq!(data.len(), FIXED_LEN + n + name.len(), "exactly 9146 + n + m bytes");
            assert_eq!(&data[..6], b"HKSE\x01\x01");
            assert_eq!(u16::from_le_bytes([data[6], data[7]]) as usize, n);
            assert_eq!(&data[8..8 + n], e.service.as_bytes());
            assert_eq!(data[8 + n] as usize, name.len());
            assert_eq!(&data[9 + n..9 + n + name.len()], name.as_bytes());
            assert_eq!(&data[9 + n + name.len()..], &e.fields[..], "the fields are the input and nothing else");
            assert_eq!(e.service, e.service.to_ascii_lowercase(), "the service name is normalized");
            assert!(name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')), "{name:?}");
            assert!(e.expires_at > e.created_at && e.expires_at <= i64::MAX as u64);
            assert_ne!(checked, Err(status::ENVELOPE_MALFORMED), "the parser accepted it");
            assert!(envelope_parse(data).is_none(), "also a DEK's envelope");
        }
    }

    match checked {
        Ok(()) => {
            let e = parsed.as_ref().expect("accepted, so parsed");
            assert_eq!((e.service.as_str(), e.secret_name.as_deref()), (envelope_host::SERVICE, Some(envelope_host::SECRET_NAME)));
        }
        Err(code) => assert!(
            matches!(
                code,
                status::ENVELOPE_MALFORMED
                    | status::ENVELOPE_WRONG_SERVICE
                    | status::ENVELOPE_WRONG_SECRET
                    | status::ENVELOPE_WRONG_DELIVERY_KEY
                    | status::ENVELOPE_SIGNER_UNTRUSTED
                    | status::ENVELOPE_SIGNATURE_INVALID
                    | status::ENVELOPE_EXPIRED
            ),
            "steps 1 to 6 never refuse with {code}"
        ),
    }

    if let Some(e) = &parsed {
        let replayed = sealed_secret_check(data, Some(&state_holding(e)));
        match checked {
            Ok(()) => assert_eq!(replayed, Err(status::ENVELOPE_REPLAYED), "accepted twice"),
            earlier => assert_eq!(replayed, earlier, "replay state changed an earlier refusal"),
        }
    }
});
