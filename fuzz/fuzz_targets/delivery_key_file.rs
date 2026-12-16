//! The delivery key file parser (docs/specs/dek-delivery-v1.md §5.2):
//! `"HKDK"`, version, suite, `created_at`, the 1568-byte encapsulation
//! key, and the seed sealed under the service's KEK. Arbitrary bytes, and
//! bytes built to get past the fixed header. No KEK is needed: nothing
//! here unwraps the seed.
//!
//! Beyond "no crash", checks that a file the parser accepts is exactly
//! `1584 + wrapped_len` bytes, carries the magic, version and suite, and
//! re-encodes to the very bytes it was parsed from -- so nothing in an
//! accepted file is ignored -- and that a file of any other length than
//! its header declares is refused.
#![no_main]

use arbitrary::Arbitrary;
use hkdfguard::fuzz_support::delivery_key_file_parse;
use libfuzzer_sys::fuzz_target;

const FIXED_LEN: usize = 1584;

#[derive(Arbitrary, Debug)]
enum Input {
    /// Arbitrary bytes as a key file.
    Raw(Vec<u8>),
    /// A well-formed header in front of an arbitrary encapsulation key
    /// and wrapped seed, with the declared length right or off by `skew`.
    Framed { created_at: u64, ek_fill: Vec<u8>, wrapped: Vec<u8>, skew: i8 },
}

fn check(bytes: &[u8]) {
    let Some(reencoded) = delivery_key_file_parse(bytes) else { return };
    assert_eq!(reencoded, bytes, "an accepted key file re-encodes to itself");
    assert!(bytes.len() > FIXED_LEN);
    assert_eq!(&bytes[..6], b"HKDK\x01\x01");
    let wrapped_len = u16::from_le_bytes([bytes[FIXED_LEN - 2], bytes[FIXED_LEN - 1]]) as usize;
    assert_eq!(bytes.len(), FIXED_LEN + wrapped_len, "the length is the one the header declares");
    // Truncated or extended by a byte, it is no longer a key file.
    assert!(delivery_key_file_parse(&bytes[..bytes.len() - 1]).is_none());
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(delivery_key_file_parse(&longer).is_none());
}

fuzz_target!(|input: Input| {
    match input {
        Input::Raw(bytes) => check(&bytes),
        Input::Framed { created_at, ek_fill, wrapped, skew } => {
            let wrapped = &wrapped[..wrapped.len().min(600)];
            let mut bytes = b"HKDK\x01\x01".to_vec();
            bytes.extend_from_slice(&created_at.to_le_bytes());
            bytes.extend((0..1568).map(|i| ek_fill.get(i % ek_fill.len().max(1)).copied().unwrap_or(0)));
            let declared = (wrapped.len() as i64 + i64::from(skew)).clamp(0, u16::MAX as i64) as u16;
            bytes.extend_from_slice(&declared.to_le_bytes());
            bytes.extend_from_slice(wrapped);
            if usize::from(declared) != wrapped.len() {
                assert!(delivery_key_file_parse(&bytes).is_none(), "a length the header does not declare");
            }
            check(&bytes);
        }
    }
});
