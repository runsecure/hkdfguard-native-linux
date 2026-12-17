//! `hkdfguard_decrypt_wrapped` (docs/specs/aead-sessions-v1.md §16.11):
//! the input supplies the payload bytes -- genuine, edited, arbitrary,
//! over-long or NULL -- with the algorithm, AAD, value text, service and
//! output buffer. `OK` only for a payload the harness wrapped and a value
//! it encrypted; every result in the documented set; `out` zeroed on
//! every failure but BUFFER_TOO_SMALL.
#![no_main]

use arbitrary::Arbitrary;
use base64ct::{Base64, Encoding};
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;
use common::*;
use hkdfguard::status;

#[derive(Arbitrary, Debug)]
enum PayloadArg {
    /// One of the harness's payloads of the known DEK.
    Genuine(u8),
    /// Edits to the first of them.
    Patched { ops: Vec<(u16, u8)>, truncate: Option<u16>, extend: Vec<u8> },
    Raw(Vec<u8>),
    /// One byte over HKDFGUARD_WRAPPED_MAX_LEN.
    TooLong,
    Null,
}

#[derive(Arbitrary, Debug)]
enum Value {
    Genuine,
    Raw(Vec<u8>),
    Patched { ops: Vec<(u16, u8)>, truncate: Option<u16> },
    Null,
}

#[derive(Arbitrary, Debug)]
struct Input {
    service: Service,
    payload: PayloadArg,
    alg: Alg,
    from_chacha: bool,
    value: Value,
    aad: Aad,
    call: Call,
}

const DOCUMENTED: &[i32] = &[
    status::OK,
    status::INVALID_ARGUMENT,
    status::ALGORITHM_UNSUPPORTED,
    status::INVALID_SERVICE_NAME,
    status::PAYLOAD_MALFORMED,
    status::PAYLOAD_UNSUPPORTED,
    status::PAYLOAD_AUTH_FAILED,
    status::KEK_FINGERPRINT_MISMATCH,
    status::KEK_NOT_FOUND,
    // A payload whose provider byte names another provider is unwrapped by
    // it, or not at all, as hkdfguard_unwrap_dek would.
    status::PROVIDER_UNAVAILABLE,
    status::PROVIDER_ERROR,
    status::CIPHERTEXT_MALFORMED,
    status::CIPHERTEXT_AUTH_FAILED,
    status::BUFFER_TOO_SMALL,
    status::SESSION_LIMIT_REACHED,
];

fuzz_target!(|input: Input| {
    setup();
    let payloads = wrapped_payloads();
    let genuine = &genuine_values()[input.from_chacha as usize];
    let payload: Option<Vec<u8>> = match &input.payload {
        PayloadArg::Genuine(i) => Some(payloads[*i as usize % payloads.len()].clone()),
        PayloadArg::Patched { ops, truncate, extend } => {
            let mut b = payloads[0].clone();
            for (off, x) in ops {
                let i = *off as usize % b.len();
                b[i] ^= x;
            }
            if let Some(t) = truncate {
                b.truncate(*t as usize);
            }
            b.extend_from_slice(extend);
            Some(b)
        }
        PayloadArg::Raw(b) => Some(b.clone()),
        PayloadArg::TooLong => Some(vec![0u8; WRAPPED_MAX_LEN + 1]),
        PayloadArg::Null => None,
    };
    let value: Option<Vec<u8>> = match &input.value {
        Value::Genuine => Some(genuine.clone()),
        Value::Raw(b) => Some(b.clone()),
        Value::Patched { ops, truncate } => {
            let mut b = genuine.clone();
            for (off, x) in ops {
                let i = *off as usize % b.len();
                b[i] ^= x;
            }
            if let Some(t) = truncate {
                b.truncate(*t as usize);
            }
            Some(b)
        }
        Value::Null => None,
    };

    let ret = decrypt_wrapped(&input.service, payload.as_deref(), input.alg.c(), &input.aad, value.as_deref(), &input.call);
    check_aead_contract(&ret, &input.call);
    assert!(DOCUMENTED.contains(&ret.rc), "undocumented result {}", ret.rc);

    let is_harness_payload = payload.as_ref().is_some_and(|p| payloads.iter().any(|g| g == p));
    if ret.rc == status::OK {
        assert!(input.service.is_fuzz(), "decrypted under service {:?}", input.service);
        assert!(is_harness_payload, "decrypted with a payload the harness never wrapped");
        assert_eq!(input.alg.c(), if input.from_chacha { CHACHA } else { AES }, "decrypted under another algorithm");
        assert_eq!(input.aad.effective().as_deref(), Some(AEAD_AAD), "decrypted under another AAD");
        let decoded = value.as_deref().and_then(|v| std::str::from_utf8(v).ok()).and_then(|t| Base64::decode_vec(t).ok());
        let genuine_decoded = Base64::decode_vec(std::str::from_utf8(genuine).unwrap()).unwrap();
        assert_eq!(decoded.as_deref(), Some(genuine_decoded.as_slice()), "a value other than the genuine one decrypted");
        assert_eq!(ret.written(), aead_plaintext());
    }

    // The order of checks: an over-long payload is refused after the
    // algorithm and the service, before the value is looked at.
    let named_service = matches!(input.service, Service::Fuzz | Service::FuzzUpper | Service::Other);
    let args_ok = input.call.well_formed() && input.aad.well_formed() && value.is_some();
    if args_ok && named_service && input.alg.valid() && matches!(input.payload, PayloadArg::TooLong) {
        assert_eq!(ret.rc, status::PAYLOAD_MALFORMED, "an over-long payload");
    }
    if args_ok && matches!(input.payload, PayloadArg::Null) {
        assert_eq!(ret.rc, status::INVALID_ARGUMENT, "a NULL payload");
    }
    // The genuine call, with room, succeeds.
    if matches!(input.payload, PayloadArg::Genuine(_))
        && matches!(input.value, Value::Genuine)
        && input.service.is_fuzz()
        && input.alg.c() == if input.from_chacha { CHACHA } else { AES }
        && input.aad.effective().as_deref() == Some(AEAD_AAD)
        && input.call.well_formed()
        && input.call.cap() as usize >= aead_plaintext().len()
    {
        assert_eq!(ret.rc, status::OK, "the genuine value failed to decrypt with a genuine payload");
    }
});
