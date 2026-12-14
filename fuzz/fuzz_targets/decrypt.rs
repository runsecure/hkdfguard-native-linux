//! `hkdfguard_decrypt`: arbitrary value text, genuine values, and
//! structured corruptions of genuine values -- bytes flipped, cut or added
//! under the base64 (then re-encoded) and in the text itself, a port's
//! `enc::v<n>::` prefix, a trailing line ending -- under every shape of
//! service, key file path, algorithm, AAD and output buffer.
#![no_main]

use arbitrary::Arbitrary;
use base64ct::{Base64, Encoding};
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;
use common::*;
use hkdfguard::status;

#[derive(Arbitrary, Debug)]
enum Value {
    Genuine,
    Raw(Vec<u8>),
    /// Edits to the decoded bytes, re-encoded: always valid base64.
    Patched { ops: Vec<(u16, u8)>, truncate: Option<u16>, extend: Vec<u8> },
    /// Edits to the base64 text itself.
    TextPatched { ops: Vec<(u16, u8)>, truncate: Option<u16> },
    Prefixed,
    TrailingLf,
    Null,
}

#[derive(Arbitrary, Debug)]
struct Input {
    service: Service,
    path: KeyPath,
    alg: Alg,
    /// Which genuine value the edits start from: the ChaCha one, or AES.
    from_chacha: bool,
    value: Value,
    aad: Aad,
    call: Call,
}

fuzz_target!(|input: Input| {
    setup();
    let genuine = &genuine_values()[input.from_chacha as usize];
    let value: Option<Vec<u8>> = match &input.value {
        Value::Genuine => Some(genuine.clone()),
        Value::Raw(b) => Some(b.clone()),
        Value::Patched { ops, truncate, extend } => {
            let mut b = Base64::decode_vec(std::str::from_utf8(genuine).unwrap()).unwrap();
            for (off, x) in ops {
                let i = *off as usize % b.len();
                b[i] ^= x;
            }
            if let Some(t) = truncate {
                b.truncate(*t as usize);
            }
            b.extend_from_slice(extend);
            Some(Base64::encode_string(&b).into_bytes())
        }
        Value::TextPatched { ops, truncate } => {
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
        Value::Prefixed => Some([b"enc::v3::".as_slice(), genuine].concat()),
        Value::TrailingLf => Some([genuine.as_slice(), b"\n"].concat()),
        Value::Null => None,
    };

    let ret = decrypt(&input.service, &input.path, input.alg.c(), &input.aad, value.as_deref(), &input.call);
    check_aead_contract(&ret, &input.call);

    // What the value decodes to, by the strict rule the spec gives.
    let decoded = value
        .as_deref()
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|t| Base64::decode_vec(t).ok())
        .filter(|d| d.len() >= AEAD_OVERHEAD);
    let named_service = matches!(input.service, Service::Fuzz | Service::FuzzUpper | Service::Other);
    let args_ok = input.call.well_formed() && input.aad.well_formed() && !matches!(input.path, KeyPath::Null);

    match ret.rc {
        status::OK => {
            let genuine_decoded = Base64::decode_vec(std::str::from_utf8(genuine).unwrap()).unwrap();
            assert!(input.service.is_fuzz(), "decrypted under service {:?}", input.service);
            assert!(input.path.opens(), "decrypted with key file {:?}", input.path);
            assert_eq!(input.alg.c(), if input.from_chacha { CHACHA } else { AES }, "decrypted under another algorithm");
            assert_eq!(input.aad.effective().as_deref(), Some(AEAD_AAD), "decrypted under another AAD");
            assert_eq!(decoded.as_deref(), Some(genuine_decoded.as_slice()), "a value other than the genuine one decrypted");
            assert_eq!(ret.written(), aead_plaintext(), "decrypted to a different plaintext");
        }
        status::BUFFER_TOO_SMALL => {
            let d = decoded.as_ref().expect("BUFFER_TOO_SMALL for a value that is not valid");
            assert_eq!(ret.out_len, Some((d.len() - AEAD_OVERHEAD) as i32), "BUFFER_TOO_SMALL must report the plaintext length");
            assert!(input.alg.valid());
        }
        _ => {}
    }
    // Checked in order: arguments, algorithm, service, then the value --
    // before the key file is read or any session is involved.
    if args_ok && named_service && input.alg.valid() && value.is_some() && decoded.is_none() {
        assert_eq!(ret.rc, status::CIPHERTEXT_MALFORMED, "a value that is not strict base64 of 28+ bytes");
    }
    if args_ok && !input.alg.valid() && value.is_some() {
        assert_eq!(ret.rc, status::ALGORITHM_UNSUPPORTED, "algorithm {}", input.alg.c());
    }
    // The genuine call, with room, succeeds.
    let alg_matches = input.alg.c() == if input.from_chacha { CHACHA } else { AES };
    if matches!(input.value, Value::Genuine)
        && input.service.is_fuzz()
        && input.path.opens()
        && alg_matches
        && input.aad.effective().as_deref() == Some(AEAD_AAD)
        && input.call.well_formed()
        && input.call.cap() as usize >= aead_plaintext().len()
    {
        assert_eq!(ret.rc, status::OK, "the genuine value failed to decrypt");
    }
    // Under the right key, a well-formed value of the wrong algorithm or AAD
    // fails authentication, not anything else.
    if matches!(input.value, Value::Genuine)
        && input.service.is_fuzz()
        && input.path.opens()
        && input.alg.valid()
        && !alg_matches
        && input.aad.well_formed()
        && input.call.well_formed()
        && input.call.cap() as usize >= aead_plaintext().len()
    {
        assert_eq!(ret.rc, status::CIPHERTEXT_AUTH_FAILED, "the wrong algorithm");
    }
});
