//! `hkdfguard_encrypt` on plaintexts of every length (NULL included, and a
//! length shorter than the buffer) under every shape of service, key file
//! path, algorithm, AAD and output buffer; then a decrypt of whatever it
//! produced, which must give the plaintext back -- under that algorithm and
//! AAD only.
#![no_main]

use arbitrary::Arbitrary;
use base64ct::{Base64, Encoding};
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;
use common::*;
use hkdfguard::status;

#[derive(Arbitrary, Debug)]
struct Input {
    service: Service,
    path: KeyPath,
    alg: Alg,
    plaintext: Vec<u8>,
    plaintext_null: bool,
    /// The length passed, when it differs from the plaintext's (capped at
    /// the buffer, so the library never reads past it).
    short_len: Option<u16>,
    aad: Aad,
    call: Call,
}

fuzz_target!(|input: Input| {
    setup();
    let len = input.short_len.map_or(input.plaintext.len(), |n| (n as usize).min(input.plaintext.len()));
    let plaintext = &input.plaintext[..len];
    // NULL is acceptable only with length 0.
    let ret = encrypt_with(&input.service, &input.path, input.alg.c(), &input.aad, plaintext, input.plaintext_null, &input.call);
    check_aead_contract(&ret, &input.call);
    let pt_ok = !input.plaintext_null || len == 0;
    let needed = value_len(len) + 1;

    match ret.rc {
        status::OK => {
            assert!(input.service.is_fuzz(), "encrypted under service {:?}", input.service);
            assert!(input.path.opens(), "encrypted with key file {:?}", input.path);
            assert!(input.alg.valid() && input.aad.well_formed() && pt_ok);
            let n = ret.out_len.unwrap() as usize;
            assert_eq!(n, value_len(len), "value length");
            assert_eq!(ret.buf[n], 0, "the value is NUL-terminated");
            let value = ret.buf[..n].to_vec();
            let decoded = Base64::decode_vec(std::str::from_utf8(&value).unwrap()).expect("not strict base64");
            assert_eq!(decoded.len(), len + AEAD_OVERHEAD);

            let back = decrypt(&input.service, &input.path, input.alg.c(), &input.aad, Some(&value), &AEAD_FULL);
            assert_eq!(back.rc, status::OK, "a value encrypt produced does not decrypt");
            assert_eq!(back.written(), plaintext, "decrypted to a different plaintext");
            // Both spellings of the service, either spelling of the path.
            let other_path = if matches!(input.path, KeyPath::Genuine) { KeyPath::Spelled } else { KeyPath::Genuine };
            let back = decrypt(&Service::FuzzUpper, &other_path, input.alg.c(), &input.aad, Some(&value), &AEAD_FULL);
            assert_eq!(back.rc, status::OK);
            assert_eq!(back.written(), plaintext);
            // Not under the other algorithm, nor another AAD.
            let other_alg = if input.alg.c() == AES { CHACHA } else { AES };
            assert_eq!(decrypt(&input.service, &input.path, other_alg, &input.aad, Some(&value), &AEAD_FULL).rc, status::CIPHERTEXT_AUTH_FAILED);
            let mut other_aad = input.aad.effective().unwrap();
            other_aad.push(0);
            assert_eq!(
                decrypt(&input.service, &input.path, input.alg.c(), &Aad::Raw(other_aad), Some(&value), &AEAD_FULL).rc,
                status::CIPHERTEXT_AUTH_FAILED
            );
            // A fresh nonce every time: the same call never gives the same value.
            let again = encrypt_with(&input.service, &input.path, input.alg.c(), &input.aad, plaintext, input.plaintext_null, &AEAD_FULL);
            assert_eq!(again.rc, status::OK);
            assert_ne!(again.written(), value.as_slice(), "two encryptions gave the same value");
        }
        status::BUFFER_TOO_SMALL => {
            assert_eq!(ret.out_len, Some(needed as i32), "BUFFER_TOO_SMALL must report VALUE_LEN(n) + 1");
            assert!(input.alg.valid() && input.aad.well_formed() && pt_ok);
        }
        _ => {}
    }
    if input.service.is_fuzz()
        && input.path.opens()
        && input.alg.valid()
        && input.aad.well_formed()
        && pt_ok
        && input.call.well_formed()
        && input.call.cap() as usize >= needed
    {
        assert_eq!(ret.rc, status::OK, "a well-formed encrypt of {len} bytes failed");
    }
});
