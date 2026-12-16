//! `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and
//! `hkdfguard_wrapped_key_release` from up to four threads at once, over
//! four payloads of one DEK (four sessions) and its key file (a fifth):
//! round trips, the genuine values, cross-decryption between payloads and
//! the key file, releases racing calls, and corrupted payloads. Every
//! thread checks its own answers: a release ends a session under calls
//! using it, and none of them may fail or see another key. Under
//! AddressSanitizer a use after free there is a finding.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::os::raw::c_int;

#[path = "common.rs"]
mod common;
use common::*;
use hkdfguard::status;

const MAX_THREADS: usize = 4;
const MAX_OPS: usize = 24;

#[derive(Arbitrary, Debug, Clone)]
enum Op {
    /// Encrypt with one payload, decrypt with another (or the key file).
    RoundTrip { from: u8, to: u8, chacha: bool, plaintext: Vec<u8> },
    DecryptGenuine { payload: u8, chacha: bool },
    Release { payload: u8 },
    /// A payload with one byte changed: never OK.
    Corrupted { offset: u16, xor: u8 },
    /// `out` NULL with capacity 0: answered without opening a session.
    SizeProbe { len: u16 },
}

#[derive(Arbitrary, Debug)]
struct Input {
    threads: Vec<Vec<Op>>,
}

fn alg(chacha: bool) -> c_int {
    if chacha {
        CHACHA
    } else {
        AES
    }
}

/// Index 4 is the key file.
fn decrypt_with(i: u8, chacha: bool, value: &[u8]) -> Ret {
    let payloads = wrapped_payloads();
    match i as usize % 5 {
        4 => decrypt(&Service::Fuzz, &KeyPath::Genuine, alg(chacha), &Aad::Genuine, Some(value), &AEAD_FULL),
        n => decrypt_wrapped(&Service::FuzzUpper, Some(&payloads[n]), alg(chacha), &Aad::Genuine, Some(value), &AEAD_FULL),
    }
}

fn run(op: &Op) {
    let payloads = wrapped_payloads();
    match op {
        Op::RoundTrip { from, to, chacha, plaintext } => {
            let p = plaintext.get(..plaintext.len().min(2048)).unwrap();
            let from = &payloads[*from as usize % payloads.len()];
            let ret = encrypt_wrapped(&Service::Fuzz, Some(from), alg(*chacha), &Aad::Genuine, Some(p), &AEAD_FULL);
            assert_eq!(ret.rc, status::OK, "encrypt");
            let back = decrypt_with(*to, *chacha, ret.written());
            assert_eq!(back.rc, status::OK, "decrypt of this thread's own value");
            assert_eq!(back.written(), p, "another plaintext came back");
        }
        Op::DecryptGenuine { payload, chacha } => {
            let back = decrypt_with(*payload, *chacha, &genuine_values()[*chacha as usize]);
            assert_eq!(back.rc, status::OK, "the genuine value");
            assert_eq!(back.written(), aead_plaintext());
        }
        Op::Release { payload } => {
            let p = &payloads[*payload as usize % payloads.len()];
            assert_eq!(release_wrapped(&Service::Fuzz, Some(p)), status::OK);
        }
        Op::Corrupted { offset, xor } => {
            let mut p = payloads[0].clone();
            let i = *offset as usize % p.len();
            p[i] ^= (*xor).max(1);
            let ret = encrypt_wrapped(&Service::Fuzz, Some(&p), AES, &Aad::Genuine, Some(b"x"), &AEAD_FULL);
            assert!(
                [
                    status::PAYLOAD_MALFORMED,
                    status::PAYLOAD_UNSUPPORTED,
                    status::PAYLOAD_AUTH_FAILED,
                    status::KEK_FINGERPRINT_MISMATCH,
                    // another provider byte: that provider's answer, as unwrap's
                    status::PROVIDER_UNAVAILABLE,
                    status::PROVIDER_ERROR,
                ]
                .contains(&ret.rc),
                "a corrupted payload: rc {}",
                ret.rc
            );
            assert!(ret.zeroed());
        }
        Op::SizeProbe { len } => {
            let p = vec![0u8; *len as usize];
            let probe = Call { cap: 0, out_null: true, out_len_null: false };
            let ret = encrypt_wrapped(&Service::Fuzz, Some(&payloads[1]), AES, &Aad::Genuine, Some(&p), &probe);
            assert_eq!(ret.rc, status::BUFFER_TOO_SMALL);
            assert_eq!(ret.out_len, Some(value_len(p.len()) as i32 + 1));
        }
    }
}

fuzz_target!(|input: Input| {
    setup();
    genuine_values();
    wrapped_payloads();
    std::thread::scope(|scope| {
        for ops in input.threads.iter().take(MAX_THREADS) {
            scope.spawn(move || {
                for op in ops.iter().take(MAX_OPS) {
                    run(op);
                }
            });
        }
    });
});
