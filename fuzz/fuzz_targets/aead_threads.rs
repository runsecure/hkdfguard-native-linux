//! `hkdfguard_encrypt` and `hkdfguard_decrypt` from up to four threads at
//! once, on one key file through two spellings (two sessions) and two
//! algorithms: round trips, the genuine values, corrupted values, size
//! probes, wrong algorithms and a service with no KEK, interleaved however
//! the scheduler likes. Every thread checks its own answers: what the
//! sessions share (the cache, its single-flight opens, the key slab, the
//! budgets) must give each call the answer it gets alone. Under
//! AddressSanitizer a use after free or stale pointer there is a finding.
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
    RoundTrip { chacha: bool, spelled: bool, plaintext: Vec<u8> },
    DecryptGenuine { chacha: bool, spelled: bool },
    DecryptPatched { chacha: bool, offset: u16, xor: u8 },
    /// `out` NULL with capacity 0: answered without the key file.
    SizeProbe { len: u16 },
    WrongAlgorithm { chacha: bool },
    OtherService,
}

#[derive(Arbitrary, Debug)]
struct Input {
    threads: Vec<Vec<Op>>,
}

fn path(spelled: bool) -> KeyPath {
    if spelled {
        KeyPath::Spelled
    } else {
        KeyPath::Genuine
    }
}

fn alg(chacha: bool) -> c_int {
    if chacha {
        CHACHA
    } else {
        AES
    }
}

fn run(op: &Op) {
    match op {
        Op::RoundTrip { chacha, spelled, plaintext } => {
            let p = plaintext.get(..plaintext.len().min(2048)).unwrap();
            let ret = encrypt(&Service::Fuzz, &path(*spelled), alg(*chacha), &Aad::Genuine, Some(p), &AEAD_FULL);
            assert_eq!(ret.rc, status::OK, "encrypt");
            let back = decrypt(&Service::FuzzUpper, &path(!*spelled), alg(*chacha), &Aad::Genuine, Some(ret.written()), &AEAD_FULL);
            assert_eq!(back.rc, status::OK, "decrypt of this thread's own value");
            assert_eq!(back.written(), p, "another plaintext came back");
        }
        Op::DecryptGenuine { chacha, spelled } => {
            let v = &genuine_values()[*chacha as usize];
            let back = decrypt(&Service::Fuzz, &path(*spelled), alg(*chacha), &Aad::Genuine, Some(v), &AEAD_FULL);
            assert_eq!(back.rc, status::OK, "the genuine value");
            assert_eq!(back.written(), aead_plaintext());
        }
        Op::DecryptPatched { chacha, offset, xor } => {
            let mut v = genuine_values()[*chacha as usize].clone();
            let i = *offset as usize % v.len();
            v[i] ^= (*xor).max(1);
            let back = decrypt(&Service::Fuzz, &KeyPath::Genuine, alg(*chacha), &Aad::Genuine, Some(&v), &AEAD_FULL);
            assert_ne!(back.rc, status::OK, "a changed value decrypted");
            assert!(back.rc == status::CIPHERTEXT_MALFORMED || back.rc == status::CIPHERTEXT_AUTH_FAILED, "rc {}", back.rc);
            assert!(back.zeroed());
        }
        Op::SizeProbe { len } => {
            let p = vec![0u8; *len as usize];
            let probe = Call { cap: 0, out_null: true, out_len_null: false };
            let ret = encrypt(&Service::Fuzz, &KeyPath::Missing, AES, &Aad::Genuine, Some(&p), &probe);
            assert_eq!(ret.rc, status::BUFFER_TOO_SMALL);
            assert_eq!(ret.out_len, Some(value_len(p.len()) as i32 + 1));
        }
        Op::WrongAlgorithm { chacha } => {
            let v = &genuine_values()[*chacha as usize];
            let back = decrypt(&Service::Fuzz, &KeyPath::Genuine, alg(!*chacha), &Aad::Genuine, Some(v), &AEAD_FULL);
            assert_eq!(back.rc, status::CIPHERTEXT_AUTH_FAILED);
        }
        Op::OtherService => {
            let ret = encrypt(&Service::Other, &KeyPath::Genuine, AES, &Aad::Genuine, Some(b"x"), &AEAD_FULL);
            assert_ne!(ret.rc, status::OK, "a service with no KEK encrypted");
        }
    }
}

fuzz_target!(|input: Input| {
    setup();
    genuine_values();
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
