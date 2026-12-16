//! Benchmark for `hkdfguard_encrypt` / `hkdfguard_decrypt`
//! (docs/specs/aead-sessions-v1.md §11.6): encrypt and decrypt of 64 B,
//! 1 KiB and 64 KiB with the session already open, against the same AEAD
//! and base64 called directly; thread scaling at 1 KiB; and the cost of
//! the first (opening) call.
//!
//! Needs a provisioned service and a key file for it, under a policy the
//! library accepts (a release build reads only /etc/hkdfguard/policy.toml):
//!
//!   cargo run --release --example bench_aead -- <service> <key file> [seconds per case]
//!
//! The direct baseline uses a random key of its own: what it measures is
//! the cipher and the encoding, which the key doesn't change.

use aes_gcm::aead::{AeadInOut, KeyInit};
use base64ct::{Base64, Encoding};
use hkdfguard::{hkdfguard_decrypt, hkdfguard_encrypt};
use std::ffi::CString;
use std::hint::black_box;
use std::os::raw::c_int;
use std::time::{Duration, Instant};

const AAD: &[u8] = b"HkdfGuard.EncryptedConfiguration:BENCH";
const SIZES: [usize; 3] = [64, 1024, 64 * 1024];

fn value_len(n: usize) -> usize {
    4 * (n + 28).div_ceil(3)
}

struct Target {
    service: CString,
    path: CString,
}

impl Target {
    fn encrypt(&self, alg: c_int, plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut out_len = out.len() as c_int;
        let rc = hkdfguard_encrypt(
            self.service.as_ptr(),
            self.path.as_ptr(),
            alg,
            AAD.as_ptr(),
            AAD.len() as c_int,
            plaintext.as_ptr(),
            plaintext.len() as c_int,
            out.as_mut_ptr().cast(),
            &mut out_len,
        );
        assert_eq!(rc, 0, "hkdfguard_encrypt failed: {rc}");
        out_len as usize
    }

    fn decrypt(&self, alg: c_int, value: &[u8], out: &mut [u8]) -> usize {
        let mut out_len = out.len() as c_int;
        let rc = hkdfguard_decrypt(
            self.service.as_ptr(),
            self.path.as_ptr(),
            alg,
            AAD.as_ptr(),
            AAD.len() as c_int,
            value.as_ptr().cast(),
            value.len() as c_int,
            out.as_mut_ptr(),
            &mut out_len,
        );
        assert_eq!(rc, 0, "hkdfguard_decrypt failed: {rc}");
        out_len as usize
    }
}

/// The same work done directly: a random nonce, seal in a buffer, base64;
/// and decode, open in place.
struct Direct {
    aes: aes_gcm::Aes256Gcm,
    chacha: chacha20poly1305::ChaCha20Poly1305,
}

impl Direct {
    fn new() -> Direct {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("getrandom");
        Direct {
            aes: aes_gcm::Aes256Gcm::new(&key.into()),
            chacha: chacha20poly1305::ChaCha20Poly1305::new(&key.into()),
        }
    }

    fn seal(&self, alg: c_int, nonce: &[u8; 12], buf: &mut [u8]) -> [u8; 16] {
        let tag = if alg == 1 {
            self.aes.encrypt_inout_detached(nonce.into(), AAD, buf.into())
        } else {
            self.chacha.encrypt_inout_detached(nonce.into(), AAD, buf.into())
        };
        tag.expect("seal").into()
    }

    fn encrypt(&self, alg: c_int, plaintext: &[u8], scratch: &mut Vec<u8>, out: &mut [u8]) -> usize {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("getrandom");
        scratch.clear();
        scratch.extend_from_slice(&nonce);
        scratch.extend_from_slice(plaintext);
        let tag = self.seal(alg, &nonce, &mut scratch[12..]);
        scratch.extend_from_slice(&tag);
        Base64::encode(scratch, out).expect("encode").len()
    }

    fn decrypt(&self, alg: c_int, value: &[u8], scratch: &mut [u8]) -> usize {
        let len = Base64::decode(value, scratch).expect("decode").len();
        let decoded = &mut scratch[..len];
        let n = len - 28;
        let (nonce, rest) = decoded.split_at_mut(12);
        let (ct, tag) = rest.split_at_mut(n);
        let nonce: [u8; 12] = nonce.try_into().expect("12");
        let tag: [u8; 16] = (&*tag).try_into().expect("16");
        let r = if alg == 1 {
            self.aes.decrypt_inout_detached((&nonce).into(), AAD, ct.into(), (&tag).into())
        } else {
            self.chacha.decrypt_inout_detached((&nonce).into(), AAD, ct.into(), (&tag).into())
        };
        r.expect("open");
        n
    }
}

/// Runs `f` for about `budget`, returning nanoseconds per call.
fn time(budget: Duration, mut f: impl FnMut()) -> f64 {
    for _ in 0..16 {
        f(); // warm up
    }
    let start = Instant::now();
    let mut n = 0u64;
    while start.elapsed() < budget {
        for _ in 0..64 {
            f();
        }
        n += 64;
    }
    start.elapsed().as_nanos() as f64 / n as f64
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <service> <key file> [seconds per case]", args[0]);
        std::process::exit(2);
    }
    let target = Target { service: CString::new(args[1].as_str()).unwrap(), path: CString::new(args[2].as_str()).unwrap() };
    let budget = Duration::from_secs_f64(args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1.0));
    let direct = Direct::new();

    // The first call opens the session: key file, provider, reveal.
    let mut out = vec![0u8; value_len(64 * 1024) + 1];
    let t = Instant::now();
    target.encrypt(1, b"first", &mut out);
    let first = t.elapsed();
    let t = Instant::now();
    target.encrypt(1, b"second", &mut out);
    println!("first (opening) call: {:.3} ms; the next: {:.1} us", first.as_secs_f64() * 1e3, t.elapsed().as_secs_f64() * 1e6);
    println!();
    println!("{:<11} {:>6} {:>8} {:>14} {:>14} {:>7}", "algorithm", "size", "op", "hkdfguard ns", "direct ns", "ratio");

    for (alg, name) in [(1, "aesgcm256"), (2, "chachapoly")] {
        for size in SIZES {
            let plaintext = vec![0x5a; size];
            let mut value = vec![0u8; value_len(size) + 1];
            let mut scratch = Vec::with_capacity(size + 28);
            let mut plain = vec![0u8; size + 28];

            let lib = time(budget, || {
                black_box(target.encrypt(alg, black_box(&plaintext), &mut value));
            });
            let dir = time(budget, || {
                black_box(direct.encrypt(alg, black_box(&plaintext), &mut scratch, &mut value));
            });
            println!("{name:<11} {size:>6} {:>8} {lib:>14.0} {dir:>14.0} {:>7.2}", "encrypt", lib / dir);

            let n = target.encrypt(alg, &plaintext, &mut value);
            let lib_value = value[..n].to_vec();
            let n = direct.encrypt(alg, &plaintext, &mut scratch, &mut value);
            let dir_value = value[..n].to_vec();
            let lib = time(budget, || {
                black_box(target.decrypt(alg, black_box(&lib_value), &mut plain));
            });
            let dir = time(budget, || {
                black_box(direct.decrypt(alg, black_box(&dir_value), &mut plain));
            });
            println!("{name:<11} {size:>6} {:>8} {lib:>14.0} {dir:>14.0} {:>7.2}", "decrypt", lib / dir);
        }
    }

    // Thread scaling: total encrypt+decrypt pairs per second at 1 KiB.
    println!();
    println!("{:>7} {:>16} {:>9}", "threads", "1 KiB pairs/s", "speedup");
    let mut base = 0.0;
    for threads in [1usize, 2, 4, 8] {
        let total: u64 = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    let target = &target;
                    scope.spawn(move || {
                        let plaintext = vec![0x5a; 1024];
                        let mut value = vec![0u8; value_len(1024) + 1];
                        let mut plain = vec![0u8; 1024];
                        let start = Instant::now();
                        let mut n = 0u64;
                        while start.elapsed() < budget {
                            let len = target.encrypt(2, &plaintext, &mut value);
                            black_box(target.decrypt(2, &value[..len], &mut plain));
                            n += 1;
                        }
                        n
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        let rate = total as f64 / budget.as_secs_f64();
        if threads == 1 {
            base = rate;
        }
        println!("{threads:>7} {rate:>16.0} {:>9.2}", rate / base);
    }
}
