//! hkdfguard_encrypt / hkdfguard_decrypt through the built library, with
//! the real refresher (docs/specs/aead-sessions-v1.md §11.2). The session
//! behaviours that need the test clock or failure seams are unit tests in
//! src/aead/tests.rs.
//!
//! ```sh
//! RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths \
//!   cargo test --test aead_sessions
//! ```
//!
//! `HKDFGUARD_AEAD_SOAK_SECS` sets the concurrency test's length (default 10).

mod common_aead;

use common_aead::{decrypt, encrypt, world, AES, CHACHA};
use hkdfguard::status;
use serial_test::serial;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn sessions_survive_concurrency_refreshes_evictions_and_key_file_replacement() {
    let w = world("com.company.aead.soak", "refresh_seconds = 1\nidle_seconds = 1\nmax_sessions = 8\nrequire_locked_memory = false\n");
    let hot = w.key_file(&[0x11; 32], "hot.key");
    let others: Vec<_> = (0..4).map(|i| w.key_file(&[0x20 + i as u8; 32], &format!("other{i}.key"))).collect();

    let soak = Duration::from_secs(std::env::var("HKDFGUARD_AEAD_SOAK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(10));
    let stop = AtomicBool::new(false);
    let ops = AtomicUsize::new(0);
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..16 {
            let (w, hot, stop, ops) = (&w, &hot, &stop, &ops);
            s.spawn(move || {
                let algorithm = if t % 2 == 0 { AES } else { CHACHA };
                let aad = format!("thread{t}");
                while !stop.load(Ordering::Relaxed) {
                    let plaintext = format!("payload {t} {}", ops.load(Ordering::Relaxed));
                    let value = encrypt(&w.service, hot, algorithm, aad.as_bytes(), plaintext.as_bytes()).expect("encrypt");
                    assert_eq!(decrypt(&w.service, hot, algorithm, aad.as_bytes(), value.as_bytes()).expect("decrypt"), plaintext.as_bytes());
                    ops.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        for (i, path) in others.iter().enumerate() {
            let (w, stop) = (&w, &stop);
            s.spawn(move || {
                let mut n = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    let value = encrypt(&w.service, path, AES, b"", b"other").expect("encrypt other");
                    assert_eq!(decrypt(&w.service, path, AES, b"", value.as_bytes()).expect("decrypt other"), b"other");
                    n += 1;
                    // Now and then idle past I = 1 s: the session is evicted
                    // and the next call opens a new one.
                    if n % 50 == (i as u32) * 10 {
                        std::thread::sleep(Duration::from_millis(1200));
                    }
                }
            });
        }
        std::thread::sleep(soak);
        stop.store(true, Ordering::Relaxed);
    });
    assert!(ops.load(Ordering::Relaxed) > 1000, "only {} operations in {:?}", ops.load(Ordering::Relaxed), start.elapsed());

    // Replacing the hot key file with another DEK: within a refresh or
    // two, its session ends, old values stop opening, new ones work.
    let old = encrypt(&w.service, &hot, AES, b"", b"before").unwrap();
    w.key_file(&[0x99; 32], "hot.key");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match decrypt(&w.service, &hot, AES, b"", old.as_bytes()) {
            Err(code) if code == status::CIPHERTEXT_AUTH_FAILED => break,
            Ok(_) => assert!(Instant::now() < deadline, "the replaced key file's session never ended"),
            Err(code) => panic!("unexpected {code}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let new = encrypt(&w.service, &hot, AES, b"", b"after").unwrap();
    assert_eq!(decrypt(&w.service, &hot, AES, b"", new.as_bytes()).unwrap(), b"after");
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn session_memory_is_locked_dump_excluded_and_wiped_on_fork() {
    // Its own service, so its world (set first or second) serves both tests.
    let w = world("com.company.aead.smaps", "require_locked_memory = false\n");
    let path = w.key_file(&[0x33; 32], "smaps.key");
    encrypt(&w.service, &path, AES, b"", b"x").unwrap();
    let wf = common_aead::mappings_with("wf");
    let dd = common_aead::mappings_with("dd");
    let slab: Vec<_> = wf.iter().filter(|r| dd.contains(r) && r.1 - r.0 == 128 * 192).collect();
    assert_eq!(slab.len(), 1, "one 24 KiB slab, DONTDUMP and WIPEONFORK: {wf:?}");
    let mut memlock = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes into a valid rlimit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut memlock) }, 0);
    if memlock.rlim_cur >= 256 * 1024 {
        assert!(common_aead::mappings_with("lo").contains(slab[0]), "locked when RLIMIT_MEMLOCK allows");
    }
}
