//! Wrapped-key sessions (docs/specs/aead-sessions-v1.md §16.11), through
//! the C entry points, with the session tests' world and seams.

use super::*;
use crate::{hkdfguard_decrypt_wrapped, hkdfguard_encrypt_wrapped, hkdfguard_wrapped_key_release};
use std::sync::Arc;

pub(super) fn enc(service: &CString, payload: &[u8], algorithm: c_int, aad: &[u8], plaintext: &[u8]) -> Result<String, c_int> {
    let mut out = vec![0xA5u8; format::value_len(plaintext.len()) + 1];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_encrypt_wrapped(
        service.as_ptr(),
        payload.as_ptr(),
        payload.len() as c_int,
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        plaintext.as_ptr(),
        plaintext.len() as c_int,
        out.as_mut_ptr().cast(),
        &mut len,
    );
    if rc != status::OK {
        assert!(out.iter().all(|&b| b == 0), "a failed encrypt zeroes out (rc {rc})");
        return Err(rc);
    }
    assert_eq!(len as usize, format::value_len(plaintext.len()));
    assert_eq!(out[len as usize], 0, "NUL-terminated");
    Ok(String::from_utf8(out[..len as usize].to_vec()).unwrap())
}

pub(super) fn dec(service: &CString, payload: &[u8], algorithm: c_int, aad: &[u8], value: &[u8]) -> Result<Vec<u8>, c_int> {
    let capacity = (value.len() / 4 * 3).max(1);
    let mut out = vec![0xA5u8; capacity];
    let mut len = capacity as c_int;
    let rc = hkdfguard_decrypt_wrapped(
        service.as_ptr(),
        payload.as_ptr(),
        payload.len() as c_int,
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        value.as_ptr().cast(),
        value.len() as c_int,
        out.as_mut_ptr(),
        &mut len,
    );
    if rc != status::OK {
        assert!(out.iter().all(|&b| b == 0), "a failed decrypt zeroes out (rc {rc})");
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(out)
}

pub(super) fn release(service: &CString, payload: &[u8]) -> c_int {
    hkdfguard_wrapped_key_release(service.as_ptr(), payload.as_ptr(), payload.len() as c_int)
}

pub(super) fn wsession(service: &CString, payload: &[u8]) -> Arc<cache::Session> {
    peek(service, payload).expect("an open wrapped-key session")
}

pub(super) fn peek(service: &CString, payload: &[u8]) -> Option<Arc<cache::Session>> {
    cache::cache().peek_wrapped_for_tests(service.to_str().unwrap(), payload)
}

pub(super) fn sha_hex(payload: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(payload).iter().map(|b| format!("{b:02x}")).collect()
}

fn generated(service: &CString) -> Vec<u8> {
    let mut buf = [0u8; crate::crypto::MAX_WRAPPED_LEN];
    let mut len = buf.len() as c_int;
    assert_eq!(crate::hkdfguard_generate_and_wrap_dek(service.as_ptr(), buf.as_mut_ptr(), &mut len), status::OK);
    buf[..len as usize].to_vec()
}

/// A record of a wrapped-key session: `key_source=payload`, its payload's
/// SHA-256, no key file.
fn assert_wrapped_record(record: &str, payload: &[u8]) {
    assert!(record.contains(" key_source=payload"), "{record}");
    assert!(record.contains(&format!("payload_sha256={}", sha_hex(payload))), "{record}");
    assert!(!record.contains("key_file="), "{record}");
}

// ---------------------------------------------------------------------
// Vectors and round trips.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_vectors_decrypt_with_a_payload_and_cross_decrypt_with_a_key_file() {
    let e = env("");
    let service = e.service("aead.wrapped.kat");
    let payload = e.wrapped(&service, &vectors::dek());
    let path = e.key_file(&service, &vectors::dek(), "kat.key");
    let v = vectors::json();
    for case in v["valid"].as_array() {
        let id = case["id"].as_str();
        let algorithm = case["algorithm"].as_i64() as c_int;
        let aad = vectors::unhex(case["aad"].as_str());
        let plaintext = vectors::unhex(case["plaintext"].as_str());
        assert_eq!(dec(&service, &payload, algorithm, &aad, case["value"].as_str().as_bytes()), Ok(plaintext.clone()), "{id}");
        let value = enc(&service, &payload, algorithm, &aad, &plaintext).unwrap();
        assert_eq!(decrypt(&service, &path, algorithm, &aad, value.as_bytes()), Ok(plaintext.clone()), "{id}: payload -> key file");
        let value = encrypt(&service, &path, algorithm, &aad, &plaintext).unwrap();
        assert_eq!(dec(&service, &payload, algorithm, &aad, value.as_bytes()), Ok(plaintext), "{id}: key file -> payload");
    }
    for case in v["invalid"].as_array() {
        let id = case["id"].as_str();
        let want = match case["expect"].as_str() {
            "CIPHERTEXT_MALFORMED" => status::CIPHERTEXT_MALFORMED,
            "CIPHERTEXT_AUTH_FAILED" => status::CIPHERTEXT_AUTH_FAILED,
            "ALGORITHM_UNSUPPORTED" => status::ALGORITHM_UNSUPPORTED,
            other => panic!("{other}"),
        };
        let aad = vectors::unhex(case["aad"].as_str());
        let got = dec(&service, &payload, case["algorithm"].as_i64() as c_int, &aad, case["value"].as_str().as_bytes());
        assert_eq!(got, Err(want), "{id}");
    }
}

#[test]
#[serial]
fn generated_payloads_round_trip_every_length_with_and_without_aad() {
    let e = env("");
    let service = e.service("aead.wrapped.lengths");
    let payload = generated(&service);
    for algorithm in [AES, CHACHA] {
        for n in [0usize, 1, 15, 16, 17, 4096, 1 << 20] {
            let plaintext: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            for aad in [&b""[..], b"HkdfGuard.EncryptedConfiguration:X"] {
                let value = enc(&service, &payload, algorithm, aad, &plaintext).unwrap();
                assert_eq!(dec(&service, &payload, algorithm, aad, value.as_bytes()).unwrap(), plaintext);
            }
        }
    }
}

// ---------------------------------------------------------------------
// Arguments and payload errors.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn payload_arguments_are_checked_in_order_and_never_written() {
    let e = env("");
    let service = e.service("aead.wrapped.args");
    let payload = e.wrapped(&service, &[1; 32]);
    let checksum = sha_hex(&payload);
    let before = reveals();
    let mut out = [0xA5u8; 256];
    let call = |p: *const u8, plen: c_int, svc: &CString, alg: c_int, out: &mut [u8]| {
        let mut len = out.len() as c_int;
        hkdfguard_encrypt_wrapped(svc.as_ptr(), p, plen, alg, std::ptr::null(), 0, b"x".as_ptr(), 1, out.as_mut_ptr().cast(), &mut len)
    };
    // A NULL payload, or an empty one.
    assert_eq!(call(std::ptr::null(), 10, &service, AES, &mut out), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), 0, &service, AES, &mut out), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), -1, &service, AES, &mut out), status::INVALID_ARGUMENT);
    assert!(out.iter().all(|&b| b == 0), "zeroed");
    // One byte over HKDFGUARD_WRAPPED_MAX_LEN: PAYLOAD_MALFORMED, after
    // the algorithm and the service, with no reveal.
    let long = vec![0u8; crate::crypto::MAX_WRAPPED_LEN + 1];
    let long_len = long.len() as c_int;
    assert_eq!(call(long.as_ptr(), long_len, &service, AES, &mut out), status::PAYLOAD_MALFORMED);
    assert_eq!(call(long.as_ptr(), long_len, &service, 3, &mut out), status::ALGORITHM_UNSUPPORTED);
    let bad_service = CString::new("not a service!").unwrap();
    assert_eq!(call(long.as_ptr(), long_len, &bad_service, AES, &mut out), status::INVALID_SERVICE_NAME);
    // `out` overlapping the payload: refused, nothing written.
    let mut joined = payload.clone();
    joined.extend_from_slice(&[0xEE; 256]);
    let plen = payload.len() as c_int;
    let mut len = joined.len() as c_int;
    let rc = hkdfguard_encrypt_wrapped(
        service.as_ptr(),
        joined.as_ptr(),
        plen,
        AES,
        std::ptr::null(),
        0,
        b"x".as_ptr(),
        1,
        joined.as_mut_ptr().cast(),
        &mut len,
    );
    assert_eq!(rc, status::INVALID_ARGUMENT);
    assert_eq!(&joined[..payload.len()], &payload[..], "nothing written");
    assert!(joined[payload.len()..].iter().all(|&b| b == 0xEE), "nothing written");
    // A size probe opens no session.
    let mut probe_len: c_int = 0;
    let rc = hkdfguard_encrypt_wrapped(
        service.as_ptr(),
        payload.as_ptr(),
        plen,
        AES,
        std::ptr::null(),
        0,
        b"x".as_ptr(),
        1,
        std::ptr::null_mut(),
        &mut probe_len,
    );
    assert_eq!((rc, probe_len as usize), (status::BUFFER_TOO_SMALL, format::value_len(1) + 1));
    assert_eq!(reveals(), before, "no argument error and no probe reached a provider");
    assert!(peek(&service, &payload).is_none());
    // A malformed value opens no session either.
    assert_eq!(dec(&service, &payload, AES, b"", b"not base64!"), Err(status::CIPHERTEXT_MALFORMED));
    assert_eq!(reveals(), before);
    // And release checks the same way.
    assert_eq!(hkdfguard_wrapped_key_release(service.as_ptr(), std::ptr::null(), 4), status::INVALID_ARGUMENT);
    assert_eq!(hkdfguard_wrapped_key_release(service.as_ptr(), payload.as_ptr(), 0), status::INVALID_ARGUMENT);
    assert_eq!(hkdfguard_wrapped_key_release(bad_service.as_ptr(), payload.as_ptr(), plen), status::INVALID_SERVICE_NAME);
    assert_eq!(hkdfguard_wrapped_key_release(service.as_ptr(), long.as_ptr(), long_len), status::PAYLOAD_MALFORMED);

    enc(&service, &payload, AES, b"", b"x").unwrap();
    assert_eq!(sha_hex(&payload), checksum, "the caller's payload is never written");
}

#[test]
#[serial]
fn payload_errors_carry_unwraps_codes_and_cache_nothing() {
    let e = env("");
    let service = e.service("aead.wrapped.bad");
    let other = e.service("aead.wrapped.other");
    let payload = e.wrapped(&service, &[2; 32]);

    let truncated = &payload[..payload.len() - 1];
    let mut version = payload.clone();
    version[0] = 2;
    let mut flipped = payload.clone();
    let last = flipped.len() - 40; // inside the ciphertext
    flipped[last] ^= 1;
    let before = reveals();
    assert_eq!(enc(&service, truncated, AES, b"", b"x"), Err(status::PAYLOAD_MALFORMED));
    assert_eq!(enc(&service, &version, AES, b"", b"x"), Err(status::PAYLOAD_UNSUPPORTED));
    assert_eq!(reveals(), before, "structural checks come before any reveal");
    assert_eq!(enc(&service, &flipped, AES, b"", b"x"), Err(status::PAYLOAD_AUTH_FAILED));
    // The wrong service: its KEK is another, so the fingerprint refuses
    // it before anything is decrypted, as hkdfguard_unwrap_dek does.
    assert_eq!(enc(&other, &payload, AES, b"", b"x"), Err(status::KEK_FINGERPRINT_MISMATCH), "the wrong service");
    for bad in [truncated, &version[..], &flipped[..]] {
        assert!(peek(&service, bad).is_none(), "nothing cached");
    }
    let before = reveals();
    assert_eq!(enc(&service, &flipped, AES, b"", b"x"), Err(status::PAYLOAD_AUTH_FAILED));
    assert_eq!(reveals(), before + 1, "the next call tries again");
    let failed = events("aead.wrapped.bad", 2003);
    assert!(failed.iter().any(|r| r.contains("op=hkdfguard_encrypt_wrapped result=PAYLOAD_AUTH_FAILED(")), "{failed:?}");
    // The good payload still opens.
    enc(&service, &payload, AES, b"", b"x").unwrap();
}

// ---------------------------------------------------------------------
// Session identity.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn a_session_is_found_by_the_payloads_bytes() {
    let e = env("");
    let service = e.service("aead.wrapped.identity");
    let payload = e.wrapped(&service, &[3; 32]);
    let value = enc(&service, &payload, AES, b"", b"one").unwrap();
    let opened = reveals();
    let s = wsession(&service, &payload);

    // Again, and from a copy in another buffer: no reveal, no 1008.
    enc(&service, &payload, AES, b"", b"two").unwrap();
    let copy = payload.clone();
    assert_eq!(dec(&service, &copy, AES, b"", value.as_bytes()).unwrap(), b"one");
    assert_eq!(reveals(), opened);
    assert_eq!(events("aead.wrapped.identity", 1008).len(), 1);
    assert!(Arc::ptr_eq(&s, &wsession(&service, &copy)));
    // The service is normalized, as for key files.
    let upper = CString::new("AEAD.Wrapped.Identity").unwrap();
    enc(&upper, &payload, AES, b"", b"x").unwrap();
    assert_eq!(reveals(), opened);

    // A payload one byte off is its own lookup, and fails on its own.
    let mut off = payload.clone();
    let at = off.len() - 1; // the KEK fingerprint
    off[at] ^= 1;
    assert!(enc(&service, &off, AES, b"", b"x").is_err());
    assert_eq!(reveals(), opened + 1);
    assert!(Arc::ptr_eq(&s, &wsession(&service, &payload)), "the first session is untouched");
}

#[test]
#[serial]
fn two_payloads_of_one_dek_and_a_key_file_are_three_sessions_with_one_budget() {
    let e = env("");
    keys::seam::set(Some((4, 6)));
    let service = e.service("aead.wrapped.budget");
    let first = e.wrapped(&service, &[4; 32]);
    let second = e.wrapped(&service, &[4; 32]);
    assert_ne!(first, second, "a new salt and nonce each wrap");
    let path = e.key_file(&service, &[4; 32], "budget.key");

    let a = enc(&service, &first, AES, b"", b"a").unwrap(); // 1
    let b = enc(&service, &second, AES, b"", b"b").unwrap(); // 2
    let c = encrypt(&service, &path, AES, b"", b"c").unwrap(); // 3
    assert!(!Arc::ptr_eq(&wsession(&service, &first), &wsession(&service, &second)));
    assert_eq!(events("aead.wrapped.budget", 1008).len(), 3, "three sessions");
    // Each decrypts the others' values: one DEK.
    for (value, plain) in [(&a, b"a"), (&b, b"b"), (&c, b"c")] {
        assert_eq!(dec(&service, &first, AES, b"", value.as_bytes()).unwrap(), plain);
        assert_eq!(dec(&service, &second, AES, b"", value.as_bytes()).unwrap(), plain);
        assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), plain);
    }
    // One count among them.
    enc(&service, &first, AES, b"", b"x").unwrap(); // 4: the warning
    enc(&service, &second, AES, b"", b"x").unwrap(); // 5
    encrypt(&service, &path, AES, b"", b"x").unwrap(); // 6
    assert_eq!(enc(&service, &first, AES, b"", b"x"), Err(status::ENCRYPTION_LIMIT_REACHED));
    assert_eq!(enc(&service, &second, AES, b"", b"x"), Err(status::ENCRYPTION_LIMIT_REACHED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::ENCRYPTION_LIMIT_REACHED));
    let warning = events("aead.wrapped.budget", 1011);
    assert_eq!(warning.len(), 1, "{warning:?}");
    assert!(warning[0].contains("op=hkdfguard_encrypt_wrapped"), "{}", warning[0]);
    assert_wrapped_record(&warning[0], &first);
    let limit = events("aead.wrapped.budget", 2010);
    assert_eq!(limit.len(), 1, "{limit:?}");
    assert!(limit[0].contains("op=hkdfguard_encrypt_wrapped"), "{}", limit[0]);
    // Released and reopened: the count is kept.
    assert_eq!(release(&service, &first), status::OK);
    assert_eq!(enc(&service, &first, AES, b"", b"x"), Err(status::ENCRYPTION_LIMIT_REACHED));
}

#[test]
#[serial]
fn concurrent_first_calls_with_one_payload_open_once() {
    let e = env("");
    let service = e.service("aead.wrapped.flight");
    let payload = e.wrapped(&service, &[5; 32]);
    let before = reveals();
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                let mine = payload.clone(); // each its own buffer
                barrier.wait();
                enc(&service, &mine, AES, b"", b"x").unwrap();
            });
        }
    });
    assert_eq!(reveals(), before + 1, "exactly one open");
    assert_eq!(events("aead.wrapped.flight", 1008).len(), 1);
}

#[test]
#[serial]
fn another_identity_opens_its_own_and_cannot_release_mine() {
    let e = env("");
    let service = e.service("aead.wrapped.who");
    let payload = e.wrapped(&service, &[6; 32]);
    let value = enc(&service, &payload, AES, b"", b"mine").unwrap();
    let mine = wsession(&service, &payload);
    let other = cache::Identity { euid: mine.identity.euid + 1000, egid: mine.identity.egid + 1000, groups: vec![7].into() };

    let opened = reveals();
    cache::seam::set_identity(Some(other.clone()));
    assert_eq!(dec(&service, &payload, AES, b"", value.as_bytes()).unwrap(), b"mine");
    assert_eq!(reveals(), opened + 1, "a reveal of its own");
    let theirs = wsession(&service, &payload);
    assert_eq!(theirs.identity, other);
    assert_eq!(release(&service, &payload), status::OK); // ends theirs only
    assert!(peek(&service, &payload).is_none());
    cache::seam::set_identity(None);

    assert!(Arc::ptr_eq(&mine, &wsession(&service, &payload)), "mine is untouched");
    assert_eq!(mine.keys.read().unwrap().status, Status::Active);
    assert_eq!(theirs.keys.read().unwrap().status, Status::Ended);
    let opened = events("aead.wrapped.who", 1008);
    assert_eq!(opened.len(), 2);
    assert!(opened[1].contains("op=hkdfguard_decrypt_wrapped"), "{}", opened[1]);
}

// ---------------------------------------------------------------------
// Release.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn release_wipes_the_session_and_the_next_call_reveals_again() {
    let e = env("");
    let service = e.service("aead.wrapped.release");
    let payload = e.wrapped(&service, &[7; 32]);
    let unused = e.wrapped(&service, &[8; 32]);
    assert_eq!(release(&service, &unused), status::OK, "a payload never used");

    let value = enc(&service, &payload, CHACHA, b"", b"kept").unwrap();
    let s = wsession(&service, &payload);
    assert!(s.slot.bytes_for_tests().iter().any(|&b| b != 0));
    assert_eq!(release(&service, &payload), status::OK);
    assert_eq!(release(&service, &payload), status::OK, "twice");
    assert!(peek(&service, &payload).is_none());
    assert_eq!(s.keys.read().unwrap().status, Status::Ended);
    assert!(s.slot.bytes_for_tests().iter().all(|&b| b == 0), "the slot reads as zeroes once release returns");

    let before = reveals();
    assert_eq!(dec(&service, &payload, CHACHA, b"", value.as_bytes()).unwrap(), b"kept", "the key was not destroyed");
    assert_eq!(reveals(), before + 1);
    assert_eq!(events("aead.wrapped.release", 1008).len(), 2, "a new 1008");
    assert!(captured_containing("aead.wrapped.release").iter().all(|r| !r.contains("hkdfguard_wrapped_key_release")), "release is not audited");
}

#[test]
#[serial]
fn release_while_others_encrypt_never_fails_a_call() {
    let e = env("");
    let service = e.service("aead.wrapped.race");
    let payload = e.wrapped(&service, &[9; 32]);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let values: Vec<Vec<String>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..16)
            .map(|i| {
                let (service, payload, stop) = (&service, &payload, &stop);
                s.spawn(move || {
                    let mut out = Vec::new();
                    while !stop.load(Ordering::SeqCst) || out.len() < 4 {
                        out.push(enc(service, payload, if i % 2 == 0 { AES } else { CHACHA }, b"race", b"payload").unwrap());
                    }
                    out
                })
            })
            .collect();
        for _ in 0..50 {
            assert_eq!(release(&service, &payload), status::OK);
            enc(&service, &payload, AES, b"race", b"payload").unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    for (i, vs) in values.iter().enumerate() {
        for v in vs {
            assert_eq!(dec(&service, &payload, if i % 2 == 0 { AES } else { CHACHA }, b"race", v.as_bytes()).unwrap(), b"payload");
        }
    }
}

#[test]
#[serial]
fn release_during_a_hung_refresh_returns_and_the_attempts_result_is_wiped() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 3\nidle_seconds = 3600\n");
    let service = e.service("aead.wrapped.hung");
    let payload = e.wrapped(&service, &[10; 32]);
    enc(&service, &payload, AES, b"", b"x").unwrap();
    let s = wsession(&service, &payload);

    refresh::seam::set_hang(true);
    refresh_after(10); // the attempt starts, and hangs
    assert!(s.sched.lock().unwrap().in_flight);
    assert_eq!(release(&service, &payload), status::OK, "returns without waiting for the attempt");
    assert!(s.sched.lock().unwrap().ended);
    // The ended session's slot is still the attempt's: it holds a reference.
    assert!(Arc::strong_count(&s) >= 2);
    refresh::seam::set_hang(false);
    refresh::seam::settle();
    assert!(s.slot.bytes_for_tests().iter().all(|&b| b == 0), "the late result was wiped");
    assert_eq!(Arc::strong_count(&s), 1, "the attempt let go: the slot is freed with this last reference");
}

// ---------------------------------------------------------------------
// Limits, idle eviction, memory.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_wrapped_limit_is_counted_apart_and_frees_on_release_and_idle() {
    let e = env("max_sessions = 1\nmax_wrapped_sessions = 2\nidle_seconds = 30\n");
    let service = e.service("aead.wrapped.limit");
    let payloads: Vec<Vec<u8>> = (0..3).map(|i| e.wrapped(&service, &[20 + i; 32])).collect();
    let path = e.key_file(&service, &[30; 32], "limit.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap(); // the key-file place
    enc(&service, &payloads[0], AES, b"", b"x").unwrap();
    enc(&service, &payloads[1], AES, b"", b"x").unwrap();
    assert_eq!(enc(&service, &payloads[2], AES, b"", b"x"), Err(status::SESSION_LIMIT_REACHED));
    let other_path = e.key_file(&service, &[31; 32], "limit2.key");
    assert_eq!(encrypt(&service, &other_path, AES, b"", b"x"), Err(status::SESSION_LIMIT_REACHED), "and the key files' own");
    assert!(captured_containing("aead.wrapped.limit").iter().all(|r| !r.contains("SESSION_LIMIT_REACHED")), "not audited");

    assert_eq!(release(&service, &payloads[0]), status::OK);
    enc(&service, &payloads[2], AES, b"", b"x").unwrap();
    clock::seam::advance_secs(31);
    enc(&service, &payloads[0], AES, b"", b"x").unwrap(); // the idle ones made room
    enc(&service, &payloads[1], AES, b"", b"x").unwrap();
}

#[test]
#[serial]
fn an_idle_session_is_wiped_and_reopened_from_the_payload() {
    let e = env("idle_seconds = 30\nrefresh_seconds = 300\n");
    let service = e.service("aead.wrapped.idle");
    let payload = e.wrapped(&service, &[11; 32]);
    let value = enc(&service, &payload, AES, b"", b"before").unwrap();
    let s = wsession(&service, &payload);
    clock::seam::advance_secs(31);
    tick();
    assert!(peek(&service, &payload).is_none(), "evicted by the refresher");
    assert!(s.slot.bytes_for_tests().iter().all(|&b| b == 0));
    assert_eq!(dec(&service, &payload, AES, b"", value.as_bytes()).unwrap(), b"before");
    assert_eq!(events("aead.wrapped.idle", 1008).len(), 2, "reopened, with a new 1008");
}

#[test]
#[serial]
fn wrapped_slots_grow_in_chunks_and_are_reused() {
    let e = env(&format!("max_wrapped_sessions = {}\n", super::super::slab::CHUNK_SLOTS + 2));
    let service = e.service("aead.wrapped.chunks");
    let path = e.key_file(&service, &[40; 32], "chunks.key");
    let before = cache::cache().chunks_mapped_for_tests();
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    assert_eq!(cache::cache().chunks_mapped_for_tests(), before, "key files map no wrapped-key memory");

    let payloads: Vec<Vec<u8>> = (0..super::super::slab::CHUNK_SLOTS + 2).map(|i| e.wrapped(&service, &[i as u8; 32])).collect();
    let mut values = Vec::new();
    for p in &payloads {
        values.push(enc(&service, p, AES, b"", b"chunk").unwrap());
    }
    // More sessions open at once than one chunk holds. (Chunks mapped by
    // earlier tests stay mapped, and are used first.)
    let grown = cache::cache().chunks_mapped_for_tests();
    assert!(grown >= 2, "{grown} chunks for {} sessions", payloads.len());
    for p in &payloads {
        assert_eq!(release(&service, p), status::OK);
    }
    for (p, v) in payloads.iter().zip(&values) {
        assert_eq!(dec(&service, p, AES, b"", v.as_bytes()).unwrap(), b"chunk");
    }
    assert_eq!(cache::cache().chunks_mapped_for_tests(), grown, "freed slots are reused before a chunk is added");
}

#[test]
#[serial]
fn every_reveal_stays_in_the_sessions_slot_and_the_record_says_payload() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 5\nidle_seconds = 3600\n");
    let service = e.service("aead.wrapped.reveal");
    let payload = e.wrapped(&service, &[12; 32]);
    crate::reveal_probe::start();
    enc(&service, &payload, AES, b"", b"x").unwrap();
    refresh_after(10);
    let records = crate::reveal_probe::stop();
    let s = wsession(&service, &payload);
    assert!(records.iter().any(|r| r.what.starts_with("K_wrap")) && records.iter().any(|r| r.what.starts_with("DEK")), "{records:?}");
    for r in &records {
        assert!(s.slot.contains(r.addr, r.len), "{} outside the session's slot", r.what);
    }
    let opened = events("aead.wrapped.reveal", 1008);
    assert_eq!(opened.len(), 1);
    assert_wrapped_record(&opened[0], &payload);
    assert!(opened[0].contains("op=hkdfguard_encrypt_wrapped"), "{}", opened[0]);
    let bits = u32::from_str_radix(opened[0].split("memory_protection=0x").nth(1).unwrap().split_whitespace().next().unwrap(), 16).unwrap();
    use crate::secure_pages::*;
    assert_eq!(bits & (MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES), MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES);
}

#[test]
#[serial]
fn unlockable_wrapped_memory_fails_by_default() {
    let e = env("require_locked_memory = true\n");
    let service = e.service("aead.wrapped.mlock");
    crate::secure_pages::test_seams::set_mlock_fails(true);
    let payload = e.wrapped(&service, &[13; 32]);
    let got = enc(&service, &payload, AES, b"", b"x");
    // Either a new chunk (or the key-file header slab) failed to lock, or
    // every slab was locked before the seam: both are fine, but a session
    // whose memory isn't locked must never be opened.
    match got {
        Err(code) => assert_eq!(code, status::MEMORY_PROTECTION_FAILED),
        Ok(_) => {
            let bits = wsession(&service, &payload).memory_protection;
            assert_ne!(bits & crate::secure_pages::MEMPROT_LOCKED, 0, "opened, so its memory is locked");
        }
    }
}

// ---------------------------------------------------------------------
// Refresh, suspension, revocation.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn refreshes_read_no_file_suspend_after_f_and_resume() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 2\nidle_seconds = 3600\n");
    let service = e.service("aead.wrapped.suspend");
    let payload = e.wrapped(&service, &[14; 32]);
    let value = enc(&service, &payload, AES, b"", b"kept").unwrap();
    let s = wsession(&service, &payload);

    let (files, revealed) = (reads(), reveals());
    refresh_after(10);
    assert_eq!(reveals(), revealed + 1, "a refresh reveals the stored payload again");
    assert_eq!(reads(), files, "and reads no file");
    assert_eq!(s.keys.read().unwrap().status, Status::Active);

    refresh::seam::fail_with(status::PROVIDER_ERROR);
    refresh_after(10);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended);
    let active = s.keys.read().unwrap().active;
    assert!(s.slot.bytes_for_tests()[active * 64..active * 64 + 64].iter().all(|&b| b == 0), "keys wiped");
    let suspended = events("aead.wrapped.suspend", 2009);
    assert_eq!(suspended.len(), 1);
    assert!(suspended[0].contains("reason=refresh_failures failures=2 last_result=PROVIDER_ERROR"), "{}", suspended[0]);
    assert!(suspended[0].contains("wrapped key"), "{}", suspended[0]);
    assert_wrapped_record(&suspended[0], &payload);
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    assert_eq!(dec(&service, &payload, AES, b"", value.as_bytes()), Err(status::SESSION_SUSPENDED));

    refresh::seam::fail_with(0);
    refresh_after(10);
    let resumed = events("aead.wrapped.suspend", 1009);
    assert_eq!(resumed.len(), 1);
    assert_wrapped_record(&resumed[0], &payload);
    assert_eq!(dec(&service, &payload, AES, b"", value.as_bytes()).unwrap(), b"kept");
    assert_eq!(reads(), files, "no refresh read a file");

    // Hard expiry, without the refresher.
    clock::seam::advance_secs(31);
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    let expired = events("aead.wrapped.suspend", 2009);
    assert!(expired.iter().any(|r| r.contains("op=hkdfguard_encrypt_wrapped") && r.contains("reason=expired")), "{expired:?}");
}

#[test]
#[serial]
fn a_refresh_revealing_another_dek_is_2003_and_a_revoked_kek_suspends() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 1\nidle_seconds = 3600\n");
    let service = e.service("aead.wrapped.substitute");
    let payload = e.wrapped(&service, &[15; 32]);
    enc(&service, &payload, AES, b"", b"x").unwrap();
    let s = wsession(&service, &payload);
    cache::seam::SUBSTITUTE_DEK.store(true, Ordering::SeqCst);
    refresh_after(10);
    cache::seam::SUBSTITUTE_DEK.store(false, Ordering::SeqCst);
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended);
    let records = events("aead.wrapped.substitute", 2003);
    let mismatch: Vec<_> = records.iter().filter(|r| r.contains("result=DEK_MISMATCH")).collect();
    assert_eq!(mismatch.len(), 1, "{records:?}");
    assert_wrapped_record(mismatch[0], &payload);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Active, "the same DEK resumes it");

    // Revoked: R × (F + 1) later, refused, with no ticks at all.
    e.remove_kek(&service);
    clock::seam::advance_secs(21);
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    // And a reopen after release fails as unwrap would.
    assert_eq!(release(&service, &payload), status::OK);
    assert!(enc(&service, &payload, AES, b"", b"x").is_err());
}

// ---------------------------------------------------------------------
// Audit.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn wrapped_records_name_the_payload_and_key_file_records_are_unchanged() {
    let e = env("max_refresh_failures = 0\nallow_fail_open = true\n");
    let service = e.service("aead.wrapped.audit");
    let payload = e.wrapped(&service, &[16; 32]);
    let value = enc(&service, &payload, AES, b"", b"x").unwrap();
    let mut bad = value.into_bytes();
    bad[0] = if bad[0] == b'A' { b'B' } else { b'A' };
    assert_eq!(dec(&service, &payload, AES, b"", &bad), Err(status::CIPHERTEXT_AUTH_FAILED));

    let opened = events("aead.wrapped.audit", 1008);
    let fail_open = events("aead.wrapped.audit", 1010);
    let auth = events("aead.wrapped.audit", 2011);
    assert_eq!((opened.len(), fail_open.len(), auth.len()), (1, 1, 1));
    for r in [&opened[0], &fail_open[0], &auth[0]] {
        assert_wrapped_record(r, &payload);
        assert_eq!(r.matches("payload_sha256=").count(), 1, "once: {r}");
    }
    assert!(auth[0].contains("op=hkdfguard_decrypt_wrapped result=CIPHERTEXT_AUTH_FAILED("), "{}", auth[0]);
    assert!(auth[0].contains("wrong AAD, algorithm or wrapped key"), "{}", auth[0]);

    // A key-file session's records carry no key_source.
    let path = e.key_file(&service, &[16; 32], "audit.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let file_opened: Vec<_> = events("aead.wrapped.audit", 1008).into_iter().filter(|r| r.contains("key_file=")).collect();
    assert_eq!(file_opened.len(), 1);
    assert!(!file_opened[0].contains("key_source"), "{}", file_opened[0]);
    assert!(file_opened[0].contains("op=hkdfguard_encrypt "), "{}", file_opened[0]);
}
