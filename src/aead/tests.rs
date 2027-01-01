//! Session behaviour tests, through the C entry points, with the test
//! seams (docs/specs/aead-sessions-v1.md §11.1-§11.3). Serial: the cache,
//! the clock and the seams are process-wide.
//!
//! The KEK is the external-secret provider's, a file in a private mount
//! directory, as the crate's other unit tests use it. The refresher is
//! ticked by hand (`refresh::seam` is manual in unit tests).

use super::cache::{self, Status};
use super::clock::{self, NS_PER_SEC};
use super::format::{self, vectors};
use super::{keys, refresh};
use crate::audit::captured_containing;
use crate::error::status;
use crate::policy::test_support::{self, TestPolicy};
use crate::{hkdfguard_decrypt, hkdfguard_encrypt, provider, secure_file};
use serial_test::serial;
use std::ffi::CString;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

mod ages;
mod budgets;
mod rewrap;
mod wrapped;

const AES: c_int = 1;
const CHACHA: c_int = 2;
const T0: u64 = 1_000_000 * NS_PER_SEC;

/// A test's world: policy layers, the KEK mount, a directory for key files.
/// Dropping it puts every seam back and empties the cache.
struct Env {
    layers: Vec<TestPolicy>,
    mount: tempfile::TempDir,
    keys: tempfile::TempDir,
}

/// `session` is the `[session]` table's body. Unless it says otherwise,
/// locking is not required, so the tests pass under any memlock limit
/// (the locking tests set it themselves).
fn env(session: &str) -> Env {
    let session = if session.contains("require_locked_memory") {
        session.to_string()
    } else {
        format!("{session}\nrequire_locked_memory = false\n")
    };
    let mount = secure_file::private_tempdir();
    let layers = vec![
        crate::policy::require_provider_policy_for_tests("external-secret"),
        test_support::secret_mount(mount.path()),
        TestPolicy::write(&format!("[session]\n{session}")),
    ];
    clock::seam::set(Some(T0));
    cache::cache().reset_for_tests();
    Env { layers, mount, keys: secure_file::private_tempdir() }
}

impl Drop for Env {
    fn drop(&mut self) {
        refresh::seam::set_hang(false);
        refresh::seam::settle();
        cache::cache().reset_for_tests();
        refresh::seam::fail_with(0);
        cache::seam::SUBSTITUTE_DEK.store(false, Ordering::SeqCst);
        cache::seam::PANIC_IN_REVEAL.store(false, Ordering::SeqCst);
        cache::seam::set_identity(None);
        keys::seam::set(None);
        keys::seam::set_keep_at(None);
        crate::secure_pages::test_seams::set_mlock_fails(false);
        crate::secure_pages::test_seams::set_secretmem_unavailable(false);
        clock::seam::set(None);
        while self.layers.pop().is_some() {}
    }
}

impl Env {
    /// Layers more policy over this test's (e.g. a new `[session]`).
    fn policy(&mut self, doc: &str) {
        self.layers.push(TestPolicy::write(doc));
    }

    /// A service with a KEK in the mount.
    fn service(&self, name: &str) -> CString {
        let kek = self.mount.path().join(name);
        std::fs::write(&kek, provider::random_kek_for_tests()).unwrap();
        std::fs::set_permissions(&kek, std::fs::Permissions::from_mode(0o600)).unwrap();
        let service = CString::new(name).unwrap();
        assert_eq!(crate::hkdfguard_create_kek(service.as_ptr()), status::OK);
        service
    }

    /// Replaces `service`'s KEK with a new one: every payload wrapped
    /// before no longer unwraps.
    fn rotate_kek(&self, service: &CString) {
        let kek = self.mount.path().join(service.to_str().unwrap());
        std::fs::write(&kek, provider::random_kek_for_tests()).unwrap();
    }

    fn remove_kek(&self, service: &CString) {
        std::fs::remove_file(self.mount.path().join(service.to_str().unwrap())).unwrap();
    }

    fn wrapped(&self, service: &CString, dek: &[u8; 32]) -> Vec<u8> {
        let mut buf = [0u8; crate::crypto::MAX_WRAPPED_LEN];
        let mut len = buf.len() as c_int;
        assert_eq!(crate::hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, buf.as_mut_ptr(), &mut len), status::OK);
        buf[..len as usize].to_vec()
    }

    /// A key file `name` holding `dek` wrapped for `service`.
    fn key_file(&self, service: &CString, dek: &[u8; 32], name: &str) -> CString {
        let path = self.keys.path().join(name);
        write_owner_only(&path, &self.wrapped(service, dek));
        CString::new(path.into_os_string().into_encoded_bytes()).unwrap()
    }
}

/// Writes a file by replacing it (a new inode), owner-only, as key files are deployed.
fn write_owner_only(path: &std::path::Path, contents: &[u8]) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn encrypt(service: &CString, path: &CString, algorithm: c_int, aad: &[u8], plaintext: &[u8]) -> Result<String, c_int> {
    let mut out = vec![0xA5u8; format::value_len(plaintext.len()) + 1];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_encrypt(
        service.as_ptr(),
        path.as_ptr(),
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        plaintext.as_ptr(),
        plaintext.len() as c_int,
        out.as_mut_ptr().cast(),
        &mut len,
    );
    if rc != status::OK {
        assert!(out.iter().all(|&b| b == 0), "a failed encrypt zeroes out");
        return Err(rc);
    }
    assert_eq!(len as usize, format::value_len(plaintext.len()));
    assert_eq!(out[len as usize], 0, "NUL-terminated");
    Ok(String::from_utf8(out[..len as usize].to_vec()).unwrap())
}

fn decrypt(service: &CString, path: &CString, algorithm: c_int, aad: &[u8], value: &[u8]) -> Result<Vec<u8>, c_int> {
    let capacity = (value.len() / 4 * 3).max(1);
    let mut out = vec![0xA5u8; capacity];
    let mut len = capacity as c_int;
    let rc = hkdfguard_decrypt(
        service.as_ptr(),
        path.as_ptr(),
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

fn tick() {
    refresh::tick(cache::cache());
    refresh::seam::settle();
}

/// Advances the clock R seconds and runs the refresher.
fn refresh_after(secs: u64) {
    clock::seam::advance_secs(secs);
    tick();
}

fn session_of(service: &CString, path: &CString) -> std::sync::Arc<cache::Session> {
    cache::cache().peek_for_tests(service.to_str().unwrap(), path.as_bytes()).expect("an open session")
}

fn reads() -> usize {
    cache::seam::KEY_FILE_READS.load(Ordering::SeqCst)
}

fn reveals() -> usize {
    cache::seam::REVEALS.load(Ordering::SeqCst)
}

fn events(needle: &str, event: u32) -> Vec<String> {
    captured_containing(needle).into_iter().filter(|r| r.contains(&format!("event={event} "))).collect()
}

fn missing_path() -> CString {
    CString::new("/nonexistent-hkdfguard-aead-test/key").unwrap()
}

// ---------------------------------------------------------------------
// §11.1 Known answers, through the ABI.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_vectors_decrypt_through_the_abi_and_the_invalid_ones_fail() {
    let e = env("");
    let service = e.service("aead.test.kat");
    let path = e.key_file(&service, &vectors::dek(), "kat.key");
    let v = vectors::json();
    for case in v["valid"].as_array() {
        let id = case["id"].as_str();
        let algorithm = case["algorithm"].as_i64() as c_int;
        let aad = vectors::unhex(case["aad"].as_str());
        let plaintext = vectors::unhex(case["plaintext"].as_str());
        assert_eq!(decrypt(&service, &path, algorithm, &aad, case["value"].as_str().as_bytes()), Ok(plaintext.clone()), "{id}");
        let value = encrypt(&service, &path, algorithm, &aad, &plaintext).unwrap();
        assert_eq!(decrypt(&service, &path, algorithm, &aad, value.as_bytes()), Ok(plaintext), "{id} round trip");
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
        let got = decrypt(&service, &path, case["algorithm"].as_i64() as c_int, &aad, case["value"].as_str().as_bytes());
        assert_eq!(got, Err(want), "{id}");
    }
}

// ---------------------------------------------------------------------
// §11.2 Round trips, buffers, algorithms, malformed values.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn round_trips_every_length_with_and_without_aad() {
    let e = env("");
    let service = e.service("aead.test.lengths");
    let path = e.key_file(&service, &[0x42; 32], "lengths.key");
    for algorithm in [AES, CHACHA] {
        for n in [0usize, 1, 15, 16, 17, 4096, 1 << 20] {
            let plaintext: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            for aad in [&b""[..], b"HkdfGuard.EncryptedConfiguration:X"] {
                let value = encrypt(&service, &path, algorithm, aad, &plaintext).unwrap();
                assert!(format::decode(value.as_bytes()).is_ok(), "strict base64");
                assert_eq!(decrypt(&service, &path, algorithm, aad, value.as_bytes()).unwrap(), plaintext);
            }
        }
    }
}

#[test]
#[serial]
fn sizes_are_answered_before_any_key_file_is_read() {
    let _e = env("");
    let service = CString::new("aead.test.probe").unwrap();
    let missing = missing_path();
    let before = reads();
    for n in [0usize, 5, 100] {
        let plaintext = vec![1u8; n];
        let mut len: c_int = 0;
        let rc = hkdfguard_encrypt(
            service.as_ptr(),
            missing.as_ptr(),
            AES,
            std::ptr::null(),
            0,
            plaintext.as_ptr(),
            n as c_int,
            std::ptr::null_mut(),
            &mut len,
        );
        assert_eq!((rc, len as usize), (status::BUFFER_TOO_SMALL, format::value_len(n) + 1));
    }
    let value = <base64ct::Base64 as base64ct::Encoding>::encode_string(&[0u8; 40]);
    let mut len: c_int = 11;
    let mut out = [0xA5u8; 11];
    let rc = hkdfguard_decrypt(
        service.as_ptr(),
        missing.as_ptr(),
        AES,
        std::ptr::null(),
        0,
        value.as_ptr().cast(),
        value.len() as c_int,
        out.as_mut_ptr(),
        &mut len,
    );
    assert_eq!((rc, len), (status::BUFFER_TOO_SMALL, 12));
    assert_eq!(out, [0xA5u8; 11], "BUFFER_TOO_SMALL writes nothing");
    assert_eq!(reads(), before, "no key file was read");
}

#[test]
#[serial]
fn exact_capacity_works_and_one_byte_short_does_not() {
    let e = env("");
    let service = e.service("aead.test.exact");
    let path = e.key_file(&service, &[3; 32], "exact.key");
    let plaintext = b"exactly";
    let need = format::value_len(plaintext.len()) + 1;
    for (cap, want) in [(need, status::OK), (need - 1, status::BUFFER_TOO_SMALL)] {
        let mut out = vec![0u8; cap];
        let mut len = cap as c_int;
        let rc = hkdfguard_encrypt(
            service.as_ptr(),
            path.as_ptr(),
            AES,
            std::ptr::null(),
            0,
            plaintext.as_ptr(),
            plaintext.len() as c_int,
            out.as_mut_ptr().cast(),
            &mut len,
        );
        assert_eq!(rc, want, "capacity {cap}");
    }
    let value = encrypt(&service, &path, AES, b"", plaintext).unwrap();
    for (cap, want) in [(plaintext.len(), status::OK), (plaintext.len() - 1, status::BUFFER_TOO_SMALL)] {
        let mut out = vec![0u8; cap];
        let mut len = cap as c_int;
        let rc = hkdfguard_decrypt(
            service.as_ptr(),
            path.as_ptr(),
            AES,
            std::ptr::null(),
            0,
            value.as_ptr().cast(),
            value.len() as c_int,
            out.as_mut_ptr(),
            &mut len,
        );
        assert_eq!(rc, want, "capacity {cap}");
    }
}

#[test]
#[serial]
fn argument_errors_and_overlap() {
    let e = env("");
    let service = e.service("aead.test.args");
    let path = e.key_file(&service, &[4; 32], "args.key");
    let null = std::ptr::null::<u8>();

    // Negative capacity, NULL out with a capacity, NULL inputs with lengths.
    let mut out = [0xA5u8; 64];
    let mut len: c_int = -1;
    assert_eq!(hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, null, 0, out.as_mut_ptr().cast(), &mut len), status::INVALID_ARGUMENT);
    let mut len: c_int = 64;
    assert_eq!(hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, null, 0, std::ptr::null_mut(), &mut len), status::INVALID_ARGUMENT);
    assert_eq!(hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, null, 0, out.as_mut_ptr().cast(), std::ptr::null_mut()), status::INVALID_ARGUMENT);
    for (aad_len, pt_len) in [(1, 0), (0, 1), (-1, 0), (0, -1)] {
        let mut out = [0xA5u8; 64];
        let mut len: c_int = 64;
        let rc = hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, aad_len, null, pt_len, out.as_mut_ptr().cast(), &mut len);
        assert_eq!(rc, status::INVALID_ARGUMENT, "aad_len {aad_len}, plaintext_len {pt_len}");
        assert_eq!(out, [0u8; 64], "zeroed");
    }
    let mut len: c_int = 64;
    assert_eq!(
        hkdfguard_encrypt(std::ptr::null(), path.as_ptr(), AES, null, 0, null, 0, out.as_mut_ptr().cast(), &mut len),
        status::INVALID_SERVICE_NAME
    );
    assert_eq!(
        hkdfguard_encrypt(service.as_ptr(), std::ptr::null(), AES, null, 0, null, 0, out.as_mut_ptr().cast(), &mut len),
        status::INVALID_ARGUMENT
    );
    let empty = CString::new("").unwrap();
    assert_eq!(
        hkdfguard_decrypt(service.as_ptr(), empty.as_ptr(), AES, null, 0, null.cast(), 0, out.as_mut_ptr(), &mut len),
        status::INVALID_ARGUMENT
    );

    // Overlap: nothing written, not even zeroes.
    let mut buf = vec![0x11u8; 256];
    let base = buf.as_mut_ptr();
    let mut len: c_int = 200;
    // out inside plaintext
    let rc = hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, base, 256, base.wrapping_add(10).cast(), &mut len);
    assert_eq!(rc, status::INVALID_ARGUMENT);
    // plaintext inside out
    let mut len: c_int = 256;
    let rc = hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, base.wrapping_add(5), 10, base.cast(), &mut len);
    assert_eq!(rc, status::INVALID_ARGUMENT);
    // aad overlapping out
    let rc = hkdfguard_encrypt(service.as_ptr(), path.as_ptr(), AES, base.wrapping_add(250), 6, null, 0, base.cast(), &mut len);
    assert_eq!(rc, status::INVALID_ARGUMENT);
    // out == value
    let value = encrypt(&service, &path, AES, b"", b"x").unwrap();
    buf[..value.len()].copy_from_slice(value.as_bytes());
    let snapshot = buf.clone();
    let mut len: c_int = 100;
    let base = buf.as_mut_ptr();
    let rc = hkdfguard_decrypt(service.as_ptr(), path.as_ptr(), AES, null, 0, base.cast(), value.len() as c_int, base, &mut len);
    assert_eq!(rc, status::INVALID_ARGUMENT);
    assert_eq!(buf, snapshot, "nothing written on overlap");
    assert!(buf[value.len()..].iter().all(|&b| b == 0x11));
}

#[test]
#[serial]
fn unsupported_algorithms_and_malformed_values_fail_before_any_key_file_is_read() {
    let _e = env("");
    let service = CString::new("aead.test.early").unwrap();
    let missing = missing_path();
    let before = reads();
    for algorithm in [0, 3, 127, 128, 129, -1] {
        assert_eq!(encrypt(&service, &missing, algorithm, b"", b"x"), Err(status::ALGORITHM_UNSUPPORTED));
        assert_eq!(decrypt(&service, &missing, algorithm, b"", b"AAAA"), Err(status::ALGORITHM_UNSUPPORTED));
    }
    let v = vectors::json();
    for case in v["invalid"].as_array().iter().filter(|c| c["expect"].as_str() == "CIPHERTEXT_MALFORMED") {
        let got = decrypt(&service, &missing, case["algorithm"].as_i64() as c_int, b"", case["value"].as_str().as_bytes());
        assert_eq!(got, Err(status::CIPHERTEXT_MALFORMED), "{}", case["id"].as_str());
    }
    let mut with_nul = <base64ct::Base64 as base64ct::Encoding>::encode_string(&[0u8; 30]).into_bytes();
    with_nul[3] = 0;
    assert_eq!(decrypt(&service, &missing, AES, b"", &with_nul), Err(status::CIPHERTEXT_MALFORMED));
    assert_eq!(reads(), before, "no key file was read");
}

// ---------------------------------------------------------------------
// Identity, caching, single-flight, key file errors.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn a_second_call_reads_neither_the_file_nor_the_provider() {
    let e = env("");
    let service = e.service("aead.test.cached");
    let path = e.key_file(&service, &[5; 32], "cached.key");
    let value = encrypt(&service, &path, AES, b"", b"one").unwrap();
    let (r, v) = (reads(), reveals());
    for _ in 0..5 {
        decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap();
        encrypt(&service, &path, CHACHA, b"", b"two").unwrap();
    }
    assert_eq!((reads(), reveals()), (r, v));
    // Case differences in the service are one session; the path is bytes.
    let upper = CString::new("AEAD.Test.Cached").unwrap();
    decrypt(&upper, &path, AES, b"", value.as_bytes()).unwrap();
    assert_eq!(reveals(), v, "the service is normalized");

    // Another spelling of the same file: a second session.
    let spelled = CString::new(format!("{}/./cached.key", e.keys.path().display())).unwrap();
    assert_eq!(decrypt(&service, &spelled, AES, b"", value.as_bytes()).unwrap(), b"one");
    assert_eq!(reveals(), v + 1);
    assert!(!std::sync::Arc::ptr_eq(&session_of(&service, &path), &session_of(&service, &spelled)));
    assert_eq!(events("aead.test.cached", 1008).len(), 2);
}

#[test]
#[serial]
fn concurrent_first_calls_open_once_and_a_failed_open_caches_nothing() {
    let e = env("");
    let service = e.service("aead.test.flight");
    let path = e.key_file(&service, &[6; 32], "flight.key");
    let before = reveals();
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                barrier.wait();
                encrypt(&service, &path, AES, b"", b"x").unwrap();
            });
        }
    });
    assert_eq!(reveals(), before + 1, "exactly one open");

    let gone = CString::new(e.keys.path().join("absent.key").into_os_string().into_encoded_bytes()).unwrap();
    let before = reads();
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                barrier.wait();
                assert_eq!(encrypt(&service, &gone, AES, b"", b"x"), Err(status::FILE_NOT_FOUND));
            });
        }
    });
    assert!(reads() - before <= 16);
    assert!(cache::cache().peek_for_tests("aead.test.flight", gone.as_bytes()).is_none(), "nothing cached");
    let before = reads();
    assert_eq!(encrypt(&service, &gone, AES, b"", b"x"), Err(status::FILE_NOT_FOUND));
    assert_eq!(reads(), before + 1, "the next call tries again");
}

#[test]
#[serial]
fn a_panicking_open_releases_its_claim_and_its_waiters() {
    let e = env("max_sessions = 1\n");
    let service = e.service("aead.test.panic");
    let path = e.key_file(&service, &[8; 32], "panic.key");

    // 8 first calls at once; the reveal panics. Every one returns (none is
    // left waiting on the claim), with INTERNAL_ERROR.
    cache::seam::PANIC_IN_REVEAL.store(true, Ordering::SeqCst);
    let barrier = std::sync::Barrier::new(8);
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    encrypt(&service, &path, AES, b"", b"x")
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    cache::seam::PANIC_IN_REVEAL.store(false, Ordering::SeqCst);
    assert!(results.iter().all(|r| *r == Err(status::INTERNAL_ERROR)), "{results:?}");

    // Nothing was cached, and the claim holds no place (max_sessions = 1):
    // the next call opens the session.
    assert!(cache::cache().peek_for_tests("aead.test.panic", path.as_bytes()).is_none());
    let value = encrypt(&service, &path, AES, b"", b"after").unwrap();
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"after");
}

#[test]
#[serial]
fn key_file_refusals_carry_open_files_codes_and_audits() {
    let e = env("");
    let service = e.service("aead.test.keyfile");
    let dir = e.keys.path();

    let group_writable = dir.join("gw.key");
    std::fs::write(&group_writable, e.wrapped(&service, &[7; 32])).unwrap();
    std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o620)).unwrap();
    let plaintext_key = dir.join("plain.key");
    write_owner_only(&plaintext_key, &[7u8; 32]);

    for (path, code) in [
        (dir.join("missing.key"), status::FILE_NOT_FOUND),
        (group_writable, status::FILE_UNTRUSTED),
        (plaintext_key.clone(), status::FILE_PLAINTEXT_KEY),
    ] {
        let p = CString::new(path.into_os_string().into_encoded_bytes()).unwrap();
        assert_eq!(encrypt(&service, &p, AES, b"", b"x"), Err(code));
    }
    let records = captured_containing("plain.key");
    assert!(records.iter().any(|r| r.contains("event=2006 op=hkdfguard_encrypt ")), "{records:?}");
    assert!(captured_containing("gw.key").iter().any(|r| r.contains("event=2003 op=hkdfguard_encrypt result=FILE_UNTRUSTED")));
}

#[test]
#[serial]
fn a_session_is_opened_only_for_a_key_file_beneath_a_root() {
    let e = env("");
    let service = e.service("aead.test.roots");
    let path = e.key_file(&service, &[8; 32], "rooted.key");
    let elsewhere = secure_file::private_tempdir();
    {
        let roots = std::fs::canonicalize(elsewhere.path()).unwrap();
        let _narrowed = TestPolicy::write(&format!("[key_files]\nroots = [\"{}\"]\n", roots.display()));
        assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::FILE_OUTSIDE_ROOTS));
        let well_formed = [b'A'; 40]; // 30 bytes: a value's shape, so the refusal is the key file's
        assert_eq!(decrypt(&service, &path, AES, b"", &well_formed), Err(status::FILE_OUTSIDE_ROOTS));
        assert!(cache::cache().peek_for_tests("aead.test.roots", path.as_bytes()).is_none(), "no session was opened");
    }
    let records = captured_containing("rooted.key");
    assert!(records.iter().any(|r| r.contains("event=2003 op=hkdfguard_encrypt result=FILE_OUTSIDE_ROOTS(-40)")), "{records:?}");
    // Back under the test root: the same file opens.
    let value = encrypt(&service, &path, AES, b"", b"rooted").unwrap();
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"rooted");
}

#[test]
#[serial]
fn a_session_is_its_identitys_and_refreshes_only_while_the_process_runs_as_it() {
    // (tests/aead_identity.rs does this with real credentials, as root.)
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 2\nidle_seconds = 3600\n");
    let service = e.service("aead.test.identity");
    let path = e.key_file(&service, &[30; 32], "identity.key");
    let value = encrypt(&service, &path, AES, b"", b"mine").unwrap();
    let me = session_of(&service, &path).identity.clone();
    let other = cache::Identity { euid: me.euid + 1000, egid: me.egid + 1000, groups: vec![7, me.egid + 1000].into() };

    // Another identity in the same process: never the first one's session.
    // It opens its own, with every check run for it.
    let opened = reveals();
    cache::seam::set_identity(Some(other.clone()));
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"mine");
    assert_eq!(reveals(), opened + 1, "a reveal of its own");
    assert_eq!(events("aead.test.identity", 1008).len(), 2);
    let theirs = session_of(&service, &path);
    cache::seam::set_identity(None);
    let mine = session_of(&service, &path);
    assert!(!std::sync::Arc::ptr_eq(&mine, &theirs));
    assert_eq!((&mine.identity, &theirs.identity), (&me, &other));

    // The process now runs as `other`: the first session's refreshes fail
    // without reading anything, and it is suspended after F; the other
    // identity's refresh as itself.
    cache::seam::set_identity(Some(other.clone()));
    let before = reads();
    refresh_after(10);
    refresh_after(10);
    assert_eq!(reads() - before, 2, "only the matching identity's refreshes read the key file");
    assert_eq!(mine.keys.read().unwrap().status, Status::Suspended);
    assert_eq!(theirs.keys.read().unwrap().status, Status::Active);
    let named = format!("session_euid={} session_egid={}", me.euid, me.egid);
    let denied = events("aead.test.identity", 2000);
    assert_eq!(denied.len(), 2, "each failed attempt is audited once: {denied:?}");
    assert!(denied.iter().all(|r| r.contains("op=session_refresh result=KEK_ACCESS_DENIED(") && r.contains(&named)), "{denied:?}");
    let suspended = events("aead.test.identity", 2009);
    assert_eq!(suspended.len(), 1, "{suspended:?}");
    assert!(suspended[0].contains("reason=refresh_failures failures=2 last_result=IDENTITY_CHANGED"), "{}", suspended[0]);
    assert!(suspended[0].contains(&named), "{}", suspended[0]);

    // Back as the first identity: suspended until a refresh, as itself,
    // succeeds; then it resumes (1009).
    cache::seam::set_identity(None);
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    refresh_after(10);
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"mine");
    assert_eq!(events("aead.test.identity", 1009).len(), 1);
}

#[test]
#[serial] // the identity seam is process-wide
fn identities_differ_by_each_part_and_read_sorted() {
    let id = |euid, egid, groups: &[u32]| cache::Identity { euid, egid, groups: groups.into() };
    let key = |i: &cache::Identity| {
        cache::seam::set_identity(Some(i.clone()));
        let c = cache::CallerIdentity::current().unwrap();
        cache::seam::set_identity(None);
        assert!(c.matches(i));
        c
    };
    let a = key(&id(1, 1, &[1, 2]));
    for other in [id(2, 1, &[1, 2]), id(1, 2, &[1, 2]), id(1, 1, &[1]), id(1, 1, &[1, 3])] {
        assert!(!a.matches(&other), "{other:?}");
    }
    // The real identity reads, sorted and without duplicates.
    let real = cache::CallerIdentity::current().unwrap();
    // SAFETY: geteuid/getegid take no arguments and cannot fail.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut groups = vec![0u32; 4096];
    // SAFETY: `groups` is writable for its length.
    let n = unsafe { libc::getgroups(groups.len() as c_int, groups.as_mut_ptr()) };
    groups.truncate(n as usize);
    groups.sort_unstable();
    groups.dedup();
    assert!(real.matches(&id(euid, egid, &groups)));
}

// ---------------------------------------------------------------------
// Limits and idle eviction.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_session_limit_counts_key_files_and_frees_after_idle() {
    let e = env("max_sessions = 2\nidle_seconds = 30\n");
    let service = e.service("aead.test.limit");
    let paths: Vec<CString> = (0..3).map(|i| e.key_file(&service, &[i as u8; 32], &format!("limit{i}.key"))).collect();
    encrypt(&service, &paths[0], AES, b"", b"x").unwrap();
    encrypt(&service, &paths[1], AES, b"", b"x").unwrap();
    assert_eq!(encrypt(&service, &paths[2], AES, b"", b"x"), Err(status::SESSION_LIMIT_REACHED));
    clock::seam::advance_secs(31);
    encrypt(&service, &paths[2], AES, b"", b"x").unwrap();
}

#[test]
#[serial]
fn idle_sessions_are_wiped_and_used_ones_are_not() {
    let e = env("idle_seconds = 30\nrefresh_seconds = 300\n");
    let service = e.service("aead.test.idle");
    let path = e.key_file(&service, &[8; 32], "idle.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let s = session_of(&service, &path);
    for _ in 0..5 {
        clock::seam::advance_secs(29);
        tick();
        encrypt(&service, &path, AES, b"", b"x").unwrap();
    }
    assert!(std::sync::Arc::ptr_eq(&s, &session_of(&service, &path)), "used every I-1 seconds: never evicted");
    assert_eq!(events("aead.test.idle", 1008).len(), 1);

    clock::seam::advance_secs(31);
    tick();
    assert!(cache::cache().peek_for_tests("aead.test.idle", path.as_bytes()).is_none(), "evicted");
    assert_eq!(s.keys.read().unwrap().status, Status::Ended);
    assert!(s.slot.bytes_for_tests()[..128].iter().all(|&b| b == 0), "wiped");
    drop(s);
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    assert_eq!(events("aead.test.idle", 1008).len(), 2, "a new session, a new 1008");

    // Past its idle timeout, even with no tick, a session is not used.
    let s = session_of(&service, &path);
    clock::seam::advance_secs(31);
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    assert!(!std::sync::Arc::ptr_eq(&s, &session_of(&service, &path)));
}

// ---------------------------------------------------------------------
// Key file change.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn a_changed_key_file_ends_the_session_at_the_next_refresh() {
    let e = env("refresh_seconds = 10\n");
    let service = e.service("aead.test.change");
    let path = e.key_file(&service, &[9; 32], "change.key");
    let old_value = encrypt(&service, &path, AES, b"", b"old").unwrap();
    let s = session_of(&service, &path);

    // Another DEK at the path.
    e.key_file(&service, &[10; 32], "change.key");
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Ended);
    assert_eq!(decrypt(&service, &path, AES, b"", old_value.as_bytes()), Err(status::CIPHERTEXT_AUTH_FAILED));
    let new_value = encrypt(&service, &path, AES, b"", b"new").unwrap();

    // A byte-identical copy: a new inode, so it ends too.
    let s = session_of(&service, &path);
    let bytes = std::fs::read(std::path::Path::new(path.to_str().unwrap())).unwrap();
    write_owner_only(std::path::Path::new(path.to_str().unwrap()), &bytes);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Ended);
    assert_eq!(decrypt(&service, &path, AES, b"", new_value.as_bytes()).unwrap(), b"new");

    // Removed: a refresh failure, not an end.
    let s = session_of(&service, &path);
    std::fs::remove_file(path.to_str().unwrap()).unwrap();
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Active);
    assert_eq!(s.failures.load(Ordering::SeqCst), 1);
    assert_eq!(cache::result_name(s.last_result.load(Ordering::SeqCst)), "FILE_NOT_FOUND");
}

// ---------------------------------------------------------------------
// Budget.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_encryption_budget_warns_refuses_and_outlives_sessions() {
    let e = env("idle_seconds = 30\n");
    keys::seam::set(Some((4, 8)));
    keys::seam::set_keep_at(Some(4)); // as 2^16 is to the real limits
    let service = e.service("aead.test.budget");
    let path = e.key_file(&service, &[11; 32], "budget.key");
    let spelled = CString::new(format!("{}/./budget.key", e.keys.path().display())).unwrap();
    let value = encrypt(&service, &path, AES, b"", b"v").unwrap(); // 1
    for _ in 0..3 {
        encrypt(&service, &spelled, AES, b"", b"v").unwrap(); // 2..4: another spelling, the same count
    }
    assert_eq!(events("aead.test.budget", 1011).len(), 1, "the 4th writes 1011");
    clock::seam::advance_secs(31); // both sessions idle: reopened, count kept (at the keep threshold)
    for _ in 0..4 {
        encrypt(&service, &path, AES, b"", b"v").unwrap(); // 5..8
    }
    assert_eq!(encrypt(&service, &path, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"v"), Err(status::ENCRYPTION_LIMIT_REACHED));
    let limits = events("aead.test.budget", 2010);
    assert_eq!(limits.len(), 1, "2010 once per key");
    assert!(limits[0].contains("algorithm=aesgcm256 limit=8"), "{}", limits[0]);
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"v", "decrypt still works");
    encrypt(&service, &path, CHACHA, b"", b"v").unwrap(); // its own count
}

// ---------------------------------------------------------------------
// Refresh, suspension, resumption, expiry.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn failures_suspend_and_a_success_resumes() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 2\nidle_seconds = 3600\n");
    let service = e.service("aead.test.suspend");
    let path = e.key_file(&service, &[12; 32], "suspend.key");
    let value = encrypt(&service, &path, AES, b"", b"kept").unwrap();
    let s = session_of(&service, &path);

    refresh::seam::fail_with(status::PROVIDER_ERROR);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Active, "one failure is not F");
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended);
    let active = s.keys.read().unwrap().active;
    assert!(s.slot.bytes_for_tests()[active * 64..active * 64 + 64].iter().all(|&b| b == 0), "keys wiped");
    let suspended = events("aead.test.suspend", 2009);
    assert_eq!(suspended.len(), 1);
    assert!(suspended[0].contains("reason=refresh_failures failures=2 last_result=PROVIDER_ERROR"), "{}", suspended[0]);
    assert!(suspended[0].contains(" key_file=\""), "{}", suspended[0]);
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()), Err(status::SESSION_SUSPENDED));
    assert!(events("aead.test.suspend", 2005).iter().all(|r| r.contains("op=session_refresh")));

    refresh::seam::fail_with(0);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Active);
    let resumed = events("aead.test.suspend", 1009);
    assert_eq!(resumed.len(), 1);
    assert!(resumed[0].contains("failures=2"), "{}", resumed[0]);
    assert_eq!(decrypt(&service, &path, AES, b"", value.as_bytes()).unwrap(), b"kept");
}

#[test]
#[serial]
fn a_hung_attempt_counts_at_each_tick_never_doubles_and_its_result_is_wiped() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 3\nidle_seconds = 3600\n");
    let service = e.service("aead.test.hang");
    let path = e.key_file(&service, &[13; 32], "hang.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let s = session_of(&service, &path);
    let before = reveals();

    refresh::seam::set_hang(true);
    refresh_after(10); // starts the attempt, which hangs
    refresh_after(10); // counted once
    refresh_after(10); // and again
    assert_eq!(s.failures.load(Ordering::SeqCst), 2);
    assert_eq!(cache::result_name(s.last_result.load(Ordering::SeqCst)), "TIMEOUT");
    assert!(s.sched.lock().unwrap().in_flight);
    refresh::seam::set_hang(false);
    refresh::seam::settle();
    assert_eq!(reveals(), before + 1, "no second attempt while one was in flight");
    let staging = 1 - s.keys.read().unwrap().active;
    assert!(s.slot.bytes_for_tests()[staging * 64..staging * 64 + 64].iter().all(|&b| b == 0), "the late result is wiped");
    assert_eq!(s.keys.read().unwrap().status, Status::Active);
    refresh_after(10); // a fresh attempt succeeds
    assert_eq!(s.failures.load(Ordering::SeqCst), 0);
}

#[test]
#[serial]
fn hard_expiry_suspends_without_the_refresher() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 2\nidle_seconds = 3600\n");
    let service = e.service("aead.test.expiry");
    let path = e.key_file(&service, &[14; 32], "expiry.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    clock::seam::advance_secs(30); // R × (F + 1) = 30: not yet past
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    clock::seam::advance_secs(1);
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
    let records = events("aead.test.expiry", 2009);
    assert_eq!(records.len(), 1);
    assert!(records[0].contains("op=hkdfguard_encrypt") && records[0].contains("reason=expired"), "{}", records[0]);
    tick(); // the refresher resumes it
    assert!(encrypt(&service, &path, AES, b"", b"x").is_ok());
}

#[test]
#[serial]
fn a_policy_change_applies_at_the_next_attempt() {
    let mut e = env("refresh_seconds = 10\nmax_refresh_failures = 5\nidle_seconds = 3600\n");
    let service = e.service("aead.test.policychange");
    let path = e.key_file(&service, &[15; 32], "pc.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let s = session_of(&service, &path);
    e.policy("[session]\nrefresh_seconds = 20\nmax_refresh_failures = 1\n");
    refresh::seam::fail_with(status::PROVIDER_ERROR);
    refresh_after(10);
    assert_eq!(s.sched.lock().unwrap().refresh_ns, 20 * NS_PER_SEC, "the new R");
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended, "the new F, reached sooner");
}

#[test]
#[serial]
fn fail_open_must_be_allowed_and_then_survives_failures() {
    let mut e = env("");
    let service = e.service("aead.test.failopen");
    let path = e.key_file(&service, &[16; 32], "fo.key");
    e.policy("[session]\nmax_refresh_failures = 0\n"); // invalid: every call refuses it
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::POLICY_INVALID));
    assert!(events("aead.test.failopen", 2004).iter().any(|r| r.contains("op=hkdfguard_encrypt")));
    drop(e);

    let e = env("max_refresh_failures = 0\nallow_fail_open = true\nrefresh_seconds = 10\nidle_seconds = 3600\n");
    let service = e.service("aead.test.failopen2");
    let path = e.key_file(&service, &[16; 32], "fo2.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    assert_eq!(events("aead.test.failopen2", 1010).len(), 1);
    refresh::seam::fail_with(status::PROVIDER_ERROR);
    for _ in 0..10 {
        refresh_after(10);
    }
    assert!(encrypt(&service, &path, AES, b"", b"x").is_ok(), "fail-open: no suspension, no expiry");
}

#[test]
#[serial]
fn a_session_made_fail_open_by_a_policy_change_says_so_with_1010() {
    let mut e = env("refresh_seconds = 10\nmax_refresh_failures = 3\nidle_seconds = 3600\n");
    let service = e.service("aead.test.becamefailopen");
    let path = e.key_file(&service, &[18; 32], "bfo.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    assert!(events("aead.test.becamefailopen", 1010).is_empty(), "opened fail-closed");
    e.policy("[session]\nrefresh_seconds = 10\nmax_refresh_failures = 0\nallow_fail_open = true\nidle_seconds = 3600\n");
    refresh_after(10);
    let records = events("aead.test.becamefailopen", 1010);
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].contains("op=session_refresh") && records[0].contains("was=3"), "{records:?}");
    // Once: it is fail-open already at the next refresh.
    refresh_after(10);
    assert_eq!(events("aead.test.becamefailopen", 1010).len(), 1);
}

#[test]
#[serial]
fn a_refresh_revealing_another_dek_is_a_failure_audited_as_2003() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 1\nidle_seconds = 3600\n");
    let service = e.service("aead.test.substitute");
    let path = e.key_file(&service, &[17; 32], "sub.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let s = session_of(&service, &path);
    cache::seam::SUBSTITUTE_DEK.store(true, Ordering::SeqCst);
    refresh_after(10);
    cache::seam::SUBSTITUTE_DEK.store(false, Ordering::SeqCst);
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended);
    let records = events("aead.test.substitute", 2003);
    assert!(records.iter().any(|r| r.contains("op=session_refresh result=DEK_MISMATCH")), "{records:?}");
    // A suspended session resumes only on the same DEK: the commitment.
    cache::seam::SUBSTITUTE_DEK.store(true, Ordering::SeqCst);
    refresh_after(10);
    cache::seam::SUBSTITUTE_DEK.store(false, Ordering::SeqCst);
    assert_eq!(s.keys.read().unwrap().status, Status::Suspended);
    refresh_after(10);
    assert_eq!(s.keys.read().unwrap().status, Status::Active);
}

#[test]
#[serial]
fn revoking_the_kek_suspends_after_r_times_f_plus_one() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 2\nidle_seconds = 3600\n");
    let service = e.service("aead.test.revoke");
    let path = e.key_file(&service, &[18; 32], "revoke.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    e.remove_kek(&service);
    clock::seam::advance_secs(31); // no ticks at all: hard expiry alone
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::SESSION_SUSPENDED));
}

// ---------------------------------------------------------------------
// Memory protection and the reveal path.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_opening_record_reports_the_memory_and_smaps_agrees() {
    let e = env("require_locked_memory = false\n");
    let service = e.service("aead.test.memprot");
    let path = e.key_file(&service, &[19; 32], "memprot.key");
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    let record = events("aead.test.memprot", 1008).pop().unwrap();
    let bits = u32::from_str_radix(record.split("memory_protection=0x").nth(1).unwrap().split_whitespace().next().unwrap(), 16).unwrap();
    use crate::secure_pages::*;
    assert_eq!(bits & (MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES), MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES);
    for field in ["provider=EXTERNAL_SECRET", "kek_fingerprint=", "payload_sha256=", "refresh_seconds=60", "max_refresh_failures=3", "idle_seconds=900", "key_file=\""] {
        assert!(record.contains(field), "{field}: {record}");
    }
    let slab = cache::cache().slab_for_tests(false).unwrap();
    let flags = vm_flags(slab.base_for_tests());
    assert!(flags.contains(&"dd".to_string()) && flags.contains(&"wf".to_string()), "{flags:?}");
    if bits & MEMPROT_LOCKED != 0 {
        assert!(flags.contains(&"lo".to_string()), "{flags:?}");
    }
}

fn vm_flags(addr: usize) -> Vec<String> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut inside = false;
    for line in smaps.lines() {
        if let Some((range, _)) = line.split_once(' ') {
            if let Some((a, b)) = range.split_once('-') {
                if let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) {
                    inside = (a..b).contains(&addr);
                    continue;
                }
            }
        }
        if inside {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                return flags.split_whitespace().map(str::to_string).collect();
            }
        }
    }
    panic!("no mapping at {addr:#x}");
}

#[test]
#[serial]
fn unlockable_memory_fails_by_default_and_is_allowed_with_1012() {
    let mut e = env("require_locked_memory = true\n");
    let service = e.service("aead.test.mlock");
    let path = e.key_file(&service, &[20; 32], "mlock.key");
    crate::secure_pages::test_seams::set_mlock_fails(true);
    // A slab already locked by an earlier test stays locked; only a
    // fresh one can show the refusal.
    let already = cache::cache().slab_for_tests(false).is_some_and(|s| s.is_locked());
    if !already {
        assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::MEMORY_PROTECTION_FAILED));
        e.policy("[session]\nrequire_locked_memory = false\n");
        assert!(encrypt(&service, &path, AES, b"", b"x").is_ok());
    }
}

#[test]
#[serial]
fn secretmem_is_isolated_when_available_and_refused_when_not() {
    let e = env("use_secretmem = true\n");
    let service = e.service("aead.test.secretmem");
    let path = e.key_file(&service, &[21; 32], "sm.key");
    if cache::cache().slab_for_tests(true).is_none() {
        crate::secure_pages::test_seams::set_secretmem_unavailable(true);
        assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::MEMORY_PROTECTION_FAILED));
        crate::secure_pages::test_seams::set_secretmem_unavailable(false);
        let records = captured_containing("aead.test.secretmem");
        assert!(
            records.iter().any(|r| r.contains("op=hkdfguard_encrypt result=MEMORY_PROTECTION_FAILED(-118)")),
            "a refused open is audited: {records:?}"
        );
    }
    match encrypt(&service, &path, AES, b"", b"x") {
        Ok(_) => {
            let record = events("aead.test.secretmem", 1008).pop().unwrap();
            assert!(record.contains("memory_protection=0x") && session_of(&service, &path).memory_protection & 0x08 != 0, "{record}");
        }
        Err(code) => assert_eq!(code, status::MEMORY_PROTECTION_FAILED, "a kernel without secretmem"),
    }
}

#[test]
#[serial]
fn every_reveal_keeps_its_keys_in_the_slab_and_wipes_staging() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 5\nidle_seconds = 3600\n");
    let service = e.service("aead.test.reveal");
    let path = e.key_file(&service, &[22; 32], "reveal.key");
    crate::reveal_probe::start();
    encrypt(&service, &path, AES, b"", b"x").unwrap();
    refresh_after(10);
    let records = crate::reveal_probe::stop();
    let slab = cache::cache().slab_for_tests(false).unwrap();
    assert!(records.iter().any(|r| r.what.starts_with("K_wrap")) && records.iter().any(|r| r.what.starts_with("DEK")), "{records:?}");
    for r in &records {
        assert!(slab.contains(r.addr, r.len), "{} outside the slab", r.what);
    }
    let s = session_of(&service, &path);
    let staging = |s: &cache::Session| {
        let i = 1 - s.keys.read().unwrap().active;
        s.slot.bytes_for_tests()[i * 64..i * 64 + 64].to_vec()
    };
    let active = |s: &cache::Session| {
        let i = s.keys.read().unwrap().active;
        s.slot.bytes_for_tests()[i * 64..i * 64 + 64].to_vec()
    };
    assert!(staging(&s).iter().all(|&b| b == 0), "after a successful reveal");
    assert!(s.slot.bytes_for_tests()[128..].iter().all(|&b| b == 0), "PRF scratch wiped");
    let keys_before = active(&s);
    assert!(keys_before.iter().any(|&b| b != 0));

    e.rotate_kek(&service); // the next reveal fails
    refresh_after(10);
    assert_eq!(s.failures.load(Ordering::SeqCst), 1);
    assert!(staging(&s).iter().all(|&b| b == 0), "after a failed reveal");
    assert_eq!(active(&s), keys_before, "the active keys are unchanged");
}

#[test]
#[serial]
fn no_record_carries_plaintext_aad_or_values() {
    let e = env("refresh_seconds = 10\nmax_refresh_failures = 1\nidle_seconds = 3600\n");
    let service = e.service("aead.test.hygiene");
    let path = e.key_file(&service, &vectors::dek(), "hygiene.key");
    let mut secrets = Vec::new();
    for case in vectors::json()["valid"].as_array() {
        let algorithm = case["algorithm"].as_i64() as c_int;
        let aad = vectors::unhex(case["aad"].as_str());
        decrypt(&service, &path, algorithm, &aad, case["value"].as_str().as_bytes()).unwrap();
        let _ = decrypt(&service, &path, algorithm, b"wrong", case["value"].as_str().as_bytes());
        secrets.push(case["value"].as_str().to_string());
        secrets.push(case["plaintext"].as_str().to_string());
        let pt = vectors::unhex(case["plaintext"].as_str());
        if pt.len() >= 4 {
            secrets.push(String::from_utf8_lossy(&pt).into_owned());
        }
    }
    refresh::seam::fail_with(status::PROVIDER_ERROR);
    refresh_after(10);
    let records = captured_containing("aead.test.hygiene");
    assert!(records.iter().any(|r| r.contains("event=2011 ")), "an auth failure is audited");
    for r in &records {
        for s in secrets.iter().filter(|s| !s.is_empty()) {
            assert!(!r.contains(s.as_str()), "{s} in {r}");
        }
    }
}

#[test]
#[serial]
fn the_real_refresher_thread_refreshes_on_the_boot_clock() {
    let e = env("refresh_seconds = 1\nidle_seconds = 3600\n");
    clock::seam::set(None);
    let service = e.service("aead.test.thread");
    let path = e.key_file(&service, &[23; 32], "thread.key");
    refresh::seam::set_manual(false);
    struct Manual;
    impl Drop for Manual {
        fn drop(&mut self) {
            refresh::seam::set_manual(true);
            cache::cache().refresher.kick(cache::cache()); // wakes the thread so it sees it and exits
        }
    }
    let _manual = Manual;
    let before = reveals();
    encrypt(&service, &path, AES, b"", b"x").unwrap(); // opens, and starts `hkdfguard-refresh`
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while reveals() < before + 3 {
        assert!(std::time::Instant::now() < deadline, "the refresher did not refresh");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(session_of(&service, &path).failures.load(Ordering::SeqCst), 0);
    assert!(encrypt(&service, &path, CHACHA, b"", b"y").is_ok());
}

// ---------------------------------------------------------------------
// N-2 (December 27, 2026 review): what a reveal leaves on its thread's stack.
// ---------------------------------------------------------------------

#[cfg(not(miri))] // reads dead stack frames
mod stack_residue {
    use super::*;

    const SCAN: usize = 96 * 1024;

    #[inline(never)]
    fn scrub_stack() {
        let mut a = [0u8; SCAN];
        for b in a.iter_mut() {
            // SAFETY: a valid, writable byte.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::hint::black_box(&a);
    }

    /// Runs `f` 16 KiB further down the stack, clear of `stack_holds`'s frame.
    #[inline(never)]
    fn deep<R>(f: impl FnOnce() -> R) -> R {
        let mut pad = [0u8; 16 * 1024];
        // SAFETY: a valid, writable byte.
        unsafe { std::ptr::write_volatile(&mut pad[0], 1) };
        let r = f();
        std::hint::black_box(&pad);
        r
    }

    /// Whether the dead stack below this frame holds each needle.
    #[inline(never)]
    fn stack_holds(needles: &[Vec<u8>]) -> Vec<bool> {
        let marker = 0u8;
        let top = std::hint::black_box(&marker as *const u8 as usize);
        let mut copy: Vec<u8> = Vec::with_capacity(SCAN);
        for addr in (top - SCAN)..top {
            // SAFETY (test only): mapped stack memory below the live frames of
            // this thread; the read is volatile and its value unspecified.
            copy.push(unsafe { std::ptr::read_volatile(addr as *const u8) });
        }
        needles.iter().map(|n| copy.windows(n.len()).any(|w| w == &n[..])).collect()
    }

    /// `key` and the two blocks HMAC pads it into, on the heap.
    fn needles(key: &[u8; 32]) -> Vec<Vec<u8>> {
        [0u8, 0x36, 0x5c].iter().map(|x| key.iter().map(|b| b ^ x).collect()).collect()
    }

    fn on_a_big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().stack_size(8 << 20).spawn(f).unwrap().join().unwrap();
    }

    /// Leaves a copy of `key` in its own dead stack frame.
    #[inline(never)]
    fn leak(key: &[u8; 32]) {
        let mut copy = [0u8; 32];
        for (to, from) in copy.iter_mut().zip(key) {
            // SAFETY: a valid, writable byte.
            unsafe { std::ptr::write_volatile(to, *from) };
        }
        std::hint::black_box(&copy);
    }

    /// The control for the scans here: they see a leaked key, and
    /// `stack_scrub::run` removes it. What `hmac` itself leaves depends on
    /// the build: optimised, a copy survives; unoptimised, its own later
    /// frames may cover it.
    #[test]
    fn a_leaked_key_is_seen_by_the_scan_and_removed_by_the_scrub() {
        on_a_big_stack(|| {
            let mut key = Box::new([0u8; 32]);
            getrandom::fill(&mut key[..]).unwrap();

            scrub_stack();
            deep(|| leak(&key));
            assert!(stack_holds(&needles(&key))[0], "the scan does not see a leaked key");

            scrub_stack();
            deep(|| crate::stack_scrub::run(|| leak(&key)));
            assert_eq!(stack_holds(&needles(&key)), [false; 3], "stack_scrub::run");
        });
    }

    #[test]
    fn the_derivations_leave_no_key_in_dead_stack_frames() {
        on_a_big_stack(|| {
            let mut dek = Box::new([0u8; 32]);
            getrandom::fill(&mut dek[..]).unwrap();
            let mut out = Box::new([0u8; 32]);

            scrub_stack();
            deep(|| format::derive_chacha_key(&dek, &mut out));
            assert_eq!(stack_holds(&needles(&dek)), [false; 3], "derive_chacha_key");

            scrub_stack();
            let process_key = Box::new([7u8; 32]);
            deep(|| *out = keys::commit(&process_key, &dek));
            assert_eq!(stack_holds(&needles(&dek)), [false; 3], "commit: the DEK as the message");
            assert_eq!(stack_holds(&needles(&process_key)), [false; 3], "commit: the process key");

            // The PRF of a KEK held in software, for two inputs as a wrap makes it.
            let mut kek = Box::new([0u8; 32]);
            getrandom::fill(&mut kek[..]).unwrap();
            let mut outputs = Box::new([[0u8; 32]; 2]);
            scrub_stack();
            deep(|| crate::provider::software_prf_into(&kek, &[b"one", b"two"], &mut outputs[..])).unwrap();
            assert_eq!(stack_holds(&needles(&kek)), [false; 3], "software_prf_into");
        });
    }

    #[test]
    #[serial]
    fn a_refreshs_reveal_leaves_no_dek_on_its_threads_stack() {
        let e = env("");
        let name = "aead.test.refreshstack";
        let service = e.service(name);
        let mut dek = Box::new([0u8; 32]);
        getrandom::fill(&mut dek[..]).unwrap();
        let path = e.key_file(&service, &dek, "k");
        encrypt(&service, &path, CHACHA, b"", b"x").unwrap();
        let session = cache::cache().peek_for_tests(name, path.as_bytes()).expect("the open session");

        // A refresh's reveal, as `refresh::attempt` makes it: into staging
        // (region 1 here), then the commitment check.
        on_a_big_stack(move || {
            scrub_stack();
            let result = deep(|| {
                cache::reveal_into(&session.slot, 1, &session.service, session.payload.as_slice()).map(|_| {
                    // SAFETY: no refresh runs in this test; this thread alone uses staging.
                    let fresh = unsafe { &(*session.slot.region(1)).dek };
                    cache::cache().commit_of(&session, fresh)
                })
            });
            let left = stack_holds(&needles(&dek));
            session.slot.wipe_region(1);
            assert_eq!(result, Ok(Some(true)), "the reveal gives the session's own DEK");
            assert_eq!(left, [false; 3], "the reveal left the DEK, DEK^ipad or DEK^opad");
        });
    }
}
