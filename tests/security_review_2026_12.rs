//! Repro tests for the December 2026 security review. Each test asserts
//! the behaviour the review REPORTS, so a passing test confirms a finding;
//! when a finding is fixed, invert its assertion to make it a regression
//! test.
//!
//! ```sh
//! RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths \
//!   cargo test --test security_review_2026_12 -- --nocapture
//! ```

#![cfg(hkdfguard_test_paths)]

mod common_aead;

use common_aead::{decrypt, encrypt, AES, CHACHA};
use hkdfguard::{
    hkdfguard_create_kek, hkdfguard_kek_exists, hkdfguard_unwrap_dek, hkdfguard_unwrap_secret, hkdfguard_wrap_dek, hkdfguard_wrap_secret, status,
};
use serial_test::serial;
use std::ffi::CString;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[path = "../src/test_tmp.rs"]
mod test_tmp;

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    // SAFETY: getrandom(2) writes at most `n` bytes into `v`.
    assert_eq!(unsafe { libc::getrandom(v.as_mut_ptr().cast(), n, 0) }, n as isize);
    v
}

/// A mount holding `kek` as `service`'s external secret, and a policy
/// (`head` before the tables, `selection` as the `[selection]` body).
fn setup(dir: &Path, service: &str, kek: &[u8], head: &str, selection: &str, session: &str) {
    let mount = dir.join("mount");
    std::fs::create_dir(&mount).unwrap();
    std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = mount.join(service);
    std::fs::write(&file, kek).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(
        &policy,
        test_tmp::with_key_roots(&format!(
            "security_model = \"developer\"\n{head}\n[selection]\n{selection}\n[external_secret]\ndir = \"{}\"\n[session]\n{session}\n",
            mount.display()
        )),
    )
    .unwrap();
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::env::set_var("HKDFGUARD_POLICY_FILE", &policy);
}

const REQUIRE_EXTERNAL: &str = "mode = \"require\"\nprovider = \"external-secret\"";

fn wrap(service: &CString, dek: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut buf = vec![0u8; 512];
    let mut len = buf.len() as c_int;
    let rc = hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, buf.as_mut_ptr(), &mut len);
    if rc != status::OK {
        return Err(rc);
    }
    buf.truncate(len as usize);
    Ok(buf)
}

fn unwrap(service: &CString, wrapped: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut out = vec![0u8; 32];
    let mut len = 32 as c_int;
    let rc = hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), wrapped.len() as c_int, out.as_mut_ptr(), &mut len);
    if rc != status::OK {
        return Err(rc);
    }
    Ok(out)
}

/// Fixed finding (regression test): hkdfguard_create_kek used to create a
/// second KEK on an earlier provider for a service that already had one
/// later in the order, after which every existing payload was refused.
#[test]
#[serial]
fn create_kek_leaves_a_service_that_has_a_kek_where_it_is() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.movedup").unwrap();
    setup(dir.path(), "com.review.movedup", &random(32), "preferred_order = [\"ephemeral\", \"external-secret\"]", "mode = \"prefer\"", "");

    let dek = random(32);
    let old = wrap(&service, &dek).expect("wrap under the external secret");
    assert_eq!(unwrap(&service, &old).expect("unwrap before provisioning"), dek);

    let mut exists: c_int = 0;
    assert_eq!(hkdfguard_kek_exists(service.as_ptr(), &mut exists), status::OK);
    assert_eq!(exists, 1, "the service already has a KEK");

    // The idempotent "ensure it exists" call changes nothing: the payload
    // still unwraps, and a new wrap names the same provider.
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    assert_eq!(unwrap(&service, &old).expect("unwrap after provisioning"), dek);
    let new = wrap(&service, &dek).expect("wrap after provisioning");
    assert_eq!(old[1], new[1], "the provider tag is unchanged");
}

/// Fixed finding (regression test): a session was keyed by the path's
/// spelling alone, so after chdir a relative path kept using the DEK of
/// the file it named before. A relative path's session is now per working
/// directory.
#[test]
#[serial]
fn a_relative_key_file_path_follows_the_working_directory() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.chdir").unwrap();
    setup(dir.path(), "com.review.chdir", &random(32), "", REQUIRE_EXTERNAL, "refresh_seconds = 300\nrequire_locked_memory = false");
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    for (name, byte) in [("a", 0x11u8), ("b", 0x22u8)] {
        let d = dir.path().join(name);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        common_aead::write_replacing(&d.join("dek.key"), &wrap(&service, &[byte; 32]).unwrap());
    }
    let rel = CString::new("dek.key").unwrap();
    let abs = |name: &str| CString::new(dir.path().join(name).join("dek.key").into_os_string().into_encoded_bytes()).unwrap();
    let saved = std::env::current_dir().unwrap();

    std::env::set_current_dir(dir.path().join("a")).unwrap();
    let from_a = encrypt(&service, &rel, AES, b"", b"sealed in a").unwrap();

    std::env::set_current_dir(dir.path().join("b")).unwrap();
    // "dek.key" now names b's file, whose DEK is different.
    let a_value_via_relative = decrypt(&service, &rel, AES, b"", from_a.as_bytes());
    let sealed_in_b = encrypt(&service, &rel, AES, b"", b"sealed in b").unwrap();
    let b_opens_it = decrypt(&service, &abs("b"), AES, b"", sealed_in_b.as_bytes());

    // Back in a, the first session is still a's.
    std::env::set_current_dir(dir.path().join("a")).unwrap();
    let back_in_a = decrypt(&service, &rel, AES, b"", from_a.as_bytes());
    std::env::set_current_dir(saved).unwrap();

    assert_eq!(a_value_via_relative, Err(status::CIPHERTEXT_AUTH_FAILED), "b's DEK does not open a's value");
    assert_eq!(b_opens_it.as_deref(), Ok(&b"sealed in b"[..]), "a value sealed in b is under b's DEK");
    assert_eq!(decrypt(&service, &abs("a"), AES, b"", from_a.as_bytes()).as_deref(), Ok(&b"sealed in a"[..]));
    assert_eq!(back_in_a.as_deref(), Ok(&b"sealed in a"[..]));
}

/// Fixed finding (regression test): 31 characters of text and a newline
/// were accepted as a KEK.
#[test]
#[serial]
fn a_passphrase_with_a_trailing_newline_is_refused_as_an_external_secret() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.passphrase").unwrap();
    let kek = b"my-31-character-long-passphrase\n";
    assert_eq!(kek.len(), 32);
    setup(dir.path(), "com.review.passphrase", kek, "", REQUIRE_EXTERNAL, "");
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::PROVIDER_ERROR);
    assert_eq!(wrap(&service, &random(32)), Err(status::PROVIDER_ERROR));
}

/// Fixed finding (regression test): `preferred_order = []` was read as
/// "the default order". It is now an invalid policy.
#[test]
#[serial]
fn an_empty_preferred_order_is_an_invalid_policy() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.emptyorder").unwrap();
    setup(dir.path(), "com.review.emptyorder", &random(32), "preferred_order = []", "mode = \"prefer\"", "");
    assert_eq!(wrap(&service, &random(32)), Err(status::POLICY_INVALID));
}

// ---------------------------------------------------------------------
// Stack residue.
// ---------------------------------------------------------------------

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

/// Runs `f` 16 KiB further down the stack, so the frames it leaves behind
/// lie clear of `stack_holds`'s own frame.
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
fn stack_holds(needles: &[&[u8]]) -> Vec<bool> {
    let marker = 0u8;
    let top = std::hint::black_box(&marker as *const u8 as usize);
    let mut copy: Vec<u8> = Vec::with_capacity(SCAN);
    for addr in (top - SCAN)..top {
        // SAFETY (test only): mapped stack memory below the live frames
        // of this thread; the read is volatile and its value unspecified.
        copy.push(unsafe { std::ptr::read_volatile(addr as *const u8) });
    }
    needles.iter().map(|n| copy.windows(n.len()).any(|w| w == *n)).collect()
}

/// Fixed finding (regression test): after a wrap or an unwrap returned,
/// the library's dead stack frames still held the DEK (returned by value
/// on its way to the caller) and the external-secret KEK (moved by value
/// into its handle). Checks what this build leaves behind: the compiler
/// may copy values as it likes, so run it optimised as well
/// (CARGO_PROFILE_TEST_OPT_LEVEL=3 CARGO_PROFILE_DEV_OPT_LEVEL=3).
#[test]
#[serial]
fn wrap_and_unwrap_leave_no_key_material_in_dead_stack_frames() {
    // Run on a thread with a big stack so the scan range is all mapped.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let dir = test_tmp::private_tempdir();
            let service = CString::new("com.review.stack").unwrap();
            let name = CString::new("review-secret").unwrap();
            let kek = random(32);
            setup(dir.path(), "com.review.stack", &kek, "", REQUIRE_EXTERNAL, "");
            // Everything secret the test itself holds is on the heap.
            let dek = random(32);
            let secret = random(48);
            let ipad: Vec<u8> = kek.iter().map(|b| b ^ 0x36).collect();
            let opad: Vec<u8> = kek.iter().map(|b| b ^ 0x5c).collect();
            let needles: [&[u8]; 5] = [&dek, &kek, &ipad, &opad, &secret];
            const NAMES: [&str; 5] = ["DEK", "KEK", "KEK^ipad", "KEK^opad", "secret"];
            let wrapped = wrap(&service, &dek).unwrap();
            let mut wrapped_secret = vec![0u8; 1024];
            let mut len = wrapped_secret.len() as c_int;
            assert_eq!(
                hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, wrapped_secret.as_mut_ptr(), &mut len),
                status::OK
            );
            wrapped_secret.truncate(len as usize);

            // The scan finds what is there: a copy planted at the depth the
            // calls below run at.
            scrub_stack();
            deep(|| plant(&dek));
            assert!(stack_holds(&[&dek])[0], "the scan sees a planted copy");
            scrub_stack();
            let _ = deep(|| 0);
            assert_eq!(stack_holds(&needles), [false; 5], "the scrub leaves nothing to find");

            let check = |what: &str| {
                let found = stack_holds(&needles);
                let left: Vec<&str> = NAMES.iter().zip(&found).filter(|(_, f)| **f).map(|(n, _)| *n).collect();
                eprintln!("STACK RESIDUE after {what} ({}): {left:?}", if cfg!(debug_assertions) { "debug" } else { "optimised" });
                assert!(left.is_empty(), "{what} left {left:?} in its dead stack frames");
            };

            scrub_stack();
            let out = deep(|| unwrap(&service, &wrapped)).unwrap();
            check("hkdfguard_unwrap_dek");
            assert_eq!(out, dek);

            scrub_stack();
            let _ = deep(|| wrap(&service, &dek)).unwrap();
            check("hkdfguard_wrap_dek");

            scrub_stack();
            let mut out = vec![0u8; 512];
            let mut len = out.len() as c_int;
            let rc = deep(|| {
                hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped_secret.as_ptr(), wrapped_secret.len() as c_int, out.as_mut_ptr(), &mut len)
            });
            check("hkdfguard_unwrap_secret");
            assert_eq!(rc, status::OK);
            assert_eq!(&out[..len as usize], &secret[..]);

            scrub_stack();
            let mut again = vec![0u8; 1024];
            let mut len = again.len() as c_int;
            let rc = deep(|| {
                hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, again.as_mut_ptr(), &mut len)
            });
            check("hkdfguard_wrap_secret");
            assert_eq!(rc, status::OK);
        })
        .unwrap()
        .join()
        .unwrap();
}

/// N-2 (December 27, 2026 review, fixed): opening a session derives the
/// ChaCha subkey and the DEK's commitment with `hmac`, which leaves the
/// block it pads the DEK into on the calling thread's stack. The calls use
/// ChaCha20-Poly1305, so nothing but the reveal handles the DEK itself. A
/// refresh's reveal is scanned in `src/aead/tests.rs`, on a thread the test
/// can read.
#[test]
#[serial]
fn opening_a_session_leaves_no_dek_in_dead_stack_frames() {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let world = common_aead::world("com.review.sessionstack", "require_locked_memory = false");
            let dek: Box<[u8; 32]> = random(32).try_into().unwrap();
            let ipad: Vec<u8> = dek.iter().map(|b| b ^ 0x36).collect();
            let opad: Vec<u8> = dek.iter().map(|b| b ^ 0x5c).collect();
            let needles: [&[u8]; 3] = [&dek[..], &ipad, &opad];
            let opened = |what: &str| {
                let found = stack_holds(&needles);
                eprintln!("STACK RESIDUE after {what} ({}): {found:?}", if cfg!(debug_assertions) { "debug" } else { "optimised" });
                assert_eq!(found, [false; 3], "{what} left the DEK, DEK^ipad or DEK^opad in its dead stack frames");
            };

            let path = world.key_file(&dek, "encrypt.key");
            scrub_stack();
            let value = deep(|| encrypt(&world.service, &path, CHACHA, b"aad", b"value")).unwrap();
            opened("a session opened by hkdfguard_encrypt");

            // Another path is another session: this decrypt opens it.
            let path = world.key_file(&dek, "decrypt.key");
            scrub_stack();
            let plaintext = deep(|| decrypt(&world.service, &path, CHACHA, b"aad", value.as_bytes())).unwrap();
            opened("a session opened by hkdfguard_decrypt");
            assert_eq!(plaintext, b"value");
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Leaves a copy of `bytes` in this frame, as a by-value return would.
#[inline(never)]
fn plant(bytes: &[u8]) {
    let mut copy = [0u8; 32];
    copy.copy_from_slice(bytes);
    std::hint::black_box(&copy);
}

// The CLI cargo built beside this test, or HKDFGUARD_TEST_CLI: see `cli`
// in cli_round_trip.rs.
fn cli() -> std::process::Command {
    std::process::Command::new(std::env::var_os("HKDFGUARD_TEST_CLI").unwrap_or_else(|| env!("CARGO_BIN_EXE_hkdfguard").into()))
}

/// Fixed finding (regression test): the CLI exited 0 though nothing
/// could be written to stdout. It now fails, and (for `provision`) prints
/// what it could not deliver on stderr.
#[test]
#[serial]
fn provision_fails_when_stdout_is_not_writable() {
    let dir = test_tmp::private_tempdir();
    setup(dir.path(), "com.review.stdout", &random(32), "", REQUIRE_EXTERNAL, "");
    let read_only = std::fs::File::open("/dev/null").unwrap();
    let out = cli()
        .args(["provision", "--service-name", "com.review.stdout"])
        .stdout(std::process::Stdio::from(read_only))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("exit: {:?}\nstderr: {stderr}", out.status.code());
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr.contains("fingerprint:"), "the fingerprint falls back to stderr");
    assert!(stderr.contains("could not be written to standard output"));
}

/// Fixed finding (regression test): `decrypt` kept its plaintext in
/// ordinary, unlocked heap buffers for a caller without CAP_IPC_LOCK. It
/// now locks them, and refuses when it can't.
#[test]
#[serial]
fn cli_decrypt_locks_its_plaintext_buffers_or_refuses() {
    use std::os::unix::process::CommandExt;
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.decryptlock").unwrap();
    setup(dir.path(), "com.review.decryptlock", &random(32), "", REQUIRE_EXTERNAL, "require_locked_memory = false");
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    let key_path = dir.path().join("dek.key");
    common_aead::write_replacing(&key_path, &wrap(&service, &[0x44; 32]).unwrap());
    let key_c = CString::new(key_path.clone().into_os_string().into_encoded_bytes()).unwrap();
    let value = encrypt(&service, &key_c, AES, b"", b"locked plaintext").unwrap();

    let run = |memlock: Option<u64>| {
        let mut cmd = cli();
        cmd.args(["decrypt", "-kf"]).arg(&key_path).args(["-sn", "com.review.decryptlock", "-alg", "aesgcm256", "--purpose", "none", "-v", &value]);
        if let Some(limit) = memlock {
            // SAFETY: setrlimit is async-signal-safe, and is all the child does before exec.
            unsafe {
                cmd.pre_exec(move || {
                    let lim = libc::rlimit { rlim_cur: limit, rlim_max: limit };
                    if libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        cmd.output().unwrap()
    };

    let ok = run(None);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(ok.stdout, b"locked plaintext\n");

    // No memory may be locked at all: the session opens unlocked (the
    // policy above allows it), but the plaintext's buffer must not.
    let refused = run(Some(0));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    eprintln!("exit: {:?}\nstderr: {stderr}", refused.status.code());
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(refused.status.code(), Some(1));
        assert!(stderr.contains("could not lock the plaintext's buffer"), "{stderr}");
        assert!(refused.stdout.is_empty());
    }
}
