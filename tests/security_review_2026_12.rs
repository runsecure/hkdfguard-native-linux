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

use common_aead::{decrypt, encrypt, AES};
use hkdfguard::{hkdfguard_create_kek, hkdfguard_kek_exists, hkdfguard_unwrap_dek, hkdfguard_wrap_dek, status};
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
        format!(
            "security_model = \"developer\"\n{head}\n[selection]\n{selection}\n[external_secret]\ndir = \"{}\"\n[session]\n{session}\n",
            mount.display()
        ),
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

/// Finding: a session is keyed by the path's spelling, so after chdir a
/// relative path keeps using the DEK of the file it named before.
#[test]
#[serial]
fn a_relative_key_file_path_keeps_its_old_session_after_chdir() {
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
    let abs_b = CString::new(dir.path().join("b/dek.key").into_os_string().into_encoded_bytes()).unwrap();
    let saved = std::env::current_dir().unwrap();

    std::env::set_current_dir(dir.path().join("a")).unwrap();
    let from_a = encrypt(&service, &rel, AES, b"", b"sealed in a").unwrap();

    std::env::set_current_dir(dir.path().join("b")).unwrap();
    // "dek.key" now names b's file, whose DEK is different...
    let via_relative = decrypt(&service, &rel, AES, b"", from_a.as_bytes());
    let via_absolute = decrypt(&service, &abs_b, AES, b"", from_a.as_bytes());
    let sealed_in_b = encrypt(&service, &rel, AES, b"", b"sealed in b").unwrap();
    let b_opens_it = decrypt(&service, &abs_b, AES, b"", sealed_in_b.as_bytes());
    std::env::set_current_dir(saved).unwrap();

    // ...but the relative spelling still uses a's DEK, for reads and writes.
    assert_eq!(via_relative.as_deref(), Ok(&b"sealed in a"[..]));
    assert_eq!(via_absolute, Err(status::CIPHERTEXT_AUTH_FAILED));
    assert_eq!(b_opens_it, Err(status::CIPHERTEXT_AUTH_FAILED), "a value 'sealed in b' was sealed with a's DEK");
}

/// Finding: 31 characters of text and a newline are accepted as a KEK.
#[test]
#[serial]
fn a_passphrase_with_a_trailing_newline_is_accepted_as_an_external_secret() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.passphrase").unwrap();
    let kek = b"my-31-character-long-passphrase\n";
    assert_eq!(kek.len(), 32);
    setup(dir.path(), "com.review.passphrase", kek, "", REQUIRE_EXTERNAL, "");
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    assert!(wrap(&service, &random(32)).is_ok());
}

/// Finding: `preferred_order = []` is read as "the default order", not
/// "no provider".
#[test]
#[serial]
fn an_empty_preferred_order_allows_the_default_chain() {
    let dir = test_tmp::private_tempdir();
    let service = CString::new("com.review.emptyorder").unwrap();
    setup(dir.path(), "com.review.emptyorder", &random(32), "preferred_order = []", "mode = \"prefer\"", "");
    assert!(wrap(&service, &random(32)).is_ok(), "served by a provider the list does not name");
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

/// Finding: after hkdfguard_unwrap_dek returns, the library's dead stack
/// frames still hold the DEK and (software providers) the HMAC pad block,
/// which is the KEK XOR a constant. Prints what it finds; the assertion is
/// on the control only, since residue depends on code generation.
#[test]
#[serial]
fn unwrap_leaves_key_material_in_dead_stack_frames() {
    // Run on a thread with a big stack so the scan range is all mapped.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let dir = test_tmp::private_tempdir();
            let service = CString::new("com.review.stack").unwrap();
            let kek = random(32);
            setup(dir.path(), "com.review.stack", &kek, "", REQUIRE_EXTERNAL, "");
            let dek = random(32);
            let ipad: Vec<u8> = kek.iter().map(|b| b ^ 0x36).collect();
            let opad: Vec<u8> = kek.iter().map(|b| b ^ 0x5c).collect();
            let wrapped = wrap(&service, &dek).unwrap();

            scrub_stack();
            let _ = deep(|| 0);
            let control = stack_holds(&[&dek, &kek, &ipad, &opad]);
            assert_eq!(control, [false; 4], "the scrub leaves nothing to find");

            scrub_stack();
            let out = deep(|| unwrap(&service, &wrapped)).unwrap();
            let found = stack_holds(&[&dek, &kek, &ipad, &opad]);
            assert_eq!(out, dek);
            eprintln!(
                "STACK RESIDUE after hkdfguard_unwrap_dek ({}): DEK={} KEK={} KEK^ipad={} KEK^opad={}",
                if cfg!(debug_assertions) { "debug" } else { "release" },
                found[0],
                found[1],
                found[2],
                found[3]
            );

            scrub_stack();
            let _ = deep(|| wrap(&service, &dek)).unwrap();
            let found = stack_holds(&[&dek, &kek, &ipad, &opad]);
            eprintln!(
                "STACK RESIDUE after hkdfguard_wrap_dek ({}): DEK={} KEK={} KEK^ipad={} KEK^opad={}",
                if cfg!(debug_assertions) { "debug" } else { "release" },
                found[0],
                found[1],
                found[2],
                found[3]
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Finding: the CLI exits 0 though nothing could be written to stdout.
#[test]
#[serial]
fn provision_reports_success_when_stdout_is_not_writable() {
    let dir = test_tmp::private_tempdir();
    setup(dir.path(), "com.review.stdout", &random(32), "", REQUIRE_EXTERNAL, "");
    let read_only = std::fs::File::open("/dev/null").unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hkdfguard"))
        .args(["provision", "--service-name", "com.review.stdout"])
        .stdout(std::process::Stdio::from(read_only))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("exit: {:?}\nstderr: {stderr}", out.status.code());
    assert_eq!(out.status.code(), Some(0));
    assert!(!stderr.contains("fingerprint:"), "the fingerprint was printed nowhere");
}
