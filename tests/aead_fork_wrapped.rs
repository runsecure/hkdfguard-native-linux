//! Wrapped-key sessions across `fork()` (docs/specs/aead-sessions-v1.md
//! §16.11 "Fork"): its own test binary, its own process, so the parent's
//! cache is exactly what the test made.
//!
//! A forked child sees every fork-wiped mapping -- the key-file slab and
//! the wrapped-key chunks -- zeroed, never uses the parent's keys, and
//! opens its own session from the payload it inherited.

mod common_aead;

use common_aead::{mappings_with, value_len, world, AES};
use hkdfguard::{hkdfguard_decrypt_wrapped, hkdfguard_encrypt_wrapped, hkdfguard_wrap_dek, status};
use std::ffi::CString;
use std::os::raw::c_int;

fn encrypt(service: &CString, payload: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<String, c_int> {
    let mut out = vec![0u8; value_len(plaintext.len()) + 1];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_encrypt_wrapped(
        service.as_ptr(),
        payload.as_ptr(),
        payload.len() as c_int,
        AES,
        aad.as_ptr(),
        aad.len() as c_int,
        plaintext.as_ptr(),
        plaintext.len() as c_int,
        out.as_mut_ptr().cast(),
        &mut len,
    );
    if rc != status::OK {
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(String::from_utf8(out).unwrap())
}

fn decrypt(service: &CString, payload: &[u8], aad: &[u8], value: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut out = vec![0u8; value.len()];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_decrypt_wrapped(
        service.as_ptr(),
        payload.as_ptr(),
        payload.len() as c_int,
        AES,
        aad.as_ptr(),
        aad.len() as c_int,
        value.as_ptr().cast(),
        value.len() as c_int,
        out.as_mut_ptr(),
        &mut len,
    );
    if rc != status::OK {
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(out)
}

#[test]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn a_forked_child_opens_its_own_wrapped_key_session() {
    let w = world("com.company.aead.forkwrapped", "require_locked_memory = false\n");
    let mut buf = [0u8; 512];
    let mut len = buf.len() as c_int;
    assert_eq!(hkdfguard_wrap_dek(w.service.as_ptr(), [0x45u8; 32].as_ptr(), 32, buf.as_mut_ptr(), &mut len), status::OK);
    let payload = buf[..len as usize].to_vec();
    let value = encrypt(&w.service, &payload, b"aad", b"parent").unwrap();
    let wiped = mappings_with("wf");
    assert!(wiped.len() >= 2, "the key-file slab and a wrapped-key chunk: {wiped:?}");

    // SAFETY: the child calls only this library, reads its own memory, and
    // _exits; it reports through its exit status (0 = pass).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let inherited_zero = wiped.iter().all(|&(a, b)| {
            // SAFETY: each range is mapped in the child (wiped on fork).
            unsafe { std::slice::from_raw_parts(a as *const u8, b - a) }.iter().all(|&x| x == 0)
        });
        let code = if !inherited_zero {
            1 // the parent's keys reached the child
        } else if decrypt(&w.service, &payload, b"aad", value.as_bytes()).as_deref() != Ok(&b"parent"[..]) {
            2 // the child's own session, from the inherited payload
        } else if encrypt(&w.service, &payload, b"", b"child").is_err() {
            3
        } else {
            0
        };
        // SAFETY: _exit takes a status and does not return.
        unsafe { libc::_exit(code) };
    }
    let mut child_status = 0;
    // SAFETY: waitpid writes the status of the child just forked.
    assert_eq!(unsafe { libc::waitpid(pid, &mut child_status, 0) }, pid);
    assert!(libc::WIFEXITED(child_status), "status {child_status:#x}");
    assert_eq!(libc::WEXITSTATUS(child_status), 0, "forked-child check failed: see the numbered checks");
    assert_eq!(decrypt(&w.service, &payload, b"aad", value.as_bytes()).unwrap(), b"parent", "the parent is untouched");
}
