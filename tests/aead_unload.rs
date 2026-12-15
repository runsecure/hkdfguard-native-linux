//! The shared library is never unmapped once it has background work
//! (docs/specs/aead-sessions-v1.md §5.10, ADR-0003 decision 10): its own
//! test binary, its own process.
//!
//! The test binary links the library statically (the rlib); it `dlopen`s
//! the shared object Cargo built beside it as a second, separate copy,
//! opens a session through that copy -- which starts that copy's refresher
//! thread -- and `dlclose`s it. Without `-z nodelete` the object would be
//! unmapped there, and the refresher's next run, past R, would execute
//! unmapped code and crash the process. With it, the process survives and
//! `dlopen(RTLD_NOLOAD)` still finds the object.

mod common_aead;

use common_aead::{value_len, world, AES};
use hkdfguard::status;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::time::Duration;

type EncryptFn =
    unsafe extern "C" fn(*const c_char, *const c_char, c_int, *const u8, c_int, *const u8, c_int, *mut c_char, *mut c_int) -> c_int;

fn dlerror() -> String {
    // SAFETY: dlerror returns NULL or a NUL-terminated message.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        "(no dlerror)".into()
    } else {
        // SAFETY: as above.
        unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
    }
}

/// Encrypts through the copy of the library at `handle`.
fn encrypt_via(handle: *mut libc::c_void, service: &CString, path: &CString) -> c_int {
    // SAFETY: `handle` is a live dlopen handle; the symbol, if found, is
    // hkdfguard_encrypt, whose signature EncryptFn is (include/hkdfguard.h).
    let f: EncryptFn = unsafe {
        let sym = libc::dlsym(handle, c"hkdfguard_encrypt".as_ptr());
        assert!(!sym.is_null(), "dlsym hkdfguard_encrypt: {}", dlerror());
        std::mem::transmute::<*mut libc::c_void, EncryptFn>(sym)
    };
    let plaintext = b"unload";
    let mut out = vec![0u8; value_len(plaintext.len()) + 1];
    let mut len = out.len() as c_int;
    // SAFETY: valid strings and buffers of the declared lengths.
    unsafe {
        f(service.as_ptr(), path.as_ptr(), AES, std::ptr::null(), 0, plaintext.as_ptr(), plaintext.len() as c_int, out.as_mut_ptr().cast(), &mut len)
    }
}

#[test]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn dlclose_never_unmaps_a_library_with_sessions() {
    let w = world("com.company.aead.unload", "refresh_seconds = 1\nmax_refresh_failures = 3\nrequire_locked_memory = false\n");
    let path = w.key_file(&[0x55; 32], "unload.key");

    // target/<profile>/deps/aead_unload-<hash> -> target/<profile>/libhkdfguard.so
    let exe = std::env::current_exe().unwrap();
    let so = exe.parent().and_then(|deps| deps.parent()).unwrap().join("libhkdfguard.so");
    assert!(
        so.is_file(),
        "{} was not built beside the tests: run `cargo build --lib` with the same RUSTFLAGS and target directory first",
        so.display()
    );
    let so = CString::new(so.as_os_str().as_bytes()).unwrap();

    // SAFETY: dlopen of the library this crate builds; RTLD_LOCAL keeps its
    // symbols from interposing on the statically linked copy's.
    let handle = unsafe { libc::dlopen(so.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen: {}", dlerror());
    assert_eq!(encrypt_via(handle, &w.service, &path), status::OK, "a session in the dlopened copy");

    // SAFETY: the handle from dlopen above, not used again.
    assert_eq!(unsafe { libc::dlclose(handle) }, 0, "dlclose: {}", dlerror());
    // Past R several times: the copy's refresher has run its code since.
    std::thread::sleep(Duration::from_secs(3));

    // SAFETY: RTLD_NOLOAD only looks the object up; it maps nothing.
    let again = unsafe { libc::dlopen(so.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    assert!(!again.is_null(), "the library was unmapped by dlclose: it must be linked with -z nodelete");
    assert_eq!(encrypt_via(again, &w.service, &path), status::OK, "and it still works");
}
