//! Sessions across `fork()` and `clone(CLONE_VM)`
//! (docs/specs/aead-sessions-v1.md §6.3): its own test binary, its own
//! process, so the parent's cache is exactly what the test made.
//!
//! - A forked child sees the slab zeroed (`MADV_WIPEONFORK`), never uses
//!   the parent's keys, and opens its own session from the key file.
//! - A child sharing the parent's memory (`CLONE_VM | CLONE_VFORK`) is not
//!   treated as forked: it uses the parent's session, and leaves the slab
//!   mapped for the parent.

mod common_aead;

use common_aead::{decrypt, encrypt, mappings_with, world, AES};
use std::ffi::CString;

#[test]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn a_forked_child_opens_its_own_session_and_a_vm_sharing_child_does_not() {
    let w = world("com.company.aead.fork", "require_locked_memory = false\n");
    let path = w.key_file(&[0x44; 32], "fork.key");
    let value = encrypt(&w.service, &path, AES, b"aad", b"parent").unwrap();
    let slab = *mappings_with("wf").iter().find(|r| r.1 - r.0 == 128 * 192).expect("the session slab");

    // fork(): the child reports through its exit status (0 = pass), never
    // by panicking, since it is a copy of the test harness.
    // SAFETY: the child calls only this library, reads /proc, and _exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: the slab's address range is mapped in the child (wiped).
        let inherited = unsafe { std::slice::from_raw_parts(slab.0 as *const u8, slab.1 - slab.0) };
        let code = if inherited.iter().any(|&b| b != 0) {
            1 // the parent's keys reached the child
        } else if decrypt(&w.service, &path, AES, b"aad", value.as_bytes()).as_deref() != Ok(&b"parent"[..]) {
            2 // the child's own session, from the key file, must work
        } else if encrypt(&w.service, &path, AES, b"", b"child").is_err() {
            4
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
    assert_eq!(decrypt(&w.service, &path, AES, b"aad", value.as_bytes()).unwrap(), b"parent", "the parent is untouched");

    // clone(CLONE_VM | CLONE_VFORK): the parent waits while the child runs
    // in its memory. Were the child taken for forked, it would unmap the
    // parent's slab under it.
    struct Args {
        service: CString,
        path: CString,
        ok: bool,
    }
    extern "C" fn child(arg: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `arg` is the parent's `Args`, alive while it is suspended.
        let args = unsafe { &mut *(arg as *mut Args) };
        args.ok = encrypt(&args.service, &args.path, AES, b"", b"vm-shared").is_ok();
        0
    }
    let mut args = Args { service: w.service.clone(), path: path.clone(), ok: false };
    let mut stack = vec![0u8; 1 << 20];
    // SAFETY: a stack of 1 MiB for the child, growing down from its end;
    // CLONE_VFORK suspends this thread until the child exits.
    let tid = unsafe {
        libc::clone(
            child,
            stack.as_mut_ptr().add(stack.len()).cast(),
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            (&mut args as *mut Args).cast(),
        )
    };
    if tid < 0 {
        eprintln!("skipping the CLONE_VM check: clone failed ({})", std::io::Error::last_os_error());
        return;
    }
    let mut child_status = 0;
    // SAFETY: as above.
    assert_eq!(unsafe { libc::waitpid(tid, &mut child_status, 0) }, tid);
    assert!(args.ok, "the VM-sharing child could encrypt with the parent's session");
    assert!(mappings_with("wf").contains(&slab), "the slab is still mapped for the parent");
    assert_eq!(decrypt(&w.service, &path, AES, b"aad", value.as_bytes()).unwrap(), b"parent");
}
