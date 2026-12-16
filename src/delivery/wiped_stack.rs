//! A stack of this library's own for the calls that hand secrets to
//! `ml-kem`, `ml-dsa`, `hmac` and `aes-gcm`.
//!
//! Those crates take seeds by value, return shared secrets by value, and
//! keep private polynomials and keyed hash states in local variables. A
//! copy this library holds it can wipe; what a crate leaves in its own
//! dead stack frames it cannot reach -- on the caller's stack those bytes
//! stay until something happens to overwrite them, in memory that is
//! locked only if the whole process is (the December 2026 review's R1 and
//! R2; `super::review`).
//!
//! [`run`] therefore runs such a call on a thread whose stack is a
//! [`SecurePages`] mapping made for it: excluded from core dumps, wiped on
//! fork, between guard pages, locked into RAM when the memory-lock limit
//! allows -- and zeroed and unmapped as soon as the call returns, whatever
//! it left there. The caller's stack never sees the secrets.
//!
//! What still leaves the stack: whatever the closure writes through its
//! borrows (this library's own buffers, in the protected mapping of
//! `super::host` or self-wiping), and its return value, which callers keep
//! to public data.

use crate::admin::AdminError;
use crate::error::status;
use crate::secure_pages::{Options, SecurePages};
use std::os::raw::c_void;

/// The stack's size. ML-DSA-87 signing is the deepest call run on it; an
/// unoptimised build uses a few hundred kilobytes. An overrun hits the
/// guard page and ends the process, never another mapping.
const STACK_LEN: usize = 2 << 20;

fn failed(why: String) -> AdminError {
    AdminError { status: status::MEMORY_PROTECTION_FAILED, message: format!("could not run a key operation on a protected stack: {why}") }
}

/// Runs `f` on a stack that is wiped and unmapped before this returns.
/// `Err` (`MEMORY_PROTECTION_FAILED`) when the stack or its thread cannot
/// be made: `f` has then not run. A panic in `f` is carried back to the
/// caller, after the wipe.
pub(crate) fn run<R: Send>(f: impl FnOnce() -> R + Send) -> Result<R, AdminError> {
    // Miri has no pthread_attr_setstack; it checks the closure's own code.
    #[cfg(miri)]
    return Ok(f());
    #[cfg(not(miri))]
    run_on_own_stack(f)
}

#[cfg(not(miri))]
fn run_on_own_stack<R: Send>(f: impl FnOnce() -> R + Send) -> Result<R, AdminError> {
    let pages = SecurePages::new(STACK_LEN, Options { guard_pages: true, secretmem: false })
        .map_err(|e| failed(format!("the stack could not be mapped ({e})")))?;
    // Best effort: with a small RLIMIT_MEMLOCK the stack stays swappable,
    // as the caller's own stack is. It is wiped either way, and where the
    // whole process is locked (the CLI as root) so is this.
    // (`lock` here is mlock(2) and returns an `io::Result<()>`: there is
    // no guard to keep, so nothing is lost by not binding it.)
    pages.lock().ok();

    let mut f = Some(f);
    let mut outcome: Option<std::thread::Result<R>> = None;
    let mut job = || {
        if let Some(f) = f.take() {
            outcome = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)));
        }
    };
    let mut job: &mut (dyn FnMut() + Send) = &mut job;
    let spawned = spawn_and_join(&pages, &mut job);
    drop(pages); // zeroed, then unmapped
    spawned.map_err(|e| failed(format!("its thread could not be started ({e})")))?;
    match outcome {
        Some(Ok(result)) => Ok(result),
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(failed("the operation did not run".to_string())),
    }
}

/// The thread's entry point: calls the closure `arg` points at.
extern "C" fn trampoline(arg: *mut c_void) -> *mut c_void {
    // SAFETY: `arg` is the `&mut &mut (dyn FnMut() + Send)` that
    // `spawn_and_join` passed to `pthread_create`. It lives in that
    // function's caller's frame, which is blocked in `pthread_join` until
    // this thread has ended, and nothing else touches it meanwhile.
    let job = unsafe { &mut *arg.cast::<&mut (dyn FnMut() + Send)>() };
    job(); // never unwinds: `run`'s closure catches every panic
    std::ptr::null_mut()
}

/// Runs `job` on a new thread whose stack is `stack`, and waits for it.
fn spawn_and_join(stack: &SecurePages, job: &mut &mut (dyn FnMut() + Send)) -> std::io::Result<()> {
    #[cfg(test)]
    match test_seams::take() {
        Some(test_seams::Fault::ThreadNotStarted) => return Err(std::io::Error::from_raw_os_error(libc::EAGAIN)),
        Some(test_seams::Fault::JobNotRun) => return Ok(()),
        None => {}
    }
    let check = |rc: libc::c_int| if rc == 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(rc)) };
    // SAFETY: `attr` is initialised by `pthread_attr_init` before any
    // other use and destroyed exactly once. The stack is `stack`'s usable
    // range: readable, writable, page-aligned, larger than
    // PTHREAD_STACK_MIN, used by nothing else, and mapped until `stack` is
    // dropped -- which the caller does only after this function, and so
    // the `pthread_join` below, has returned. `job` outlives the thread
    // for the same reason (see `trampoline`). The thread is joined, never
    // detached: when this returns it no longer exists.
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        check(libc::pthread_attr_init(&mut attr))?;
        let mut thread: libc::pthread_t = std::mem::zeroed();
        let created = check(libc::pthread_attr_setstack(&mut attr, stack.base().cast(), stack.len()))
            .and_then(|()| check(libc::pthread_create(&mut thread, &attr, trampoline, (job as *mut &mut (dyn FnMut() + Send)).cast())));
        libc::pthread_attr_destroy(&mut attr);
        created?;
        check(libc::pthread_join(thread, std::ptr::null_mut()))
    }
}

#[cfg(test)]
pub(crate) mod test_seams {
    //! Faults the tests inject: the two ways `run` can fail to run its
    //! closure, neither of which a test can provoke for real.
    use std::cell::Cell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        /// `pthread_create` fails (EAGAIN: no more threads).
        ThreadNotStarted,
        /// The thread ends without having run the closure.
        JobNotRun,
    }

    thread_local! {
        static NEXT: Cell<Option<Fault>> = const { Cell::new(None) };
    }

    /// The next `run` on this thread fails with `fault`.
    pub(crate) fn fail_next(fault: Fault) {
        NEXT.with(|n| n.set(Some(fault)));
    }

    pub(super) fn take() -> Option<Fault> {
        NEXT.with(Cell::take)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stack_that_cannot_be_used_fails_the_call_without_running_it() {
        for fault in [test_seams::Fault::ThreadNotStarted, test_seams::Fault::JobNotRun] {
            test_seams::fail_next(fault);
            let mut ran = false;
            let e = run(|| ran = true).unwrap_err();
            assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED, "{fault:?}");
            assert!(e.message.contains("protected stack"), "{}", e.message);
            assert!(!ran, "{fault:?}: the operation must not have run");
        }
        assert_eq!(run(|| 1).unwrap(), 1, "the fault is for one call");
    }

    #[test]
    fn the_closure_runs_on_another_stack_and_its_result_comes_back() {
        let here = 0u8;
        let here = &here as *const u8 as usize;
        let mut written = [0u8; 4];
        let there = run(|| {
            let local = 0u8;
            written.copy_from_slice(b"done");
            &local as *const u8 as usize
        })
        .unwrap();
        assert_eq!(&written, b"done", "it writes through its borrows");
        assert!(here.abs_diff(there) > STACK_LEN / 2 || !(here - (8 << 20)..=here).contains(&there), "not the caller's stack");
        // Deep recursion that the stack has room for.
        #[inline(never)]
        fn depth(n: u32) -> u32 {
            let pad = std::hint::black_box([n as u8; 1024]);
            if n == 0 { u32::from(pad[0]) } else { 1 + depth(n - 1) }
        }
        assert_eq!(run(|| depth(600)).unwrap(), 600);
    }

    #[test]
    fn a_panic_in_the_closure_reaches_the_caller() {
        let caught = std::panic::catch_unwind(|| run(|| -> u8 { panic!("from the protected stack") }));
        let message = caught.unwrap_err();
        assert_eq!(message.downcast_ref::<&str>().copied(), Some("from the protected stack"));
        // And the next call works.
        assert_eq!(run(|| 7).unwrap(), 7);
    }
}
