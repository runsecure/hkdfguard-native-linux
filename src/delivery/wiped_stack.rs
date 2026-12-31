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
//! **No fork while such a stack exists.** A fork on another thread, taken
//! while a key operation is on its stack, would hand the child a process
//! in which that stack is wiped (`MADV_WIPEONFORK`) but still known to the
//! C library: glibc keeps a thread's control block at the top of a stack
//! it is given, linked into its list of threads, and the child inherits
//! the list with one member zeroed. What the child's C library then does
//! with it is its own affair and has differed between versions; a child
//! that crashes in the first call it makes is among the outcomes. So a
//! `pthread_atfork` handler makes any fork wait until the operation has
//! finished and its stack is gone -- a few milliseconds -- and the child
//! never sees one.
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
    run_with(StackLock::AsPolicySays, f)
}

/// Whether a stack that cannot be locked into RAM fails the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StackLock {
    /// As `[session] require_locked_memory` says: required unless a valid
    /// policy turns it off. The host commands, and `seal-dek`.
    AsPolicySays,
    /// Always required, and the policy is never read: the pipeline
    /// package's `ProtectedDek` (ADR-0006 decision 3), which runs on build
    /// machines and has no warn-and-continue mode.
    #[cfg_attr(not(feature = "pipeline"), allow(dead_code))]
    Required,
}

/// [`run`], with the lock rule given.
pub(crate) fn run_with<R: Send>(lock: StackLock, f: impl FnOnce() -> R + Send) -> Result<R, AdminError> {
    // Miri has no pthread_attr_setstack; it checks the closure's own code.
    #[cfg(miri)]
    {
        let _ = lock;
        return Ok(f());
    }
    #[cfg(not(miri))]
    run_on_own_stack(lock, f)
}

#[cfg(not(miri))]
fn run_on_own_stack<R: Send>(lock: StackLock, f: impl FnOnce() -> R + Send) -> Result<R, AdminError> {
    // Held until the stack is wiped and unmapped: no fork in between.
    let _no_fork = fork_gate::hold();
    let pages = SecurePages::new(STACK_LEN, Options { guard_pages: true, secretmem: false })
        .map_err(|e| failed(format!("the stack could not be mapped ({e})")))?;
    // Locked as `[session] require_locked_memory` says, as session keys
    // are: by default a stack that can't be locked fails the call before
    // it runs. With no policy (the pipeline commands on a machine that has
    // none) or an invalid one, the default holds. (`lock` is mlock(2), an
    // `io::Result<()>`: there is no guard to keep.)
    if let Err(e) = pages.lock() {
        let required = match lock {
            StackLock::Required => true,
            StackLock::AsPolicySays => crate::policy::session_settings().map_or(true, |s| s.require_locked_memory),
        };
        if required {
            let hint = match lock {
                StackLock::Required => "",
                StackLock::AsPolicySays => ", or set session.require_locked_memory = false",
            };
            return Err(failed(format!(
                "its memory could not be locked into RAM (mlock: {e}); raise RLIMIT_MEMLOCK (the stack is {} MiB) or run \
                 with CAP_IPC_LOCK{hint}",
                STACK_LEN >> 20
            )));
        }
        crate::provider::log_once(
            log::Level::Warn,
            format!(
                "hkdfguard: a key operation's protected stack could not be locked into RAM (mlock: {e}), and \
                 session.require_locked_memory = false allows that: it can be swapped out while the operation runs. It \
                 is still wiped and unmapped when the operation returns (logged once per process)"
            ),
        );
    }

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
    drop(_no_fork); // only now may a fork go ahead
    spawned.map_err(|e| failed(format!("its thread could not be started ({e})")))?;
    match outcome {
        Some(Ok(result)) => Ok(result),
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(failed("the operation did not run".to_string())),
    }
}

/// Keeps `fork` out while a wiped stack exists (see the module docs): one
/// process-wide mutex, held by [`run`] for the life of its stack and taken
/// by every fork, in its `pthread_atfork` prepare handler, for the
/// duration of the fork itself.
#[cfg(not(miri))]
mod fork_gate {
    use std::cell::UnsafeCell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Gate(UnsafeCell<libc::pthread_mutex_t>);
    // SAFETY: a pthread mutex is made to be shared between threads; it is
    // only ever touched through the pthread_mutex_* calls below.
    unsafe impl Sync for Gate {}

    static GATE: Gate = Gate(UnsafeCell::new(libc::PTHREAD_MUTEX_INITIALIZER));

    /// Forks waiting for the gate. A pthread mutex is not fair: a thread
    /// that releases it and takes it again at once, as back-to-back key
    /// operations do, can keep a waiting fork out indefinitely. So an
    /// operation about to start lets every waiting fork go first.
    static FORKS_WAITING: AtomicUsize = AtomicUsize::new(0);

    fn lock() {
        // SAFETY: GATE is a statically initialised mutex that lives for
        // the whole process.
        unsafe { libc::pthread_mutex_lock(GATE.0.get()) };
    }

    extern "C" fn lock_for_fork() {
        FORKS_WAITING.fetch_add(1, Ordering::SeqCst);
        lock();
        FORKS_WAITING.fetch_sub(1, Ordering::SeqCst);
    }

    extern "C" fn unlock() {
        // SAFETY: as above; called by the thread that locked it -- `Held`'s
        // owner, or the forking thread after its prepare handler (in the
        // child, the copy of that thread, which is the only one there).
        unsafe { libc::pthread_mutex_unlock(GATE.0.get()) };
    }

    /// The gate, held: released when dropped.
    pub(super) struct Held(());

    impl Drop for Held {
        fn drop(&mut self) {
            unlock();
        }
    }

    /// Takes the gate, registering the fork handlers the first time.
    /// Operations therefore run one at a time, which costs nothing: each
    /// is a few milliseconds, and the callers are setup commands.
    pub(super) fn hold() -> Held {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            // SAFETY: three `extern "C" fn()` handlers that only lock or
            // unlock GATE: a fork takes it before forking and both sides
            // release it after. Registration failing (ENOMEM) leaves the
            // library as it was before this gate existed.
            unsafe { libc::pthread_atfork(Some(lock_for_fork), Some(unlock), Some(unlock)) };
        });
        while FORKS_WAITING.load(Ordering::SeqCst) > 0 {
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        lock();
        Held(())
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
    #[cfg_attr(miri, ignore = "under Miri `run` calls the closure directly, so there is no protected stack to fail")]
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

    // N2 of the December 2026 review: a stack that could not be locked
    // into RAM was used anyway, whatever the policy required.
    #[test]
    #[serial_test::serial]
    #[cfg_attr(miri, ignore = "under Miri `run` calls the closure directly, so there is no protected stack to fail")]
    fn a_stack_that_cannot_be_locked_follows_require_locked_memory() {
        use crate::policy::test_support::TestPolicy;
        use crate::secure_pages::test_seams::set_mlock_fails;
        let attempt = || {
            set_mlock_fails(true);
            let mut ran = false;
            let result = run(|| ran = true).map(drop);
            set_mlock_fails(false);
            (result, ran)
        };
        // Required (the default), and with no policy at all: refused, unrun.
        for (what, policy) in [("the default", TestPolicy::write("")), ("no policy", TestPolicy::absent())] {
            let (result, ran) = attempt();
            let e = result.expect_err(what);
            assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED, "{what}");
            assert!(e.message.contains("locked into RAM") && e.message.contains("require_locked_memory"), "{what}: {}", e.message);
            assert!(!ran, "{what}: the operation must not have run");
            drop(policy);
        }
        // Not required: it runs, unlocked.
        let _allowed = TestPolicy::write("[session]\nrequire_locked_memory = false\n");
        let (result, ran) = attempt();
        assert!(result.is_ok() && ran, "allowed unlocked");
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

    // A process may fork at any moment, on any thread, while a key
    // operation is on its stack on another. The child must be a working
    // process: glibc keeps a thread's control block at the top of a stack
    // it was given, and walks every thread's in the child of a fork.
    #[test]
    #[cfg_attr(miri, ignore = "forks, which Miri can't")]
    fn a_fork_during_a_key_operation_leaves_a_working_child() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static STOP: AtomicBool = AtomicBool::new(false);
        let busy = std::thread::spawn(|| {
            while !STOP.load(Ordering::Relaxed) {
                run(|| std::thread::sleep(std::time::Duration::from_micros(300))).unwrap();
            }
        });
        let mut statuses = Vec::new();
        for _ in 0..300 {
            // SAFETY (test only): fork has no preconditions; the child calls only _exit.
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork failed");
            if child == 0 {
                // SAFETY: _exit takes an integer and never returns.
                unsafe { libc::_exit(7) };
            }
            let mut status = 0;
            // SAFETY: `child` is this process's child; `status` is a valid out-parameter.
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            statuses.push(status);
        }
        STOP.store(true, Ordering::Relaxed);
        busy.join().unwrap();
        let bad: Vec<_> = statuses.iter().filter(|s| !(libc::WIFEXITED(**s) && libc::WEXITSTATUS(**s) == 7)).collect();
        assert!(bad.is_empty(), "{} of {} children did not exit normally: first status {:#x}", bad.len(), statuses.len(), bad[0]);
    }

    // The gate itself, shown directly: a fork taken while an operation is
    // on its stack returns only once the operation has finished.
    #[test]
    #[cfg_attr(miri, ignore = "forks, which Miri can't")]
    fn a_fork_waits_for_a_key_operation_to_finish() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static STARTED: AtomicBool = AtomicBool::new(false);
        static FINISHED: AtomicBool = AtomicBool::new(false);
        let busy = std::thread::spawn(|| {
            run(|| {
                STARTED.store(true, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(300));
                FINISHED.store(true, Ordering::SeqCst);
            })
            .unwrap();
        });
        while !STARTED.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        // SAFETY (test only): fork has no preconditions; the child calls only _exit.
        let child = unsafe { libc::fork() };
        let finished_before_the_fork_returned = FINISHED.load(Ordering::SeqCst);
        if child == 0 {
            // SAFETY: _exit takes an integer and never returns.
            unsafe { libc::_exit(if finished_before_the_fork_returned { 7 } else { 8 }) };
        }
        assert!(child > 0, "fork failed");
        let mut status = 0;
        // SAFETY: `child` is this process's child; `status` is a valid out-parameter.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        busy.join().unwrap();
        assert!(finished_before_the_fork_returned, "the fork did not wait for the operation");
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 7, "the child saw an unfinished operation: {status:#x}");
        // And a fork with no operation running is not held up.
        // SAFETY (test only): as above.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: as above.
            unsafe { libc::_exit(0) };
        }
        // SAFETY: as above.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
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
