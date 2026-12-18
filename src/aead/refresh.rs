//! The refresher (docs/specs/aead-sessions-v1.md §5.4, §5.5, §5.9): one
//! thread per process, `hkdfguard-refresh`, started by the first session.
//! It never calls a provider or reads a file itself: each due session gets
//! a short-lived attempt thread, at most one in flight per session, so a
//! slow TPM, HSM or filesystem stalls only its own session.
//!
//! The scheduler also ends idle sessions. Correctness never depends on it
//! running on time: every call checks hard expiry and idleness itself.

use super::cache::{self, Cache, Session, Status, RESULT_DEK_MISMATCH, RESULT_IDENTITY_CHANGED, RESULT_TIMEOUT};
use super::clock::{self, NS_PER_SEC};
use crate::audit::{self, Op};
use crate::error::status;
use crate::policy::{self, SessionSettings};
use std::os::raw::c_int;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// The longest the scheduler sleeps between looks at the boot clock: its
/// condition variable waits on the monotonic clock, which stops while the
/// machine sleeps.
const MAX_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct Refresher {
    state: Mutex<State>,
    wake: Condvar,
}

#[derive(Default)]
struct State {
    started: bool,
    kicked: bool,
}

impl Refresher {
    /// Starts the scheduler if it isn't running (a forked child's cache
    /// starts its own), and wakes it to look at a new session.
    pub(crate) fn kick(&self, cache: &'static Cache) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.kicked = true;
        if !st.started && !seam::manual() {
            let spawned = std::thread::Builder::new().name("hkdfguard-refresh".into()).spawn(move || run(cache));
            match spawned {
                Ok(_) => st.started = true,
                // Sessions still work and still expire (hard expiry); the
                // next open tries again.
                Err(e) => log::error!("hkdfguard: could not start the session refresher thread: {e}"),
            }
        }
        self.wake.notify_all();
    }
}

fn run(cache: &'static Cache) {
    let r = &cache.refresher;
    loop {
        let next = std::panic::catch_unwind(|| tick(cache)).unwrap_or(u64::MAX);
        let mut st = r.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seam::manual() {
            st.started = false; // a test took over the ticking
            return;
        }
        if st.kicked {
            st.kicked = false;
            continue;
        }
        let wait = Duration::from_nanos(next.saturating_sub(clock::now_ns())).clamp(Duration::from_millis(1), MAX_WAIT);
        let (mut st, _) = r.wake.wait_timeout(st, wait).unwrap_or_else(std::sync::PoisonError::into_inner);
        st.kicked = false;
    }
}

/// One pass over every session: end the idle ones, start or time out the
/// due ones. Returns when it next needs to run.
pub(crate) fn tick(cache: &'static Cache) -> u64 {
    let now = clock::now_ns();
    let mut wake = u64::MAX;
    for s in cache.open_sessions() {
        if s.is_idle(now) {
            cache.end(&s);
            continue;
        }
        wake = wake.min(s.idle_deadline());
        let mut sc = s.sched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if sc.ended {
            continue;
        }
        if now >= sc.next_due {
            if sc.in_flight {
                // Still running at its next due time: a failure, again at
                // each due time it stays running, and never a second one.
                sc.timed_out = true;
                s.record_failure(&mut sc, RESULT_TIMEOUT);
                sc.next_due = sc.next_due.saturating_add(sc.refresh_ns).max(now.saturating_add(1));
            } else {
                sc.in_flight = true;
                sc.timed_out = false;
                sc.deadline = now.saturating_add(sc.refresh_ns);
                sc.next_due = sc.deadline;
                let session = s.clone();
                seam::attempt_started();
                let spawned = std::thread::Builder::new()
                    .name("hkdfguard-refresh-attempt".into())
                    .spawn(move || attempt(cache, session, now));
                if spawned.is_err() {
                    seam::attempt_finished();
                    sc.in_flight = false;
                    s.record_failure(&mut sc, status::INTERNAL_ERROR);
                }
            }
        }
        wake = wake.min(sc.next_due);
    }
    wake
}

enum Outcome {
    Revealed,
    Changed,
    /// Revealed, but past `max_age_seconds` (or future-dated) under the
    /// policy just read: the session ends (§17.4).
    Expired,
    Failed(c_int),
}

/// One refresh attempt (§5.4 step 2), on its own thread. Every record it
/// writes names the session's identity.
fn attempt(cache: &'static Cache, s: Arc<Session>, start: u64) {
    s.clone().audit_as(|| attempt_as_session(cache, s, start));
}

fn attempt_as_session(cache: &'static Cache, s: Arc<Session>, start: u64) {
    let (settings, outcome) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        seam::maybe_hang();
        // The attempt runs with the process's credentials, so it re-checks
        // the session only while they are the session's own (§5.1, §5.4):
        // otherwise it fails before reading the file or reaching a
        // provider, and a process that changed credentials stops using
        // the sessions it opened before within R x (F + 1).
        if !cache::process_runs_as(&s.identity) {
            log::error!(
                "hkdfguard: session refresh for service \"{}\" skipped: the process no longer runs as the identity that \
                 opened the session (euid {}, egid {})",
                s.service,
                s.identity.euid,
                s.identity.egid
            );
            audit::operation_failed(Op::SessionRefresh, &s.service, status::KEK_ACCESS_DENIED);
            return (None, Outcome::Failed(RESULT_IDENTITY_CHANGED));
        }
        let _policy = policy::snapshot_for_call();
        match policy::session_settings() {
            Err(e) => {
                log::error!("hkdfguard: session refresh for service \"{}\" can't use the policy: {e}", s.service);
                audit::operation_failed(Op::SessionRefresh, &s.service, status::POLICY_INVALID);
                (None, Outcome::Failed(status::POLICY_INVALID))
            }
            Ok(settings) => (Some(settings), reveal_again(&s, &settings)),
        }
    }))
    .unwrap_or((None, Outcome::Failed(status::INTERNAL_ERROR)));
    finish(cache, &s, start, settings, outcome);
    seam::attempt_finished();
}

fn reveal_again(s: &Session, settings: &SessionSettings) -> Outcome {
    if let Some(code) = seam::forced_failure() {
        audit::operation_failed(Op::SessionRefresh, &s.service, code);
        return Outcome::Failed(code);
    }
    // A key file is read again, and a changed one ends the session. A
    // wrapped-key session has no file: its stored payload is revealed
    // again (§16.5), and its key never changes.
    if let cache::Source::KeyFile { path, file_id } = &s.source {
        let (payload, now_id) = match cache::read_key_file(Op::SessionRefresh, path) {
            Ok(read) => read,
            Err(code) => return Outcome::Failed(code),
        };
        if s.payload.as_slice() != payload.as_slice() || *file_id != now_id {
            return Outcome::Changed; // another DEK, or another file at the path
        }
    }
    // Stable while this attempt runs: only its own install changes it.
    let staging = 1 - s.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner).active;
    match cache::reveal_into(&s.slot, staging, &s.service, s.payload.as_slice()) {
        Ok(dek_created_at) => match crate::dek_age::check(&settings.ages, dek_created_at, crate::wall_clock::now_secs(), false) {
            Ok(()) => Outcome::Revealed,
            Err(refusal) => {
                crate::dek_age::refuse(
                    &crate::dek_age::Refused {
                        op: Op::SessionRefresh,
                        service: &s.service,
                        source: Some(s.source.audit()),
                        payload: s.payload.as_slice(),
                        dek_created_at,
                        session_ended: true,
                    },
                    &settings.ages,
                    refusal,
                );
                Outcome::Expired
            }
        },
        Err(code) => {
            log::error!("hkdfguard: session refresh for service \"{}\" failed: {}", s.service, cache::result_name(code));
            audit::operation_failed(Op::SessionRefresh, &s.service, code);
            Outcome::Failed(code)
        }
    }
}

/// Whether the session's DEK is past the `max_age_seconds` (or the future
/// skew) of the policy a failed attempt read: if so, said as a refresh
/// that revealed it would say it (event 2014), and the caller ends the
/// session. The encrypt limit needs nothing here: every encrypt checks
/// the session's limits.
fn dek_past_max_age(s: &Session, settings: &SessionSettings) -> bool {
    let Err(refusal) = crate::dek_age::check(&settings.ages, s.dek_created_at, crate::wall_clock::now_secs(), false) else {
        return false;
    };
    crate::dek_age::refuse(
        &crate::dek_age::Refused {
            op: Op::SessionRefresh,
            service: &s.service,
            source: Some(s.source.audit()),
            payload: s.payload.as_slice(),
            dek_created_at: s.dek_created_at,
            session_ended: true,
        },
        &settings.ages,
        refusal,
    );
    true
}

/// §5.4 step 3: what an attempt's result does.
fn finish(cache: &'static Cache, s: &Arc<Session>, start: u64, settings: Option<SessionSettings>, outcome: Outcome) {
    let mut sc = s.sched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    sc.in_flight = false;
    let staging = 1 - s.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner).active;
    // The policy read by this attempt governs the session from now on,
    // whatever the attempt's outcome: its age limits too, or a session
    // whose refreshes fail (fail-open, say) would keep its old ones for ever.
    let mut past_max_age = false;
    if let Some(st) = settings {
        sc.refresh_ns = u64::from(st.refresh_seconds) * NS_PER_SEC;
        s.idle_ns.store(u64::from(st.idle_seconds) * NS_PER_SEC, Ordering::Release);
        let mut k = s.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        k.refresh_ns = sc.refresh_ns;
        k.ages = st.ages; // (§17.4)
        let was = std::mem::replace(&mut k.max_failures, st.max_refresh_failures);
        drop(k);
        // An attempt that revealed has checked the DEK's age already
        // (`Expired` if past); one that failed has not. A changed key file
        // ends the session anyway.
        if matches!(outcome, Outcome::Failed(_)) && !sc.ended {
            past_max_age = dek_past_max_age(s, &st);
        }
        if was != 0 && st.max_refresh_failures == 0 && !sc.ended {
            // From here on it never suspends or expires: said as opening
            // it fail-open would have been (event 1010).
            audit::session_became_fail_open(&s.service, s.source.audit(), was);
        }
    }
    // An expired DEK ends the session however late the attempt finished:
    // ending is never unsafe, and its keys must not be used again.
    if past_max_age || matches!(outcome, Outcome::Expired) {
        s.slot.wipe_region(staging);
        drop(sc);
        cache.end(s);
        return;
    }
    let late = sc.timed_out || clock::now_ns() > sc.deadline;
    if sc.ended || late {
        s.slot.wipe_region(staging);
        if !sc.ended && !sc.timed_out {
            s.record_failure(&mut sc, RESULT_TIMEOUT); // finished past its deadline before a tick counted it
        }
        return;
    }
    match outcome {
        // (Expired returned above.)
        Outcome::Changed | Outcome::Expired => {
            s.slot.wipe_region(staging);
            drop(sc);
            cache.end(s);
        }
        Outcome::Failed(code) => {
            s.slot.wipe_region(staging);
            s.record_failure(&mut sc, code);
        }
        Outcome::Revealed => {
            let mut k = s.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            // SAFETY: the key lock is held for writing, and the staging
            // region is this attempt's alone.
            let (fresh, current) = unsafe { (&(*s.slot.region(staging)).dek, &(*s.slot.region(k.active)).dek) };
            let same = match k.status {
                Status::Active => super::keys::ct_eq(fresh, current),
                Status::Suspended => cache.commit_of(s, fresh).unwrap_or(false),
                Status::Ended => false,
            };
            if !same {
                s.slot.wipe_region(staging);
                drop(k);
                audit::session_dek_mismatch(&s.service, s.source.audit());
                s.record_failure(&mut sc, RESULT_DEK_MISMATCH);
                return;
            }
            let old = k.active;
            k.active = staging;
            s.slot.wipe_region(old);
            k.last_reveal = start;
            let resumed = k.status == Status::Suspended;
            k.status = Status::Active;
            drop(k);
            let failures = s.failures.swap(0, Ordering::AcqRel);
            if resumed {
                audit::session_resumed(&s.service, s.source.audit(), failures);
            }
        }
    }
}

/// Refresher stop/step, failure and hang injection (§11.3). Compiled only
/// into test builds; elsewhere every function is a constant.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod seam {
    use std::os::raw::c_int;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    /// Unit tests tick by hand; the integration tests' library build runs
    /// the real scheduler.
    static MANUAL: AtomicBool = AtomicBool::new(cfg!(test));
    static FAIL_WITH: AtomicI32 = AtomicI32::new(0);
    static HANG: Mutex<bool> = Mutex::new(false);
    static UNHANG: Condvar = Condvar::new();
    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    static HUNG: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn manual() -> bool {
        MANUAL.load(Ordering::SeqCst)
    }

    pub(crate) fn set_manual(on: bool) {
        MANUAL.store(on, Ordering::SeqCst);
    }

    /// Every attempt from now on fails with `code` (0: none).
    pub(crate) fn fail_with(code: c_int) {
        FAIL_WITH.store(code, Ordering::SeqCst);
    }

    pub(super) fn forced_failure() -> Option<c_int> {
        Some(FAIL_WITH.load(Ordering::SeqCst)).filter(|&c| c != 0)
    }

    /// Attempts started while this is on block until it is turned off.
    /// Turning it off waits until every hung attempt has woken.
    pub(crate) fn set_hang(on: bool) {
        *HANG.lock().unwrap_or_else(|p| p.into_inner()) = on;
        UNHANG.notify_all();
        while !on && HUNG.load(Ordering::SeqCst) != 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub(super) fn maybe_hang() {
        let mut hang = HANG.lock().unwrap_or_else(|p| p.into_inner());
        if *hang {
            HUNG.fetch_add(1, Ordering::SeqCst);
            while *hang {
                hang = UNHANG.wait(hang).unwrap_or_else(|p| p.into_inner());
            }
            HUNG.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub(super) fn attempt_started() {
        RUNNING.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn attempt_finished() {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    }

    /// Waits until every attempt has finished or is hung.
    pub(crate) fn settle() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while RUNNING.load(Ordering::SeqCst) != HUNG.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "refresh attempts did not settle");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

#[cfg(not(any(test, hkdfguard_test_paths)))]
mod seam {
    use std::os::raw::c_int;
    pub(super) fn manual() -> bool {
        false
    }
    pub(super) fn forced_failure() -> Option<c_int> {
        None
    }
    pub(super) fn maybe_hang() {}
    pub(super) fn attempt_started() {}
    pub(super) fn attempt_finished() {}
}
