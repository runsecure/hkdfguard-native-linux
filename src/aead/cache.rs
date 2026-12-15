//! Implicit sessions (docs/specs/aead-sessions-v1.md §5, §6): one per
//! (normalized service, key file path), holding that key file's DEK and
//! `K_chacha` in a protected slot.
//!
//! - **Lookup** hashes the service and path bytes, built in a stack buffer:
//!   a hit allocates nothing, reads no file and reaches no provider.
//! - **Open** happens once per pair however many threads ask at once: the
//!   first inserts an "opening" entry the others wait on, and all get its
//!   result. A failed open caches nothing.
//! - **Use**: encrypt and decrypt take the session's key lock for reading,
//!   only around the cipher call. A refresh install, a suspension or an end
//!   takes it for writing.
//! - **Lock order**: a session's `sched` before its `keys`, never the
//!   reverse; the cache's map is never held while either is taken.
//! - **Fork**: each [`Cache`] belongs to one fork generation and is never
//!   freed. A forked child (a `pthread_atfork` count, or a slab marker
//!   `MADV_WIPEONFORK` erased) swaps in a fresh cache without touching any
//!   lock or key the old one holds: it abandons the old slabs' mappings and
//!   leaks the rest. A `vfork` or `clone(CLONE_VM)` child shares this
//!   process's memory, runs no atfork handler, and so is not treated as
//!   forked.

use super::clock::{self, NS_PER_SEC};
use super::format::Algorithm;
use super::keys::{self, Budget, Budgets};
use super::refresh::Refresher;
use super::slab::{Slab, Slot};
use crate::audit::{self, Op};
use crate::error::status;
use crate::key_file::{self, FileId};
use crate::policy::{self, SessionSettings};
use std::collections::HashMap;
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use zeroize::Zeroizing;

/// `last_result` for an attempt that outlived its deadline.
pub(crate) const RESULT_TIMEOUT: c_int = c_int::MIN;
/// `last_result` for a refresh that revealed another DEK.
pub(crate) const RESULT_DEK_MISMATCH: c_int = c_int::MIN + 1;

pub(crate) fn result_name(code: c_int) -> &'static str {
    match code {
        RESULT_TIMEOUT => "TIMEOUT",
        RESULT_DEK_MISMATCH => "DEK_MISMATCH",
        code => audit::result_name(code),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------
// The lookup key.
// ---------------------------------------------------------------------

const KEY_MAX: usize = crate::MAX_SERVICE_LEN + 1 + crate::MAX_PATH_BYTES;

/// `lowercase(service) || 0x00 || path`, on the stack. Neither part can
/// hold a NUL, so the concatenation is unambiguous.
pub(crate) struct LookupKey {
    buf: [u8; KEY_MAX],
    len: usize,
    service_len: usize,
}

impl LookupKey {
    /// `service` must already be valid (`cstr_service_bytes`), `path`
    /// non-empty and NUL-free (`cstr_path_bytes`).
    pub(crate) fn new(service: &[u8], path: &[u8]) -> Self {
        let mut key = LookupKey { buf: [0u8; KEY_MAX], len: 0, service_len: service.len() };
        for (dst, src) in key.buf.iter_mut().zip(service) {
            *dst = src.to_ascii_lowercase();
        }
        key.buf[service.len()] = 0;
        key.buf[service.len() + 1..service.len() + 1 + path.len()].copy_from_slice(path);
        key.len = service.len() + 1 + path.len();
        key
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn service(&self) -> String {
        String::from_utf8_lossy(&self.buf[..self.service_len]).into_owned() // ASCII: validated
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(std::ffi::OsStr::from_bytes(&self.buf[self.service_len + 1..self.len]))
    }
}

// ---------------------------------------------------------------------
// Sessions.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Active,
    Suspended,
    Ended,
}

/// What encrypt and decrypt read, under the key lock.
pub(crate) struct KeyState {
    pub status: Status,
    /// Which slot region is active (the other is staging).
    pub active: usize,
    /// Boot-clock time the last successful reveal started.
    pub last_reveal: u64,
    pub refresh_ns: u64,
    pub max_failures: u32,
}

impl KeyState {
    /// Hard expiry (§5.6): no successful reveal for R × (F + 1).
    pub(crate) fn expired(&self, now: u64) -> bool {
        self.max_failures > 0
            && now.saturating_sub(self.last_reveal) > self.refresh_ns.saturating_mul(u64::from(self.max_failures) + 1)
    }
}

/// The refresher's state for one session.
pub(crate) struct Schedule {
    /// The key file's bytes and identity at open, for change detection.
    pub payload: Zeroizing<Vec<u8>>,
    pub file_id: FileId,
    pub next_due: u64,
    pub in_flight: bool,
    /// The attempt in flight was already counted as a failure (TIMEOUT):
    /// its result is discarded.
    pub timed_out: bool,
    pub deadline: u64,
    pub refresh_ns: u64,
    pub ended: bool,
}

struct AuthAudit {
    pending: u64,
    last: Option<u64>,
}

pub(crate) struct Session {
    pub service: String,
    pub path: PathBuf,
    map_key: Box<[u8]>,
    pub slot: Slot,
    #[cfg_attr(not(test), allow(dead_code))] // recorded in event 1008; read by tests
    pub memory_protection: u32,
    commit: [u8; 32],
    budgets: [Arc<Budget>; 2],
    pub keys: RwLock<KeyState>,
    pub sched: Mutex<Schedule>,
    last_used: AtomicU64,
    pub idle_ns: AtomicU64,
    pub failures: AtomicU32,
    pub last_result: AtomicI32,
    auth_audit: Mutex<AuthAudit>,
}

impl Session {
    pub(crate) fn is_idle(&self, now: u64) -> bool {
        now.saturating_sub(self.last_used.load(Ordering::Acquire)) > self.idle_ns.load(Ordering::Acquire)
    }

    pub(crate) fn idle_deadline(&self) -> u64 {
        self.last_used.load(Ordering::Acquire).saturating_add(self.idle_ns.load(Ordering::Acquire)).saturating_add(1)
    }

    /// The key `algorithm` uses in region `active`.
    ///
    /// # Safety
    /// The caller holds `keys` (read or write) and `active` is its active
    /// region, so nothing writes the region while the reference lives.
    pub(crate) unsafe fn key(&self, active: usize, algorithm: Algorithm) -> &[u8; 32] {
        let region = self.slot.region(active);
        // SAFETY: per the contract above.
        unsafe {
            match algorithm {
                Algorithm::AesGcm256 => &(*region).dek,
                Algorithm::ChachaPoly => &(*region).chacha,
            }
        }
    }

    pub(crate) fn budget(&self, algorithm: Algorithm) -> &Budget {
        &self.budgets[algorithm.index()]
    }

    /// A call found the session past its hard expiry: wipe and suspend
    /// (event 2009, reason=expired), unless that has been done already.
    pub(crate) fn expire(&self, op: Op) {
        let now = clock::now_ns();
        let mut k = write(&self.keys);
        if k.status != Status::Active || !k.expired(now) {
            return;
        }
        self.slot.wipe_region(k.active);
        k.status = Status::Suspended;
        drop(k);
        audit::session_suspended(
            op,
            &self.service,
            &self.path,
            audit::SuspendReason::Expired,
            self.failures.load(Ordering::Acquire),
            result_name(self.last_result.load(Ordering::Acquire)),
        );
    }

    /// A refresh failed with `code` (§5.4 steps 3-4): counted, and at F in
    /// a row the session is suspended. The caller holds `sched`.
    pub(crate) fn record_failure(&self, _sched: &mut Schedule, code: c_int) {
        let failures = self.failures.fetch_add(1, Ordering::AcqRel) + 1;
        self.last_result.store(code, Ordering::Release);
        let mut k = write(&self.keys);
        if k.max_failures > 0 && failures >= k.max_failures && k.status == Status::Active {
            self.slot.wipe_region(k.active);
            k.status = Status::Suspended;
            drop(k);
            audit::session_suspended(
                Op::SessionRefresh,
                &self.service,
                &self.path,
                audit::SuspendReason::RefreshFailures,
                failures,
                result_name(code),
            );
        }
    }

    /// Ends a session already removed from the map: waits for calls using
    /// it, then wipes its active keys. Its slot is wiped whole and freed
    /// when the last reference (a refresh attempt's, perhaps) drops.
    fn end_removed(&self) {
        lock(&self.sched).ended = true;
        let mut k = write(&self.keys);
        if k.status != Status::Ended {
            self.slot.wipe_region(k.active);
            k.status = Status::Ended;
        }
    }

    /// A decrypt on this session failed authentication: event 2011 for the
    /// first, then at most once a minute with the count since the last.
    pub(crate) fn note_auth_failure(&self, algorithm: Algorithm) {
        let now = clock::now_ns();
        let mut a = lock(&self.auth_audit);
        a.pending += 1;
        if a.last.is_none_or(|last| now.saturating_sub(last) >= 60 * NS_PER_SEC) {
            let failures = std::mem::take(&mut a.pending);
            a.last = Some(now);
            drop(a);
            audit::decrypt_auth_failures(&self.service, &self.path, algorithm.name(), failures);
        }
    }
}

// ---------------------------------------------------------------------
// The cache.
// ---------------------------------------------------------------------

#[derive(Clone)]
enum Entry {
    Opening(Arc<Opening>),
    Open(Arc<Session>),
}

#[derive(Default)]
struct Opening {
    result: Mutex<Option<Result<Arc<Session>, c_int>>>,
    done: Condvar,
}

impl Opening {
    fn finish(&self, result: Result<Arc<Session>, c_int>) {
        *lock(&self.result) = Some(result);
        self.done.notify_all();
    }

    fn wait(&self) -> Result<Arc<Session>, c_int> {
        let mut r = lock(&self.result);
        loop {
            if let Some(result) = r.as_ref() {
                return result.clone();
            }
            r = self.done.wait(r).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

pub(crate) struct Cache {
    generation: u64,
    entries: RwLock<HashMap<Box<[u8]>, Entry>>,
    /// [ordinary, secretmem]. The ordinary slab's header holds the
    /// process's commitment and budget keys.
    slabs: [OnceLock<Slab>; 2],
    slab_init: Mutex<()>,
    pub(crate) budgets: Budgets,
    pub(crate) refresher: Refresher,
}

static CACHE: AtomicPtr<Cache> = AtomicPtr::new(std::ptr::null_mut());
static FORK_GENERATION: AtomicU64 = AtomicU64::new(0);
static ATFORK: Once = Once::new();

/// Runs in a child created with `fork()`, before `fork` returns there.
/// Async-signal-safe: one atomic increment.
extern "C" fn in_forked_child() {
    FORK_GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// This process's cache: a new, empty one in a forked child.
pub(crate) fn cache() -> &'static Cache {
    ATFORK.call_once(|| {
        // SAFETY: registers a handler that only increments an atomic.
        // Failure (ENOMEM) leaves the slab marker as the detector.
        unsafe { libc::pthread_atfork(None, None, Some(in_forked_child)) };
    });
    loop {
        let current = CACHE.load(Ordering::Acquire);
        let generation = FORK_GENERATION.load(Ordering::Acquire);
        if !current.is_null() {
            // SAFETY: caches are leaked, never freed.
            let c = unsafe { &*current };
            if c.generation == generation && c.slabs[0].get().is_none_or(Slab::intact) {
                return c;
            }
        }
        let fresh = Box::into_raw(Box::new(Cache::new(generation)));
        match CACHE.compare_exchange(current, fresh, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                if !current.is_null() {
                    // SAFETY: `current` belongs to the parent; this is the
                    // child, which now never uses it again.
                    unsafe { (*current).abandon_in_forked_child() };
                }
                // SAFETY: just leaked.
                return unsafe { &*fresh };
            }
            // SAFETY: never published; nothing refers to it.
            Err(_) => drop(unsafe { Box::from_raw(fresh) }),
        }
    }
}

impl Cache {
    fn new(generation: u64) -> Self {
        Cache {
            generation,
            entries: RwLock::new(HashMap::new()),
            slabs: [OnceLock::new(), OnceLock::new()],
            slab_init: Mutex::new(()),
            budgets: Budgets::default(),
            refresher: Refresher::default(),
        }
    }

    /// # Safety
    /// Only in a forked child, on a cache it never uses again. Takes no
    /// lock: a parent thread may have held any of them at the fork.
    unsafe fn abandon_in_forked_child(&self) {
        for slab in &self.slabs {
            if let Some(slab) = slab.get() {
                // SAFETY: forwarded contract.
                unsafe { slab.abandon_in_forked_child() };
            }
        }
    }

    fn slab(&self, secretmem: bool) -> Result<&'static Slab, c_int> {
        // SAFETY: every `Cache` is made by `cache()`, which leaks it (or
        // drops it unpublished, before anything could call this): it is
        // never freed, so extending the borrow to 'static is sound.
        let this: &'static Cache = unsafe { &*(self as *const Cache) };
        let cell = &this.slabs[usize::from(secretmem)];
        if let Some(slab) = cell.get() {
            return Ok(slab);
        }
        let _init = lock(&this.slab_init);
        if let Some(slab) = cell.get() {
            return Ok(slab);
        }
        let slab = Slab::new(secretmem)?;
        let _ = cell.set(slab);
        cell.get().ok_or(status::INTERNAL_ERROR)
    }

    /// The open sessions, for the refresher.
    pub(crate) fn open_sessions(&self) -> Vec<Arc<Session>> {
        read(&self.entries)
            .values()
            .filter_map(|e| match e {
                Entry::Open(s) => Some(s.clone()),
                Entry::Opening(_) => None,
            })
            .collect()
    }

    /// Ends `s` (idle, or its key file changed): out of the map, keys
    /// wiped. The next call for its pair opens a new session.
    pub(crate) fn end(&self, s: &Arc<Session>) {
        {
            let mut entries = write(&self.entries);
            if let Some(Entry::Open(cur)) = entries.get(&s.map_key) {
                if Arc::ptr_eq(cur, s) {
                    entries.remove(&s.map_key);
                }
            }
        }
        s.end_removed();
    }

    /// The session for `key`, opened on this thread if there is none
    /// (§5.2). Returns an active, suspended or (rarely, just ended)
    /// session; the caller checks its key state.
    pub(crate) fn find_or_open(&'static self, op: Op, key: &LookupKey) -> Result<Arc<Session>, c_int> {
        loop {
            let now = clock::now_ns();
            let found = read(&self.entries).get(key.bytes()).cloned();
            match found {
                Some(Entry::Open(s)) => {
                    if s.is_idle(now) {
                        self.end(&s); // §5.5: never used past its idle timeout
                        continue;
                    }
                    s.last_used.store(now, Ordering::Release);
                    return Ok(s);
                }
                Some(Entry::Opening(o)) => {
                    let s = o.wait()?;
                    s.last_used.store(clock::now_ns(), Ordering::Release);
                    return Ok(s);
                }
                None => {
                    if let Some(result) = self.open(op, key, now) {
                        return result;
                    }
                }
            }
        }
    }

    /// Opens the session for `key`. `None`: another thread got there
    /// first; look again.
    fn open(&'static self, op: Op, key: &LookupKey, start: u64) -> Option<Result<Arc<Session>, c_int>> {
        let _policy = policy::snapshot_for_call(); // one policy for the whole open, provider walk included
        let service = key.service();
        let settings = match policy::session_settings() {
            Ok(s) => s,
            Err(e) => {
                log::error!("hkdfguard: {} can't open a session for service \"{service}\": {e}", op_name(op));
                audit::operation_failed(op, &service, status::POLICY_INVALID);
                return Some(Err(status::POLICY_INVALID));
            }
        };

        // Claim the pair, evicting idle sessions first so they hold no place.
        let opening = Arc::new(Opening::default());
        let evicted: Vec<Arc<Session>> = {
            let mut entries = write(&self.entries);
            if entries.contains_key(key.bytes()) {
                return None;
            }
            let idle: Vec<Box<[u8]>> = entries
                .iter()
                .filter_map(|(k, e)| match e {
                    Entry::Open(s) if s.is_idle(start) => Some(k.clone()),
                    _ => None,
                })
                .collect();
            let evicted: Vec<Arc<Session>> = idle
                .iter()
                .filter_map(|k| match entries.remove(k) {
                    Some(Entry::Open(s)) => Some(s),
                    _ => None,
                })
                .collect();
            if entries.len() >= settings.max_sessions as usize {
                drop(entries);
                for s in &evicted {
                    s.end_removed();
                }
                return Some(Err(status::SESSION_LIMIT_REACHED));
            }
            entries.insert(key.bytes().into(), Entry::Opening(opening.clone()));
            evicted
        };
        for s in &evicted {
            s.end_removed();
        }

        // If the reveal unwinds (a panic, caught at the ABI as
        // INTERNAL_ERROR), the claim must not outlive it: waiters would
        // block forever and the pair could never be opened again (§5.2).
        let claim = Claim { cache: self, map_key: key.bytes(), opening: &opening };
        let result = self.reveal_new(op, service, key.path(), key.bytes().into(), &settings, start).map(Arc::new);
        std::mem::forget(claim); // returned normally: settled below
        {
            let mut entries = write(&self.entries);
            match &result {
                Ok(s) => entries.insert(key.bytes().into(), Entry::Open(s.clone())),
                Err(_) => entries.remove(key.bytes()),
            };
        }
        opening.finish(result.clone());
        if result.is_ok() {
            self.refresher.kick(self);
        }
        Some(result)
    }

    /// §5.2 steps 3-8 for a new session.
    fn reveal_new(
        &'static self,
        op: Op,
        service: String,
        path: PathBuf,
        map_key: Box<[u8]>,
        settings: &SessionSettings,
        start: u64,
    ) -> Result<Session, c_int> {
        let (payload, file_id) = read_key_file(op, &path)?;

        // Protected memory: the ordinary slab always (its header holds the
        // process keys), the secretmem one when the policy asks. A slab
        // that can't be mapped as required is a failed open, audited as
        // the lock failure below is.
        let slab_for = |secretmem: bool| {
            self.slab(secretmem).inspect_err(|&code| audit::operation_failed(op, &service, code))
        };
        let header = slab_for(false)?;
        let slab = if settings.use_secretmem { slab_for(true)? } else { header };
        for s in [header, slab] {
            if !s.is_locked() {
                if let Err(e) = s.lock() {
                    let reason = errno_name(e.raw_os_error());
                    if settings.require_locked_memory {
                        log::error!(
                            "hkdfguard: refusing to open a session for service \"{service}\": its keys could not be locked \
                             into RAM (mlock: {e}); raise RLIMIT_MEMLOCK, or set session.require_locked_memory = false"
                        );
                        audit::operation_failed(op, &service, status::MEMORY_PROTECTION_FAILED);
                        return Err(status::MEMORY_PROTECTION_FAILED);
                    }
                    audit::session_memory_unlocked(op, &service, &path, reason);
                }
            }
        }
        let slot = slab.alloc().ok_or(status::SESSION_LIMIT_REACHED)?;

        if let Err(code) = reveal_into(&slot, 0, &service, payload.as_slice()) {
            log::error!("hkdfguard: {} could not reveal the DEK for service \"{service}\": {}", op_name(op), result_name(code));
            audit::operation_failed(op, &service, code);
            return Err(code);
        }
        // SAFETY: region 0 was just written by this thread; the slot is not
        // yet shared.
        let (dek, chacha) = unsafe { (&(*slot.region(0)).dek, &(*slot.region(0)).chacha) };
        let commit = keys::commit(header.process_key(), dek);
        let budgets = [
            self.budgets.get(keys::budget_id(header.budget_key(), dek)),
            self.budgets.get(keys::budget_id(header.budget_key(), chacha)),
        ];
        let memory_protection = slab.protection_bits();
        let refresh_ns = u64::from(settings.refresh_seconds) * NS_PER_SEC;

        audit::session_opened(&audit::SessionOpened {
            op,
            service: &service,
            key_file: &path,
            payload: payload.as_slice(),
            refresh_seconds: settings.refresh_seconds,
            max_refresh_failures: settings.max_refresh_failures,
            idle_seconds: settings.idle_seconds,
            memory_protection,
        });
        Ok(Session {
            service,
            path,
            map_key,
            slot,
            memory_protection,
            commit,
            budgets,
            keys: RwLock::new(KeyState {
                status: Status::Active,
                active: 0,
                last_reveal: start,
                refresh_ns,
                max_failures: settings.max_refresh_failures,
            }),
            sched: Mutex::new(Schedule {
                payload: Zeroizing::new(payload.as_slice().to_vec()),
                file_id,
                next_due: start.saturating_add(refresh_ns),
                in_flight: false,
                timed_out: false,
                deadline: 0,
                refresh_ns,
                ended: false,
            }),
            last_used: AtomicU64::new(start),
            idle_ns: AtomicU64::new(u64::from(settings.idle_seconds) * NS_PER_SEC),
            failures: AtomicU32::new(0),
            last_result: AtomicI32::new(RESULT_TIMEOUT),
            auth_audit: Mutex::new(AuthAudit { pending: 0, last: None }),
        })
    }

    pub(crate) fn commit_of(&self, s: &Session, dek: &[u8; 32]) -> Option<bool> {
        let header = self.slabs[0].get()?;
        Some(keys::ct_eq(&keys::commit(header.process_key(), dek), &s.commit))
    }
}

/// A pair claimed by [`Cache::open`] while its reveal runs. Dropped only
/// if the reveal unwinds: it then releases the claim as a failed open
/// does -- out of the map, every waiter given `INTERNAL_ERROR` -- so the
/// next call tries again. Holds no lock while the reveal runs.
struct Claim<'a> {
    cache: &'a Cache,
    map_key: &'a [u8],
    opening: &'a Arc<Opening>,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        {
            let mut entries = write(&self.cache.entries);
            if matches!(entries.get(self.map_key), Some(Entry::Opening(o)) if Arc::ptr_eq(o, self.opening)) {
                entries.remove(self.map_key);
            }
        }
        self.opening.finish(Err(status::INTERNAL_ERROR));
    }
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Encrypt => "hkdfguard_encrypt",
        Op::Decrypt => "hkdfguard_decrypt",
        _ => "a session refresh",
    }
}

fn errno_name(errno: Option<i32>) -> &'static str {
    match errno {
        Some(libc::ENOMEM) => "ENOMEM",
        Some(libc::EPERM) => "EPERM",
        Some(libc::EAGAIN) => "EAGAIN",
        Some(libc::EINVAL) => "EINVAL",
        _ => "UNKNOWN",
    }
}

/// Reads a session's key file with every check `hkdfguard_open_file`
/// makes, audited as it audits, under `op`.
pub(crate) fn read_key_file(op: Op, path: &Path) -> Result<(crate::secure_file::SecretBuffer, FileId), c_int> {
    #[cfg(any(test, hkdfguard_test_paths))]
    seam::KEY_FILE_READS.fetch_add(1, Ordering::SeqCst);
    let trust = match crate::security_model::Trust::current() {
        Ok(trust) => trust,
        Err(e) => {
            log::error!("hkdfguard: {} can't decide whose key files to trust: {e}", op_name(op));
            audit::policy_refused(op, e.status_code(), Some(path));
            return Err(e.status_code());
        }
    };
    match key_file::read_identified(path, &trust) {
        Ok(read) => {
            if trust.model() == crate::security_model::SecurityModel::Developer {
                audit::developer_model_key_file(op, path);
            }
            Ok(read)
        }
        Err(e) => {
            log::error!(
                "hkdfguard: {} refused key file {}: {}",
                op_name(op),
                audit::quote(path.as_os_str().as_encoded_bytes()),
                e.describe()
            );
            let code = e.status_code();
            if code == status::FILE_PLAINTEXT_KEY {
                audit::plaintext_key_file(op, path);
            } else {
                audit::key_file_refused(op, path, code);
            }
            Err(code)
        }
    }
}

/// The protected reveal (§7.4) into region `region` of `slot`: `K_wrap`
/// is produced in the slot's PRF scratch, the DEK decrypted in place in
/// the region, `K_chacha` derived beside it. On failure the region and
/// scratch are wiped. The caller is the one reveal running for the slot.
pub(crate) fn reveal_into(slot: &Slot, region: usize, service: &str, payload: &[u8]) -> Result<(), c_int> {
    #[cfg(any(test, hkdfguard_test_paths))]
    seam::REVEALS.fetch_add(1, Ordering::SeqCst);
    #[cfg(any(test, hkdfguard_test_paths))]
    if seam::PANIC_IN_REVEAL.load(Ordering::SeqCst) {
        panic!("test seam: a reveal panicked");
    }
    // SAFETY: the scratch and the staging region are written only by the
    // one reveal running for this slot (the caller), and nothing reads
    // them meanwhile; the active region, which calls read, is the other.
    let (prf, keys) = unsafe { (&mut *slot.prf(), &mut *slot.region(region)) };
    let result = crate::crypto::unwrap_into(service, payload, prf, &mut keys.dek).map_err(|e| e.status_code());
    slot.wipe_prf();
    if let Err(code) = result {
        slot.wipe_region(region);
        return Err(code);
    }
    #[cfg(any(test, hkdfguard_test_paths))]
    if seam::SUBSTITUTE_DEK.load(Ordering::SeqCst) {
        keys.dek[0] ^= 0x01;
    }
    super::format::derive_chacha_key(&keys.dek, &mut keys.chacha);
    Ok(())
}

/// Counters, and DEK substitution (§11.3). Compiled only into test builds.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod seam {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    pub(crate) static KEY_FILE_READS: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static REVEALS: AtomicUsize = AtomicUsize::new(0);
    /// Every reveal after this is set yields a different DEK.
    pub(crate) static SUBSTITUTE_DEK: AtomicBool = AtomicBool::new(false);
    /// Every reveal after this is set panics.
    pub(crate) static PANIC_IN_REVEAL: AtomicBool = AtomicBool::new(false);
}

#[cfg(test)]
impl Cache {
    /// Ends every session and forgets every budget: a clean cache for the
    /// next test (they are serial). Slabs are kept, so locked memory isn't
    /// mapped again for each test.
    pub(crate) fn reset_for_tests(&self) {
        let all: Vec<Entry> = write(&self.entries).drain().map(|(_, e)| e).collect();
        for e in all {
            if let Entry::Open(s) = e {
                s.end_removed();
            }
        }
        self.budgets.clear();
    }

    /// The session for a pair, if open, without touching it.
    pub(crate) fn peek_for_tests(&self, service: &str, path: &[u8]) -> Option<Arc<Session>> {
        match read(&self.entries).get(LookupKey::new(service.as_bytes(), path).bytes()) {
            Some(Entry::Open(s)) => Some(s.clone()),
            _ => None,
        }
    }

    pub(crate) fn slab_for_tests(&self, secretmem: bool) -> Option<&Slab> {
        self.slabs[usize::from(secretmem)].get()
    }
}
