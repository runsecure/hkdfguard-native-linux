//! Implicit sessions (docs/specs/aead-sessions-v1.md §5, §6): one per
//! (normalized service, key file path), holding that key file's DEK and
//! `K_chacha` in a protected slot. Wrapped-key sessions (§16, ADR-0005)
//! are the same, one per (normalized service, payload bytes), in a map and
//! slots of their own: a lookup of one kind never finds the other.
//!
//! - **Lookup** hashes the service and path bytes, built in a stack buffer:
//!   a hit allocates nothing, reads no file and reaches no provider. (A
//!   relative path adds one `stat(".")`: its session is per working
//!   directory, see [`LookupKey`].)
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
use super::slab::{Chunks, Slab, Slot};
use crate::audit::{self, Op};
use crate::dek_age;
use crate::error::status;
use crate::key_file::{self, FileId};
use crate::policy::{self, AgeLimits, SessionSettings};
use crate::wall_clock;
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
/// `last_result` for a refresh attempt whose process credentials are no
/// longer the session's identity (§5.4): failed as `KEK_ACCESS_DENIED`.
pub(crate) const RESULT_IDENTITY_CHANGED: c_int = c_int::MIN + 2;

pub(crate) fn result_name(code: c_int) -> &'static str {
    match code {
        RESULT_TIMEOUT => "TIMEOUT",
        RESULT_DEK_MISMATCH => "DEK_MISMATCH",
        RESULT_IDENTITY_CHANGED => "IDENTITY_CHANGED",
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
// The caller's identity (spec §5.1, ADR-0003 decision 9).
// ---------------------------------------------------------------------

/// Supplementary groups read on the stack; more than this (rare) are read
/// into a heap buffer instead.
const INLINE_GROUPS: usize = 64;

/// Who a session was opened for: every check a reveal makes (key-file
/// trust, the KEK's provider rules, TPM authValue group access) depends on
/// it, so a session is never used by another identity. Not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub euid: u32,
    pub egid: u32,
    /// Sorted, without duplicates.
    pub groups: Box<[u32]>,
}

/// The calling thread's identity, as read for one call: on the stack for
/// up to [`INLINE_GROUPS`] groups, so a cache hit allocates nothing.
pub(crate) struct CallerIdentity {
    euid: u32,
    egid: u32,
    inline: [u32; INLINE_GROUPS],
    heap: Vec<u32>, // used instead of `inline` when non-empty
    count: usize,
}

impl CallerIdentity {
    /// `(geteuid(), getegid(), getgroups())`, the groups sorted and
    /// deduplicated. `INTERNAL_ERROR` if the groups can't be read.
    pub(crate) fn current() -> Result<Self, c_int> {
        #[cfg(any(test, hkdfguard_test_paths))]
        if let Some(id) = seam::identity() {
            return Ok(Self::of(&id));
        }
        // SAFETY: geteuid/getegid take no arguments and cannot fail.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut id = CallerIdentity { euid, egid, inline: [0; INLINE_GROUPS], heap: Vec::new(), count: 0 };
        // SAFETY: `inline` is writable for INLINE_GROUPS gid_t (u32) values.
        let n = unsafe { libc::getgroups(INLINE_GROUPS as c_int, id.inline.as_mut_ptr()) };
        if n >= 0 {
            id.count = n as usize;
        } else {
            // More groups than fit inline (EINVAL); they may change between
            // the size query and the read, so retry until a read fits.
            loop {
                // SAFETY: a size query: getgroups(0, NULL) writes nothing.
                let want = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
                let want = usize::try_from(want).map_err(|_| status::INTERNAL_ERROR)?;
                id.heap = vec![0; want.max(1)];
                // SAFETY: `heap` is writable for its length in gid_t values.
                let n = unsafe { libc::getgroups(id.heap.len() as c_int, id.heap.as_mut_ptr()) };
                if n >= 0 {
                    id.heap.truncate(n as usize);
                    id.count = n as usize;
                    break;
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
                    return Err(status::INTERNAL_ERROR);
                }
            }
        }
        let groups = if id.heap.is_empty() { &mut id.inline[..id.count] } else { &mut id.heap[..] };
        groups.sort_unstable();
        id.count = dedup_sorted(groups);
        id.heap.truncate(id.count);
        Ok(id)
    }

    fn groups(&self) -> &[u32] {
        if self.heap.is_empty() {
            &self.inline[..self.count]
        } else {
            &self.heap[..self.count]
        }
    }

    pub(crate) fn matches(&self, id: &Identity) -> bool {
        self.euid == id.euid && self.egid == id.egid && self.groups() == &id.groups[..]
    }

    #[cfg(any(test, hkdfguard_test_paths))]
    fn of(id: &Identity) -> Self {
        let mut c = CallerIdentity { euid: id.euid, egid: id.egid, inline: [0; INLINE_GROUPS], heap: Vec::new(), count: id.groups.len() };
        if id.groups.len() <= INLINE_GROUPS {
            c.inline[..id.groups.len()].copy_from_slice(&id.groups);
        } else {
            c.heap = id.groups.to_vec();
        }
        c
    }
}

/// Moves the distinct values of a sorted slice to its front; returns how
/// many there are.
fn dedup_sorted(v: &mut [u32]) -> usize {
    let mut kept = 0;
    for i in 0..v.len() {
        if kept == 0 || v[i] != v[kept - 1] {
            v[kept] = v[i];
            kept += 1;
        }
    }
    kept
}

/// Whether the process's credentials still are `id`: a refresh attempt
/// runs with them, so it may re-check the session only if they are (§5.4).
/// An identity that can't be read is not a match.
pub(crate) fn process_runs_as(id: &Identity) -> bool {
    CallerIdentity::current().is_ok_and(|c| c.matches(id))
}

// ---------------------------------------------------------------------
// The lookup key.
// ---------------------------------------------------------------------

const IDENTITY_FIXED: usize = 12; // euid, egid, group count
/// What a relative path's key ends with: `0x00 || st_dev || st_ino` of the
/// working directory.
const CWD_SUFFIX: usize = 1 + 8 + 8;
const KEY_INLINE: usize = IDENTITY_FIXED + 4 * INLINE_GROUPS + crate::MAX_SERVICE_LEN + 1 + crate::MAX_PATH_BYTES + CWD_SUFFIX;

/// `euid || egid || n || group[0..n] || lowercase(service) || 0x00 || path`
/// (the integers 32-bit little-endian), on the stack unless the caller has
/// more than [`INLINE_GROUPS`] groups. The identity has a fixed-size
/// prefix that gives its length, and neither the service nor the path can
/// hold a NUL, so the concatenation is unambiguous.
///
/// A relative path is followed by `0x00 || st_dev || st_ino` of the
/// working directory it is relative to (64-bit little-endian): the same
/// spelling names another file once the process has changed directory, and
/// must then find another session, not the DEK of the file it named
/// before. An absolute path has no suffix, and its lookup touches no file.
pub(crate) struct LookupKey {
    inline: [u8; KEY_INLINE],
    heap: Vec<u8>, // used instead of `inline` when non-empty
    len: usize,
    service_at: usize,
    service_len: usize,
    path_len: usize,
    /// A wrapped-key session's key: the payload's bytes stand where the
    /// path does (and may hold NULs; they end the key, so it is still
    /// unambiguous), with no working-directory suffix.
    wrapped: bool,
}

// The payload is no longer than a path, so a wrapped-key key fits inline.
const _: () = assert!(crate::crypto::MAX_WRAPPED_LEN <= crate::MAX_PATH_BYTES);

/// The working directory's device and inode, for a relative path's key:
/// one `stat(".")`, no allocation. Zeroes if it can't be read -- no session
/// is ever opened under them, since reading the key file then fails too
/// (it resolves the path from the same directory).
fn working_directory_id() -> (u64, u64) {
    // SAFETY: `stat` is plain data, valid when zeroed.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a valid, writable `stat`.
    if unsafe { libc::stat(c".".as_ptr(), &mut st) } != 0 {
        return (0, 0);
    }
    (st.st_dev as u64, st.st_ino as u64)
}

impl LookupKey {
    /// `service` must already be valid (`cstr_service_bytes`), `path`
    /// non-empty and NUL-free (`cstr_path_bytes`).
    pub(crate) fn new(identity: &CallerIdentity, service: &[u8], path: &[u8]) -> Self {
        let groups = identity.groups();
        let service_at = IDENTITY_FIXED + 4 * groups.len();
        let relative = path.first() != Some(&b'/');
        let len = service_at + service.len() + 1 + path.len() + if relative { CWD_SUFFIX } else { 0 };
        let mut key = LookupKey {
            inline: [0u8; KEY_INLINE],
            heap: Vec::new(),
            len,
            service_at,
            service_len: service.len(),
            path_len: path.len(),
            wrapped: false,
        };
        if len > KEY_INLINE {
            key.heap = vec![0u8; len];
        }
        let buf = if key.heap.is_empty() { &mut key.inline[..len] } else { &mut key.heap[..] };
        buf[0..4].copy_from_slice(&identity.euid.to_le_bytes());
        buf[4..8].copy_from_slice(&identity.egid.to_le_bytes());
        buf[8..12].copy_from_slice(&(groups.len() as u32).to_le_bytes());
        for (i, g) in groups.iter().enumerate() {
            buf[IDENTITY_FIXED + 4 * i..IDENTITY_FIXED + 4 * i + 4].copy_from_slice(&g.to_le_bytes());
        }
        for (dst, src) in buf[service_at..].iter_mut().zip(service) {
            *dst = src.to_ascii_lowercase();
        }
        buf[service_at + service.len()] = 0;
        let path_at = service_at + service.len() + 1;
        buf[path_at..path_at + path.len()].copy_from_slice(path);
        if relative {
            let (dev, ino) = working_directory_id();
            let at = path_at + path.len();
            buf[at] = 0;
            buf[at + 1..at + 9].copy_from_slice(&dev.to_le_bytes());
            buf[at + 9..at + 17].copy_from_slice(&ino.to_le_bytes());
        }
        key
    }

    /// A wrapped-key session's key (§16.3): `euid || egid || n || groups ||
    /// lowercase(service) || 0x00 || payload`. `service` must already be
    /// valid, `payload` 1..=`MAX_WRAPPED_LEN` bytes. The payload is copied
    /// here once, and everything after reads this copy, never the caller's.
    pub(crate) fn wrapped(identity: &CallerIdentity, service: &[u8], payload: &[u8]) -> Self {
        let groups = identity.groups();
        let service_at = IDENTITY_FIXED + 4 * groups.len();
        let len = service_at + service.len() + 1 + payload.len();
        let mut key = LookupKey {
            inline: [0u8; KEY_INLINE],
            heap: Vec::new(),
            len,
            service_at,
            service_len: service.len(),
            path_len: payload.len(),
            wrapped: true,
        };
        if len > KEY_INLINE {
            key.heap = vec![0u8; len];
        }
        let buf = if key.heap.is_empty() { &mut key.inline[..len] } else { &mut key.heap[..] };
        buf[0..4].copy_from_slice(&identity.euid.to_le_bytes());
        buf[4..8].copy_from_slice(&identity.egid.to_le_bytes());
        buf[8..12].copy_from_slice(&(groups.len() as u32).to_le_bytes());
        for (i, g) in groups.iter().enumerate() {
            buf[IDENTITY_FIXED + 4 * i..IDENTITY_FIXED + 4 * i + 4].copy_from_slice(&g.to_le_bytes());
        }
        for (dst, src) in buf[service_at..].iter_mut().zip(service) {
            *dst = src.to_ascii_lowercase();
        }
        buf[service_at + service.len()] = 0;
        buf[service_at + service.len() + 1..].copy_from_slice(payload);
        key
    }

    /// The payload of a wrapped-key session's key.
    fn payload(&self) -> &[u8] {
        let at = self.service_at + self.service_len + 1;
        &self.bytes()[at..at + self.path_len]
    }

    /// Whether the path copied into the key is the NUL-free string that
    /// was measured: the copy is the second read of the caller's buffer
    /// (`cstr_path_bytes` scanned it for its terminator), and a NUL
    /// written into it in between would end the path early for the file
    /// calls while the key still held the rest. Everything after this
    /// reads the key's copy.
    pub(crate) fn path_is_whole(&self) -> bool {
        let path_at = self.service_at + self.service_len + 1;
        !self.bytes()[path_at..path_at + self.path_len].contains(&0)
    }

    fn bytes(&self) -> &[u8] {
        if self.heap.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.heap
        }
    }

    fn identity(&self) -> Identity {
        let b = self.bytes();
        let word = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let n = (self.service_at - IDENTITY_FIXED) / 4;
        Identity { euid: word(0), egid: word(4), groups: (0..n).map(|i| word(IDENTITY_FIXED + 4 * i)).collect() }
    }

    fn service(&self) -> String {
        String::from_utf8_lossy(&self.bytes()[self.service_at..self.service_at + self.service_len]).into_owned() // ASCII: validated
    }

    fn path(&self) -> PathBuf {
        let path_at = self.service_at + self.service_len + 1;
        PathBuf::from(std::ffi::OsStr::from_bytes(&self.bytes()[path_at..path_at + self.path_len]))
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
    /// The `[payloads]` age limits from the policy read at open or by the
    /// last successful refresh (§17.4).
    pub ages: AgeLimits,
}

impl KeyState {
    /// Hard expiry (§5.6): no successful reveal for R × (F + 1).
    pub(crate) fn expired(&self, now: u64) -> bool {
        self.max_failures > 0
            && now.saturating_sub(self.last_reveal) > self.refresh_ns.saturating_mul(u64::from(self.max_failures) + 1)
    }
}

/// Where a session's DEK comes from.
pub(crate) enum Source {
    /// A key file (§5): its path, and its identity at open, for change
    /// detection.
    KeyFile { path: PathBuf, file_id: FileId },
    /// A payload the caller passes (§16): the SHA-256 of it, which its
    /// audit records name.
    Payload { sha256: [u8; 32] },
}

impl Source {
    pub(crate) fn audit(&self) -> audit::KeySource<'_> {
        match self {
            Source::KeyFile { path, .. } => audit::KeySource::KeyFile(path),
            Source::Payload { sha256 } => audit::KeySource::Payload(sha256),
        }
    }

    pub(crate) fn is_wrapped(&self) -> bool {
        matches!(self, Source::Payload { .. })
    }
}

/// The refresher's state for one session.
pub(crate) struct Schedule {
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
    /// Who opened it (§5.1): its only user, and whom refreshes check for.
    pub identity: Identity,
    pub service: String,
    pub source: Source,
    /// The payload the session reveals from: a key file's bytes at open,
    /// or the caller's payload. Public; wiped when the session goes.
    pub payload: Zeroizing<Vec<u8>>,
    /// The payload's authenticated `dek_created_at` (§17.1). Fixed: a
    /// refresh reveals the same payload, and a changed key file ends the
    /// session.
    pub dek_created_at: u64,
    map_key: Box<[u8]>,
    pub slot: Slot,
    #[cfg_attr(not(test), allow(dead_code))] // recorded in event 1008; read by tests
    pub memory_protection: u32,
    commit: [u8; 32],
    /// Each algorithm's key's budget-registry index, and the entry, taken
    /// at the session's first encryption with it: a session that only
    /// decrypts makes none. Given back when the session is dropped.
    budget_ids: [[u8; 32]; 2],
    budgets: [OnceLock<Arc<Budget>>; 2],
    registry: &'static Budgets,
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

    /// The budget of `algorithm`'s key, taken from the registry at the
    /// first call (one lock per session and algorithm, not per encryption).
    pub(crate) fn budget(&self, algorithm: Algorithm) -> &Budget {
        let i = algorithm.index();
        self.budgets[i].get_or_init(|| self.registry.get(self.budget_ids[i]))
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
        self.audit_as(|| audit::session_suspended(
            op,
            &self.service,
            self.source.audit(),
            audit::SuspendReason::Expired,
            self.failures.load(Ordering::Acquire),
            result_name(self.last_result.load(Ordering::Acquire)),
        ));
    }

    /// Runs `f`, whose audit records are written on this session's behalf,
    /// naming its identity (`session_euid`, `session_egid`; §10).
    pub(crate) fn audit_as<R>(&self, f: impl FnOnce() -> R) -> R {
        audit::with_session_identity(self.identity.euid, self.identity.egid, f)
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
            self.audit_as(|| {
                audit::session_suspended(
                    Op::SessionRefresh,
                    &self.service,
                    self.source.audit(),
                    audit::SuspendReason::RefreshFailures,
                    failures,
                    result_name(code),
                )
            });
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
            audit::decrypt_auth_failures(&self.service, self.source.audit(), algorithm.name(), failures);
        }
    }
}

impl Drop for Session {
    /// The session's last reference is gone: it gives back its budget
    /// entries, which go too if no other session holds them and they have
    /// counted little (see [`Budgets::release`]).
    fn drop(&mut self) {
        for (id, budget) in self.budget_ids.iter().zip(&mut self.budgets) {
            if let Some(held) = budget.take() {
                self.registry.release(id, held);
            }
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
    /// Wrapped-key sessions (§16), counted apart from `entries`.
    wrapped: RwLock<HashMap<Box<[u8]>, Entry>>,
    /// [ordinary, secretmem]. The ordinary slab's header holds the
    /// process's commitment and budget keys.
    slabs: [OnceLock<Slab>; 2],
    /// Wrapped-key sessions' slots, [ordinary, secretmem] (§16.8).
    chunks: [Chunks; 2],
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
            wrapped: RwLock::new(HashMap::new()),
            slabs: [OnceLock::new(), OnceLock::new()],
            chunks: [Chunks::default(), Chunks::default()],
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
        for chunks in &self.chunks {
            // SAFETY: forwarded contract.
            unsafe { chunks.abandon_in_forked_child() };
        }
    }

    fn this(&self) -> &'static Cache {
        // SAFETY: every `Cache` is made by `cache()`, which leaks it (or
        // drops it unpublished, before anything could call this): it is
        // never freed, so extending the borrow to 'static is sound.
        unsafe { &*(self as *const Cache) }
    }

    /// The map sessions of `key`'s kind live in.
    fn map(&self, wrapped: bool) -> &RwLock<HashMap<Box<[u8]>, Entry>> {
        if wrapped {
            &self.wrapped
        } else {
            &self.entries
        }
    }

    fn slab(&self, secretmem: bool) -> Result<&'static Slab, c_int> {
        let this = self.this();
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
        let mut open = Vec::new();
        for map in [&self.entries, &self.wrapped] {
            open.extend(read(map).values().filter_map(|e| match e {
                Entry::Open(s) => Some(s.clone()),
                Entry::Opening(_) => None,
            }));
        }
        open
    }

    /// Ends `s` (idle, released, or its key file changed): out of the map,
    /// keys wiped. The next call for its key opens a new session.
    pub(crate) fn end(&self, s: &Arc<Session>) {
        {
            let mut entries = write(self.map(s.source.is_wrapped()));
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
            let found = read(self.map(key.wrapped)).get(key.bytes()).cloned();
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
        // Each kind counts only its own (§16.7).
        let limit = if key.wrapped { settings.max_wrapped_sessions } else { settings.max_sessions };
        let opening = Arc::new(Opening::default());
        let evicted: Vec<Arc<Session>> = {
            let mut entries = write(self.map(key.wrapped));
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
            if entries.len() >= limit as usize {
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
        let claim = Claim { map: self.map(key.wrapped), map_key: key.bytes(), opening: &opening };
        let result = self.reveal_new(op, key, service, &settings, start).map(Arc::new);
        std::mem::forget(claim); // returned normally: settled below
        {
            let mut entries = write(self.map(key.wrapped));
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

    /// §5.2 steps 3-8 for a new session; §16.4 for a wrapped-key one.
    fn reveal_new(&'static self, op: Op, key: &LookupKey, service: String, settings: &SessionSettings, start: u64) -> Result<Session, c_int> {
        let (payload, source) = if key.wrapped {
            let payload = key.payload();
            // Every structural check unwrap makes, before any memory is
            // taken or provider reached (§16.4 step 3).
            if let Err(e) = crate::payload::Payload::from_bytes(payload) {
                let code = e.status_code();
                log::error!("hkdfguard: {} was given a payload for service \"{service}\" that {}", op_name(op), result_name(code));
                audit::operation_failed(op, &service, code);
                return Err(code);
            }
            let sha256 = <sha2::Sha256 as sha2::Digest>::digest(payload).into();
            (Zeroizing::new(payload.to_vec()), Source::Payload { sha256 })
        } else {
            let path = key.path();
            let (payload, file_id) = read_key_file(op, &path)?;
            (Zeroizing::new(payload.as_slice().to_vec()), Source::KeyFile { path, file_id })
        };

        // Protected memory: the ordinary slab always (its header holds the
        // process keys), the secretmem one when the policy asks. A slab
        // that can't be mapped as required is a failed open, audited as
        // the lock failure below is.
        let slab_for = |secretmem: bool| {
            self.slab(secretmem).inspect_err(|&code| audit::operation_failed(op, &service, code))
        };
        let header = slab_for(false)?;
        // A wrapped-key session's slot is in a chunk (§16.8), mapped now
        // if every mapped one is full.
        let (slot, slab) = if source.is_wrapped() {
            let secretmem = usize::from(settings.use_secretmem);
            self.this().chunks[secretmem].alloc(settings.use_secretmem).inspect_err(|&code| {
                if code != status::SESSION_LIMIT_REACHED {
                    audit::operation_failed(op, &service, code);
                }
            })?
        } else {
            let slab = if settings.use_secretmem { slab_for(true)? } else { header };
            (slab.alloc().ok_or(status::SESSION_LIMIT_REACHED)?, slab)
        };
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
                    audit::session_memory_unlocked(op, &service, source.audit(), reason);
                }
            }
        }

        let dek_created_at = match reveal_into(&slot, 0, &service, payload.as_slice()) {
            Ok(t) => t,
            Err(code) => {
                log::error!("hkdfguard: {} could not reveal the DEK for service \"{service}\": {}", op_name(op), result_name(code));
                audit::operation_failed(op, &service, code);
                return Err(code);
            }
        };
        // The age limits (§17.4): an expired DEK is never cached. The
        // encrypt limit is the call's to apply, once the session is open.
        if let Err(refusal) = dek_age::check(&settings.ages, dek_created_at, wall_clock::now_secs(), false) {
            slot.wipe_region(0);
            return Err(dek_age::refuse(
                &dek_age::Refused {
                    op,
                    service: &service,
                    source: Some(source.audit()),
                    payload: payload.as_slice(),
                    dek_created_at,
                    session_ended: false,
                },
                &settings.ages,
                refusal,
            ));
        }
        // SAFETY: region 0 was just written by this thread; the slot is not
        // yet shared.
        let (dek, chacha) = unsafe { (&(*slot.region(0)).dek, &(*slot.region(0)).chacha) };
        let commit = keys::commit(header.process_key(), dek);
        let budget_ids = [keys::budget_id(header.budget_key(), dek), keys::budget_id(header.budget_key(), chacha)];
        let memory_protection = slab.protection_bits();
        let refresh_ns = u64::from(settings.refresh_seconds) * NS_PER_SEC;

        audit::session_opened(&audit::SessionOpened {
            op,
            service: &service,
            source: source.audit(),
            payload: payload.as_slice(),
            refresh_seconds: settings.refresh_seconds,
            max_refresh_failures: settings.max_refresh_failures,
            idle_seconds: settings.idle_seconds,
            memory_protection,
        });
        Ok(Session {
            identity: key.identity(),
            service,
            source,
            payload,
            dek_created_at,
            map_key: key.bytes().into(),
            slot,
            memory_protection,
            commit,
            budget_ids,
            budgets: [OnceLock::new(), OnceLock::new()],
            registry: &self.this().budgets,
            keys: RwLock::new(KeyState {
                status: Status::Active,
                active: 0,
                last_reveal: start,
                refresh_ns,
                max_failures: settings.max_refresh_failures,
                ages: settings.ages,
            }),
            sched: Mutex::new(Schedule {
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

    /// Ends the caller's wrapped-key session for `key`, if there is one
    /// (§16.2.4): out of the map, then waits for the calls using it and
    /// wipes it. Never waits for a refresh attempt: one in flight is
    /// abandoned, and the slot freed when it returns. A session still
    /// being opened is left to open.
    pub(crate) fn release(&self, key: &LookupKey) {
        debug_assert!(key.wrapped);
        let removed = {
            let mut entries = write(&self.wrapped);
            match entries.get(key.bytes()) {
                Some(Entry::Open(_)) => match entries.remove(key.bytes()) {
                    Some(Entry::Open(s)) => Some(s),
                    _ => None,
                },
                _ => None,
            }
        };
        if let Some(s) = removed {
            s.end_removed();
        }
    }

    /// A call found `s`'s DEK refused by an age limit (§17.4): past
    /// `max_age_seconds` (or future-dated) ends the session, as idleness
    /// does, so the next call reopens it and that open is refused; past
    /// only the encrypt limit refuses the encrypt and keeps the session.
    /// Returns the call's status code.
    pub(crate) fn refuse_by_age(&self, op: Op, s: &Arc<Session>, ages: &AgeLimits, refusal: dek_age::Refusal) -> c_int {
        let ended = refusal != dek_age::Refusal::EncryptAge;
        if ended {
            self.end(s);
        }
        dek_age::refuse(
            &dek_age::Refused {
                op,
                service: &s.service,
                source: Some(s.source.audit()),
                payload: s.payload.as_slice(),
                dek_created_at: s.dek_created_at,
                session_ended: ended,
            },
            ages,
            refusal,
        )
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
    map: &'a RwLock<HashMap<Box<[u8]>, Entry>>,
    map_key: &'a [u8],
    opening: &'a Arc<Opening>,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        {
            let mut entries = write(self.map);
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
        Op::EncryptWrapped => "hkdfguard_encrypt_wrapped",
        Op::DecryptWrapped => "hkdfguard_decrypt_wrapped",
        _ => "a session refresh",
    }
}

/// An `mlock` failure as event 1012 names it.
pub(crate) fn errno_name(errno: Option<i32>) -> &'static str {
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
    let roots = match crate::policy::key_file_roots() {
        Ok(roots) => roots,
        Err(e) => {
            log::error!("hkdfguard: {} can't decide where key files may be: {e}", op_name(op));
            audit::policy_refused(op, e.status_code(), Some(path));
            return Err(e.status_code());
        }
    };
    match key_file::read_identified(path, &trust, &roots) {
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
/// Returns the payload's authenticated `dek_created_at`.
pub(crate) fn reveal_into(slot: &Slot, region: usize, service: &str, payload: &[u8]) -> Result<u64, c_int> {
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
    let dek_created_at = match result {
        Ok(t) => t,
        Err(code) => {
            slot.wipe_region(region);
            return Err(code);
        }
    };
    #[cfg(any(test, hkdfguard_test_paths))]
    if seam::SUBSTITUTE_DEK.load(Ordering::SeqCst) {
        keys.dek[0] ^= 0x01;
    }
    super::format::derive_chacha_key(&keys.dek, &mut keys.chacha);
    Ok(dek_created_at)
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

    /// The caller identity override (§11.2 "Caller identity", for tests
    /// that can't change credentials): every call, and every refresh
    /// attempt's check, sees this identity instead of the process's.
    static IDENTITY: std::sync::Mutex<Option<super::Identity>> = std::sync::Mutex::new(None);

    pub(crate) fn set_identity(id: Option<super::Identity>) {
        *IDENTITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = id;
    }

    pub(super) fn identity() -> Option<super::Identity> {
        IDENTITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

#[cfg(test)]
impl Cache {
    /// Ends every session and forgets every budget: a clean cache for the
    /// next test (they are serial). Slabs are kept, so locked memory isn't
    /// mapped again for each test.
    pub(crate) fn reset_for_tests(&self) {
        let mut all: Vec<Entry> = write(&self.entries).drain().map(|(_, e)| e).collect();
        all.extend(write(&self.wrapped).drain().map(|(_, e)| e));
        for e in all {
            if let Entry::Open(s) = e {
                s.end_removed();
            }
        }
        self.budgets.clear();
    }

    /// The session for a pair, if open, without touching it.
    /// (For the calling thread's identity, as a call would look it up.)
    pub(crate) fn peek_for_tests(&self, service: &str, path: &[u8]) -> Option<Arc<Session>> {
        let identity = CallerIdentity::current().expect("the caller's identity");
        match read(&self.entries).get(LookupKey::new(&identity, service.as_bytes(), path).bytes()) {
            Some(Entry::Open(s)) => Some(s.clone()),
            _ => None,
        }
    }

    pub(crate) fn slab_for_tests(&self, secretmem: bool) -> Option<&Slab> {
        self.slabs[usize::from(secretmem)].get()
    }

    /// The caller's wrapped-key session for a payload, if open, without
    /// touching it.
    pub(crate) fn peek_wrapped_for_tests(&self, service: &str, payload: &[u8]) -> Option<Arc<Session>> {
        let identity = CallerIdentity::current().expect("the caller's identity");
        match read(&self.wrapped).get(LookupKey::wrapped(&identity, service.as_bytes(), payload).bytes()) {
            Some(Entry::Open(s)) => Some(s.clone()),
            _ => None,
        }
    }

    /// How many wrapped-key chunks are mapped, of each kind of memory.
    pub(crate) fn chunks_mapped_for_tests(&self) -> usize {
        self.chunks.iter().map(Chunks::mapped).sum()
    }
}
