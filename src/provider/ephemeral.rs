//! Provider 5: Ephemeral Memory-Only KEK.
//!
//! Generates a fresh, cryptographically random 256-bit HMAC KEK per service the
//! first time it is requested, keeps it in memory for the lifetime of the
//! process, and never persists it. Used only when the policy names it.
//!
//! Consequence (logged as a warning when the chain serves a call from it,
//! in `provider::walk_chain`): a process restart makes every DEK wrapped
//! under an ephemeral KEK permanently unrecoverable.
//!
//! ## How the key is protected
//!
//! The key exists only in this process's memory, so this provider protects
//! that memory as far as a library can:
//!
//! - **The process is hardened before the first key is created** (core
//!   dumps off, and on Linux non-dumpable, which also stops same-user
//!   `ptrace` and `/proc/<pid>/mem` -- see `hkdfguard_harden_process`).
//!   Creating a key fails if that can't be done. **And it is checked again
//!   on every use of a key:** the kernel clears the non-dumpable flag when
//!   the process changes credentials, and anything in the process can set
//!   it back. A process found dumpable again is hardened again before the
//!   key is used, or the call fails ([`still_hardened`]). That repairs it
//!   from that call on; it can't undo what was readable in between.
//! - **The keys live in dedicated pages**, mapped once and never
//!   moved or freed: excluded from core dumps, wiped in a forked child, and
//!   locked into RAM where `RLIMIT_MEMLOCK` allows it (so they are never
//!   written to swap). The first two are required: a page that can't be
//!   given them holds no key (Linux 4.14 or later). Only the service-name
//!   index lives on the ordinary heap, and service names are not secret.
//! - **Copies are wiped:** each call's copy of the key zeroes itself on
//!   drop.
//!
//! What that does not cover. While a call runs, the key is also in that
//! call's own memory -- its handle on the heap, the stack -- which is
//! ordinary memory: not locked, and copied by `fork()`. And HMAC leaves
//! values derived from the key (its inner and outer pads) on the stack
//! when it returns, which nothing wipes (see `provider::software_prf`). So
//! the pages' protections are the pages': these traces can reach swap, and
//! a child forked while another thread is inside a call, or before the
//! stack a call used is overwritten, may hold one.
//!
//! Root, or a process with `CAP_SYS_PTRACE`, can still read the key: no
//! software-only key is protected from them.
//!
//! An ephemeral key can only ever be used by the process that created it,
//! so the `hkdfguard` CLI turns this provider off for itself
//! ([`refuse_in_this_process`]): a key it created would be gone when it
//! exits, and nothing it wrapped could ever be unwrapped. Nor do the keys'
//! pages go to a child: they are marked `MADV_WIPEONFORK`, so a child
//! created with `fork()` sees zeroes there.
//!
//! A forked child starts with no ephemeral keys at all. The store's index
//! is ordinary heap memory, which `fork()` copies, so the child would
//! otherwise still believe every service has a key -- in a page that now
//! holds zeroes -- and wrap under an all-zero KEK anyone can reproduce.
//! Each page therefore starts with a marker the kernel's wipe erases
//! ([`KeyPage::intact`]): a store with a page whose marker is gone is a
//! forked child's ([`KeyStore::forget_if_forked`]), whose first call unmaps
//! what it inherited, and whose services are unprovisioned until it creates
//! keys of its own, in pages of its own. The marker, not the process id,
//! decides: a descendant can be given the id its ancestor had, and a child
//! that shares this process's memory (`vfork`, `clone(CLONE_VM)`) has
//! another id but the very same pages, which it must not wipe. An all-zero
//! slot is never handed out as a key either ([`KeyStore::load`]).
//!
//! `fork()` in a process with other threads copies this module's lock in
//! whatever state it was in: a child forked while another thread was
//! inside a call can wait on it for ever. As with any library that takes
//! locks, such a child should `exec`, not call in (see include/hkdfguard.h).

use crate::error::{Error, Result}; // this crate's error type + `Result` alias
use crate::provider::{KekHandle, KekProvider, ProviderType, KEK_LEN}; // the traits/types this module implements
use crate::secure_pages::{MapError, Options, SecurePages}; // the protected pages the keys live in
use std::collections::HashMap; // service name -> slot index
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock}; // guards the store so concurrent calls don't race

const KEY_LEN: usize = KEK_LEN; // one HMAC-SHA-256 key

static PROCESS_KEYS: OnceLock<Arc<Mutex<KeyStore>>> = OnceLock::new();

/// Set by [`refuse_in_this_process`].
static REFUSED: AtomicBool = AtomicBool::new(false);

/// Makes this provider refuse to create a key in this process from now on
/// (see the module docs). Asked only for an existing key, `load_kek`
/// answers "none here", as `kek_exists` does, so a policy that lists a
/// persistent provider ahead of this one keeps working: `create_kek`
/// looks for an existing key along the whole chain before creating one.
pub fn refuse_in_this_process() {
    REFUSED.store(true, Ordering::SeqCst);
}

/// What every key page starts with ([`KeyPage::intact`]). No byte of it is
/// zero, so no part of it survives the kernel's wipe.
const PAGE_MARKER: [u8; KEY_LEN] = [0xA5; KEY_LEN];

/// One page of protected memory (`crate::secure_pages`): [`PAGE_MARKER`],
/// then up to `len / KEY_LEN - 1` keys. Mapped once and never moved, so no
/// copy of a key is ever left behind by a reallocation, and unmapped only
/// by a forked child discarding what it inherited ([`KeyPage::discard`]).
struct KeyPage {
    pages: SecurePages,
}

impl KeyPage {
    fn new() -> Result<Self> {
        // Both pieces of advice are required (`SecurePages` refuses a
        // mapping without them): a page that would be written to a core
        // dump, or copied whole into every forked child -- which may go on
        // to run less trusted code -- holds no key. MADV_WIPEONFORK is
        // also what makes a forked child recognisable at all (`intact`).
        let pages = SecurePages::new(2 * KEY_LEN, Options::default()).map_err(|e| match e {
            MapError::Advise { advice, err } => {
                let purpose = if advice == "MADV_DONTDUMP" {
                    "exclude ephemeral key memory from core dumps"
                } else {
                    "keep ephemeral key memory out of forked child processes (Linux 4.14 or later is needed)"
                };
                Error::Provider(format!("refusing to create an ephemeral key: could not {purpose} (madvise {advice}: {err})"))
            }
            other => Error::Provider(format!("could not map memory for ephemeral keys ({other})")),
        })?;
        if let Err(e) = pages.lock() {
            crate::provider::log_once(
                log::Level::Warn,
                format!(
                    "hkdfguard: could not lock ephemeral key memory into RAM (mlock: {e}); it could be written \
                     to swap. Raise RLIMIT_MEMLOCK (e.g. LimitMEMLOCK= in the systemd unit) to allow it"
                ),
            );
        }
        let mut page = KeyPage { pages };
        *page.block(0) = PAGE_MARKER;
        Ok(page)
    }

    /// How many keys the page holds: every `KEY_LEN`-byte block but the
    /// first, the marker's.
    fn slots(&self) -> usize {
        self.pages.len() / KEY_LEN - 1
    }

    /// Key slot `i`: the block after the marker's, and on from there.
    fn slot(&mut self, i: usize) -> &mut [u8; KEY_LEN] {
        assert!(i < self.slots());
        self.block(i + 1)
    }

    /// The page's `i`th `KEY_LEN`-byte block: the marker (0), then the keys.
    fn block(&mut self, i: usize) -> &mut [u8; KEY_LEN] {
        assert!(i < self.pages.len() / KEY_LEN);
        // SAFETY: `i` is in range, the page is readable and writable for
        // as long as `self.pages` lives, and `&mut self` (behind the
        // store's mutex) makes this the only reference.
        unsafe { &mut *self.pages.base().add(i * KEY_LEN).cast::<[u8; KEY_LEN]>() }
    }

    /// Whether the page still starts with [`PAGE_MARKER`]: that is, whether
    /// this process is the one that mapped it, or shares that one's memory.
    /// In a child made by `fork()` the kernel has replaced the page with
    /// zeroes (`MADV_WIPEONFORK`), marker included.
    fn intact(&mut self) -> bool {
        *self.block(0) == PAGE_MARKER
    }

    /// Wipes the page and unmaps it (`SecurePages`' drop). Wiped first: on
    /// a platform with no `MADV_WIPEONFORK`, a forked child's copy still
    /// holds the parent's keys.
    fn discard(self) {
        drop(self.pages);
    }
}

/// Every ephemeral key in this process.
#[derive(Default)]
struct KeyStore {
    index: HashMap<String, usize>, // service name -> slot number across `pages`
    pages: Vec<KeyPage>,
    used: usize,
    /// The process that first used this store: 0 until then. Consulted only
    /// where pages can't be marked `MADV_WIPEONFORK` (see `forget_if_forked`).
    owner: libc::pid_t,
}

impl KeyStore {
    /// Empties the store if it was filled by another process -- that is, if
    /// this process is a forked child of the one that created its keys (see
    /// the module docs). Called before every use. The inherited pages are
    /// wiped and unmapped rather than reused: `mlock` is not inherited, so
    /// the child's own keys go into pages mapped, locked and marked afresh.
    ///
    /// A forked child is one whose pages the kernel wiped: any page without
    /// its marker. Only where pages can't be marked for that -- not Linux,
    /// where this crate is built for development at most -- does the
    /// process id decide instead.
    fn forget_if_forked(&mut self) {
        // SAFETY: getpid takes no arguments and cannot fail.
        let pid = unsafe { libc::getpid() };
        let wiped = self.pages.iter_mut().any(|page| !page.intact());
        let other_process = cfg!(not(target_os = "linux")) && self.owner != pid;
        if !wiped && !other_process {
            if self.owner == 0 {
                self.owner = pid;
            }
            return;
        }
        if !self.index.is_empty() {
            crate::provider::log_once(
                log::Level::Warn,
                "hkdfguard: this process was forked from one holding ephemeral KEKs; they stay with that \
                 process, so this one has none until it creates its own, and cannot unwrap what the other wrapped"
                    .to_string(),
            );
        }
        self.forget();
        self.owner = pid;
    }

    /// Drops every key: the index, and the pages with their contents.
    fn forget(&mut self) {
        self.index.clear();
        self.used = 0;
        for page in self.pages.drain(..) {
            page.discard();
        }
    }

    fn slot(&mut self, n: usize) -> &mut [u8; KEY_LEN] {
        let per_page = self.pages[0].slots();
        self.pages[n / per_page].slot(n % per_page)
    }

    fn load(&mut self, service: &str) -> Option<crate::provider::HeldKek> {
        let n = *self.index.get(service)?;
        // Copied straight into the allocation the handle will own, never
        // through a value on the stack (see `HeldKek`).
        let mut key = crate::provider::held_kek();
        key.copy_from_slice(self.slot(n));
        // No generated key is all zeroes: this would be a page the kernel
        // wiped (`MADV_WIPEONFORK`) that `forget_if_forked` didn't catch.
        // It checks every page's marker first, so nothing should get here;
        // kept all the same, since an all-zero key is never a key: HMAC
        // under it is something anyone can compute. Folded without
        // branching on any one byte of what is otherwise a key.
        if key.iter().fold(0u8, |acc, b| acc | b) == 0 {
            self.forget();
            return None;
        }
        Some(key)
    }

    /// Generates and stores a key for `service`, which has none yet.
    fn create(&mut self, service: &str) -> Result<crate::provider::HeldKek> {
        // A key is only ever created in a hardened process.
        if crate::harden_process_impl(0) != crate::status::OK {
            return Err(Error::Provider(
                "refusing to create an ephemeral key: the process could not be hardened \
                 (core dumps off, non-dumpable) to protect it -- see the message above"
                    .into(),
            ));
        }
        crate::provider::log_once(
            log::Level::Warn,
            "hkdfguard: this process now holds an ephemeral KEK, so core dumps are disabled and it is \
             marked non-dumpable (debuggers can no longer attach)"
                .to_string(),
        );

        if self.pages.is_empty() || self.used == self.pages.len() * self.pages[0].slots() {
            self.pages.push(KeyPage::new()?);
        }
        let n = self.used;
        // Generated straight into its slot: no other copy is ever made.
        getrandom::fill(&mut self.slot(n)[..]).map_err(|_| Error::Provider("the OS random number generator failed".into()))?;
        let mut key = crate::provider::held_kek();
        key.copy_from_slice(self.slot(n));
        self.used += 1;
        self.index.insert(service.to_string(), n);
        Ok(key)
    }
}

/// Before an existing key is used: the process must still be as
/// [`KeyStore::create`] left it. Non-dumpable is the part that can be
/// undone behind this library's back -- the kernel resets the flag when the
/// process changes credentials, and a crash reporter or any other code in
/// the process can set it with one `prctl` -- and it is what keeps another
/// process of the same user out of this one's memory, and its memory out of
/// a core dump piped to a handler (which `RLIMIT_CORE` does not stop). If
/// it has been undone, hardening is applied again; if that fails, so does
/// the call, rather than a key being used in a process anyone running as
/// the same user can read.
fn still_hardened() -> Result<()> {
    if cfg!(any(miri, not(target_os = "linux"))) {
        return Ok(()); // no dumpable flag to ask about
    }
    // SAFETY: PR_GET_DUMPABLE takes no further arguments.
    if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } == 0 {
        return Ok(());
    }
    if crate::harden_process_impl(0) != crate::status::OK {
        return Err(Error::Provider(
            "refusing to use an ephemeral key: the process has become dumpable again since the key was created, \
             and could not be hardened again (core dumps off, non-dumpable) -- see the message above"
                .into(),
        ));
    }
    crate::provider::log_once(
        log::Level::Warn,
        "hkdfguard: this process had become dumpable again while holding ephemeral KEKs (a change of credentials, \
         or something in it called prctl(PR_SET_DUMPABLE)), so its memory was readable by other processes of the \
         same user until now; it has been marked non-dumpable again"
            .to_string(),
    );
    Ok(())
}

// Holds one HMAC key per service name, entirely in process
// memory. Nothing here is ever written to disk.
pub struct EphemeralProvider {
    keys: Arc<Mutex<KeyStore>>,
}

impl EphemeralProvider {
    pub fn new() -> Self {
        let keys = PROCESS_KEYS.get_or_init(|| Arc::new(Mutex::new(KeyStore::default()))).clone();
        EphemeralProvider { keys }
    }
}

impl Default for EphemeralProvider {
    fn default() -> Self {
        Self::new() // `Default` just delegates to the same constructor
    }
}

// The handle type this provider hands back from `load_kek`; holds a copy
// of the service's key (zeroed on drop) for the duration of one call.
struct EphemeralHandle {
    key_id: Vec<u8>,                // diagnostic-only tag, embedded in the wrapped payload
    key: crate::provider::HeldKek, // the actual key material for this service
}

impl KekHandle for EphemeralHandle {
    fn key_id(&self) -> &[u8] {
        &self.key_id // just hand back the borrowed bytes
    }

    fn prf_into(&self, inputs: &[&[u8]], outputs: &mut [[u8; 32]]) -> Result<()> {
        crate::provider::software_prf_into(&self.key, inputs, outputs)
    }
}

impl KekProvider for EphemeralProvider {
    fn provider_type(&self) -> ProviderType {
        ProviderType::Ephemeral // tags every payload wrapped by this provider with `5`
    }

    fn probe(&self) -> bool {
        // Always available: this is the final, guaranteed fallback.
        true
    }

    fn kek_exists(&self, service: &str) -> Result<bool> {
        let mut keys = self
            .keys
            .lock()
            .map_err(|_| Error::Provider("ephemeral key map lock poisoned".into()))?;
        keys.forget_if_forked();
        Ok(keys.index.contains_key(service))
    }

    fn load_kek(&self, service: &str, create_if_missing: bool) -> Result<Box<dyn KekHandle>> {
        self.load_kek_unless_refused(service, create_if_missing, REFUSED.load(Ordering::SeqCst))
    }
}

impl EphemeralProvider {
    // `load_kek`, with whether this process refuses ephemeral keys passed in
    // so a test can ask without turning the provider off for its process.
    //
    // A refused process never creates a key, so it never holds one: a
    // lookup alone is answered "none here" (`KeyNotProvisioned`), as
    // `kek_exists` answers it. Refusing that too would stop the chain at
    // `create_kek`'s first pass, which looks for an existing key before any
    // provider creates one -- and a persistent provider ahead of this one
    // in the policy order would never get to create the service's key.
    // Only being asked to create one is refused.
    fn load_kek_unless_refused(&self, service: &str, create_if_missing: bool, refused: bool) -> Result<Box<dyn KekHandle>> {
        if refused {
            if !create_if_missing {
                return Err(Error::KeyNotProvisioned("ephemeral keys are not used by this process"));
            }
            return Err(Error::Provider(
                "ephemeral keys exist only inside the process that creates them, so a key created here would \
                 be gone when this command exits and could never unwrap anything for the application. Wrap \
                 DEKs from the application itself (e.g. hkdfguard_generate_and_wrap_dek), or configure a \
                 persistent provider"
                    .into(),
            ));
        }
        let mut keys = self
            .keys
            .lock() // acquire the mutex; blocks if another call is using the store right now
            .map_err(|_| Error::Provider("ephemeral key map lock poisoned".into()))?; // a prior panic while holding the lock would poison it
        keys.forget_if_forked(); // a forked child starts with no keys
        if keys.index.contains_key(service) {
            still_hardened()?; // only a process that holds the key: nothing else is hardened by asking
        }

        let key = match keys.load(service) {
            Some(existing) => existing,
            None if !create_if_missing => {
                return Err(Error::KeyNotProvisioned("no ephemeral KEK created yet for this service"));
            }
            None => keys.create(service)?, // a brand-new random key, only since none exists yet
        }; // lock released once this block ends, before returning

        // key_id is a stable-per-process, non-secret tag derived from the
        // service name only for human-readable diagnostics; it carries no
        // key material and is not used for lookup (the service string is).
        let key_id = format!("ephemeral:{service}").into_bytes();

        Ok(Box::new(EphemeralHandle { key_id, key })) // box it up as the trait-object handle the caller expects
    }
}

#[cfg(test)]
mod tests {
    use super::*; // bring `EphemeralProvider`, `KekHandle`, etc. into scope
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn a_refusing_process_declines_a_lookup_and_refuses_only_a_create() {
        // The CLI's case: `create_kek` first walks the chain for an existing
        // key (create_if_missing = false). The answer must be "none here",
        // or a PKCS#11 or TPM provider ahead in the order never gets the
        // second pass in which it creates the key.
        let provider = EphemeralProvider::new();
        let service = "com.example.ephemeral.refusing";
        assert!(matches!(
            provider.load_kek_unless_refused(service, false, true),
            Err(Error::KeyNotProvisioned(_))
        ));
        match provider.load_kek_unless_refused(service, true, true) {
            Err(Error::Provider(msg)) => assert!(msg.contains("exist only inside the process"), "{msg}"),
            Err(e) => panic!("a create must be refused with the reason, got {e:?}"),
            Ok(_) => panic!("a create must be refused"),
        }
        assert!(!provider.kek_exists(service).unwrap(), "nothing was created");
    }

    #[test]
    fn probe_and_provider_type() {
        let provider = EphemeralProvider::new();
        assert!(provider.probe());
        assert_eq!(provider.provider_type(), ProviderType::Ephemeral);

        let default_provider = EphemeralProvider::default();
        assert!(default_provider.probe());
    }

    #[test]
    fn kek_exists_is_false_until_created_then_true_and_load_kek_declines_without_create() {
        let provider = EphemeralProvider::new();
        // A service name unique to this test, since PROCESS_KEYS is shared
        // process-wide across every EphemeralProvider instance/test.
        let service = "com.company.kek-exists-test";

        assert!(!provider.kek_exists(service).unwrap());
        match provider.load_kek(service, false) {
            Err(Error::KeyNotProvisioned(_)) => {}
            Err(other) => panic!("expected KeyNotProvisioned, got {other:?}"),
            Ok(_) => panic!("expected KeyNotProvisioned, got Ok"),
        }

        provider.load_kek(service, true).unwrap(); // now actually create it

        assert!(provider.kek_exists(service).unwrap());
        provider.load_kek(service, false).unwrap(); // now loads fine without creating
    }

    /// One PRF output, for comparing keys.
    fn prf_of(handle: &dyn KekHandle, input: &[u8]) -> [u8; 32] {
        *handle.prf(&[input]).unwrap()[0]
    }

    #[test]
    fn prf_is_hmac_sha256_under_the_stored_key() {
        let provider = EphemeralProvider::new();
        let service = "com.company.prf-test";
        let handle = provider.load_kek(service, true).unwrap();
        let key = PROCESS_KEYS.get().unwrap().lock().unwrap().load(service).unwrap();
        let outputs = handle.prf(&[b"one", b"two"]).unwrap();
        assert_eq!(outputs.len(), 2, "one output per input, in order");
        assert_eq!(*outputs[0], *crate::provider::software_prf(&key, &[b"one"])[0]);
        assert_eq!(*outputs[1], *crate::provider::software_prf(&key, &[b"two"])[0]);
        assert_ne!(*outputs[0], *outputs[1]);
    }

    #[test]
    fn key_id_format() {
        let provider = EphemeralProvider::new();
        let handle = provider.load_kek("com.company.orders", true).unwrap();
        assert_eq!(handle.key_id(), b"ephemeral:com.company.orders");
    }

    #[test]
    fn same_service_returns_same_key_within_process() {
        let provider = EphemeralProvider::new();
        let h1 = provider.load_kek("com.company.orders", true).unwrap(); // first call creates the key
        let h2 = provider.load_kek("com.company.orders", true).unwrap(); // second call must reuse it
        assert_eq!(prf_of(&*h1, b"input"), prf_of(&*h2, b"input")); // same underlying key -> same PRF output
    }

    #[test]
    fn different_services_have_different_keys() {
        let provider = EphemeralProvider::new();
        let h1 = provider.load_kek("com.company.orders", true).unwrap();
        let h2 = provider.load_kek("com.company.billing", true).unwrap(); // a different service name
        assert_ne!(prf_of(&*h1, b"input"), prf_of(&*h2, b"input")); // different services must never share a KEK
    }

    #[test]
    fn keys_beyond_one_page_stay_distinct_and_stable() {
        let provider = EphemeralProvider::new();
        // More than one page's worth, so the store has to map a second page.
        let services: Vec<String> = (0..300).map(|i| format!("com.company.paging-test-{i}")).collect();
        let first: Vec<_> = services.iter().map(|s| prf_of(&*provider.load_kek(s, true).unwrap(), b"input")).collect();
        let again: Vec<_> = services.iter().map(|s| prf_of(&*provider.load_kek(s, false).unwrap(), b"input")).collect();
        assert_eq!(first, again, "every key must survive the store growing");
        let distinct: std::collections::HashSet<_> = first.iter().collect();
        assert_eq!(distinct.len(), services.len());
    }

    // A store of its own, not PROCESS_KEYS: forgetting that one would take
    // the keys out from under every other test in this process.
    fn store_with_key(service: &str) -> (KeyStore, [u8; KEY_LEN]) {
        let mut store = KeyStore::default();
        store.forget_if_forked();
        let key = **store.create(service).unwrap();
        (store, key)
    }

    #[test]
    fn a_forked_child_starts_with_no_keys_and_makes_its_own() {
        let service = "com.company.fork-test";
        let (mut store, parents_key) = store_with_key(service);
        store.forget_if_forked();
        assert_eq!(**store.load(service).unwrap(), parents_key, "the owning process keeps its keys");

        // What a forked child sees: pages the kernel wiped, under an index
        // that still lists every service.
        wipe_as_fork_does(&mut store);
        store.forget_if_forked();
        assert!(store.load(service).is_none(), "a child must not have the parent's key, nor a zeroed one");
        assert!(store.index.is_empty() && store.pages.is_empty() && store.used == 0);

        let childs_key = **store.create(service).unwrap();
        assert_ne!(childs_key, parents_key);
        assert_ne!(childs_key, [0u8; KEY_LEN]);
        store.forget_if_forked();
        assert_eq!(**store.load(service).unwrap(), childs_key, "the child keeps the key it created");
    }

    // What MADV_WIPEONFORK does to a forked child's copy of every page.
    fn wipe_as_fork_does(store: &mut KeyStore) {
        for page in &mut store.pages {
            for i in 0..page.pages.len() / KEY_LEN {
                page.block(i).fill(0);
            }
        }
    }

    #[test]
    fn a_page_starts_with_its_marker_and_keeps_its_keys_apart_from_it() {
        let (mut store, key) = store_with_key("com.company.marker-test");
        let page = &mut store.pages[0];
        assert!(page.intact());
        assert_eq!(*page.block(0), PAGE_MARKER);
        assert_eq!(*page.slot(0), key, "the first key is after the marker, not over it");
        assert_eq!(page.slots(), page.pages.len() / KEY_LEN - 1);
        // Filling every slot leaves the marker alone.
        for i in 0..page.slots() {
            page.slot(i).fill(0xff);
        }
        assert!(page.intact());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_process_id_does_not_decide_who_holds_the_keys() {
        // Another id with the pages intact: a child that shares this
        // process's memory (vfork, clone(CLONE_VM)). The keys are as much
        // its own, and wiping them would take them from the parent too.
        let service = "com.company.shared-memory-test";
        let (mut store, key) = store_with_key(service);
        store.owner += 1;
        store.forget_if_forked();
        assert_eq!(**store.load(service).unwrap(), key);

        // The same id with the pages wiped: a forked descendant given the
        // id its ancestor had. It has no keys.
        // SAFETY: getpid takes no arguments and cannot fail.
        store.owner = unsafe { libc::getpid() };
        wipe_as_fork_does(&mut store);
        store.forget_if_forked();
        assert!(store.index.is_empty() && store.pages.is_empty(), "a wiped store is forgotten whatever the id");
        assert!(store.load(service).is_none());
    }

    #[test]
    fn one_wiped_page_among_several_forgets_the_whole_store() {
        let mut store = KeyStore::default();
        store.forget_if_forked();
        let per_page = {
            store.create("com.company.multi-page-test.0").unwrap();
            store.pages[0].slots()
        };
        for i in 1..=per_page {
            store.create(&format!("com.company.multi-page-test.{i}")).unwrap();
        }
        assert_eq!(store.pages.len(), 2);
        let last = store.pages.len() - 1;
        store.pages[last].block(0).fill(0);
        store.forget_if_forked();
        assert!(store.index.is_empty() && store.pages.is_empty() && store.used == 0);
    }

    #[test]
    fn a_wiped_slot_is_never_handed_out_as_a_key() {
        let service = "com.company.wiped-page-test";
        let (mut store, _) = store_with_key(service);
        store.create("com.company.wiped-page-test.other").unwrap();
        // A wiped page `forget_if_forked` was not asked about first.
        for n in 0..store.used {
            store.slot(n).fill(0);
        }
        assert!(store.load(service).is_none(), "an all-zero slot is not a key");
        assert!(store.index.is_empty() && store.pages.is_empty(), "and the rest of the wiped store goes with it");
    }

    #[test]
    fn concurrent_access_is_thread_safe() {
        let provider = Arc::new(EphemeralProvider::new());
        let mut handles = Vec::new();

        for i in 0..8 {
            let p = Arc::clone(&provider);
            handles.push(thread::spawn(move || {
                let service = if i % 2 == 0 { "service.a" } else { "service.b" };
                prf_of(&*p.load_kek(service, true).unwrap(), b"input")
            }));
        }

        let outputs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        // Every thread for one service saw the same key, and the two services' keys differ.
        assert!(outputs.iter().step_by(2).all(|o| *o == outputs[0]));
        assert!(outputs.iter().skip(1).step_by(2).all(|o| *o == outputs[1]));
        assert_ne!(outputs[0], outputs[1]);
    }
}
