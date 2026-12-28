//! Re-wrapping a DEK under its service's current KEK
//! (docs/specs/aead-sessions-v1.md §17.5, ADR-0005 decision 12):
//! `hkdfguard_rewrap_dek`, and the CLI's `rewrap` through `admin`.
//!
//! The DEK never leaves the library and never leaves protected memory: it
//! is unwrapped into a mapping with the properties of a session's slab
//! (§7.2: locked as the policy requires, excluded from core dumps, wiped
//! on fork, between guard pages), encrypted in place there by the new
//! wrap, and the mapping is wiped and unmapped before the call returns.
//! The new payload keeps the original's authenticated `dek_created_at`:
//! re-wrapping moves a DEK to another KEK, it doesn't make it younger.

use crate::aead::cache::errno_name;
use crate::audit::{self, KeySource, Op};
use crate::error::status;
use crate::secure_pages::{Options, SecurePages};
use crate::{crypto, dek_age, policy, wall_clock};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// What the protected mapping holds: the PRF outputs (the KEK fingerprint
/// and a wrapping key) and the DEK.
#[repr(C)]
struct Scratch {
    prf: [[u8; 32]; 2],
    dek: [u8; crypto::DEK_LEN],
}

/// One mapping for one re-wrap. Wiped and unmapped when dropped.
struct Protected {
    pages: SecurePages,
}

impl Protected {
    /// Maps and (as the policy requires) locks the scratch memory. `Err`
    /// is the status code; the caller audits it. Memory the policy lets stay
    /// unlocked is audited here, as a session's is: event 1012, naming `old`,
    /// the payload being re-wrapped.
    fn new(settings: &policy::SessionSettings, service: &str, old: &[u8]) -> Result<Self, i32> {
        let pages = SecurePages::new(std::mem::size_of::<Scratch>(), Options { guard_pages: true, secretmem: settings.use_secretmem })
            .map_err(|e| {
                log::error!("hkdfguard: hkdfguard_rewrap_dek for service \"{service}\" could not map protected memory: {e}");
                status::MEMORY_PROTECTION_FAILED
            })?;
        if let Err(e) = pages.lock() {
            if settings.require_locked_memory {
                log::error!(
                    "hkdfguard: refusing to re-wrap for service \"{service}\": the DEK's memory could not be locked into \
                     RAM (mlock: {e}); raise RLIMIT_MEMLOCK, or set session.require_locked_memory = false"
                );
                return Err(status::MEMORY_PROTECTION_FAILED);
            }
            let payload_sha256: [u8; 32] = Sha256::digest(old).into();
            let reason = errno_name(e.raw_os_error());
            audit::session_memory_unlocked(Op::RewrapDek, service, KeySource::Payload(&payload_sha256), reason);
        }
        Ok(Protected { pages })
    }

    fn scratch(&mut self) -> &mut Scratch {
        debug_assert!(self.pages.len() >= std::mem::size_of::<Scratch>());
        // SAFETY: `base` is this object's own mapping, readable and
        // writable for at least `size_of::<Scratch>()` bytes (a mapping is
        // whole pages), zero-filled when made and mapped while `self`
        // lives. `Scratch` is `repr(C)` byte arrays: alignment 1, every
        // bit pattern valid. `&mut self` makes this the only reference.
        unsafe { &mut *self.pages.base().cast::<Scratch>() }
    }

    #[cfg(test)]
    fn contains(&self, addr: usize, len: usize) -> bool {
        self.pages.contains(addr, len)
    }
}

impl Drop for Protected {
    fn drop(&mut self) {
        let s = self.scratch();
        s.prf.zeroize();
        s.dek.zeroize(); // `SecurePages` wipes the whole range again before unmapping it
    }
}

/// §17.5 steps 4-8, for a payload the caller has already copied, under a
/// service already validated and normalized. Returns the new payload, or
/// the status code (every failure audited as the matching unwrap or wrap
/// failure would be, with `op=hkdfguard_rewrap_dek`). Event 1016, step 9,
/// is the caller's: `hkdfguard_rewrap_dek` writes it as it returns, the CLI
/// only once the key file is replaced ([`PendingRewrap`]).
pub(crate) fn rewrap(service: &str, old: &[u8]) -> Result<Vec<u8>, i32> {
    let fail = |code: i32| {
        audit::operation_failed(Op::RewrapDek, service, code);
        Err(code)
    };
    // 4. Every structural check unwrap makes, before any provider.
    if let Err(e) = crypto::check_dek_structure(old) {
        log::error!("hkdfguard: hkdfguard_rewrap_dek was given a payload for service \"{service}\" that is not one: {e}");
        return fail(e.status_code());
    }
    // 5. The policy, one reading for the whole call.
    let _policy = policy::snapshot_for_call();
    let settings = match policy::session_settings() {
        Ok(s) => s,
        Err(e) => {
            log::error!("hkdfguard: hkdfguard_rewrap_dek for service \"{service}\" can't use the policy: {e}");
            return fail(status::POLICY_INVALID);
        }
    };
    // 6. Unwrap on the protected reveal path.
    let mut protected = match Protected::new(&settings, service, old) {
        Ok(p) => p,
        Err(code) => return fail(code),
    };
    #[cfg(test)]
    seam::note_mapping(&protected);
    let scratch = protected.scratch();
    let dek_created_at = match crypto::unwrap_into(service, old, &mut scratch.prf, &mut scratch.dek) {
        Ok(t) => t,
        Err(e) => {
            log::error!("hkdfguard: hkdfguard_rewrap_dek could not unwrap the payload for service \"{service}\": {e}");
            return fail(e.status_code());
        }
    };
    // 7. max_age_seconds and the future-date rule; never the encrypt limit.
    if let Err(refusal) = dek_age::check(&settings.ages, dek_created_at, wall_clock::now_secs(), false) {
        return Err(dek_age::refuse(
            &dek_age::Refused {
                op: Op::RewrapDek,
                service,
                source: None,
                payload: old,
                dek_created_at,
                session_ended: false,
            },
            &settings.ages,
            refusal,
        ));
    }
    // 8. Wrap under the service's current KEK, in place, with the
    // original's creation time.
    let new = match crypto::rewrap_seal(service, &mut scratch.dek, &mut scratch.prf, dek_created_at) {
        Ok(p) => p,
        Err(e) => {
            log::error!("hkdfguard: hkdfguard_rewrap_dek could not wrap the DEK again for service \"{service}\": {e}");
            return fail(e.status_code());
        }
    };
    // Everything wiped (dropping `protected`) before the caller's event 1016.
    drop(protected);
    Ok(new)
}

/// A key file's payload re-wrapped by the CLI's `rewrap`, not yet written
/// to the key file. [`commit`](Self::commit), once the file is replaced,
/// writes event 1016 naming it. Dropped without that -- the file could not
/// be staged or published, or the CLI refused the result -- it writes the
/// re-wrap's operation-failed record naming the file instead, so the log
/// never shows a re-wrapped payload that exists nowhere.
pub struct PendingRewrap {
    service: String,
    old: Vec<u8>,
    new: Vec<u8>,
    key_file: PathBuf,
    committed: bool,
}

impl PendingRewrap {
    pub(crate) fn new(service: String, old: &[u8], new: Vec<u8>, key_file: &Path) -> Self {
        PendingRewrap { service, old: old.to_vec(), new, key_file: key_file.to_path_buf(), committed: false }
    }

    /// The new payload, to be written to the key file.
    pub fn payload(&self) -> &[u8] {
        &self.new
    }

    /// The key file now holds [`payload`](Self::payload): event 1016.
    pub fn commit(mut self) {
        self.committed = true;
        audit::dek_rewrapped(&self.service, &self.old, &self.new, Some(&self.key_file));
    }
}

impl std::fmt::Debug for PendingRewrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingRewrap").field("service", &self.service).field("key_file", &self.key_file).finish_non_exhaustive()
    }
}

impl Drop for PendingRewrap {
    fn drop(&mut self) {
        if !self.committed {
            audit::rewrap_not_written(&self.service, &self.key_file);
        }
    }
}

/// Where the re-wrap's protected mapping was, for the reveal-path probe.
#[cfg(test)]
pub(crate) mod seam {
    use std::sync::Mutex;

    static LAST: Mutex<Option<(usize, usize)>> = Mutex::new(None);

    pub(super) fn note_mapping(p: &super::Protected) {
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((p.pages.base() as usize, p.pages.len()));
        debug_assert!(p.contains(p.pages.base() as usize, 1));
    }

    /// The last re-wrap's mapping: its start and length.
    pub(crate) fn last_mapping() -> Option<(usize, usize)> {
        *LAST.lock().unwrap_or_else(|e| e.into_inner())
    }
}
