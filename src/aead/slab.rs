//! Protected key slots for sessions (docs/specs/aead-sessions-v1.md §7).
//!
//! One [`Slab`] is one [`SecurePages`] mapping cut into 192-byte blocks.
//! Block 0 is the header: a marker that `MADV_WIPEONFORK` erases (so a
//! forked child is recognised even without `pthread_atfork`), the process's
//! commitment key and its budget-registry key (§5.6, §8). Every other block
//! is one session's [`SlotMem`]: two key regions (one active, one staging,
//! §7.4) and the PRF scratch a reveal writes `K_wrap` into.
//!
//! 127 slots: twice the `max_sessions` ceiling of 64, because a session
//! that has ended keeps its slot until a refresh attempt still running for
//! it returns (the attempt writes into that slot's staging region, which
//! must not be handed to anyone else meanwhile).

use crate::error::status;
use crate::secure_pages::{MapError, Options, SecurePages};
use std::os::raw::c_int;
use std::sync::Mutex;
use zeroize::Zeroize;

pub(crate) const BLOCK: usize = 192;
pub(crate) const SLOTS: usize = 127;

/// One set of session keys.
#[repr(C)]
pub(crate) struct KeyRegion {
    /// The DEK: the AES-256-GCM key.
    pub dek: [u8; 32],
    /// `K_chacha`: the ChaCha20-Poly1305 key.
    pub chacha: [u8; 32],
}

/// One session's slot.
#[repr(C)]
pub(crate) struct SlotMem {
    pub regions: [KeyRegion; 2],
    /// The PRF outputs of a reveal: the KEK fingerprint and `K_wrap`.
    pub prf: [[u8; 32]; 2],
}

#[repr(C)]
struct Header {
    marker: [u8; 32],
    process_key: [u8; 32],
    budget_key: [u8; 32],
    _unused: [u8; 96],
}

const _: () = assert!(std::mem::size_of::<SlotMem>() == BLOCK);
const _: () = assert!(std::mem::size_of::<Header>() == BLOCK);
const _: () = assert!(std::mem::align_of::<SlotMem>() == 1 && std::mem::align_of::<Header>() == 1);

/// Every header starts with this; no byte of it is zero.
const MARKER: [u8; 32] = [0xA5; 32];

pub(crate) struct Slab {
    pages: SecurePages,
    /// Indices (1..=SLOTS) of free slots.
    free: Mutex<Vec<usize>>,
    secretmem: bool,
}

impl Slab {
    /// Maps a slab, with guard pages, and fills its header. Errors are
    /// status codes: `MEMORY_PROTECTION_FAILED` for memory that can't be
    /// given the required protections (or secretmem, when asked for), and
    /// `CRYPTO_ERROR` when the OS RNG fails.
    pub(crate) fn new(secretmem: bool) -> Result<Slab, c_int> {
        let pages = SecurePages::new(BLOCK * (SLOTS + 1), Options { guard_pages: true, secretmem }).map_err(|e| {
            log::error!(
                "hkdfguard: could not map session key memory{}: {e}",
                if matches!(e, MapError::Secretmem(_)) { " in secretmem (session.use_secretmem)" } else { "" }
            );
            status::MEMORY_PROTECTION_FAILED
        })?;
        let slab = Slab { pages, free: Mutex::new((1..=SLOTS).rev().collect()), secretmem };
        let header = slab.header_ptr();
        // SAFETY: block 0 of the slab's own mapping, which nothing else
        // refers to yet.
        unsafe {
            (*header).marker = MARKER;
            if getrandom::fill(&mut (*header).process_key).is_err() || getrandom::fill(&mut (*header).budget_key).is_err() {
                return Err(status::CRYPTO_ERROR); // the slab drops, wiped
            }
        }
        Ok(slab)
    }

    fn header_ptr(&self) -> *mut Header {
        self.pages.base().cast::<Header>()
    }

    pub(crate) fn lock(&self) -> std::io::Result<()> {
        self.pages.lock()
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.pages.is_locked()
    }

    pub(crate) fn protection_bits(&self) -> u32 {
        self.pages.protection_bits()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, addr: usize, len: usize) -> bool {
        self.pages.contains(addr, len)
    }

    #[cfg(test)]
    pub(crate) fn base_for_tests(&self) -> usize {
        self.pages.base() as usize
    }

    /// False in a child forked from the process that made this slab: the
    /// kernel replaced its pages with zeroes. Never asked of a secretmem
    /// slab, which a child has no mapping for at all (fork is detected by
    /// `pthread_atfork` there).
    pub(crate) fn intact(&self) -> bool {
        if self.secretmem {
            return true;
        }
        // SAFETY: the header of a live mapping; read only.
        unsafe { (*self.header_ptr()).marker[0] == MARKER[0] }
    }

    /// The per-process commitment key (§5.6). Written once, in `new`.
    pub(crate) fn process_key(&self) -> &[u8; 32] {
        // SAFETY: the header is written only in `new`, before any shared
        // reference to the slab exists.
        unsafe { &(*self.header_ptr()).process_key }
    }

    /// The per-process budget-registry key (§8). Written once, in `new`.
    pub(crate) fn budget_key(&self) -> &[u8; 32] {
        // SAFETY: as for `process_key`.
        unsafe { &(*self.header_ptr()).budget_key }
    }

    /// A free slot, zeroed, or `None` when all are taken.
    pub(crate) fn alloc(&'static self) -> Option<Slot> {
        let index = self.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop()?;
        Some(Slot { slab: self, index })
    }

    /// In a forked child: lets go of the inherited mapping.
    ///
    /// # Safety
    /// As [`SecurePages::abandon_in_forked_child`]: never use the slab again.
    pub(crate) unsafe fn abandon_in_forked_child(&self) {
        // SAFETY: forwarded contract.
        unsafe { self.pages.abandon_in_forked_child() }
    }
}

/// One session's slot. Wiped and returned to its slab when dropped.
pub(crate) struct Slot {
    slab: &'static Slab,
    index: usize,
}

impl Slot {
    fn mem(&self) -> *mut SlotMem {
        // SAFETY: `index` <= SLOTS, so the block lies inside the mapping.
        unsafe { self.slab.pages.base().add(self.index * BLOCK).cast::<SlotMem>() }
    }

    /// Key region `i` (0 or 1). The caller synchronizes access: the
    /// active region is read under the session's key lock, the staging
    /// region written only by the one reveal running for the session.
    pub(crate) fn region(&self, i: usize) -> *mut KeyRegion {
        debug_assert!(i < 2);
        // SAFETY: an in-bounds field projection; no reference is made.
        unsafe { std::ptr::addr_of_mut!((*self.mem()).regions).cast::<KeyRegion>().add(i & 1) }
    }

    /// The PRF scratch, written only by the one reveal running for the
    /// session.
    pub(crate) fn prf(&self) -> *mut [[u8; 32]; 2] {
        // SAFETY: an in-bounds field projection; no reference is made.
        unsafe { std::ptr::addr_of_mut!((*self.mem()).prf) }
    }

    /// Zeroes key region `i`.
    pub(crate) fn wipe_region(&self, i: usize) {
        // SAFETY: the region lies in the slot; the caller holds whatever
        // makes it the only one using that region.
        unsafe { (*self.region(i)).dek.zeroize() };
        // SAFETY: as above.
        unsafe { (*self.region(i)).chacha.zeroize() };
    }

    pub(crate) fn wipe_prf(&self) {
        // SAFETY: as for `wipe_region`.
        unsafe { (*self.prf()).zeroize() };
    }

    /// The slot's bytes, for the slot-content probe (§11.3).
    #[cfg(test)]
    pub(crate) fn bytes_for_tests(&self) -> Vec<u8> {
        // SAFETY: the slot's own block; a racy read is acceptable in tests.
        unsafe { std::slice::from_raw_parts(self.mem().cast::<u8>(), BLOCK).to_vec() }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // SAFETY: the slot is this object's alone, and it is going away.
        unsafe { std::slice::from_raw_parts_mut(self.mem().cast::<u8>(), BLOCK).zeroize() };
        self.slab.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(self.index);
    }
}
