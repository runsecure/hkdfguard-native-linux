//! The pipeline package's DEK (ADR-0006 decision 3): generated in
//! protected memory, used there to encrypt values, and then either sealed
//! to hosts or exported in plaintext for legacy hosts -- never both.
//!
//! A secret sealed on its own (docs/specs/secret-delivery-v1.md §8.1) is
//! held the same way, for the one command that seals it: [`ProtectedSecret`].
//!
//! Compiled only with the `pipeline` feature, which no distribution
//! package and not the `hkdfguard` CLI enables. Nothing here is in the C
//! ABI.
//!
//! **Where the DEK lives.** One [`SecurePages`] mapping per DEK: between
//! guard pages, excluded from core dumps, wiped on fork, locked into RAM
//! (required: there is no unlocked mode), in `memfd_secret(2)` memory when
//! the kernel offers it. Every operation that hands the DEK, or `K_chacha`
//! derived from it, to a cipher, an HMAC or the sealer runs on a wiped
//! stack whose lock is also required and which never consults a host
//! policy (`wiped_stack::StackLock::Required`).
//!
//! **Where it leaves.** Only through [`ProtectedDek::export_plaintext`].
//! No other method returns, prints, compares, hashes or serializes its
//! bytes; the type has no `Clone`, no `Deref`, and a `Debug` that shows
//! nothing. There is no constructor from caller bytes outside test builds.
//!
//! As for the rest of `admin`, this is not a security boundary against
//! Rust code in the same process.

use crate::admin::AdminError;
use crate::aead::format::{self, Algorithm};
use crate::crypto::SECRET_BLOCK_LEN;
use crate::delivery::seal::Content;
use crate::delivery::wiped_stack::{self, StackLock};
use crate::delivery::{sealed_secret, SealRequest, SealSigner, SealTo, SealedDek, FINGERPRINT_LEN, SIGNER_SEED_LEN};
use crate::error::status;
use crate::secure_pages::{MapError, Options, SecurePages};
use base64ct::{Base64, Encoding};
use zeroize::{Zeroize, Zeroizing};

/// The DEK's length.
pub const DEK_LEN: usize = crate::crypto::DEK_LEN;

/// Characters in an exported DEK: strict, padded, standard base64 of 32
/// bytes, as `hkdfguard wrap --dek-stdin` reads it.
pub const EXPORTED_DEK_LEN: usize = 44;

/// Most encryptions under one DEK: the hosts' budget limit
/// (aead-sessions-v1 §8). The count is per [`ProtectedDek`], across both
/// algorithms.
pub const MAX_ENCRYPTIONS: u64 = 1 << 31;

/// The largest plaintext one value may hold
/// (`HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN`).
pub const MAX_VALUE_PLAINTEXT_LEN: usize = format::MAX_PLAINTEXT_LEN;

/// The sealed-value algorithm of aead-sessions-v1 §3.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueAlgorithm {
    /// `aesgcm256`: AES-256-GCM keyed by the DEK.
    AesGcm256,
    /// `chachapoly`: ChaCha20-Poly1305 keyed by `K_chacha`.
    ChachaPoly,
}

impl ValueAlgorithm {
    /// Its name on the command line, as `hkdfguard decrypt --algorithm` spells it.
    pub fn name(self) -> &'static str {
        self.inner().name()
    }

    /// The algorithm a command-line name selects.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "aesgcm256" => Some(ValueAlgorithm::AesGcm256),
            "chachapoly" => Some(ValueAlgorithm::ChachaPoly),
            _ => None,
        }
    }

    fn inner(self) -> Algorithm {
        match self {
            ValueAlgorithm::AesGcm256 => Algorithm::AesGcm256,
            ValueAlgorithm::ChachaPoly => Algorithm::ChachaPoly,
        }
    }
}

/// What [`ProtectedDek::seal`] needs besides the DEK: `admin::SealRequest`
/// without its `dek`.
pub struct PipelineSealRequest<'a> {
    pub service: &'a str,
    /// The host's encapsulation key, as read from its file.
    pub encapsulation_key: &'a [u8],
    /// The fingerprint pinned for it.
    pub encapsulation_key_fingerprint: &'a [u8; FINGERPRINT_LEN],
    /// `expires_at - created_at`.
    pub lifetime_seconds: u64,
    pub signer: PipelineSigner<'a>,
}

/// Who signs a [`ProtectedDek::seal`] envelope.
pub enum PipelineSigner<'a> {
    /// This signing key, held in protected memory.
    Key(&'a ProtectedSigningKey),
    /// A signer outside the tool, whose public key file this is (raw or
    /// DER). The envelope comes back unsigned, with what to sign.
    External(&'a [u8]),
}

/// The secrets in the mapping. Byte arrays only: alignment 1, and every
/// bit pattern is a valid value.
#[repr(C)]
struct Slot {
    dek: [u8; DEK_LEN],
    /// `K_chacha`, for the length of one ChaCha20-Poly1305 encryption.
    chacha_key: [u8; 32],
}

impl Slot {
    fn wipe(&mut self) {
        self.dek.zeroize();
        self.chacha_key.zeroize();
    }
}

/// Which way the DEK has gone. Sealed and plain are exclusive for one DEK
/// (ADR-0006 decision 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Release {
    None,
    Sealed,
    Exported,
}

/// A DEK generated in, and kept in, protected memory. See the module docs.
pub struct ProtectedDek {
    pages: SecurePages,
    release: Release,
    encryptions: u64,
}

impl std::fmt::Debug for ProtectedDek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedDek").finish_non_exhaustive()
    }
}

fn error(status: i32, message: impl Into<String>) -> AdminError {
    AdminError { status, message: message.into() }
}

impl ProtectedDek {
    /// A new DEK: 32 bytes from getrandom(2), written straight into a new
    /// locked mapping. `MEMORY_PROTECTION_FAILED` if the mapping cannot be
    /// made or locked; `CRYPTO_ERROR` if the OS generator fails.
    pub fn generate() -> Result<ProtectedDek, AdminError> {
        let mut dek = ProtectedDek::empty()?;
        getrandom::fill(&mut dek.slot().dek).map_err(|_| error(status::CRYPTO_ERROR, "the OS random number generator failed"))?;
        Ok(dek)
    }

    /// The test seam of ADR-0006 "Next step" 1: a known DEK, so values
    /// can be checked against the spec's vectors. Never in a build that
    /// ships.
    #[cfg(any(test, hkdfguard_test_paths))]
    #[doc(hidden)]
    pub fn from_bytes_for_tests(bytes: &[u8; DEK_LEN]) -> Result<ProtectedDek, AdminError> {
        let mut dek = ProtectedDek::empty()?;
        dek.slot().dek.copy_from_slice(bytes);
        Ok(dek)
    }

    /// The nonce seam (aead-sessions-v1 §11.3): the next
    /// [`ProtectedDek::encrypt_value`] on this thread uses `nonce`. Never
    /// in a build that ships.
    #[cfg(any(test, hkdfguard_test_paths))]
    #[doc(hidden)]
    pub fn set_next_nonce_for_tests(nonce: [u8; format::NONCE_LEN]) {
        nonce_seam::NEXT.with(|n| n.set(Some(nonce)));
    }

    fn empty() -> Result<ProtectedDek, AdminError> {
        let pages = locked_mapping(std::mem::size_of::<Slot>(), "the DEK")?;
        #[cfg(test)]
        tests::note_mapping(pages.base() as usize, pages.len());
        Ok(ProtectedDek { pages, release: Release::None, encryptions: 0 })
    }

    fn slot(&mut self) -> &mut Slot {
        debug_assert!(self.pages.len() >= std::mem::size_of::<Slot>());
        // SAFETY: `base` points at this object's own mapping: readable and
        // writable, at least `size_of::<Slot>()` bytes (checked above; a
        // mapping is whole pages), zero-filled when made, and mapped for
        // as long as `self` lives. `Slot` is `repr(C)` byte arrays, so it
        // has alignment 1 and every bit pattern is a valid value. The
        // `&mut self` borrow makes this the only reference to those bytes.
        unsafe { &mut *self.pages.base().cast::<Slot>() }
    }

    /// Encryptions made so far under this DEK.
    pub fn encryptions(&self) -> u64 {
        self.encryptions
    }

    /// One value in the sealed-value format of aead-sessions-v1 §3:
    /// strict padded base64 of `nonce || ciphertext || tag`, with no
    /// prefix and no NUL. The AAD is the caller's, exactly as given.
    ///
    /// `ENCRYPTION_LIMIT_REACHED` after [`MAX_ENCRYPTIONS`];
    /// `INVALID_ARGUMENT` for a plaintext over [`MAX_VALUE_PLAINTEXT_LEN`].
    pub fn encrypt_value(&mut self, algorithm: ValueAlgorithm, aad: &[u8], plaintext: &[u8]) -> Result<String, AdminError> {
        if plaintext.len() > MAX_VALUE_PLAINTEXT_LEN {
            return Err(error(
                status::INVALID_ARGUMENT,
                format!("a value's plaintext is at most {MAX_VALUE_PLAINTEXT_LEN} bytes, not {}", plaintext.len()),
            ));
        }
        if self.encryptions >= MAX_ENCRYPTIONS {
            return Err(error(
                status::ENCRYPTION_LIMIT_REACHED,
                format!("this DEK has encrypted {MAX_ENCRYPTIONS} values, the most one DEK may; start a new one"),
            ));
        }
        // Counted before encrypting, as the hosts count (spec §8): a failed
        // encryption may still have used a nonce.
        self.encryptions += 1;
        let mut out = vec![0u8; format::value_len(plaintext.len()) + 1];
        #[cfg(any(test, hkdfguard_test_paths))]
        let nonce = nonce_seam::NEXT.with(std::cell::Cell::take);
        let slot = self.slot();
        let algorithm = algorithm.inner();
        let written = wiped_stack::run_with(StackLock::Required, || {
            // The nonce seam is per thread, and this is a new one.
            #[cfg(any(test, hkdfguard_test_paths))]
            if let Some(nonce) = nonce {
                format::nonce_seam::set_next(nonce);
            }
            match algorithm {
                Algorithm::AesGcm256 => format::encrypt_into(algorithm, &slot.dek, aad, plaintext, &mut out),
                Algorithm::ChachaPoly => {
                    format::derive_chacha_key(&slot.dek, &mut slot.chacha_key);
                    let result = format::encrypt_into(algorithm, &slot.chacha_key, aad, plaintext, &mut out);
                    slot.chacha_key.zeroize();
                    result
                }
            }
        })?
        .map_err(|code| error(code, "the value could not be encrypted"))?;
        out.truncate(written); // drops the NUL
        String::from_utf8(out).map_err(|_| error(status::INTERNAL_ERROR, "a value was not ASCII"))
    }

    /// `admin::seal_dek` for this DEK: one envelope for one host, with
    /// `seal_dek`'s checks, envelope and errors. Its protected stacks must
    /// lock. Refused once the DEK has been exported in plaintext.
    pub fn seal(&mut self, request: &PipelineSealRequest<'_>) -> Result<SealedDek, AdminError> {
        if self.release == Release::Exported {
            return Err(error(
                status::INVALID_ARGUMENT,
                "this DEK was exported in plaintext, so it is not sealed to any host: a host that takes envelopes would \
                 then be only as safe as the plaintext channel; start a new DEK",
            ));
        }
        // Recorded before sealing: an attempt that fails part-way still
        // rules out a plaintext export of this DEK.
        self.release = Release::Sealed;
        let signer = match request.signer {
            PipelineSigner::Key(key) => SealSigner::Key(key.seed()),
            PipelineSigner::External(public) => SealSigner::External(public),
        };
        let slot = self.slot();
        let full = SealRequest {
            service: request.service,
            encapsulation_key: request.encapsulation_key,
            encapsulation_key_fingerprint: request.encapsulation_key_fingerprint,
            lifetime_seconds: request.lifetime_seconds,
            dek: &slot.dek,
            signer,
        };
        crate::delivery::seal_dek_with(&full, StackLock::Required)
    }

    /// The DEK as `hkdfguard wrap --dek-stdin` reads it: strict, padded,
    /// standard base64, [`EXPORTED_DEK_LEN`] characters, no newline.
    /// Refused if an envelope was sealed for this DEK; afterwards,
    /// [`ProtectedDek::seal`] is refused. The string wipes itself when
    /// dropped; the caller writes it out and drops it at once.
    pub fn export_plaintext(&mut self) -> Result<Zeroizing<String>, AdminError> {
        if self.release == Release::Sealed {
            return Err(error(
                status::INVALID_ARGUMENT,
                "this DEK was sealed to a host, so it is never exported in plaintext: that host would then be only as safe \
                 as the plaintext channel; start a new DEK for legacy hosts",
            ));
        }
        self.release = Release::Exported;
        let mut text = Zeroizing::new(vec![0u8; EXPORTED_DEK_LEN]);
        let slot = self.slot();
        let encoded = wiped_stack::run_with(StackLock::Required, || {
            Base64::encode(&slot.dek, &mut text[..]).map(|s| s.len()).map_err(|_| ())
        })?;
        if encoded != Ok(EXPORTED_DEK_LEN) {
            return Err(error(status::INTERNAL_ERROR, "the DEK could not be encoded"));
        }
        let bytes = std::mem::take(&mut *text); // moves the allocation; nothing is copied
        let text = String::from_utf8(bytes).map_err(|_| error(status::INTERNAL_ERROR, "base64 was not ASCII"))?;
        Ok(Zeroizing::new(text))
    }
}

impl Drop for ProtectedDek {
    fn drop(&mut self) {
        self.slot().wipe(); // `SecurePages` wipes the whole range again before unmapping it
    }
}

/// The longest secret [`ProtectedSecret`] holds, and
/// `hkdfguard_wrap_secret` takes.
pub const MAX_SECRET_LEN: usize = crate::crypto::SECRET_MAX_LEN;

/// `--secret-name`'s rule: 1 to 64 of `a-z 0-9 . _ -`, never normalized.
pub fn check_secret_name(name: &str) -> Result<(), AdminError> {
    if crate::crypto::is_valid_secret_name(name) {
        return Ok(());
    }
    Err(error(
        status::INVALID_ARGUMENT,
        format!(
            "{name:?} can't name a secret: a secret name is 1 to {} of a-z 0-9 . _ - (no upper case)",
            crate::crypto::SECRET_NAME_MAX_LEN
        ),
    ))
}

/// A secret of 1 to [`MAX_SECRET_LEN`] bytes, read straight into a locked
/// mapping like the DEK's, in the padded block a sealed secret encrypts
/// (docs/specs/secret-delivery-v1.md §4.2), and wiped and unmapped when
/// dropped.
pub struct ProtectedSecret {
    pages: SecurePages,
}

impl std::fmt::Debug for ProtectedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSecret").finish_non_exhaustive()
    }
}

/// The block, and one byte more so that a longer secret is seen to be longer.
#[repr(C)]
struct SecretSlot {
    block: [u8; SECRET_BLOCK_LEN],
    excess: [u8; 1],
}

/// Which host a secret is sealed to, by whom, and when it expires.
pub struct PipelineSecretSealRequest<'a> {
    pub service: &'a str,
    pub secret_name: &'a str,
    /// The host's encapsulation key, as read from its file.
    pub encapsulation_key: &'a [u8],
    /// The fingerprint pinned for it.
    pub encapsulation_key_fingerprint: &'a [u8; FINGERPRINT_LEN],
    /// Unix seconds. The caller reads the clock once for all its hosts.
    pub created_at: u64,
    /// `expires_at - created_at`.
    pub lifetime_seconds: u64,
    pub signer: PipelineSigner<'a>,
}

impl ProtectedSecret {
    /// Reads the secret from `source` to its end: every byte, a trailing
    /// newline included. At most 257 bytes are read. `INVALID_ARGUMENT` when
    /// there are none, or more than [`MAX_SECRET_LEN`].
    ///
    /// `source` must not buffer: a buffer of its own would keep a copy.
    pub fn read_from(source: &mut dyn std::io::Read) -> Result<ProtectedSecret, AdminError> {
        let pages = locked_mapping(std::mem::size_of::<SecretSlot>(), "the secret")?;
        let mut secret = ProtectedSecret { pages };
        let slot = secret.slot();
        let mut filled = 0;
        while filled < MAX_SECRET_LEN + 1 {
            let into = if filled < MAX_SECRET_LEN { &mut slot.block[2 + filled..] } else { &mut slot.excess[..] };
            match source.read(into) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(error(status::FILE_IO, format!("could not read the secret: {e}"))),
            }
        }
        if filled == 0 {
            return Err(error(status::INVALID_ARGUMENT, "the secret is empty"));
        }
        if filled > MAX_SECRET_LEN {
            return Err(error(
                status::INVALID_ARGUMENT,
                format!(
                    "the secret is over {MAX_SECRET_LEN} bytes, the most a sealed secret carries; encrypt larger data, such as a \
                     private key, under the DEK with hkdfguard-pipeline encrypt"
                ),
            ));
        }
        sealed_secret::set_block_len(&mut slot.block, filled);
        Ok(secret)
    }

    /// Whether its last byte is a newline, which is part of it.
    pub fn ends_with_newline(&self) -> bool {
        // SAFETY: as `slot`, shared: `&self` rules out a writer.
        let slot = unsafe { &*self.pages.base().cast::<SecretSlot>() };
        let len = u16::from_le_bytes([slot.block[0], slot.block[1]]) as usize; // set by `read_from`: 1 to 256
        slot.block[1 + len] == b'\n'
    }

    /// Seals the secret for one service on one host, with `seal-dek`'s
    /// checks and errors. Its protected stacks must lock.
    pub fn seal(&mut self, request: &PipelineSecretSealRequest<'_>) -> Result<SealedDek, AdminError> {
        check_secret_name(request.secret_name)?;
        let signer = match request.signer {
            PipelineSigner::Key(key) => SealSigner::Key(key.seed()),
            PipelineSigner::External(public) => SealSigner::External(public),
        };
        let to = SealTo {
            service: request.service,
            encapsulation_key: request.encapsulation_key,
            encapsulation_key_fingerprint: request.encapsulation_key_fingerprint,
            lifetime_seconds: request.lifetime_seconds,
            signer: &signer,
        };
        let content = Content::Secret { name: request.secret_name, block: &self.slot().block };
        crate::delivery::seal_content_with(&to, content, request.created_at, StackLock::Required)
    }

    fn slot(&mut self) -> &mut SecretSlot {
        debug_assert!(self.pages.len() >= std::mem::size_of::<SecretSlot>());
        // SAFETY: as `ProtectedDek::slot`: this object's own zero-filled
        // mapping of at least `size_of::<SecretSlot>()` bytes, alive as long
        // as `self`; `SecretSlot` is `repr(C)` byte arrays; `&mut self`
        // makes this the only reference.
        unsafe { &mut *self.pages.base().cast::<SecretSlot>() }
    }
}

impl Drop for ProtectedSecret {
    fn drop(&mut self) {
        let slot = self.slot();
        slot.block.zeroize();
        slot.excess.zeroize();
    }
}

/// An ML-DSA-87 signing key file's 32-byte seed (`signer-key create`),
/// read straight from the file into a locked mapping like the DEK's, and
/// wiped and unmapped when dropped.
pub struct ProtectedSigningKey {
    pages: SecurePages,
}

impl std::fmt::Debug for ProtectedSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSigningKey").finish_non_exhaustive()
    }
}

/// The seed's mapping: the seed, and one byte more so that a longer file
/// is seen to be longer.
#[repr(C)]
struct SeedSlot {
    bytes: [u8; SIGNER_SEED_LEN + 1],
}

impl ProtectedSigningKey {
    /// Reads a signing key file under `--sign-key`'s rules: not a symlink,
    /// a regular file, owned by root or this process's user, no access for
    /// group or others (mode bits or ACL entries), exactly 32 bytes.
    /// `FILE_UNTRUSTED`, `FILE_NOT_FOUND`, `FILE_IO` or `INVALID_ARGUMENT`
    /// otherwise, with a message naming what failed.
    pub fn read_file(path: &std::path::Path) -> Result<ProtectedSigningKey, AdminError> {
        use std::io::Read;
        let shown = path.display();
        let mut file = crate::secure_file::open_checked(path, &private_file_requirements()).map_err(|e| {
            let status = match e.kind() {
                std::io::ErrorKind::NotFound => status::FILE_NOT_FOUND,
                _ if e.raw_os_error() == Some(libc::ELOOP) => status::FILE_UNTRUSTED,
                _ if e.raw_os_error().is_some() => status::FILE_ACCESS_DENIED,
                _ => status::FILE_UNTRUSTED,
            };
            error(status, format!("the signing key {shown} can't be used: {e}"))
        })?;
        let pages = locked_mapping(std::mem::size_of::<SeedSlot>(), "the signing key")?;
        let mut key = ProtectedSigningKey { pages };
        let slot = key.slot();
        let mut filled = 0;
        while filled < slot.bytes.len() {
            match file.read(&mut slot.bytes[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(error(status::FILE_IO, format!("could not read the signing key {shown}: {e}"))),
            }
        }
        if filled != SIGNER_SEED_LEN {
            let size = if filled > SIGNER_SEED_LEN { "longer".to_string() } else { format!("{filled} bytes") };
            return Err(error(
                status::INVALID_ARGUMENT,
                format!("the signing key {shown} is {size}; expected the {SIGNER_SEED_LEN}-byte key that signer-key create wrote"),
            ));
        }
        Ok(key)
    }

    /// The fingerprint of its public key: what hosts pin
    /// (`[delivery.pinned_signers]`).
    pub fn fingerprint(&self) -> Result<[u8; FINGERPRINT_LEN], AdminError> {
        let seed = self.seed();
        let public = wiped_stack::run_with(StackLock::Required, || Box::new(crate::delivery::seal::signer_public_from_seed(seed)))?;
        Ok(crate::delivery::seal::fingerprint(&public[..]))
    }

    fn slot(&mut self) -> &mut SeedSlot {
        debug_assert!(self.pages.len() >= std::mem::size_of::<SeedSlot>());
        // SAFETY: as `ProtectedDek::slot`: this object's own zero-filled
        // mapping of at least `size_of::<SeedSlot>()` bytes, alive as long
        // as `self`; `SeedSlot` is one byte array; `&mut self` makes this
        // the only reference.
        unsafe { &mut *self.pages.base().cast::<SeedSlot>() }
    }

    fn seed(&self) -> &[u8; SIGNER_SEED_LEN] {
        // SAFETY: as `slot`, shared: `&self` rules out a writer.
        let slot = unsafe { &*self.pages.base().cast::<SeedSlot>() };
        slot.bytes[..SIGNER_SEED_LEN].try_into().expect("the seed's length")
    }
}

impl Drop for ProtectedSigningKey {
    fn drop(&mut self) {
        self.slot().bytes.zeroize();
    }
}

/// The rules for a private input file (`--sign-key`, a secret's
/// `--value-file`): not a symlink, a regular file, owned by root or this
/// process's user, no access at all for group or others.
pub fn private_file_requirements() -> crate::secure_file::FileRequirements {
    crate::secure_file::FileRequirements {
        owner: Some(crate::secure_file::Owner::RootOrCurrentUser),
        forbidden_mode_bits: 0o077,
        follow_symlinks: false,
        allow_group_read_if_root_owned: false,
    }
}

/// A new mapping for secrets: guard pages, no dumps, wiped on fork,
/// secretmem when available, and locked (required).
fn locked_mapping(len: usize, what: &str) -> Result<SecurePages, AdminError> {
    // Miri models neither memfd_secret nor PROT_NONE: an ordinary mapping there.
    let pages = match SecurePages::new(len, Options { guard_pages: true, secretmem: !cfg!(miri) }) {
        Ok(pages) => pages,
        Err(MapError::Secretmem(_)) => SecurePages::new(len, Options { guard_pages: true, secretmem: false })
            .map_err(|e| error(status::MEMORY_PROTECTION_FAILED, format!("could not map protected memory for {what}: {e}")))?,
        Err(e) => return Err(error(status::MEMORY_PROTECTION_FAILED, format!("could not map protected memory for {what}: {e}"))),
    };
    if !pages.is_locked() {
        pages.lock().map_err(|e| {
            error(
                status::MEMORY_PROTECTION_FAILED,
                format!("could not lock {what}'s memory into RAM ({e}); raise RLIMIT_MEMLOCK or run with CAP_IPC_LOCK"),
            )
        })?;
    }
    Ok(pages)
}

/// The service name as an envelope carries it, or `INVALID_SERVICE_NAME`.
pub fn normalize_service_name(service: &str) -> Result<String, AdminError> {
    match crate::service_name_problem(service) {
        None => Ok(crate::normalize_service(service)),
        Some(problem) => Err(error(status::INVALID_SERVICE_NAME, format!("invalid service name: {problem}"))),
    }
}

/// Checks a host's encapsulation key as `seal_dek` will: an ML-KEM-1024
/// encapsulation key, valid, whose SHA-256 is `pinned`. So a pipeline
/// can refuse a wrong key before any DEK exists. `INVALID_ARGUMENT`
/// otherwise.
pub fn check_encapsulation_key(ek: &[u8], pinned: &[u8; FINGERPRINT_LEN]) -> Result<(), AdminError> {
    use crate::delivery::{seal, ENCAPSULATION_KEY_LEN};
    let key: &[u8; ENCAPSULATION_KEY_LEN] = ek.try_into().map_err(|_| {
        error(
            status::INVALID_ARGUMENT,
            format!("the encapsulation key is {} bytes; an ML-KEM-1024 encapsulation key is {ENCAPSULATION_KEY_LEN}", ek.len()),
        )
    })?;
    if !seal::encapsulation_key_is_valid(key) {
        return Err(error(status::INVALID_ARGUMENT, "the encapsulation key is not a valid ML-KEM-1024 key"));
    }
    let actual = seal::fingerprint(key);
    if actual != *pinned {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        return Err(error(
            status::INVALID_ARGUMENT,
            format!(
                "the encapsulation key's fingerprint is {}, not the {} pinned for it: this is not the host's delivery key",
                hex(&actual),
                hex(pinned)
            ),
        ));
    }
    Ok(())
}

/// The UID of the process at the other end of a connected Unix socket
/// (`SO_PEERCRED`): who the agent is talking to.
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` is an open socket for the call's duration; `cred`
    // and `len` are live locals of the size passed, which the kernel fills.
    let rc = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len)
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "SO_PEERCRED returned a short answer"));
    }
    Ok(cred.uid)
}

/// This process's effective UID.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// The soft `RLIMIT_MEMLOCK`, in bytes; `None` for unlimited.
pub fn memlock_limit() -> std::io::Result<Option<u64>> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a live local the kernel fills.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(if limit.rlim_cur == libc::RLIM_INFINITY { None } else { Some(limit.rlim_cur) })
}

/// The signals that end the agent: `SIGTERM`, `SIGINT`, `SIGHUP`.
fn termination_set() -> libc::sigset_t {
    // SAFETY: `set` is a live local; sigemptyset initializes it before
    // sigaddset reads it, and both take valid signal numbers.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, signal);
        }
        set
    }
}

/// Blocks `SIGTERM`, `SIGINT` and `SIGHUP` in the calling thread, and so in
/// every thread it starts afterwards: they then wait for
/// [`wait_for_termination_signal`] instead of ending the process before
/// the DEK is wiped. Call it before starting any thread.
pub fn block_termination_signals() -> std::io::Result<()> {
    let set = termination_set();
    // SAFETY: `set` is an initialized signal set; no old mask is asked for.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }
    Ok(())
}

/// Waits until one of the signals [`block_termination_signals`] blocked
/// arrives, and returns its number.
pub fn wait_for_termination_signal() -> std::io::Result<i32> {
    let set = termination_set();
    let mut signal: libc::c_int = 0;
    // SAFETY: `set` is an initialized signal set and `signal` a live local
    // that sigwait fills.
    let rc = unsafe { libc::sigwait(&set, &mut signal) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }
    Ok(signal)
}

#[cfg(any(test, hkdfguard_test_paths))]
mod nonce_seam {
    use std::cell::Cell;
    thread_local! {
        pub(super) static NEXT: Cell<Option<[u8; super::format::NONCE_LEN]>> = const { Cell::new(None) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::format::vectors;
    use std::cell::Cell;

    thread_local! {
        static LAST_MAPPING: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    }

    pub(super) fn note_mapping(base: usize, len: usize) {
        LAST_MAPPING.with(|m| m.set(Some((base, len))));
    }

    fn decrypt(algorithm: ValueAlgorithm, dek: &[u8; 32], aad: &[u8], value: &str) -> Vec<u8> {
        let decoded = format::decode(value.as_bytes()).expect("a strict value");
        let mut key = *dek;
        if algorithm == ValueAlgorithm::ChachaPoly {
            format::derive_chacha_key(dek, &mut key);
        }
        let mut out = vec![0u8; decoded.len()];
        let n = format::decrypt_into(algorithm.inner(), &key, aad, &decoded, &mut out).expect("the value opens");
        out.truncate(n);
        out
    }

    #[test]
    fn a_generated_dek_is_in_a_locked_mapping_and_differs_each_time() {
        let a = ProtectedDek::generate().expect("generate");
        let (base, len) = LAST_MAPPING.with(Cell::get).expect("a mapping");
        assert!(a.pages.is_locked() || cfg!(miri), "the DEK's mapping must be locked"); // Miri locks nothing
        assert!(len >= std::mem::size_of::<Slot>());
        assert_eq!(a.pages.base() as usize, base);
        let mut a = a;
        let mut b = ProtectedDek::generate().expect("generate");
        assert_ne!(a.export_plaintext().unwrap().as_str(), b.export_plaintext().unwrap().as_str());
    }

    #[test]
    fn values_match_the_spec_vectors_for_both_algorithms() {
        let json = vectors::json();
        let dek = vectors::dek();
        let mut checked = 0;
        for case in json["valid"].as_array() {
            let algorithm = ValueAlgorithm::from_name(case["algorithm_name"].as_str()).expect("a known algorithm");
            let hex = |k: &str| vectors::unhex(case[k].as_str());
            let nonce: [u8; 12] = hex("nonce").try_into().expect("12-byte nonce");
            let mut protected = ProtectedDek::from_bytes_for_tests(&dek).unwrap();
            ProtectedDek::set_next_nonce_for_tests(nonce);
            let value = protected.encrypt_value(algorithm, &hex("aad"), &hex("plaintext")).unwrap();
            assert_eq!(value, case["value"].as_str(), "{}", case["id"].as_str());
            checked += 1;
        }
        assert!(checked >= 2, "the vectors cover both algorithms");
    }

    #[test]
    fn a_value_opens_under_the_dek_with_its_aad_and_only_with_it() {
        let dek = [7u8; 32];
        for algorithm in [ValueAlgorithm::AesGcm256, ValueAlgorithm::ChachaPoly] {
            let mut protected = ProtectedDek::from_bytes_for_tests(&dek).unwrap();
            let value = protected.encrypt_value(algorithm, b"HkdfGuard.Cache:X", b"secret").unwrap();
            assert_eq!(value.len(), format::value_len(6));
            assert_eq!(decrypt(algorithm, &dek, b"HkdfGuard.Cache:X", &value), b"secret");
            let decoded = format::decode(value.as_bytes()).unwrap();
            let mut out = vec![0u8; decoded.len()];
            let mut key = dek;
            if algorithm == ValueAlgorithm::ChachaPoly {
                format::derive_chacha_key(&dek, &mut key);
            }
            assert_eq!(
                format::decrypt_into(algorithm.inner(), &key, b"HkdfGuard.Cache:Y", &decoded, &mut out),
                Err(status::CIPHERTEXT_AUTH_FAILED)
            );
            assert_eq!(protected.encryptions(), 1);
        }
    }

    #[test]
    fn the_chacha_key_does_not_outlive_its_encryption() {
        let mut protected = ProtectedDek::from_bytes_for_tests(&[9u8; 32]).unwrap();
        protected.encrypt_value(ValueAlgorithm::ChachaPoly, b"", b"x").unwrap();
        assert_eq!(protected.slot().chacha_key, [0u8; 32]);
    }

    #[test]
    fn the_export_is_the_dek_in_the_base64_wrap_reads() {
        let dek: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut protected = ProtectedDek::from_bytes_for_tests(&dek).unwrap();
        let text = protected.export_plaintext().unwrap();
        assert_eq!(text.len(), EXPORTED_DEK_LEN);
        assert_eq!(Base64::decode_vec(&text).unwrap(), dek);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls seal_dek, whose ML-KEM checks Miri takes too long over")]
    fn a_sealed_dek_is_never_exported_and_an_exported_one_never_sealed() {
        // A seal that fails its own checks still counts as an attempt.
        let mut sealed = ProtectedDek::generate().unwrap();
        let attempt = sealed.seal(&PipelineSealRequest {
            service: "svc",
            encapsulation_key: &[0u8; 10],
            encapsulation_key_fingerprint: &[0u8; FINGERPRINT_LEN],
            lifetime_seconds: 600,
            signer: PipelineSigner::External(&[]),
        });
        let Err(attempt) = attempt else { panic!("an invalid key is refused") };
        assert_eq!(attempt.status, status::INVALID_ARGUMENT);
        let Err(refused) = sealed.export_plaintext() else { panic!("refused") };
        assert_eq!(refused.status, status::INVALID_ARGUMENT);
        assert!(refused.message.contains("never exported in plaintext"), "{}", refused.message);

        let mut exported = ProtectedDek::generate().unwrap();
        exported.export_plaintext().unwrap();
        let refused = exported
            .seal(&PipelineSealRequest {
                service: "svc",
                encapsulation_key: &[0u8; 10],
                encapsulation_key_fingerprint: &[0u8; FINGERPRINT_LEN],
                lifetime_seconds: 600,
                signer: PipelineSigner::External(&[]),
            })
            .map(|_| ())
            .expect_err("refused");
        assert!(refused.message.contains("exported in plaintext"), "{}", refused.message);
        // Values may still be encrypted under either.
        sealed.encrypt_value(ValueAlgorithm::AesGcm256, b"", b"v").unwrap();
        exported.encrypt_value(ValueAlgorithm::AesGcm256, b"", b"v").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "ML-KEM and ML-DSA under Miri take hours; the cast it relies on is checked by the other tests")]
    fn a_sealed_envelope_opens_to_the_dek_under_the_hosts_delivery_key() {
        use crate::delivery::{format as envelope, seal};
        let delivery_seed = [0x42u8; seal::DELIVERY_SEED_LEN];
        let ek = seal::delivery_ek_from_seed(&delivery_seed);
        let signer_seed = [0x17u8; crate::delivery::SIGNER_SEED_LEN];
        let signer = signing_key_from(&signer_seed);
        let dek: [u8; 32] = std::array::from_fn(|i| 0xC0 ^ i as u8);
        let mut protected = ProtectedDek::from_bytes_for_tests(&dek).unwrap();
        let sealed = protected
            .seal(&PipelineSealRequest {
                service: "com.example.orders",
                encapsulation_key: &ek,
                encapsulation_key_fingerprint: &seal::fingerprint(&ek),
                lifetime_seconds: 600,
                signer: PipelineSigner::Key(&signer),
            })
            .unwrap_or_else(|e| panic!("sealed: {}", e.message));
        assert!(sealed.signing_input.is_none());
        assert_eq!(sealed.expires_at - sealed.created_at, 600);

        let parsed = envelope::parse(&sealed.envelope).expect("a signed envelope");
        assert_eq!(parsed.service(), "com.example.orders");
        assert_eq!(parsed.envelope_id(), &sealed.envelope_id);
        let signature = parsed.signature().expect("signed");
        assert!(seal::verify(&seal::signer_public_from_seed(&signer_seed), &envelope::message(parsed.unsigned()), signature));
        let mut shared = [0u8; 32];
        seal::decapsulate(&delivery_seed, &ek, parsed.kem_ciphertext(), &mut shared).expect("our key");
        let mut k = [0u8; 32];
        seal::derive_key(&shared, parsed.header(), &mut k);
        let mut opened = [0u8; 32];
        seal::decrypt_content(&k, &parsed, &mut opened).expect("the DEK authenticates");
        assert_eq!(opened, dek);
    }

    #[test]
    #[cfg_attr(miri, ignore = "ML-KEM key derivation under Miri takes too long")]
    fn a_seal_to_a_key_that_is_not_the_pinned_one_is_refused() {
        let ek = crate::delivery::seal::delivery_ek_from_seed(&[1u8; crate::delivery::seal::DELIVERY_SEED_LEN]);
        let mut protected = ProtectedDek::generate().unwrap();
        let refused = protected
            .seal(&PipelineSealRequest {
                service: "svc",
                encapsulation_key: &ek,
                encapsulation_key_fingerprint: &[0u8; FINGERPRINT_LEN],
                lifetime_seconds: 600,
                signer: PipelineSigner::External(&[]),
            })
            .map(|_| ())
            .expect_err("refused");
        assert!(refused.message.contains("not the delivery key that was pinned"), "{}", refused.message);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri neither locks memory nor runs a separate stack")]
    fn memory_that_cannot_be_locked_fails_the_call_whatever_a_policy_says() {
        use crate::secure_pages::test_seams::set_mlock_fails;
        let mut protected = ProtectedDek::from_bytes_for_tests(&[3u8; 32]).unwrap();
        set_mlock_fails(true);
        // The DEK's own mapping: refused unless the kernel locks it itself (secretmem).
        match ProtectedDek::generate() {
            Ok(dek) => assert!(dek.pages.is_locked(), "an unlocked DEK mapping was accepted"),
            Err(e) => assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED),
        }
        // A key operation's stack: required, never a policy question.
        let e = protected.encrypt_value(ValueAlgorithm::AesGcm256, b"", b"x").unwrap_err();
        let Err(export) = protected.export_plaintext() else { panic!("refused") };
        set_mlock_fails(false);
        assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED);
        assert!(!e.message.contains("require_locked_memory"), "the pipeline offers no unlocked mode: {}", e.message);
        assert_eq!(export.status, status::MEMORY_PROTECTION_FAILED);
    }

    /// A signing key file holding `seed`, `0600`, in a private directory.
    fn signing_key_from(seed: &[u8; crate::delivery::SIGNER_SEED_LEN]) -> ProtectedSigningKey {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = crate::secure_file::private_tempdir();
        let path = dir.path().join("signer.key");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
        std::io::Write::write_all(&mut f, seed).unwrap();
        ProtectedSigningKey::read_file(&path).expect("a good signing key file")
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot run the file checks (fstatfs, ACLs)")]
    fn a_signing_key_file_is_read_under_the_private_file_rules() {
        use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
        let dir = crate::secure_file::private_tempdir();
        let write = |name: &str, bytes: &[u8], mode: u32| {
            let path = dir.path().join(name);
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
            std::io::Write::write_all(&mut f, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        let good = write("good", &[5u8; 32], 0o600);
        let key = ProtectedSigningKey::read_file(&good).unwrap();
        assert!(key.pages.is_locked());
        assert_eq!(format!("{key:?}"), "ProtectedSigningKey { .. }");
        let public = crate::delivery::seal::signer_public_from_seed(&[5u8; 32]);
        assert_eq!(key.fingerprint().unwrap(), crate::admin::signer_fingerprint(&public).unwrap());

        let readable = write("readable", &[5u8; 32], 0o640);
        assert_eq!(ProtectedSigningKey::read_file(&readable).unwrap_err().status, status::FILE_UNTRUSTED);
        let short = write("short", &[5u8; 31], 0o600);
        assert!(ProtectedSigningKey::read_file(&short).unwrap_err().message.contains("31 bytes"));
        let long = write("long", &[5u8; 33], 0o600);
        assert!(ProtectedSigningKey::read_file(&long).unwrap_err().message.contains("longer"));
        let link = dir.path().join("link");
        symlink(&good, &link).unwrap();
        assert_eq!(ProtectedSigningKey::read_file(&link).unwrap_err().status, status::FILE_UNTRUSTED);
        assert_eq!(ProtectedSigningKey::read_file(&dir.path().join("absent")).unwrap_err().status, status::FILE_NOT_FOUND);
    }

    #[test]
    #[cfg_attr(miri, ignore = "ML-KEM key derivation under Miri takes too long")]
    fn an_encapsulation_key_is_checked_against_its_pin_before_any_dek_exists() {
        use crate::delivery::seal;
        let ek = seal::delivery_ek_from_seed(&[8u8; seal::DELIVERY_SEED_LEN]);
        check_encapsulation_key(&ek, &seal::fingerprint(&ek)).unwrap();
        assert!(check_encapsulation_key(&ek, &[0u8; 32]).unwrap_err().message.contains("not the host's delivery key"));
        assert!(check_encapsulation_key(&ek[1..], &[0u8; 32]).unwrap_err().message.contains("bytes"));
        assert_eq!(normalize_service_name("Com.Example").unwrap(), crate::normalize_service("Com.Example"));
        assert_eq!(normalize_service_name("a/b").unwrap_err().status, status::INVALID_SERVICE_NAME);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri has no SO_PEERCRED")]
    fn the_peer_of_a_socket_is_this_user() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), effective_uid());
        let _ = memlock_limit().unwrap();
    }

    #[test]
    fn a_signing_keys_seed_is_laid_out_in_its_mapping() {
        // The two casts of ProtectedSigningKey (slot, seed), without a file.
        let mut key = ProtectedSigningKey { pages: locked_mapping(std::mem::size_of::<SeedSlot>(), "a test key").unwrap() };
        key.slot().bytes[..SIGNER_SEED_LEN].copy_from_slice(&[0x5a; SIGNER_SEED_LEN]);
        assert_eq!(key.seed(), &[0x5a; SIGNER_SEED_LEN]);
        drop(key); // wipes through `slot`
    }

    #[test]
    fn the_encryption_limit_is_enforced() {
        let mut protected = ProtectedDek::from_bytes_for_tests(&[1u8; 32]).unwrap();
        protected.encryptions = MAX_ENCRYPTIONS;
        assert_eq!(protected.encrypt_value(ValueAlgorithm::AesGcm256, b"", b"x").unwrap_err().status, status::ENCRYPTION_LIMIT_REACHED);
    }

    #[test]
    fn a_secret_is_read_into_its_own_block_up_to_the_limit() {
        for len in [1, 2, MAX_SECRET_LEN - 1, MAX_SECRET_LEN] {
            let input: Vec<u8> = (0..len).map(|i| i as u8 | 0x80).collect(); // never a newline
            let mut secret = ProtectedSecret::read_from(&mut input.as_slice()).expect("a secret within the limit");
            assert!(secret.pages.is_locked() || cfg!(miri), "the secret's mapping must be locked"); // Miri locks nothing
            assert!(!secret.ends_with_newline());
            let slot = secret.slot();
            assert_eq!(slot.block[..2], (len as u16).to_le_bytes());
            assert_eq!(slot.block[2..2 + len], input[..]);
            assert!(slot.block[2 + len..].iter().all(|&b| b == 0), "the rest of the block is padding");
            assert_eq!(slot.excess, [0]);

            let mut input = input;
            input[len - 1] = b'\n';
            let secret = ProtectedSecret::read_from(&mut input.as_slice()).expect("a secret within the limit");
            assert!(secret.ends_with_newline(), "{len} bytes");
        }
        for len in [0, MAX_SECRET_LEN + 1, MAX_SECRET_LEN + 2] {
            let refused = ProtectedSecret::read_from(&mut vec![b'x'; len].as_slice()).expect_err("outside the limit");
            assert_eq!(refused.status, status::INVALID_ARGUMENT, "{len} bytes");
        }
    }

    #[test]
    fn debug_shows_nothing_of_the_dek() {
        let protected = ProtectedDek::from_bytes_for_tests(&[0xAB; 32]).unwrap();
        assert_eq!(format!("{protected:?}"), "ProtectedDek { .. }");
    }
}
