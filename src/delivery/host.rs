//! The host side of envelope delivery (docs/specs/dek-delivery-v1.md §5,
//! §7): the delivery directory and its files, the delivery-key lifecycle,
//! and `wrap` from an envelope -- the fixed order of checks that verifies
//! everything public before any secret is touched.

use super::files::{self, DeliveryKeyFile, ReplayState};
use super::format::{self, Envelope, DEK_LEN, EK_LEN, ENVELOPE_ID_LEN, FINGERPRINT_LEN};
use super::seal::{self, DELIVERY_SEED_LEN, KEY_LEN};
use crate::admin::AdminError;
use crate::error::{status, Error};
use crate::key_dir::{self, LockFile, Publish, Readers, WriteError};
use crate::secure_file::PrincipalTrust;
use crate::secure_pages::{Options, SecurePages};
use crate::{audit, crypto, policy, provider, security_model};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

fn refusal(status: i32, message: impl Into<String>) -> AdminError {
    AdminError { status, message: message.into() }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------
// The delivery directory (§5.1).
// ---------------------------------------------------------------------

/// The delivery directory, as [`crate::key_dir`] words it.
const DELIVERY_DIR: key_dir::Kind = key_dir::Kind {
    noun: "delivery directory",
    keys: "delivery keys",
    how_to_create,
    lock_held_for: "creating, rotating or retiring a delivery key, or delivering an envelope",
};

fn how_to_create(dir: &Path) -> String {
    format!(
        "Create it and its state directory as root: install -d -m 0750 -o root -g {group} {dir} && install -d -m 2770 -o \
         root -g {group} {dir}/{STATE_DIR_NAME}",
        group = security_model::DEPLOYERS_GROUP,
        dir = dir.display()
    )
}

/// The replay state files' directory, inside the delivery directory.
const STATE_DIR_NAME: &str = "state";

fn key_file_name(service: &str) -> String {
    format!("{service}.dk")
}

fn previous_key_file_name(service: &str) -> String {
    format!("{service}.dk-prev")
}

fn state_file_name(service: &str) -> String {
    format!("{service}.state")
}

/// The delivery directory the policy names, resolved and checked: it must
/// already exist, and nobody but whoever may create KEKs may be able to
/// change it or anything above it (the TPM key directory's rule).
fn checked_dir(configured: &Path) -> Result<PathBuf, AdminError> {
    let dir = match std::fs::canonicalize(configured) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refusal(
                status::PROVIDER_ERROR,
                format!(
                    "{} {} does not exist. {}",
                    DELIVERY_DIR.noun,
                    configured.display(),
                    (DELIVERY_DIR.how_to_create)(configured)
                ),
            ));
        }
        Err(e) => return Err(refusal(status::PROVIDER_ERROR, format!("delivery directory {}: {e}", configured.display()))),
    };
    crate::secure_file::check_dir_chain(&dir, key_dir::key_owner()?)
        .map_err(|e| refusal(status::FILE_UNTRUSTED, format!("delivery directory {} can't be trusted: {e}", dir.display())))?;
    Ok(dir)
}

/// Reads and checks one delivery key file. `Ok(None)` only when there is
/// none: a file that is there but untrusted or malformed is an error, never
/// "not found", so a damaged or planted file can't pass for a missing key.
fn read_key_file(dir: &Path, name: &str) -> Result<Option<DeliveryKeyFile>, AdminError> {
    use std::io::Read;

    let path = dir.join(name);
    let file = match crate::secure_file::open_checked(&path, &key_dir::file_requirements()?) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // The OS refused the open: a trust refusal carries no OS error.
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            return Err(refusal(
                status::FILE_ACCESS_DENIED,
                format!(
                    "delivery key file {} can't be read by this account ({e}). Whoever delivers an envelope must be in \
                     the delivery directory's group",
                    path.display()
                ),
            ))
        }
        Err(e) => {
            return Err(refusal(
                status::FILE_UNTRUSTED,
                format!("delivery key file {} is present but can't be trusted: {e}", path.display()),
            ))
        }
    };
    let mut bytes = Vec::with_capacity(files::MAX_KEY_FILE_LEN + 1);
    file.take(files::MAX_KEY_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| refusal(status::FILE_IO, format!("delivery key file {} could not be read: {e}", path.display())))?;
    DeliveryKeyFile::from_bytes(&bytes)
        .map(Some)
        .map_err(|why| refusal(status::FILE_MALFORMED, format!("delivery key file {} is not one this library wrote: {why}", path.display())))
}

/// The state directory, checked under the **key-file** rule (`trust`):
/// owned by root or a deployer, and group-writable only through a deployer
/// group. Never a symlink.
fn checked_state_dir(dir: &Path, trust: &dyn PrincipalTrust) -> Result<PathBuf, AdminError> {
    let path = dir.join(STATE_DIR_NAME);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Err(refusal(status::FILE_UNTRUSTED, format!("{} is not a directory", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refusal(
                status::PROVIDER_ERROR,
                format!(
                    "the delivery directory has no state directory ({}). Create it as root: install -d -m 2770 -o root \
                     -g {} {}",
                    path.display(),
                    security_model::DEPLOYERS_GROUP,
                    path.display()
                ),
            ))
        }
        Err(e) => return Err(refusal(status::FILE_UNTRUSTED, format!("{}: {e}", path.display()))),
    }
    crate::secure_file::judge_dir(&path, trust).map_err(|problem| {
        refusal(
            status::FILE_UNTRUSTED,
            format!(
                "the replay state directory {} can't be trusted ({problem:?}): it must be owned by root or a deployer, \
                 and writable by no one else except through a deployer group",
                path.display()
            ),
        )
    })?;
    Ok(path)
}

/// Reads `service`'s replay state. `Ok(None)` only when there is no file:
/// nothing has been accepted. Held to the key-file rule, as its directory.
fn read_state(state_dir: &Path, service: &str, trust: &dyn PrincipalTrust) -> Result<Option<ReplayState>, AdminError> {
    use std::io::Read;

    let path = state_dir.join(state_file_name(service));
    let untrusted = |why: String| refusal(status::FILE_UNTRUSTED, format!("replay state file {} can't be trusted: {why}", path.display()));
    let file = match std::fs::OpenOptions::new()
        .read(true)
        // Never through a symlink; a FIFO can't hang the open, and fails
        // the regular-file check below.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            return Err(refusal(
                status::FILE_ACCESS_DENIED,
                format!("replay state file {} can't be read by this account ({e})", path.display()),
            ))
        }
        Err(e) => return Err(untrusted(e.to_string())),
    };
    let meta = file.metadata().map_err(|e| untrusted(e.to_string()))?;
    crate::secure_file::check_metadata_trusting(&meta, trust).map_err(|e| untrusted(e.to_string()))?;
    crate::secure_file::check_acl_trusting(&file, trust).map_err(|e| untrusted(e.to_string()))?;
    let mut bytes = Vec::with_capacity(files::MAX_STATE_FILE_LEN + 1);
    file.take(files::MAX_STATE_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| refusal(status::FILE_IO, format!("replay state file {} could not be read: {e}", path.display())))?;
    ReplayState::from_bytes(&bytes)
        .map(Some)
        .map_err(|why| refusal(status::FILE_MALFORMED, format!("replay state file {} is not one this library wrote: {why}", path.display())))
}

/// Replaces `service`'s replay state: a temporary file, `fsync`, `rename`,
/// `fsync` of the directory. Mode `0640`; when root writes it, the group
/// is the state directory's, whatever root's own would have given it.
fn write_state(state_dir: &Path, service: &str, state: &ReplayState) -> std::io::Result<()> {
    use std::io::Write;

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("the OS random number generator failed"))?;
    let name = state_file_name(service);
    let temp = state_dir.join(format!(".{name}.{:016x}", u64::from_ne_bytes(nonce)));
    let target = state_dir.join(name);
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // O_EXCL: never through an existing file or symlink
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        // A default ACL on the directory would be copied onto the file.
        crate::secure_file::strip_acl(&file)?;
        if key_dir::running_as_root() {
            std::os::unix::fs::fchown(&file, None, Some(std::fs::metadata(state_dir)?.gid()))?;
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        file.write_all(&state.to_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temp, &target)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    key_dir::sync_dir(state_dir)
}

// ---------------------------------------------------------------------
// Protected memory for the secrets of one call (§7.2).
// ---------------------------------------------------------------------

/// Every secret of a delivery call, in the order step 8 produces them.
/// All byte arrays: any bit pattern is valid, and alignment is 1.
#[repr(C)]
struct Secrets {
    /// The two PRF outputs of the seed's unwrap (or, for a new key, its
    /// wrap is done by `crypto::seal`, which keeps its own).
    prf_out: [[u8; 32]; 2],
    /// The delivery key's FIPS 203 seed.
    seed: [u8; DELIVERY_SEED_LEN],
    /// The ML-KEM shared secret.
    shared_secret: [u8; KEY_LEN],
    /// `K`.
    key: [u8; KEY_LEN],
    /// The DEK, until it has been sealed under the KEK.
    dek: [u8; DEK_LEN],
}

impl Secrets {
    fn wipe(&mut self) {
        self.prf_out.zeroize();
        self.seed.zeroize();
        self.shared_secret.zeroize();
        self.key.zeroize();
        self.dek.zeroize();
    }
}

/// One mapping made for one call: locked into RAM, excluded from core
/// dumps, wiped on fork, between guard pages. Wiped and unmapped when
/// dropped, whatever the outcome of the call.
struct SecretMapping {
    pages: SecurePages,
}

impl SecretMapping {
    fn new() -> Result<Self, AdminError> {
        let pages = SecurePages::new(std::mem::size_of::<Secrets>(), Options { guard_pages: true, secretmem: false }).map_err(|e| {
            refusal(status::MEMORY_PROTECTION_FAILED, format!("could not map protected memory for the delivery key: {e}"))
        })?;
        pages.lock().map_err(|e| {
            refusal(
                status::MEMORY_PROTECTION_FAILED,
                format!(
                    "could not lock the delivery key's memory into RAM ({e}); raise RLIMIT_MEMLOCK (one page is needed) \
                     or run with CAP_IPC_LOCK"
                ),
            )
        })?;
        #[cfg(test)]
        test_seams::note_mapping(pages.base() as usize, pages.len(), pages.protection_bits());
        Ok(SecretMapping { pages })
    }

    fn secrets(&mut self) -> &mut Secrets {
        debug_assert!(self.pages.len() >= std::mem::size_of::<Secrets>());
        // SAFETY: `base` points at this object's own mapping: readable and
        // writable, at least `size_of::<Secrets>()` bytes (checked above;
        // a mapping is whole pages), zero-filled when made, and mapped for
        // as long as `self` lives. `Secrets` is `repr(C)` byte arrays, so
        // it has alignment 1 and every bit pattern is a valid value. The
        // `&mut self` borrow makes this the only reference to those bytes.
        unsafe { &mut *self.pages.base().cast::<Secrets>() }
    }
}

impl Drop for SecretMapping {
    fn drop(&mut self) {
        self.secrets().wipe(); // `SecurePages` wipes the whole range again before unmapping it
    }
}

// ---------------------------------------------------------------------
// The clock.
// ---------------------------------------------------------------------

/// Unix seconds, from `CLOCK_REALTIME`.
fn now() -> u64 {
    #[cfg(test)]
    if let Some(fixed) = test_seams::fixed_now() {
        return fixed;
    }
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------------
// Delivery keys (§5.5).
// ---------------------------------------------------------------------

/// A service's delivery key, as the setup calls report it.
#[derive(Clone)]
pub struct DeliveryKey {
    /// The ML-KEM-1024 encapsulation key: what the pipeline seals to.
    pub encapsulation_key: Box<[u8; EK_LEN]>,
    /// Its ID and fingerprint: `SHA-256(encapsulation_key)`.
    pub id: [u8; FINGERPRINT_LEN],
    /// Whether this call generated it; `false` when it already existed.
    pub created: bool,
}

impl From<&DeliveryKeyFile> for DeliveryKey {
    fn from(file: &DeliveryKeyFile) -> Self {
        DeliveryKey { encapsulation_key: file.ek.clone(), id: file.id(), created: false }
    }
}

/// Generates a delivery key pair for `service` and seals its seed under
/// the service's KEK. The seed is drawn from the OS generator straight
/// into protected memory and wiped before this returns.
fn generate(service: &str) -> Result<DeliveryKeyFile, AdminError> {
    let mut mapping = SecretMapping::new()?;
    let secrets = mapping.secrets();
    getrandom::fill(&mut secrets.seed).map_err(|_| Error::Crypto("the OS random number generator failed"))?;
    let ek = Box::new(seal::delivery_ek_from_seed(&secrets.seed));
    let wrapped = crypto::wrap_delivery_seed(service, &secrets.seed);
    secrets.seed.zeroize();
    Ok(DeliveryKeyFile { created_at: now(), ek, wrapped_seed: wrapped? })
}

/// What every delivery-key setup call checks first, under the setup gate:
/// root only under the production model, the service's KEK exists (its
/// provider and fingerprint come back for the audit record), and the
/// delivery directory can be trusted. Then takes the directory's lock.
fn begin_setup(service: &str) -> Result<(PathBuf, key_dir::Lock, provider::ProviderType, [u8; 32]), AdminError> {
    if !security_model::may_administer_keks(security_model::current()?) {
        return Err(Error::AccessDenied("under the production security model only root manages delivery keys").into());
    }
    let settings = policy::delivery_settings()?;
    let (provider, handle) = provider::select_existing(service)?; // KEK_NOT_FOUND when the service has none
    let kek_fingerprint = crypto::kek_fingerprint(&*handle)?;
    drop(handle);
    let dir = checked_dir(&settings.key_dir)?;
    let lock = key_dir::Lock::acquire(&DELIVERY_DIR, &dir, LockFile::Shared { create: true }, key_dir::LOCK_WAIT)?
        .ok_or_else(|| refusal(status::PROVIDER_ERROR, "the delivery directory's lock file could not be created"))?;
    Ok((dir, lock, provider.provider_type(), kek_fingerprint))
}

fn write_key_file(dir: &Path, service: &str, file: &DeliveryKeyFile, publish: Publish) -> Result<(), AdminError> {
    match key_dir::write_file(&DELIVERY_DIR, dir, &key_file_name(service), "delivery key", &file.to_bytes(), Readers::DirGroup, publish) {
        Ok(_) => Ok(()),
        Err(WriteError::Exists(path)) => Err(refusal(
            status::PROVIDER_ERROR,
            format!(
                "a delivery key file appeared at {} while this service's key was being created, put there by something \
                 other than this command (a restore from backup?). It was left as it is; run this again to use it",
                path.display()
            ),
        )),
        Err(WriteError::Failed(e)) => Err(e.into()),
    }
}

/// Removes a `.dk-prev` that is the current key under a second name: what
/// a rotation interrupted between its two steps leaves behind.
fn remove_duplicate_previous(dir: &Path, service: &str) -> Result<(), AdminError> {
    let path = dir.join(previous_key_file_name(service));
    std::fs::remove_file(&path)
        .and_then(|()| key_dir::sync_dir(dir))
        .map_err(|e| refusal(status::PROVIDER_ERROR, format!("could not remove {}: {e}", path.display())))
}

/// `delivery-key create`: the service's delivery key, generated if it has
/// none. Idempotent: an existing, trusted key is returned as it is. Gated
/// and audited (1013) by the caller's wrapper, [`create_delivery_key`].
fn create_locked(service: &str) -> Result<(DeliveryKey, provider::ProviderType, [u8; 32]), AdminError> {
    let (dir, _lock, provider, kek_fingerprint) = begin_setup(service)?;
    if let Some(current) = read_key_file(&dir, &key_file_name(service))? {
        // A rotation that stopped after its first step left the current
        // key under both names. Nothing was rotated: put it right.
        if read_key_file(&dir, &previous_key_file_name(service))?.is_some_and(|previous| previous.id() == current.id()) {
            remove_duplicate_previous(&dir, service)?;
        }
        return Ok((DeliveryKey::from(&current), provider, kek_fingerprint));
    }
    let new = generate(service)?;
    write_key_file(&dir, service, &new, Publish::New)?;
    Ok((DeliveryKey { created: true, ..DeliveryKey::from(&new) }, provider, kek_fingerprint))
}

pub(crate) fn create_delivery_key(service: &str) -> Result<DeliveryKey, AdminError> {
    match crate::gated_setup(|| create_locked(service)) {
        Ok((key, provider, kek_fingerprint)) => {
            if key.created {
                audit::delivery_key_created(service, &key.id, provider, &kek_fingerprint);
            }
            Ok(key)
        }
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyCreate, service, e)),
    }
}

fn setup_failed(op: audit::Op, service: &str, e: AdminError) -> AdminError {
    log::error!("hkdfguard: {} failed for service \"{service}\": {}", op_name(op), e.message);
    audit::operation_failed(op, service, e.status);
    e
}

fn op_name(op: audit::Op) -> &'static str {
    match op {
        audit::Op::DeliveryKeyCreate => "delivery-key create",
        audit::Op::DeliveryKeyRotate => "delivery-key rotate",
        audit::Op::DeliveryKeyRetire => "delivery-key retire",
        _ => "wrap from an envelope",
    }
}

/// `delivery-key rotate`: the current key becomes the previous one, and a
/// new current key is written. Returns the new key and the previous key's
/// ID.
///
/// Two steps, each atomic: the current key file is given a second name,
/// `.dk-prev` (a hard link), and then a new key file is renamed over
/// `.dk`. A crash before, between or after them leaves the service with a
/// current key that is accepted; after the first step it is simply the
/// same key under both names, and running `rotate` again does the second.
fn rotate_locked(service: &str) -> Result<(DeliveryKey, [u8; FINGERPRINT_LEN]), AdminError> {
    let (dir, _lock, _, _) = begin_setup(service)?;
    let current = read_key_file(&dir, &key_file_name(service))?.ok_or_else(|| {
        refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            "this service has no delivery key to rotate; create one first (delivery-key create)",
        )
    })?;
    let previous_path = dir.join(previous_key_file_name(service));
    match read_key_file(&dir, &previous_key_file_name(service))? {
        Some(previous) if previous.id() != current.id() => {
            return Err(refusal(
                status::INVALID_ARGUMENT,
                format!(
                    "this service still has a previous delivery key ({}), and a service keeps at most two. Retire it \
                     first: delivery-key retire --service-name {service} --fingerprint {}",
                    hex(&previous.id()),
                    hex(&previous.id())
                ),
            ));
        }
        Some(_) => {} // an interrupted rotation: its first step is done
        None => {
            std::fs::hard_link(dir.join(key_file_name(service)), &previous_path)
                .and_then(|()| key_dir::sync_dir(&dir))
                .map_err(|e| refusal(status::PROVIDER_ERROR, format!("could not create {}: {e}", previous_path.display())))?;
        }
    }
    let new = generate(service)?;
    write_key_file(&dir, service, &new, Publish::Replace)?;
    Ok((DeliveryKey { created: true, ..DeliveryKey::from(&new) }, current.id()))
}

pub(crate) fn rotate_delivery_key(service: &str) -> Result<(DeliveryKey, [u8; FINGERPRINT_LEN]), AdminError> {
    match crate::gated_setup(|| rotate_locked(service)) {
        Ok((key, previous)) => {
            audit::delivery_key_changed(audit::Op::DeliveryKeyRotate, service, &key.id, Some(&previous));
            Ok((key, previous))
        }
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyRotate, service, e)),
    }
}

/// `delivery-key retire`: removes the previous delivery key, if its ID is
/// `fingerprint`. Refuses anything else, the current key included.
fn retire_locked(service: &str, fingerprint: &[u8; FINGERPRINT_LEN]) -> Result<(), AdminError> {
    let (dir, _lock, _, _) = begin_setup(service)?;
    let current = read_key_file(&dir, &key_file_name(service))?;
    let previous = read_key_file(&dir, &previous_key_file_name(service))?;
    match previous {
        Some(previous) if previous.id() == *fingerprint => {
            let path = dir.join(previous_key_file_name(service));
            std::fs::remove_file(&path)
                .and_then(|()| key_dir::sync_dir(&dir))
                .map_err(|e| refusal(status::PROVIDER_ERROR, format!("could not remove {}: {e}", path.display())))
        }
        _ if current.as_ref().is_some_and(|current| current.id() == *fingerprint) => Err(refusal(
            status::INVALID_ARGUMENT,
            "that is the fingerprint of this service's current delivery key, which is never retired by itself: \
             rotate it first (delivery-key rotate), then retire the key that becomes the previous one",
        )),
        Some(previous) => Err(refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            format!(
                "this service's previous delivery key is {}, not {}; nothing was removed",
                hex(&previous.id()),
                hex(fingerprint)
            ),
        )),
        None => Err(refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            "this service has no previous delivery key to retire; nothing was removed",
        )),
    }
}

pub(crate) fn retire_delivery_key(service: &str, fingerprint: &[u8; FINGERPRINT_LEN]) -> Result<(), AdminError> {
    match crate::gated_setup(|| retire_locked(service, fingerprint)) {
        Ok(()) => {
            audit::delivery_key_changed(audit::Op::DeliveryKeyRetire, service, fingerprint, None);
            Ok(())
        }
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyRetire, service, e)),
    }
}

/// Removes `service`'s delivery files -- both key files and its replay
/// state -- after its KEK has been retired: the seeds sealed under that
/// KEK can never be opened again. Best effort: returns one sentence per
/// file that could not be removed, and nothing here undoes the retirement.
pub(crate) fn remove_service_files(service: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let settings = match policy::delivery_settings() {
        Ok(settings) => settings,
        Err(e) => return vec![format!("the delivery directory could not be determined ({e})")],
    };
    let dir = match std::fs::canonicalize(&settings.key_dir) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return problems, // no delivery directory, so no delivery files
        Err(e) => return vec![format!("delivery directory {}: {e}", settings.key_dir.display())],
    };
    let dir = match checked_dir(&dir) {
        Ok(dir) => dir,
        Err(e) => return vec![e.message],
    };
    // Held so no delivery is half-way through using the files. With no
    // lock file, no delivery key was ever created here.
    let _lock = match key_dir::Lock::acquire(&DELIVERY_DIR, &dir, LockFile::Shared { create: false }, key_dir::LOCK_WAIT) {
        Ok(lock) => lock,
        Err(e) => return vec![e.to_string()],
    };
    let state_dir = dir.join(STATE_DIR_NAME);
    for (folder, name) in [
        (&dir, key_file_name(service)),
        (&dir, previous_key_file_name(service)),
        (&state_dir, state_file_name(service)),
    ] {
        let path = folder.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                let _ = key_dir::sync_dir(folder);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{} could not be removed: {e}. Delete it by hand", path.display())),
        }
    }
    problems
}

// ---------------------------------------------------------------------
// The checks that need no secret (§7.1 steps 1 to 7).
// ---------------------------------------------------------------------

/// Step 2: the envelope was sealed for the service asked for.
pub(crate) fn check_service(envelope: &Envelope<'_>, service: &str) -> Result<(), AdminError> {
    if envelope.service() != service {
        return Err(refusal(
            status::ENVELOPE_WRONG_SERVICE,
            format!("the envelope was sealed for service \"{}\", not \"{service}\"", envelope.service()),
        ));
    }
    Ok(())
}

/// What a host holds against which steps 3 to 6 judge an envelope.
pub(crate) struct Acceptance<'a> {
    /// The IDs of the service's current and previous delivery keys.
    pub delivery_key_ids: &'a [[u8; FINGERPRINT_LEN]],
    /// The signer fingerprints the policy pins for the service.
    pub pinned_signers: &'a [[u8; FINGERPRINT_LEN]],
    /// Unix seconds.
    pub now: u64,
    /// T.
    pub max_lifetime_seconds: u64,
    /// S.
    pub clock_skew_seconds: u64,
}

/// Steps 3 (the ID half), 4, 5 and 6, in that order: the delivery key, the
/// signer, the signature, the time. Pure, and needs nothing secret.
pub(crate) fn check_public(envelope: &Envelope<'_>, a: &Acceptance<'_>) -> Result<(), AdminError> {
    // 3. Sealed to one of this service's delivery keys.
    if !a.delivery_key_ids.contains(envelope.delivery_key_id()) {
        return Err(refusal(
            status::ENVELOPE_WRONG_DELIVERY_KEY,
            format!(
                "the envelope was sealed to delivery key {}, which is not this service's current or previous delivery \
                 key ({})",
                hex(envelope.delivery_key_id()),
                a.delivery_key_ids.iter().map(|id| hex(id)).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    // 4. Signed by a key the policy pins for this service.
    let signer = seal::fingerprint(envelope.signer_pubkey());
    if !a.pinned_signers.contains(&signer) {
        return Err(refusal(
            status::ENVELOPE_SIGNER_UNTRUSTED,
            if a.pinned_signers.is_empty() {
                format!(
                    "the policy pins no signer for this service in [delivery.pinned_signers], so no envelope is accepted \
                     for it (this one was signed by {})",
                    hex(&signer)
                )
            } else {
                format!("the envelope's signer, {}, is not pinned for this service in [delivery.pinned_signers]", hex(&signer))
            },
        ));
    }
    // 5. The signature, over M, computed here from the envelope's bytes.
    let signature = envelope.signature().ok_or_else(|| refusal(status::ENVELOPE_SIGNATURE_INVALID, "the envelope is not signed"))?;
    if !seal::verify(envelope.signer_pubkey(), &format::message(envelope.unsigned()), signature) {
        return Err(refusal(
            status::ENVELOPE_SIGNATURE_INVALID,
            format!("the envelope's signature does not verify under its signer's key ({})", hex(&signer)),
        ));
    }
    // 6. Time. The parser has already bounded both times and their order.
    let (created_at, expires_at) = (envelope.created_at(), envelope.expires_at());
    if created_at > a.now.saturating_add(a.clock_skew_seconds) {
        return Err(refusal(
            status::ENVELOPE_EXPIRED,
            format!(
                "the envelope is not yet valid: it was created at {created_at}, more than {} seconds after this host's \
                 clock ({})",
                a.clock_skew_seconds, a.now
            ),
        ));
    }
    if a.now >= expires_at {
        return Err(refusal(
            status::ENVELOPE_EXPIRED,
            format!("the envelope has expired: it expired at {expires_at}, and this host's clock is {}", a.now),
        ));
    }
    if expires_at - created_at > a.max_lifetime_seconds {
        return Err(refusal(
            status::ENVELOPE_EXPIRED,
            format!(
                "the envelope's lifetime is {} seconds, longer than the {} the policy allows \
                 (delivery.max_envelope_lifetime_seconds); seal it with a shorter --expires-in",
                expires_at - created_at,
                a.max_lifetime_seconds
            ),
        ));
    }
    Ok(())
}

/// Step 7: not accepted before, and not older than one that was.
pub(crate) fn check_replay(envelope: &Envelope<'_>, state: Option<&ReplayState>) -> Result<(), AdminError> {
    if files::replay_check_passes(state, envelope.created_at(), envelope.envelope_id()) {
        return Ok(());
    }
    let state = state.expect("with no state every envelope passes");
    let why = if state.ids.contains(envelope.envelope_id()) && state.created_at == envelope.created_at() {
        "it has already been accepted".to_string()
    } else if envelope.created_at() < state.created_at {
        format!(
            "it was created at {}, before the last envelope accepted for this service ({}); envelopes are delivered in \
             the order they were sealed",
            envelope.created_at(),
            state.created_at
        )
    } else {
        format!("{} envelopes created in the same second have already been accepted, the most remembered", files::MAX_STATE_IDS)
    };
    Err(refusal(status::ENVELOPE_REPLAYED, format!("envelope {} was refused as a replay: {why}", hex(envelope.envelope_id()))))
}

// ---------------------------------------------------------------------
// `wrap` from an envelope (§7.1).
// ---------------------------------------------------------------------

/// The public fields of an accepted envelope, kept for its audit record.
#[derive(Clone, Debug)]
struct EnvelopeRecord {
    service: String,
    envelope_id: [u8; ENVELOPE_ID_LEN],
    signer: [u8; FINGERPRINT_LEN],
    delivery_key_id: [u8; FINGERPRINT_LEN],
    created_at: u64,
    expires_at: u64,
}

impl EnvelopeRecord {
    fn of(envelope: &Envelope<'_>) -> Self {
        EnvelopeRecord {
            service: envelope.service().to_string(),
            envelope_id: *envelope.envelope_id(),
            signer: seal::fingerprint(envelope.signer_pubkey()),
            delivery_key_id: *envelope.delivery_key_id(),
            created_at: envelope.created_at(),
            expires_at: envelope.expires_at(),
        }
    }

    fn fields(&self) -> audit::EnvelopeFields<'_> {
        audit::EnvelopeFields {
            envelope_service: &self.service,
            envelope_id: &self.envelope_id,
            signer: &self.signer,
            delivery_key_id: &self.delivery_key_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }
}

/// A DEK wrapped from an envelope whose key file is not yet written. It
/// holds the delivery directory's lock: no other delivery, on this host,
/// can check or record an envelope until this one is committed or dropped.
///
/// [`PendingDelivery::commit`] records the envelope as accepted, so it can
/// never be delivered again, and writes audit event 1015. Dropping the
/// value instead records nothing and releases the lock: the envelope may
/// be delivered again.
pub struct PendingDelivery {
    _lock: key_dir::Lock,
    service: String,
    state_dir: PathBuf,
    next_state: ReplayState,
    record: EnvelopeRecord,
    payload: Vec<u8>,
}

impl std::fmt::Debug for PendingDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingDelivery").field("service", &self.service).finish_non_exhaustive()
    }
}

impl PendingDelivery {
    /// The envelope's ID: public.
    pub fn envelope_id(&self) -> [u8; ENVELOPE_ID_LEN] {
        self.record.envelope_id
    }

    /// The fingerprint of the pinned signer that signed it.
    pub fn signer(&self) -> [u8; FINGERPRINT_LEN] {
        self.record.signer
    }

    /// Step 11, once the key file is written: records the envelope in the
    /// service's replay state, writes event 1015, and releases the lock.
    pub fn commit(self) -> Result<(), AdminError> {
        if let Err(e) = write_state(&self.state_dir, &self.service, &self.next_state) {
            let message = format!(
                "the envelope could not be recorded in {}: {e}",
                self.state_dir.join(state_file_name(&self.service)).display()
            );
            log::error!("hkdfguard: {message}");
            audit::operation_failed(audit::Op::WrapEnvelope, &self.service, status::PROVIDER_ERROR);
            return Err(refusal(status::PROVIDER_ERROR, message));
        }
        audit::envelope_wrapped(&self.service, &self.record.fields(), &self.payload);
        Ok(())
    }
}

/// Steps 0 to 9 of §7.1 for `envelope_bytes`, which the CLI read for
/// `service` (valid and normalized). Returns the wrapped payload -- all
/// that leaves the library; the DEK never does -- and the pending delivery
/// to commit once the key file is written.
///
/// Every refusal writes one audit record: event 2012 for an envelope
/// reason, an existing failure event otherwise.
pub(crate) fn wrap_from_envelope(service: &str, envelope_bytes: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    let _policy = policy::snapshot_for_call(); // one read of the policy file serves the whole call
    let mut parsed: Option<EnvelopeRecord> = None;
    let result = wrap_from_envelope_inner(service, envelope_bytes, &mut parsed);
    if let Err(e) = &result {
        log::error!("hkdfguard: wrap from an envelope failed for service \"{service}\": {}", e.message);
        if is_envelope_reason(e.status) {
            audit::envelope_refused(service, e.status, parsed.as_ref().map(EnvelopeRecord::fields).as_ref());
        } else {
            audit::operation_failed(audit::Op::WrapEnvelope, service, e.status);
        }
    }
    result
}

/// The reasons event 2012 records: an envelope that was looked at and
/// turned down, as opposed to a host that could not look.
fn is_envelope_reason(code: i32) -> bool {
    matches!(
        code,
        status::DELIVERY_KEY_NOT_FOUND
            | status::ENVELOPE_MALFORMED
            | status::ENVELOPE_WRONG_SERVICE
            | status::ENVELOPE_WRONG_DELIVERY_KEY
            | status::ENVELOPE_SIGNER_UNTRUSTED
            | status::ENVELOPE_SIGNATURE_INVALID
            | status::ENVELOPE_EXPIRED
            | status::ENVELOPE_REPLAYED
            | status::ENVELOPE_AUTH_FAILED
    )
}

fn wrap_from_envelope_inner(
    service: &str,
    envelope_bytes: &[u8],
    parsed: &mut Option<EnvelopeRecord>,
) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    // 0. The policy.
    let settings = policy::delivery_settings()?;

    // 1. Structure.
    let envelope = format::parse(envelope_bytes)
        .map_err(|why| refusal(status::ENVELOPE_MALFORMED, format!("this is not a delivery envelope: {why}")))?;
    let record = EnvelopeRecord::of(&envelope);
    *parsed = Some(record.clone());

    // 2. Service.
    check_service(&envelope, service)?;

    // 3. Delivery key: the lock, then the service's key files. No lock
    // file means no delivery key was ever created in this directory.
    let dir = checked_dir(&settings.key_dir)?;
    let no_key = || {
        refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            format!(
                "service \"{service}\" has no delivery key on this host; create one as root (delivery-key create \
                 --service-name {service} --public-key-out <path>) and seal the envelope to it"
            ),
        )
    };
    let lock = key_dir::Lock::acquire(&DELIVERY_DIR, &dir, LockFile::Shared { create: false }, key_dir::LOCK_WAIT)?.ok_or_else(no_key)?;
    let current = read_key_file(&dir, &key_file_name(service))?;
    let previous = read_key_file(&dir, &previous_key_file_name(service))?;
    let keys: Vec<DeliveryKeyFile> = current.into_iter().chain(previous).collect();
    if keys.is_empty() {
        return Err(no_key());
    }
    let ids: Vec<[u8; FINGERPRINT_LEN]> = keys.iter().map(DeliveryKeyFile::id).collect();

    // 3 (the ID), 4, 5, 6.
    check_public(
        &envelope,
        &Acceptance {
            delivery_key_ids: &ids,
            pinned_signers: settings.pinned_signers(service),
            now: now(),
            max_lifetime_seconds: settings.max_envelope_lifetime_seconds,
            clock_skew_seconds: settings.clock_skew_seconds,
        },
    )?;
    let key_file = &keys[ids.iter().position(|id| id == envelope.delivery_key_id()).expect("check_public found it")];

    // 7. Replay.
    let trust = security_model::Trust::current()?;
    let state_dir = checked_state_dir(&dir, &trust)?;
    let state = read_state(&state_dir, service, &trust)?;
    check_replay(&envelope, state.as_ref())?;
    let next_state = files::state_after_accepting(state.as_ref(), envelope.created_at(), envelope.envelope_id());

    // 8. Only now: the seed, the shared secret, K and the DEK, each in the
    // protected mapping and each wiped as soon as it has been used.
    let mut mapping = SecretMapping::new()?;
    let secrets = mapping.secrets();
    crypto::unwrap_delivery_seed_into(service, &key_file.wrapped_seed, &mut secrets.prf_out, &mut secrets.seed)?;
    secrets.prf_out.zeroize();
    crate::reveal_probe::record(secrets.seed.as_ptr(), secrets.seed.len(), "delivery key seed");
    let decapsulated = seal::decapsulate(&secrets.seed, &key_file.ek, envelope.kem_ciphertext(), &mut secrets.shared_secret);
    secrets.seed.zeroize();
    decapsulated.map_err(|_| {
        refusal(
            status::FILE_MALFORMED,
            "this service's delivery key file holds a seed that does not derive the encapsulation key beside it; \
             nothing was decapsulated. Restore the file from backup, or rotate the delivery key",
        )
    })?;
    seal::derive_key(&secrets.shared_secret, envelope.header(), &mut secrets.key);
    secrets.shared_secret.zeroize();
    let opened = seal::decrypt_dek(&secrets.key, &envelope, &mut secrets.dek);
    secrets.key.zeroize();
    opened.map_err(|()| {
        refusal(
            status::ENVELOPE_AUTH_FAILED,
            "the envelope's DEK failed authentication after decapsulation: its ciphertext is damaged, or it was sealed \
             with another key than the one it names",
        )
    })?;

    // 9. Wrap, exactly as a plaintext DEK is wrapped.
    let wrapped = crypto::wrap(service, &secrets.dek);
    secrets.dek.zeroize();
    drop(mapping);
    let wrapped = wrapped?;

    let pending =
        PendingDelivery { _lock: lock, service: service.to_string(), state_dir, next_state, record, payload: wrapped.clone() };
    Ok((wrapped, pending))
}

#[cfg(test)]
pub(crate) mod test_seams {
    //! What the tests fix or observe: the clock, and where step 8's
    //! secrets were kept.
    use std::cell::Cell;
    use std::sync::Mutex;

    thread_local! {
        static NOW: Cell<Option<u64>> = const { Cell::new(None) };
    }

    pub(super) fn fixed_now() -> Option<u64> {
        NOW.with(Cell::get)
    }

    /// Fixes this thread's clock until the guard drops.
    pub(crate) fn set_now(now: u64) -> impl Drop {
        struct Restore(Option<u64>);
        impl Drop for Restore {
            fn drop(&mut self) {
                NOW.with(|n| n.set(self.0));
            }
        }
        Restore(NOW.with(|n| n.replace(Some(now))))
    }

    /// A protected mapping, as it was while it lived: its base, length and
    /// protection bits, and the kernel's own flags for it (`VmFlags` in
    /// `/proc/self/smaps`).
    #[derive(Clone, Debug)]
    pub(crate) struct Mapping {
        pub base: usize,
        pub len: usize,
        pub bits: u32,
        pub vm_flags: String,
    }

    /// The last protected mapping made.
    static LAST_MAPPING: Mutex<Option<Mapping>> = Mutex::new(None);

    pub(super) fn note_mapping(base: usize, len: usize, bits: u32) {
        // Read now: the mapping is gone by the time the call returns.
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
        let start = format!("{base:x}-");
        let vm_flags = smaps
            .split_inclusive('\n')
            .skip_while(|line| !line.starts_with(&start))
            .find_map(|line| line.strip_prefix("VmFlags:"))
            .unwrap_or_default()
            .trim()
            .to_string();
        *LAST_MAPPING.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Mapping { base, len, bits, vm_flags });
    }

    pub(crate) fn last_mapping() -> Option<Mapping> {
        LAST_MAPPING.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}
