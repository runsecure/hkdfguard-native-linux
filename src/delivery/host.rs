//! The host side of envelope delivery (docs/specs/dek-delivery-v1.md §5,
//! §7): the delivery directory and its files, the delivery-key lifecycle,
//! and `wrap` from an envelope -- the fixed order of checks that verifies
//! everything public before any secret is touched. `protect` from a sealed
//! secret (docs/specs/secret-delivery-v1.md §7) is the same code.

use super::files::{self, DeliveryKeyFile, ReplayState};
use super::format::{self, Envelope, Kind, DEK_LEN, EK_LEN, ENVELOPE_ID_LEN, FINGERPRINT_LEN};
use super::seal::{self, DELIVERY_SEED_LEN, KEY_LEN};
use super::sealed_secret;
use crate::admin::AdminError;
use crate::error::{status, Error};
use crate::key_dir::{self, Publish, Readers, WriteError};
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
    lock_held_for: "creating, rotating or retiring a delivery key",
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

/// What a replay state file belongs to: a service's DEK, or one of its
/// secrets. `@` can be in neither name, so no two share a file.
fn state_item(service: &str, secret_name: Option<&str>) -> String {
    match secret_name {
        None => service.to_string(),
        Some(name) => format!("{service}@{name}"),
    }
}

/// The replay state file of a [`state_item`].
fn state_file_name(item: &str) -> String {
    format!("{item}.state")
}

/// Whether `file_name` is a replay state file of `service`: its DEK's, or
/// one of its secrets'.
fn is_state_file_of(service: &str, file_name: &str) -> bool {
    let Some(item) = file_name.strip_prefix(service).and_then(|rest| rest.strip_suffix(".state")) else { return false };
    item.is_empty() || item.strip_prefix('@').is_some_and(crypto::is_valid_secret_name)
}

/// The lock deliveries to `service` take, beside its replay state.
fn service_lock_file_name(service: &str) -> String {
    format!("{service}.lock")
}

/// The delivery directory the policy names, resolved and checked: it must
/// already exist, and nobody but whoever may create KEKs may be able to
/// change it or anything above it (the TPM key directory's rule).
fn checked_dir(configured: &Path) -> Result<PathBuf, AdminError> {
    key_dir::resolve(&DELIVERY_DIR, configured, key_dir::key_owner()?).map_err(|r| match r {
        key_dir::DirRefusal::Untrusted(m) => refusal(status::FILE_UNTRUSTED, m),
        key_dir::DirRefusal::Missing(m) | key_dir::DirRefusal::Unresolvable(m) => refusal(status::PROVIDER_ERROR, m),
    })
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

/// Reads the replay state of `item` ([`state_item`]). `Ok(None)` only when there is no file:
/// nothing has been accepted. Held to the key-file rule, as its directory.
fn read_state(state_dir: &Path, item: &str, trust: &dyn PrincipalTrust) -> Result<Option<ReplayState>, AdminError> {
    use std::io::Read;

    let path = state_dir.join(state_file_name(item));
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

/// Takes `service`'s delivery lock: an exclusive `flock` on
/// `state/<service>.lock`, held from before the replay check until the
/// envelope is recorded or the attempt abandoned, so that of two
/// deliveries of one envelope exactly one succeeds.
///
/// It lives in the state directory, which deployers write, and not in the
/// delivery directory beside root's own lock: whoever delivers envelopes
/// must be able to take it, and so could hold it for as long as they
/// liked. Held, it stalls deliveries to this one service -- which a
/// deployer can refuse to make in any case -- and nothing of root's:
/// creating, rotating and retiring delivery keys, and retiring a KEK, take
/// only root's lock (the December 2026 review's R5).
///
/// The file is created by the first delivery to the service, mode `0640`
/// with the state directory's group, and only ever opened read-only: its
/// contents mean nothing.
fn service_lock(state_dir: &Path, service: &str, trust: &dyn PrincipalTrust) -> Result<key_dir::Lock, AdminError> {
    let path = state_dir.join(service_lock_file_name(service));
    let fail = |status: i32, why: String| refusal(status, format!("delivery lock file {}: {why}", path.display()));
    // Never through a symlink; a FIFO can't hang the open.
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let open = || std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&path);
    let file = match open() {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let created = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(flags).open(&path);
            match created {
                Ok(new) => {
                    let prepared = (|| -> std::io::Result<()> {
                        crate::secure_file::strip_acl(&new)?;
                        if key_dir::running_as_root() {
                            std::os::unix::fs::fchown(&new, None, Some(std::fs::metadata(state_dir)?.gid()))?;
                        }
                        new.set_permissions(std::fs::Permissions::from_mode(0o640))
                    })();
                    if let Err(e) = prepared {
                        let _ = std::fs::remove_file(&path);
                        return Err(fail(status::PROVIDER_ERROR, format!("could not be created ({e})")));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {} // another delivery made it first
                Err(e) => {
                    return Err(fail(
                        status::PROVIDER_ERROR,
                        format!("could not be created ({e}). Whoever delivers an envelope must be able to write the state directory"),
                    ))
                }
            }
            open().map_err(|e| fail(status::PROVIDER_ERROR, format!("could not be opened ({e})")))?
        }
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            return Err(fail(status::FILE_ACCESS_DENIED, format!("can't be read by this account ({e})")))
        }
        Err(e) => return Err(fail(status::FILE_UNTRUSTED, format!("can't be trusted: {e}"))),
    };
    let meta = file.metadata().map_err(|e| fail(status::FILE_UNTRUSTED, e.to_string()))?;
    crate::secure_file::check_metadata_trusting(&meta, trust).map_err(|e| fail(status::FILE_UNTRUSTED, format!("can't be trusted: {e}")))?;
    Ok(key_dir::Lock::wait_for(
        file,
        &path,
        &format!("the delivery lock of service \"{service}\""),
        "delivering an envelope to it",
        lock_wait(),
    )?)
}

/// Replaces the replay state of `item`: a temporary file, `fsync`, `rename`,
/// `fsync` of the directory. Mode `0640`; when root writes it, the group
/// is the state directory's, whatever root's own would have given it.
fn write_state(state_dir: &Path, item: &str, state: &ReplayState) -> std::io::Result<()> {
    use std::io::Write;

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("the OS random number generator failed"))?;
    let name = state_file_name(item);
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
    /// The two PRF outputs of the seed's unwrap, or of a new seed's wrap.
    prf_out: [[u8; 32]; 2],
    /// The delivery key's FIPS 203 seed.
    seed: [u8; DELIVERY_SEED_LEN],
    /// The ML-KEM shared secret.
    shared_secret: [u8; KEY_LEN],
    /// `K`.
    key: [u8; KEY_LEN],
    /// The DEK, until it has been sealed under the KEK.
    dek: [u8; DEK_LEN],
    /// A secret's padded block, in place of the DEK. Sealed under the KEK
    /// where it lies.
    block: [u8; crypto::SECRET_BLOCK_LEN],
}

impl Secrets {
    fn wipe(&mut self) {
        self.prf_out.zeroize();
        self.seed.zeroize();
        self.shared_secret.zeroize();
        self.key.zeroize();
        self.dek.zeroize();
        self.block.zeroize();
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

/// How long a delivery or a delivery-key command waits for its lock.
fn lock_wait() -> std::time::Duration {
    #[cfg(test)]
    if let Some(wait) = test_seams::lock_wait() {
        return wait;
    }
    key_dir::LOCK_WAIT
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
    // On a stack of its own, wiped when the call returns: `ml-kem` copies
    // the seed through its frames (see `wiped_stack`).
    let ek = super::wiped_stack::run(|| Box::new(seal::delivery_ek_from_seed(&secrets.seed)));
    if ek.is_err() {
        secrets.seed.zeroize();
    }
    let ek = ek?;
    // Sealed in place, here in the mapping: afterwards `seed` holds
    // ciphertext (or zeroes), wiped all the same.
    let wrapped = crypto::wrap_delivery_seed(service, &mut secrets.seed, &mut secrets.prf_out);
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
    // The key-management lock: root's alone (`.lock`, mode 0600), so no
    // account that merely delivers envelopes can hold it against root.
    let lock = key_dir::Lock::acquire(&DELIVERY_DIR, &dir, lock_wait())?;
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

/// `delivery-key show`: the service's current delivery key, or with
/// `previous` the one a rotation kept, as its file holds it. Reads the
/// policy (for the directory) and the one key file, and nothing else: no
/// provider, no KEK, no lock -- a key file only ever appears whole -- and
/// nothing is created or changed. Whoever can read the file may ask: root,
/// and the delivery directory's group. Not a setup call, and not audited:
/// the encapsulation key is public.
///
/// The seed is not unwrapped, so that it derives this key is not checked
/// here; a delivery is where a mismatch is found (`FILE_MALFORMED`).
pub(crate) fn show_delivery_key(service: &str, previous: bool) -> Result<DeliveryKey, AdminError> {
    let _policy = policy::snapshot_for_call();
    let settings = policy::delivery_settings()?;
    let dir = checked_dir(&settings.key_dir)?;
    let name = if previous { previous_key_file_name(service) } else { key_file_name(service) };
    match read_key_file(&dir, &name)? {
        Some(file) => Ok(DeliveryKey::from(&file)),
        None if previous => Err(refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            format!("service \"{service}\" has no previous delivery key on this host: none has been rotated out, or it was retired"),
        )),
        None => Err(refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            format!(
                "service \"{service}\" has no delivery key on this host; create one as root (delivery-key create \
                 --service-name {service} --public-key-out <path>)"
            ),
        )),
    }
}

pub(crate) fn create_delivery_key(service: &str) -> Result<DeliveryKey, AdminError> {
    match crate::gated_setup(|| create_locked(service)) {
        Ok((key, provider, kek_fingerprint)) => {
            if key.created {
                audit::delivery_key_created(service, &key.id, provider, &kek_fingerprint);
            }
            Ok(key)
        }
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyCreate, "delivery-key create", service, e)),
    }
}

fn setup_failed(op: audit::Op, command: &str, service: &str, e: AdminError) -> AdminError {
    log::error!("hkdfguard: {command} failed for service \"{service}\": {}", e.message);
    audit::operation_failed(op, service, e.status);
    e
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
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyRotate, "delivery-key rotate", service, e)),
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
        Err(e) => Err(setup_failed(audit::Op::DeliveryKeyRetire, "delivery-key retire", service, e)),
    }
}

/// Removes `service`'s delivery files -- both key files, and the replay
/// state of its DEK and of each of its secrets -- after its KEK has been retired: the seeds sealed under that
/// KEK can never be opened again. Best effort: returns one sentence per
/// file that could not be removed, and nothing here undoes the retirement.
pub(crate) fn remove_service_files(service: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let settings = match policy::delivery_settings() {
        Ok(settings) => settings,
        Err(e) => return vec![format!("the delivery directory could not be determined ({e})")],
    };
    // Resolved and judged as every other use of the directory is: never
    // canonicalized first (security review F12).
    let owner = match key_dir::key_owner() {
        Ok(owner) => owner,
        Err(e) => return vec![e.to_string()],
    };
    let dir = match key_dir::resolve(&DELIVERY_DIR, &settings.key_dir, owner) {
        Ok(dir) => dir,
        Err(key_dir::DirRefusal::Missing(_)) => return problems, // no delivery directory, so no delivery files
        Err(refusal) => return vec![refusal.into_message()],
    };
    let remove = |folder: &Path, name: String, problems: &mut Vec<String>| {
        let path = folder.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                let _ = key_dir::sync_dir(folder);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{} could not be removed: {e}. Delete it by hand", path.display())),
        }
    };
    // The delivery keys, root's own: no lock. A delivery half-way through
    // has read what it needs, or fails at the KEK, which is gone.
    remove(&dir, key_file_name(service), &mut problems);
    remove(&dir, previous_key_file_name(service), &mut problems);

    // The replay state, under the service's delivery lock, so that it isn't
    // removed under a delivery about to record an envelope in it. Taken
    // without waiting: a deployer can hold that lock as long as they like,
    // and must not be able to stall a KEK's retirement by it (the first
    // December 2026 review's R5). Held, the state is left and reported.
    // The lock file itself is never removed: a delivery holding it would
    // keep its lock on the unlinked file while the next made a new one and
    // locked that -- two holders (security review N8).
    let state_dir = dir.join(STATE_DIR_NAME);
    let states = || -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&state_dir) else { return Vec::new() };
        let names = entries.flatten().filter_map(|entry| entry.file_name().into_string().ok());
        names.filter(|name| is_state_file_of(service, name)).collect()
    };
    let found = states();
    if found.is_empty() {
        return problems; // nothing recorded (or nothing to look at)
    }
    let left = found.iter().map(|name| state_dir.join(name).display().to_string()).collect::<Vec<_>>().join(", ");
    let lock_path = state_dir.join(service_lock_file_name(service));
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let _lock = match std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&lock_path) {
        Ok(file) => match key_dir::Lock::try_take(file) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                problems.push(format!(
                    "{} was left: a delivery to the service holds its delivery lock ({}). Delete it by hand once that \
                     delivery has finished",
                    left,
                    lock_path.display()
                ));
                return problems;
            }
            Err(e) => {
                problems.push(format!("{} was left: its delivery lock {} could not be taken ({e}). Delete it by hand", left, lock_path.display()));
                return problems;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None, // never delivered to under a lock: nobody to wait for
        Err(e) => {
            problems.push(format!("{} was left: its delivery lock {} could not be opened ({e}). Delete it by hand", left, lock_path.display()));
            return problems;
        }
    };
    // Listed again: a delivery may have added one before the lock was ours.
    for name in states() {
        remove(&state_dir, name, &mut problems);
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
            format!("the {} was sealed for service \"{}\", not \"{service}\"", envelope.kind().noun(), envelope.service()),
        ));
    }
    Ok(())
}

/// Step 2 for a sealed secret, after [`check_service`]: it was sealed under
/// the name asked for. The name is public, but not checked by signature yet.
pub(crate) fn check_secret_name(sealed: &Envelope<'_>, secret_name: &str) -> Result<(), AdminError> {
    let sealed_under = sealed.secret_name().unwrap_or_default();
    if sealed_under != secret_name {
        return Err(refusal(
            status::ENVELOPE_WRONG_SECRET,
            format!("the sealed secret was sealed under the name \"{sealed_under}\", not \"{secret_name}\""),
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
    /// T: the age from which a delivery is refused.
    pub max_lifetime_seconds: u64,
    /// S.
    pub clock_skew_seconds: u64,
}

/// Steps 3 (the ID half), 4, 5 and 6, in that order: the delivery key, the
/// signer, the signature, the time. Pure, and needs nothing secret.
pub(crate) fn check_public(envelope: &Envelope<'_>, a: &Acceptance<'_>) -> Result<(), AdminError> {
    let noun = envelope.kind().noun();
    // 3. Sealed to one of this service's delivery keys.
    if !a.delivery_key_ids.contains(envelope.delivery_key_id()) {
        return Err(refusal(
            status::ENVELOPE_WRONG_DELIVERY_KEY,
            format!(
                "the {noun} was sealed to delivery key {}, which is not this service's current or previous delivery \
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
                    "the policy pins no signer for this service in [delivery.pinned_signers], so no {noun} is accepted \
                     for it (this one was signed by {})",
                    hex(&signer)
                )
            } else {
                format!("the {noun}'s signer, {}, is not pinned for this service in [delivery.pinned_signers]", hex(&signer))
            },
        ));
    }
    // 5. The signature, over M, computed here from the envelope's bytes.
    let signature = envelope.signature().ok_or_else(|| refusal(status::ENVELOPE_SIGNATURE_INVALID, format!("the {noun} is not signed")))?;
    if !seal::verify(envelope.signer_pubkey(), &format::message(envelope.unsigned()), signature) {
        return Err(refusal(
            status::ENVELOPE_SIGNATURE_INVALID,
            format!("the {noun}'s signature does not verify under its signer's key ({})", hex(&signer)),
        ));
    }
    // 6. Time.
    check_time(noun, envelope.created_at(), envelope.expires_at(), a)
}

/// The time rule (docs/specs/secret-delivery-v1.md §6.1), the one both
/// kinds of delivery are held to: not from the future, not past the
/// sender's limit, and not of the age the host stops at. A lifetime longer
/// than that is no reason to refuse by itself.
///
/// The parser has bounded both times and their order; the additions
/// saturate all the same.
fn check_time(noun: &str, created_at: u64, expires_at: u64, a: &Acceptance<'_>) -> Result<(), AdminError> {
    let (now, skew, max_age) = (a.now, a.clock_skew_seconds, a.max_lifetime_seconds);
    let problem = if created_at > now.saturating_add(skew) {
        format!(
            "the {noun} is not yet valid: it was created at {created_at}, more than {skew} seconds \
             (delivery.clock_skew_seconds) after this host's clock ({now})"
        )
    } else if now >= expires_at {
        format!(
            "the {noun} has expired: it expired at {expires_at}, as its sender's --expires-in set, and this host's clock \
             is {now}"
        )
    } else if now >= created_at.saturating_add(max_age) {
        format!(
            "the {noun} is too old: it was created {} seconds ago, and this host accepts none of {max_age} seconds or more \
             (delivery.max_envelope_lifetime_seconds), whatever its own expiry; seal a new one",
            now.saturating_sub(created_at)
        )
    } else {
        return Ok(());
    };
    Err(refusal(status::ENVELOPE_EXPIRED, problem))
}

/// Step 7: not accepted before, and not created before the floor that the
/// envelopes accepted so far have set (§5.3). `now` is the host's clock,
/// and `clock_skew_seconds` the policy's S. `Ok` is the state to record
/// once the key file is written.
///
/// A state whose floor, or any remembered envelope's `created_at`, is ahead
/// of the clock by more than S is not one this library wrote on this host:
/// a floor is never later than the clock was when it was set, and an
/// envelope is accepted at most S ahead of it. Someone who may write the state directory planted
/// it, or the clock has been set back. It is refused as it stands
/// (`FILE_MALFORMED`), saying so, never obeyed and never ignored: obeyed,
/// it would refuse every envelope for as long as it claims (the December
/// 2026 review's R3); ignored, anyone who could plant it could replay.
pub(crate) fn check_replay(
    envelope: &Envelope<'_>,
    state: Option<&ReplayState>,
    now: u64,
    clock_skew_seconds: u64,
) -> Result<ReplayState, AdminError> {
    let (noun, content) = (envelope.kind().noun(), envelope.kind().content());
    // Whose state it is: a secret's is its own.
    let whose = match envelope.secret_name() {
        None => "this service".to_string(),
        Some(name) => format!("this service's secret \"{name}\""),
    };
    if let Some(state) = state {
        // The time before which the state refuses everything: the newest
        // envelope it remembers, or the floor.
        let refused_before = state.entries.iter().map(|(created_at, _)| *created_at).fold(state.floor, u64::max);
        if refused_before > now.saturating_add(clock_skew_seconds) {
            return Err(refusal(
                status::FILE_MALFORMED,
                format!(
                    "{whose}'s replay state says no {noun} created before {refused_before} may be accepted, and this host's clock \
                     is {now}: the state was not written by a delivery on this host, or the clock has been set back. \
                     Nothing was accepted. Check the clock; if it is right, have root delete the state file -- {noun}s \
                     that have not yet expired can then be delivered again, once"
                ),
            ));
        }
    }
    let why = match files::accept(state, envelope.created_at(), envelope.envelope_id(), now) {
        Ok(next) => return Ok(next),
        Err(files::Replay::AlreadyAccepted) => "it has already been accepted".to_string(),
        Err(files::Replay::BeforeTheFloor) => format!(
            "it was created at {}, before one already accepted for {whose} (none created before {} is accepted any more); \
             {noun}s are delivered in the order they were sealed",
            envelope.created_at(),
            state.map(|s| s.floor).unwrap_or_default()
        ),
        Err(files::Replay::BeforeANewerOne { newest }) => format!(
            "it was created at {}, before one already accepted for {whose}, created at {newest}; accepting it would replace \
             that {content} with an older one. They are delivered in the order they were sealed. If the newer {noun} was \
             sealed by a clock running ahead, {noun}s are accepted again once this host's clock reaches {newest}",
            envelope.created_at()
        ),
        Err(files::Replay::Full) => format!(
            "{} {noun}s created at or after that time are already remembered for {whose}, the most a host keeps",
            files::MAX_STATE_ENTRIES
        ),
    };
    Err(refusal(status::ENVELOPE_REPLAYED, format!("{noun} {} was refused as a replay: {why}", hex(envelope.envelope_id()))))
}

// ---------------------------------------------------------------------
// `wrap` from an envelope (§7.1).
// ---------------------------------------------------------------------

/// The public fields of an accepted envelope, kept for its audit record.
#[derive(Clone, Debug)]
struct EnvelopeRecord {
    service: String,
    secret_name: Option<String>,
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
            secret_name: envelope.secret_name().map(str::to_string),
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

/// A DEK or secret wrapped from a delivery whose output is not yet
/// written. It holds the service's delivery lock: no other delivery to it
/// can be checked or recorded until this one is committed or dropped.
///
/// [`PendingDelivery::commit`] records the envelope as accepted, so it can
/// never be delivered again, and writes audit event 1015, or 1017 for a
/// sealed secret. Dropping the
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

    /// Step 11, once the key file is written: records the envelope in its
    /// replay state, writes event 1015 or 1017, and releases the lock.
    pub fn commit(self) -> Result<(), AdminError> {
        // Step 2 has checked that the name is the one asked for.
        let secret_name = self.record.secret_name.as_deref();
        let item = state_item(&self.service, secret_name);
        if let Err(e) = write_state(&self.state_dir, &item, &self.next_state) {
            let (noun, op) = match secret_name {
                None => (Kind::Dek.noun(), audit::Op::WrapEnvelope),
                Some(_) => (Kind::Secret.noun(), audit::Op::ProtectEnvelope),
            };
            let message = format!("the {noun} could not be recorded in {}: {e}", self.state_dir.join(state_file_name(&item)).display());
            log::error!("hkdfguard: {message}");
            audit::operation_failed(op, &self.service, status::PROVIDER_ERROR);
            return Err(refusal(status::PROVIDER_ERROR, message));
        }
        match secret_name {
            None => audit::envelope_wrapped(&self.service, &self.record.fields(), &self.payload),
            Some(name) => audit::sealed_secret_wrapped(&self.service, name, &self.record.fields(), &self.payload),
        }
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
    let result = wrap_from_delivery(service, None, envelope_bytes, &mut parsed);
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

/// Steps 0 to 9 of docs/specs/secret-delivery-v1.md §7.1 for `sealed`,
/// which the CLI read for `service` (valid and normalized) and the valid
/// name `secret_name`: [`wrap_from_envelope`], for a secret.
pub(crate) fn wrap_from_sealed_secret(service: &str, secret_name: &str, sealed: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    let _policy = policy::snapshot_for_call();
    let mut parsed: Option<EnvelopeRecord> = None;
    let result = wrap_from_delivery(service, Some(secret_name), sealed, &mut parsed);
    if let Err(e) = &result {
        log::error!("hkdfguard: protect from a sealed secret failed for service \"{service}\", secret \"{secret_name}\": {}", e.message);
        if is_envelope_reason(e.status) {
            let fields = parsed.as_ref().map(|p| (p.secret_name.as_deref().unwrap_or_default(), p.fields()));
            audit::sealed_secret_refused(service, secret_name, e.status, fields.as_ref().map(|(name, f)| (*name, f)));
        } else {
            audit::operation_failed(audit::Op::ProtectEnvelope, service, e.status);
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
            | status::ENVELOPE_WRONG_SECRET
            | status::ENVELOPE_WRONG_DELIVERY_KEY
            | status::ENVELOPE_SIGNER_UNTRUSTED
            | status::ENVELOPE_SIGNATURE_INVALID
            | status::ENVELOPE_EXPIRED
            | status::ENVELOPE_REPLAYED
            | status::ENVELOPE_AUTH_FAILED
    )
}

/// Both kinds' steps 0 to 9: a DEK's envelope, or with `secret_name` a
/// sealed secret.
fn wrap_from_delivery(
    service: &str,
    secret_name: Option<&str>,
    envelope_bytes: &[u8],
    parsed: &mut Option<EnvelopeRecord>,
) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    // 0. The policy.
    let settings = policy::delivery_settings()?;

    // 1. Structure.
    let (parse_result, what) = match secret_name {
        None => (format::parse(envelope_bytes), "delivery envelope"),
        Some(_) => (sealed_secret::parse(envelope_bytes), "sealed secret"),
    };
    let envelope = parse_result.map_err(|why| refusal(status::ENVELOPE_MALFORMED, format!("this is not a {what}: {why}")))?;
    let (noun, content) = (envelope.kind().noun(), envelope.kind().content());
    let record = EnvelopeRecord::of(&envelope);
    *parsed = Some(record.clone());

    // 2. Service, and secret name.
    check_service(&envelope, service)?;
    if let Some(secret_name) = secret_name {
        check_secret_name(&envelope, secret_name)?;
    }

    // 3. Delivery key: the service's delivery lock, then its key files.
    let dir = checked_dir(&settings.key_dir)?;
    let trust = security_model::Trust::current()?;
    let state_dir = checked_state_dir(&dir, &trust)?;
    let lock = service_lock(&state_dir, service, &trust)?;
    // Read without root's key-management lock, which a delivery cannot
    // take: each file only ever appears whole, but a rotation that lands
    // between the two reads shows the old key twice and the new one not at
    // all. So when the envelope's key is not among those read, they are
    // read once more before it is refused.
    let read_keys = || -> Result<Vec<DeliveryKeyFile>, AdminError> {
        let current = read_key_file(&dir, &key_file_name(service))?;
        let previous = read_key_file(&dir, &previous_key_file_name(service))?;
        Ok(current.into_iter().chain(previous).collect())
    };
    let mut keys = read_keys()?;
    if !keys.iter().any(|key| key.id() == *envelope.delivery_key_id()) {
        keys = read_keys()?;
    }
    if keys.is_empty() {
        return Err(refusal(
            status::DELIVERY_KEY_NOT_FOUND,
            format!(
                "service \"{service}\" has no delivery key on this host; create one as root (delivery-key create \
                 --service-name {service} --public-key-out <path>) and seal the {noun} to it"
            ),
        ));
    }
    let ids: Vec<[u8; FINGERPRINT_LEN]> = keys.iter().map(DeliveryKeyFile::id).collect();
    let now = now();
    check_public(
        &envelope,
        &Acceptance {
            delivery_key_ids: &ids,
            pinned_signers: settings.pinned_signers(service),
            now,
            max_lifetime_seconds: settings.max_envelope_lifetime_seconds,
            clock_skew_seconds: settings.clock_skew_seconds,
        },
    )?;
    let key_file = &keys[ids.iter().position(|id| id == envelope.delivery_key_id()).expect("check_public found it")];

    // 7. Replay.
    let state = read_state(&state_dir, &state_item(service, secret_name), &trust)?;
    let next_state = check_replay(&envelope, state.as_ref(), now, settings.clock_skew_seconds)?;

    // 8. Only now: the seed, the shared secret, K and the content, each in the
    // protected mapping and each wiped as soon as it has been used.
    let mut mapping = SecretMapping::new()?;
    let secrets = mapping.secrets();
    crypto::unwrap_delivery_seed_into(service, &key_file.wrapped_seed, &mut secrets.prf_out, &mut secrets.seed)?;
    secrets.prf_out.zeroize();
    crate::reveal_probe::record(secrets.seed.as_ptr(), secrets.seed.len(), "delivery key seed");
    // Decapsulation, the key derivation and the decryption run on a stack
    // of their own, wiped when they return: `ml-kem`, `hmac` and `aes-gcm`
    // pass the seed, the shared secret and K through their frames (see
    // `wiped_stack`). What they produce lands in the mapping.
    enum Opened {
        Content,
        SeedDoesNotMatch,
        AuthFailed,
    }
    let opened = super::wiped_stack::run(|| {
        let decapsulated = seal::decapsulate(&secrets.seed, &key_file.ek, envelope.kem_ciphertext(), &mut secrets.shared_secret);
        secrets.seed.zeroize();
        if decapsulated.is_err() {
            return Opened::SeedDoesNotMatch;
        }
        seal::derive_key(&secrets.shared_secret, envelope.header(), &mut secrets.key);
        secrets.shared_secret.zeroize();
        let plaintext = match envelope.kind() {
            Kind::Dek => &mut secrets.dek[..],
            Kind::Secret => &mut secrets.block[..],
        };
        let decrypted = seal::decrypt_content(&secrets.key, &envelope, plaintext);
        secrets.key.zeroize();
        if decrypted.is_ok() { Opened::Content } else { Opened::AuthFailed }
    });
    match opened {
        Ok(Opened::Content) => {}
        Ok(Opened::SeedDoesNotMatch) => {
            return Err(refusal(
                status::FILE_MALFORMED,
                "this service's delivery key file holds a seed that does not derive the encapsulation key beside it; \
                 nothing was decapsulated. Restore the file from backup, or rotate the delivery key",
            ))
        }
        Ok(Opened::AuthFailed) => {
            return Err(refusal(
                status::ENVELOPE_AUTH_FAILED,
                format!(
                    "the {noun}'s {content} failed authentication after decapsulation: its ciphertext is damaged, or it was \
                     sealed with another key than the one it names"
                ),
            ))
        }
        Err(e) => return Err(e), // the mapping, and whatever it holds, is wiped as it drops
    }

    // 9. Wrap, exactly as a plaintext DEK or secret is wrapped. The
    // secret's block is encrypted where it lies.
    let wrapped = match secret_name {
        None => crypto::wrap(service, &secrets.dek),
        Some(name) => {
            if !sealed_secret::block_is_valid(&secrets.block) {
                return Err(refusal(
                    status::ENVELOPE_MALFORMED,
                    "what the sealed secret holds is not a padded secret, so whatever sealed it is not a version of this tool",
                ));
            }
            crypto::wrap_secret_block(service, name, &mut secrets.block, &mut secrets.prf_out)
        }
    };
    secrets.dek.zeroize();
    secrets.block.zeroize();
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

    thread_local! {
        static LOCK_WAIT: Cell<Option<std::time::Duration>> = const { Cell::new(None) };
    }

    pub(super) fn lock_wait() -> Option<std::time::Duration> {
        LOCK_WAIT.with(Cell::get)
    }

    /// Shortens this thread's wait for a lock until the guard drops.
    pub(crate) fn set_lock_wait(wait: std::time::Duration) -> impl Drop {
        struct Restore(Option<std::time::Duration>);
        impl Drop for Restore {
            fn drop(&mut self) {
                LOCK_WAIT.with(|w| w.set(self.0));
            }
        }
        Restore(LOCK_WAIT.with(|w| w.replace(Some(wait))))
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

#[cfg(test)]
mod tests {
    //! What only this module can reach: the writer's two refusals.
    use super::*;
    use serial_test::serial;

    #[test]
    #[serial]
    fn a_key_file_that_appeared_meanwhile_is_left_alone_and_a_failed_write_says_so() {
        let _policy = crate::policy::allow_ephemeral_policy_for_tests();
        let service = "com.company.dkwriter";
        provider::create_kek(service).unwrap();
        let dir = crate::secure_file::private_tempdir();
        let file = generate(service).unwrap();
        write_key_file(dir.path(), service, &file, Publish::New).unwrap();
        // Something else put a key file there since the look that found none.
        let other = generate(service).unwrap();
        let e = write_key_file(dir.path(), service, &other, Publish::New).unwrap_err();
        assert_eq!(e.status, status::PROVIDER_ERROR);
        assert!(e.message.contains("appeared") && e.message.contains("left as it is"), "{}", e.message);
        assert_eq!(read_key_file(dir.path(), &key_file_name(service)).unwrap().unwrap().id(), file.id());
        // A directory nothing can be written to.
        (!crate::secure_file::skip_as_root()).then(|| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let e = write_key_file(dir.path(), "com.company.dkwriter.other", &other, Publish::New).unwrap_err();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(e.status == status::PROVIDER_ERROR && e.message.contains("could not write delivery key file"), "{}", e.message);
        });
        assert!(format!("{file:?}").contains("DeliveryKeyFile") && !format!("{file:?}").contains("wrapped_seed"));
    }
}
