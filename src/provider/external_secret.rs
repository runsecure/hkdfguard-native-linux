//! Provider 3: External Secret Provider.
//!
//! Used when TPM2 and PKCS#11 are both unavailable. Reads a persistent
//! 256-bit HMAC KEK that has been provisioned *outside* this process by the deployment
//! platform -- a Kubernetes Secret, a Docker secret, a Vault Agent
//! sink, a CSI Secret Store volume, a systemd credential, or any other
//! mounted-file secret mechanism -- rather than generating one itself.
//!
//! Lookup pattern: `<dir>/<service>`. `<dir>` is `external_secret.dir` from
//! the root-owned policy when set; otherwise the first of a list of
//! conventional secret mount points that exists.
//!
//! The secret file's contents must be exactly 32 random bytes, used as the
//! HMAC-SHA-256 key: `head -c 32 /dev/urandom`, or `openssl rand 32`.
//! Nothing else is accepted -- not base64 or hex text, and no trailing
//! newline -- so a key in the wrong form is refused rather than silently
//! used as some other key.
//!
//! This provider never creates or writes a secret: if no file exists for a
//! given service it declines with [`Error::KeyNotProvisioned`]. A file that
//! exists is only reported as a provisioned KEK once it has been read and
//! parsed, so a malformed secret fails at provisioning, not at first use.
//!
//! ## What the file must satisfy
//!
//! For this provider the file *is* the KEK -- not a PIN or a
//! defensive input -- so it is held to the same standard as every other
//! secret this crate reads from disk:
//!
//! - **Owned by root**, or -- under the developer security model, or when
//!   policy pins the service's key (see "Pinning") -- **by this process's
//!   user**; with **no group or
//!   other access** (`0400`/`0600`) -- except that a root-owned file may
//!   also be group-readable (`root:<group> 0440`), which is what a
//!   Kubernetes Secret volume becomes when the pod sets `fsGroup`, and how
//!   a non-root service reads a root-owned secret. A world-readable key,
//!   or a group-readable one the service owns itself, is refused, and
//!   refused loudly: it is reported as an error, never as "not
//!   provisioned", so a misconfigured mount can't silently fall through to
//!   a weaker provider.
//! - **In a mount nobody else can write to.** The mount directory and
//!   every directory above it must be owned by the same owners as the file
//!   and not writable by group or others -- sticky or not, so a mount
//!   anywhere under `/tmp`, `/var/tmp` or `/dev/shm` is refused, however
//!   private the directories beneath it (see
//!   [`crate::secure_file::check_dir_chain`]); so must the directory the
//!   resolved file sits in and every one above it. The one exception is
//!   a sticky directory on a read-only mount: a Kubernetes Secret volume
//!   is `1777` but mounted read-only, so nobody can write to it, and it is
//!   fine. A disk-backed `emptyDir` (`0777`) is refused even read-only. Otherwise
//!   another user could plant a KEK for a not-yet-provisioned service.
//! - **A regular file.** Not a directory, device, or FIFO (which would
//!   block the read forever).
//! - **Resolves to a path inside the mount.** Symlinks are followed --
//!   Kubernetes Secret volumes materialize every key as a symlink into a
//!   `..data/` directory, and refusing that would refuse the most common
//!   delivery mechanism outright -- but only while the resolution stays
//!   within the mount directory. A link that leads anywhere else is
//!   refused. That keeps the property a blanket symlink ban would
//!   give (nothing in the mount can redirect a read to an arbitrary host
//!   path) without breaking the platform that needs symlinks.
//!
//! All checks are made on the opened descriptor, and the resolved path is
//! opened with `O_NOFOLLOW` so no link can be swapped in between
//! resolution and open -- see [`open_secret_within_mount`].
//!
//! Every common mechanism can meet the mode requirement with one setting:
//! Kubernetes `defaultMode: 0400` (`0440` with `fsGroup` for a non-root
//! pod), Vault Agent `perms = "0400"`, Docker Swarm `mode: 0400`; systemd
//! `LoadCredential=` is already `0400`.
//!
//! ## Pinning
//!
//! The rules above limit *who* could have written the file: root, this
//! service's user, or whatever else mounts the same volume read-write (a
//! secrets sidecar, a shared `emptyDir`). They say nothing about *which*
//! key it holds, and any of those writers can mount a valid key of its own
//! before the real one arrives. With `external_secret.pinned_keys` naming
//! a service, the key's fingerprint (see [`crate::crypto::kek_fingerprint`])
//! must be one of the pinned values, or
//! the key is refused -- an error, never "not provisioned". With
//! `external_secret.require_pinned_keys` (on unless policy turns it off
//! under the production security model), a service with no pin has no KEK
//! here, whatever is mounted for it; `provision` then reports the mounted
//! key's fingerprint and the policy line that would accept it.
//!
//! Under the production security model a pin is also what lets a file the
//! service's own user wrote be accepted at all (see [`secret_owner`]).

use crate::crypto::software_kek_fingerprint; // the fingerprint every payload carries, and policy pins
use crate::error::{Error, Result}; // this crate's error type + `Result` alias
use crate::payload::FINGERPRINT_LEN;
use crate::provider::{Backend, KekHandle, KekProvider, ProviderType, KEK_LEN}; // traits/types this module implements
use crate::secure_file::{open_checked, FileRequirements, Owner, SecretBuffer, FORBID_GROUP_OTHER_ACCESS}; // descriptor-based trust checks and a self-wiping read buffer
use std::fs::File;
use std::path::{Path, PathBuf}; // filesystem path types

// Conventional mount points used by common secret-injection mechanisms,
// checked in order until one actually exists on disk.
const CANDIDATE_MOUNTS: &[&str] = &[
    "/var/run/secrets/hkdfguard",   // generic / Kubernetes-style secret mount
    "/run/secrets/hkdfguard",       // Docker Swarm secrets
    "/vault/secrets/hkdfguard",     // HashiCorp Vault Agent sink
    "/mnt/secrets-store/hkdfguard", // CSI Secret Store driver
];

// Holds the resolved secret directory, or `None` if no mount was found at
// construction time (in which case this provider is simply unavailable).
pub struct ExternalSecretProvider {
    dir: Option<PathBuf>,
    // Set when a mount is configured but can't be used (see
    // `crate::provider::Backend::Refused`); every call then fails with it.
    refused: Option<String>,
}

impl ExternalSecretProvider {
    pub fn new() -> Self {
        // resolve once at construction
        match resolve_dir() {
            Backend::Ready(dir) => ExternalSecretProvider { dir: Some(dir), refused: None },
            Backend::Absent => ExternalSecretProvider { dir: None, refused: None },
            Backend::Refused(reason) => {
                crate::provider::log_once(log::Level::Error, format!("hkdfguard: external-secret provider refused: {reason}"));
                ExternalSecretProvider { dir: None, refused: Some(reason) }
            }
        }
    }

    fn check_not_refused(&self) -> Result<()> {
        match &self.refused {
            Some(reason) => Err(Error::Provider(format!("external secret refused: {reason}"))),
            None => Ok(()),
        }
    }
}

// Whether `service` is safe to use directly as a single file name inside
// the mount directory: non-empty, no path separator, and never able to
// name "." (the mount itself), ".." (its parent), or a hidden dot-file --
// so no leading '.' and no consecutive dots. The C ABI already rejects
// such names before they get here (see cstr_to_service in src/lib.rs);
// this is the same rule enforced again at the point where the name
// actually becomes a path, so an in-crate caller that bypasses the ABI
// can't use it to escape the mount either. (The containment check in
// `open_secret_within_mount` would catch an escape anyway; this just
// refuses the name before touching the filesystem at all.)
fn is_safe_file_name(service: &str) -> bool {
    !service.is_empty() && !service.contains('/') && !service.starts_with('.') && !service.contains("..")
}

impl Default for ExternalSecretProvider {
    fn default() -> Self {
        Self::new()
    }
}

// Handle type returned from `load_kek`; holds the key parsed from the
// mounted secret file.
struct ExternalSecretHandle {
    key_id: Vec<u8>,          // diagnostic-only tag embedded in the wrapped payload
    key: crate::provider::HeldKek, // the key loaded from the externally provisioned file
}

impl KekHandle for ExternalSecretHandle {
    fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    fn prf_into(&self, inputs: &[&[u8]], outputs: &mut [[u8; 32]]) -> Result<()> {
        crate::provider::software_prf_into(&self.key, inputs, outputs)
    }
}

impl KekProvider for ExternalSecretProvider {
    fn provider_type(&self) -> ProviderType {
        ProviderType::ExternalSecret
    }

    fn probe(&self) -> bool {
        // a mount directory was found (not that any given service has a file
        // in it), or one was configured and is refused
        self.dir.is_some() || self.refused.is_some()
    }

    // No mount at all: not present, unless policy pins a key for this
    // service -- which says its KEK is an external secret.
    fn claims_while_absent(&self, service: &str) -> Result<()> {
        match service_pins(service)? {
            Pins::OneOf(_) => Err(pinned_but_missing()),
            Pins::Any | Pins::Unpinned => Ok(()),
        }
    }

    // Loads the key exactly as `load_kek` would -- open, trust checks, read,
    // parse -- so "exists" means "exists *and* is a usable key", and a
    // malformed secret is reported when it is provisioned rather than at
    // the first wrap. A file that is present but fails a trust check, or
    // doesn't parse, is an error here, not `false`: reporting it as absent
    // would let the chain move on to a weaker provider and hide the
    // misconfiguration.
    fn kek_exists(&self, service: &str) -> Result<bool> {
        self.check_not_refused()?;
        if !is_safe_file_name(service) {
            return Ok(false); // can never name a provisioned secret file
        }
        let pins = service_pins(service)?;
        let Some(dir) = self.dir.as_ref() else {
            // no mount at all
            return if matches!(pins, Pins::OneOf(_)) { Err(pinned_but_missing()) } else { Ok(false) };
        };
        if matches!(pins, Pins::Unpinned) {
            return Ok(false); // the allowlist is on and this service isn't on it
        }
        match read_key(dir, service, &pins)? {
            Some(key) => {
                check_pins(&key, &pins)?;
                Ok(true)
            } // the parsed key drops (and zeroizes) here
            None if matches!(pins, Pins::OneOf(_)) => Err(pinned_but_missing()),
            None => Ok(false),
        }
    }

    // This provider never creates or writes a secret (see the module-level
    // doc comment), so `create_if_missing` never changes what is loaded.
    // It only decides what an unpinned service under
    // `require_pinned_keys` gets: a caller provisioning the service is told
    // the fingerprint to pin; one only loading gets the decline.
    fn load_kek(&self, service: &str, create_if_missing: bool) -> Result<Box<dyn KekHandle>> {
        self.check_not_refused()?;
        if !is_safe_file_name(service) {
            return Err(Error::Provider(
                "this service name cannot be used as an external secret file name".into(), // never the name itself: service names stay out of the log
            ));
        }
        let pins = service_pins(service)?;
        // A pinned service keeps its KEK here, by the administrator's own
        // statement. Its secret not being mounted (yet, or any more) is an
        // outage, not "no key": declining would send the call on to the
        // next provider.
        let missing = || match pins {
            Pins::OneOf(_) => pinned_but_missing(),
            Pins::Any | Pins::Unpinned => Error::KeyNotProvisioned("no secret file provisioned for this service"),
        };
        let dir = self.dir.as_ref().ok_or_else(missing)?; // no mount at all

        if matches!(pins, Pins::Unpinned) && !create_if_missing {
            return Err(Error::KeyNotProvisioned(
                "external_secret.require_pinned_keys is on and policy pins no key for this service",
            ));
        }
        let key = read_key(dir, service, &pins)?.ok_or_else(missing)?; // mount exists, but nothing there for this service
        if matches!(pins, Pins::Unpinned) {
            // Provisioning here means a root-owned policy edit, which this
            // process can't make itself. Do the part it can: report the
            // fingerprint of the key that is mounted, ready to pin.
            return Err(Error::Provider(unpinned_service_instructions(service, &key)));
        }
        check_pins(&key, &pins)?;
        let key_id = format!("external:{service}").into_bytes();

        Ok(Box::new(ExternalSecretHandle { key_id, key }))
    }
}

/// Opens, checks, reads and parses `<mount>/<service>`. `Ok(None)` only when
/// no such file exists (nothing provisioned); a file that is untrusted
/// (escapes the mount, wrong owner, too broad a mode, not a regular file),
/// unreadable, or not exactly [`KEK_LEN`] bytes is an error, never "not
/// provisioned".
fn read_key(mount: &Path, service: &str, pins: &Pins) -> Result<Option<crate::provider::HeldKek>> {
    let rejected = |e: std::io::Error| format!("external secret for this service rejected: {e}");
    // First under the rule every mount must meet, whatever the model:
    // nobody but root and this process's user could have written here.
    // That is what decides "nothing provisioned" -- a mount the service's
    // own user owns, with no file for this service, is exactly that.
    let mut file = match open_provisioned_secret(mount, service, Owner::RootOrCurrentUser) {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(None),
        Err(e) => return Err(Error::Provider(rejected(e))),
    };
    // Then, for a file that is there, under the rule of who may have
    // provisioned it (see `secret_owner`).
    if secret_owner(pins)? == Owner::Root {
        let vanished = || std::io::Error::other("it was removed while it was being read");
        file = open_provisioned_secret(mount, service, Owner::Root).and_then(|f| f.ok_or_else(vanished)).map_err(|e| {
            Error::Provider(format!(
                "{}. Under the production security model an external secret, its mount and every directory above \
                 them must be owned by root, unless policy pins the service's key (external_secret.pinned_keys)",
                rejected(e)
            ))
        })?;
    }

    // Raw KEK material read straight off disk into a
    // `SecretBuffer`: one fixed allocation, never grown, zeroed on every
    // exit path below.
    let mut bytes = SecretBuffer::read_from(&mut file, MAX_SECRET_FILE_LEN)
        .map_err(|e| Error::Provider(format!("failed to read external secret: {e}")))?;
    let parsed = parse_secret_key(bytes.as_slice());
    bytes.wipe(); // the raw bytes have served their only purpose -- clear them now, on success *and* failure, before propagating anything
    parsed.map(Some)
}

/// How many times [`open_provisioned_secret`] resolves and opens an entry
/// that is there but names nothing.
const SECRET_OPEN_ATTEMPTS: usize = 3;

/// [`open_secret_within_mount`], with "nothing provisioned" (`Ok(None)`)
/// decided by the entry `<mount>/<service>` alone: only when it is not
/// there. An entry that is there but names nothing -- its link dangles,
/// or the file it resolved to was gone by the open -- is resolved and
/// checked again from the start, up to [`SECRET_OPEN_ATTEMPTS`] times in
/// all: a Kubernetes Secret update swaps `..data` to a new `..<timestamp>`
/// directory and then removes the old one, which a read can fall between.
/// Still naming nothing after that is an error, never "not provisioned":
/// a mount caught mid-update, or broken, must not hand the service to the
/// next provider in the order.
fn open_provisioned_secret(mount: &Path, service: &str, owner: Owner) -> std::io::Result<Option<File>> {
    let entry = mount.join(service);
    let mut last = None;
    for _ in 0..SECRET_OPEN_ATTEMPTS {
        match open_secret_within_mount(mount, service, owner) {
            Ok(file) => return Ok(Some(file)),
            // `resolve_trusted` has already checked the directory the
            // missing name was looked up in, so whoever could create it
            // there is trusted.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::symlink_metadata(&entry) {
                Err(gone) if matches!(gone.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => return Ok(None),
                Err(other) => return Err(other),
                Ok(_) => last = Some(e),
            },
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(format!(
        "{} is there, but what it names could not be found in {SECRET_OPEN_ATTEMPTS} attempts ({}): a dangling link, \
         or a secret mount being updated",
        entry.display(),
        last.map(|e| e.to_string()).unwrap_or_default()
    )))
}

/// What policy accepts as `service`'s key.
enum Pins {
    /// No pin, and no allowlist: any key the file checks accept.
    Any,
    /// A key with one of these fingerprints, and no other.
    OneOf(Vec<[u8; FINGERPRINT_LEN]>),
    /// No pin, under `require_pinned_keys`: no key at all.
    Unpinned,
}

/// Looks up `service`'s pins. A policy file that exists but is broken
/// fails closed: the pin lookup errors rather than reporting none.
fn service_pins(service: &str) -> Result<Pins> {
    if let Some(fingerprints) = crate::policy::pinned_external_keys(service)? {
        return Ok(Pins::OneOf(fingerprints));
    }
    if crate::policy::require_external_pinned_keys() {
        return Ok(Pins::Unpinned);
    }
    Ok(Pins::Any)
}

/// Refuses `key` unless its fingerprint is one `pins` accepts. A mismatch
/// is an error, not "not provisioned": something put a valid key that
/// isn't the administrator's where the KEK belongs, and the chain must not
/// move on to another provider as if nothing were there.
fn check_pins(key: &[u8; KEK_LEN], pins: &Pins) -> Result<()> {
    let Pins::OneOf(accepted) = pins else {
        return Ok(());
    };
    let fingerprint = software_kek_fingerprint(key);
    if accepted.contains(&fingerprint) {
        return Ok(());
    }
    let accepted: Vec<String> = accepted.iter().map(|f| hex(f)).collect();
    Err(Error::Provider(format!(
        "the external secret for this service has fingerprint {}, which is not the one pinned in policy \
         (external_secret.pinned_keys: {})",
        hex(&fingerprint),
        accepted.join(", ")
    )))
}

/// The error for a service policy pins a key for, when no secret is mounted
/// for it. Never "not provisioned": see `load_kek`.
fn pinned_but_missing() -> Error {
    Error::Provider(
        "policy pins an external secret for this service (external_secret.pinned_keys), but none is mounted. \
         Refusing rather than using a weaker provider: mount the secret; or, if this service no longer keeps its \
         KEK in one, remove its pin from the policy"
            .into(),
    )
}

/// The message `provision` gets for an unpinned service under
/// `external_secret.require_pinned_keys`: the mounted key's fingerprint, in
/// the form to paste into policy. The fingerprint and service name are both
/// public, so the message carries them as-is.
fn unpinned_service_instructions(service: &str, key: &[u8; KEK_LEN]) -> String {
    let fingerprint = hex(&software_kek_fingerprint(key));
    format!(
        "external_secret.require_pinned_keys is on and service \"{service}\" has no pinned key. The key \
         mounted for it has fingerprint {fingerprint}. If that is the key you generated, add this to the \
         policy file and run provision again:\n  [external_secret.pinned_keys]\n  \"{service}\" = \"{fingerprint}\""
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Largest secret file read. A key is exactly KEK_LEN bytes; reading a
// little more lets a file in the wrong form (base64 or hex text, a
// trailing newline, a PEM or DER key) be refused with its actual length,
// while bounding the one up-front allocation `SecretBuffer` makes.
const MAX_SECRET_FILE_LEN: usize = 4096;

/// What a mounted KEK file must satisfy -- identical to the PKCS#11 PIN
/// and the TPM owner password, because it is at least as sensitive.
fn secret_file_requirements(owner: Owner) -> FileRequirements {
    FileRequirements {
        owner: Some(owner),
        forbidden_mode_bits: FORBID_GROUP_OTHER_ACCESS,
        follow_symlinks: false, // applied to the already-resolved path; see below
        allow_group_read_if_root_owned: true, // root:<fsGroup> 0440, as the kubelet writes it for a non-root pod
    }
}

/// Who may own `service`'s secret file, its mount, and every directory
/// above either. Under the developer model: root or this process's user.
/// Under the production model only root creates a KEK, and for this
/// provider putting a file in the mount *is* creating one -- so root
/// alone, unless policy pins the service's key: the pin is root saying
/// which key this is, and whoever wrote the file can't have chosen
/// another.
fn secret_owner(pins: &Pins) -> Result<Owner> {
    Ok(match (crate::security_model::current()?, pins) {
        (crate::security_model::SecurityModel::Developer, _) | (_, Pins::OneOf(_)) => Owner::RootOrCurrentUser,
        (crate::security_model::SecurityModel::Production, Pins::Any | Pins::Unpinned) => Owner::Root,
    })
}

/// Resolves `<mount>/<service>` to the real file it names, refuses the
/// result unless it lies inside the mount, and opens it under
/// [`secret_file_requirements`], with `owner` from [`secret_owner`].
///
/// Symlinks are followed during resolution -- that is what makes a
/// Kubernetes Secret volume (`<key>` → `..data/<key>` → `..<ts>/<key>`)
/// work -- but the fully resolved target must still start with the fully
/// resolved mount, so a link out of the mount is refused. Both sides are
/// canonicalized because the mount itself is often reached through a
/// symlink (`/var/run` → `/run` on most distributions).
///
/// The resolved path contains no symlinks, so opening *it* with
/// `O_NOFOLLOW` closes the race between resolution and open: a link
/// swapped in for the final component in that window fails with `ELOOP`
/// instead of being followed. The opened descriptor is then confirmed to be
/// the resolved file (see [`crate::secure_file::verify_opened`]), which also covers an
/// intermediate directory being swapped. (Doing that requires write access
/// to a directory between `/` and the file, which
/// [`crate::secure_file::check_dir_chain`] has already confined to root and
/// the service's own uid -- but the check is cheap, and it turns a race
/// into a detection.)
///
/// Only a missing `<mount>/<service>` is `NotFound`, meaning "nothing
/// provisioned"; every other failure means "something is there and it is
/// not acceptable", or "this couldn't be checked".
fn open_secret_within_mount(mount: &Path, service: &str, owner: Owner) -> std::io::Result<File> {
    use std::io::{Error as IoError, ErrorKind};

    // Only a missing `<mount>/<service>` may come back as `NotFound`; that
    // is the one failure the chain reads as "not provisioned here". A mount
    // that vanished, or a check that couldn't be carried out, is not a
    // statement about this service and must not look like one.
    let mount_real = std::fs::canonicalize(mount)
        .map_err(|e| IoError::new(ErrorKind::PermissionDenied, format!("secret mount {}: {e}", mount.display())))?;
    // A mount others can write to would let them plant a KEK for a service
    // not provisioned yet -- which `create_kek` would then adopt, leaving
    // them holding the key to everything wrapped under it. Where `owner`
    // lets the service's own uid own it (see `secret_owner`), that uid can
    // read every KEK here anyway.
    crate::secure_file::check_dir_chain(&mount_real, owner)?;
    // Resolved with every directory a lookup happens in checked, including
    // any a symlink on the way lives in: NotFound if nothing is provisioned.
    let target_real = crate::secure_file::resolve_trusted(&mount.join(service), &owner)?
        .ok_or_else(|| IoError::new(ErrorKind::NotFound, "no secret file provisioned for this service"))?;

    if !target_real.starts_with(&mount_real) {
        // Component-wise comparison, so `<mount>-evil/x` does not pass for `<mount>`.
        return Err(IoError::new(
            ErrorKind::PermissionDenied,
            format!("resolves to {}, outside the secret mount", target_real.display()),
        ));
    }
    // And every directory between the mount and the file (Kubernetes'
    // `..<timestamp>/`), so nothing under the mount can be swapped either.
    if let Some(target_dir) = target_real.parent() {
        crate::secure_file::check_dir_chain(target_dir, owner)?;
    }

    #[cfg(test)]
    seam::between_resolution_and_open(&target_real);
    let file = open_checked(&target_real, &secret_file_requirements(owner)).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            IoError::new(ErrorKind::PermissionDenied, "changed to a symlink between resolution and open")
        } else {
            e
        }
    })?;

    crate::secure_file::verify_opened(&file, &target_real, &mount_real, Path::new("/proc"))?;
    check_reader_group(&file.metadata()?)?;
    Ok(file)
}

/// Refuses a secret its group can read when that group is an over-broad
/// one: see [`crate::security_model::check_reader_group`].
fn check_reader_group(meta: &std::fs::Metadata) -> std::io::Result<()> {
    crate::security_model::check_reader_group(meta)
}

// Accepts exactly KEK_LEN raw bytes. Any other length is refused with a
// hint at the usual cause, never trimmed or decoded into some other key.
fn parse_secret_key(bytes: &[u8]) -> Result<crate::provider::HeldKek> {
    if bytes.len() != KEK_LEN {
        return Err(Error::Provider(format!(
            "external secret is {} bytes; it must be exactly {KEK_LEN} raw random bytes (head -c {KEK_LEN} /dev/urandom), \
             not base64 or hex text, a trailing newline, or a PEM/DER key",
            bytes.len()
        )));
    }
    if bytes.iter().all(|b| *b == 0) {
        // What reading /dev/zero, or a truncated-then-extended file, gives:
        // a provisioning mistake, never a key anyone meant.
        return Err(Error::Provider("external secret is all zero bytes; provision 32 random bytes".into()));
    }
    if bytes.iter().all(|b| matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')) && !is_known_answer_kek(bytes) {
        // Text: a passphrase someone typed, or the hex or base64 of a key
        // half this size or less -- far fewer than 256 bits, whatever its
        // length. Line endings and tabs count as text too: `echo` writes
        // 31 characters and a newline as a 32-byte file. 32 random bytes
        // are all of these about once in 10^13 keys, so nothing genuine is
        // turned away.
        return Err(Error::Provider(format!(
            "external secret is {KEK_LEN} characters of text, not {KEK_LEN} random bytes: a passphrase, or the hex or \
             base64 form of a shorter key. Provision raw random bytes (head -c {KEK_LEN} /dev/urandom)"
        )));
    }
    // Copied once, straight into the allocation the handle will own (see
    // `HeldKek`): returning the key by value would leave a copy of it on
    // the stack.
    let mut key = crate::provider::held_kek();
    key.copy_from_slice(bytes);
    Ok(key)
}

/// The KEK of this crate's frozen known-answer payloads
/// (`crypto::known_answer`): 32 asterisks, chosen before text was refused,
/// and not replaceable -- one of those payloads was made by a pre-release
/// build that no longer exists. Unit-test builds alone accept it.
#[cfg(test)]
pub(crate) const KNOWN_ANSWER_KEK: [u8; KEK_LEN] = [0x2a; KEK_LEN];

fn is_known_answer_kek(bytes: &[u8]) -> bool {
    #[cfg(test)]
    {
        bytes == KNOWN_ANSWER_KEK
    }
    #[cfg(not(test))]
    {
        let _ = bytes;
        false
    }
}

// Picks the secret mount directory: `external_secret.dir` from the policy,
// else the first conventional mount that exists.
//
// A policy that can't be trusted, or a policy-configured directory that
// isn't there, is `Refused`: the administrator said KEKs live there, so
// its absence is an outage (a mount not ready yet), not a reason to hand
// the call to a weaker provider. No conventional mount existing is
// `Absent`.
fn resolve_dir() -> Backend<PathBuf> {
    match crate::policy::external_secret_dir() {
        Ok(Some(dir)) if dir.is_dir() => return Backend::Ready(dir),
        Ok(Some(dir)) => return Backend::Refused(format!("external_secret.dir {} is not a directory", dir.display())),
        Ok(None) => {}
        Err(e) => return Backend::Refused(e.to_string()),
    }
    conventional_mount(CANDIDATE_MOUNTS, &|p: &Path| std::fs::metadata(p))
}

// The first of `candidates` that is a directory on this host, `stat`
// saying what each one is. One is passed over only when it isn't there
// (`ENOENT`, `ENOTDIR`), or this process may not look (`EACCES`: said once,
// as a warning). Any other error -- a dead FUSE or NFS mount (`ENOTCONN`,
// `ESTALE`, `EIO`) -- is an outage, `Refused`: the mount may hold this
// service's KEK, and a weaker provider must not stand in for it.
fn conventional_mount(candidates: &[&str], stat: &dyn Fn(&Path) -> std::io::Result<std::fs::Metadata>) -> Backend<PathBuf> {
    for candidate in candidates.iter().map(Path::new) {
        match stat(candidate) {
            Ok(meta) if meta.is_dir() => return Backend::Ready(candidate.to_path_buf()),
            Ok(_) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => crate::provider::log_once(
                log::Level::Warn,
                format!(
                    "hkdfguard: the secret mount {} can't be examined by this process ({e}); treating it as absent \
                     (logged once per process)",
                    candidate.display()
                ),
            ),
            Err(e) => {
                return Backend::Refused(format!(
                    "the secret mount {} can't be examined ({e}); refusing rather than treating it as absent",
                    candidate.display()
                ))
            }
        }
    }
    Backend::Absent
}

/// A point where a test acts as a concurrent writer to the mount would.
/// Per thread, so parallel tests don't see each other's.
#[cfg(test)]
mod seam {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnMut(&Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    /// Runs `hook` with the resolved target, between its resolution and its
    /// open, on every read on this thread until [`clear`].
    pub(super) fn set(hook: impl FnMut(&Path) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn between_resolution_and_open(target: &Path) {
        let hook = HOOK.with(|h| h.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(target);
            HOOK.with(|h| {
                let mut slot = h.borrow_mut();
                if slot.is_none() {
                    *slot = Some(hook);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*; // bring `ExternalSecretProvider` etc. into scope
    use serial_test::serial; // these tests mutate a shared env var, so they must not run concurrently
    use std::os::unix::fs::PermissionsExt;

    // Runs `f` against a provider pointed at a fresh temp directory acting
    // as the "mounted secret" location.
    fn with_dir<F: FnOnce(&ExternalSecretProvider, &Path)>(f: F) {
        let dir = crate::secure_file::private_tempdir();
        let _secret_mount = crate::policy::test_support::secret_mount(dir.path());
        let provider = ExternalSecretProvider::new();
        f(&provider, dir.path());
    }

    // Writes a secret file the way a correctly configured platform would:
    // owner-only. `std::fs::write` alone inherits the umask (usually
    // 0644), which the provider refuses.
    fn provision(dir: &Path, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes.as_ref()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    // A fresh random key, as an operator would provision one.
    fn random_key() -> [u8; KEK_LEN] {
        let mut key = [0u8; KEK_LEN];
        getrandom::fill(&mut key).unwrap();
        key
    }

    // The fingerprint of the key a handle actually uses.
    fn loaded_fingerprint(handle: &dyn KekHandle) -> [u8; FINGERPRINT_LEN] {
        crate::crypto::kek_fingerprint(handle).unwrap()
    }

    #[test]
    #[serial]
    fn declines_when_no_secret_provisioned() {
        with_dir(|provider, _dir| {
            // no file has been written into the temp dir, so this must decline, not error or succeed
            match provider.load_kek("com.company.orders", true) {
                Err(Error::KeyNotProvisioned(_)) => {}
                Err(other) => panic!("expected KeyNotProvisioned, got {other:?}"),
                Ok(_) => panic!("expected KeyNotProvisioned, got Ok"),
            }
        });
    }

    #[test]
    #[serial]
    fn kek_exists_reflects_the_mounted_file_and_create_if_missing_is_ignored() {
        with_dir(|provider, dir| {
            assert!(!provider.kek_exists("com.company.orders").unwrap());
            // Even with create_if_missing = true, this provider never
            // creates one -- it can only ever load what's already mounted.
            assert!(matches!(
                provider.load_kek("com.company.orders", true),
                Err(Error::KeyNotProvisioned(_))
            ));

            let secret_key = random_key();
            provision(dir, "com.company.orders", secret_key); // simulate an operator provisioning it externally

            assert!(provider.kek_exists("com.company.orders").unwrap());
            provider.load_kek("com.company.orders", false).unwrap(); // now loads fine
        });
    }

    #[test]
    #[serial]
    fn refuses_dot_names_even_when_a_file_exists_there() {
        with_dir(|provider, dir| {
            // A real, valid key sitting at a hidden-file name in the
            // mount: reachable as a path, but the provider must still
            // refuse the name rather than load it.
            let secret_key = random_key();
            provision(dir, ".hidden", secret_key);

            for bad in [".hidden", ".", "..", "...", "com..orders", ""] {
                assert!(!provider.kek_exists(bad).unwrap(), "kek_exists must be false for {bad:?}");
                match provider.load_kek(bad, false) {
                    Err(Error::Provider(msg)) => assert!(msg.contains("cannot be used"), "{bad:?}: {msg}"),
                    Err(other) => panic!("{bad:?}: expected Provider error, got {other:?}"),
                    Ok(_) => panic!("{bad:?}: must not load"),
                }
            }
        });
    }

    #[test]
    #[serial]
    fn follows_kubernetes_style_symlinks_within_the_mount() {
        // A Kubernetes Secret volume lays out every key as
        //   <mount>/<key>  ->  ..data/<key>
        //   <mount>/..data ->  ..<timestamp>/        (a real directory)
        // so that updates can swap `..data` atomically. Both hops stay
        // inside the mount, so they must be followed. (On macOS the temp
        // dir itself lives under a symlink, /var -> /private/var, which
        // also exercises the mount-side canonicalization.)
        with_dir(|provider, dir| {
            let versioned = dir.join("..2026_09_28_00_00_00.000000000");
            std::fs::create_dir(&versioned).unwrap();
            std::fs::set_permissions(&versioned, std::fs::Permissions::from_mode(0o755)).unwrap(); // as kubelet makes it, whatever the umask
            let key = random_key();
            provision(&versioned, "com.company.orders", key);
            std::os::unix::fs::symlink(&versioned, dir.join("..data")).unwrap();
            std::os::unix::fs::symlink(
                Path::new("..data").join("com.company.orders"),
                dir.join("com.company.orders"),
            )
            .unwrap();

            assert!(provider.kek_exists("com.company.orders").unwrap());
            let handle = provider.load_kek("com.company.orders", false).unwrap();
            assert_eq!(loaded_fingerprint(&*handle), software_kek_fingerprint(&key));
        });
    }

    #[test]
    #[serial]
    fn refuses_a_symlink_that_escapes_the_mount() {
        with_dir(|provider, dir| {
            // A real, correctly-permissioned key file living *outside* the
            // mount directory: it would pass every per-file check, so the
            // containment rule is the only thing standing between a
            // planted link and an attacker-chosen KEK.
            let outside = crate::secure_file::private_tempdir();
            let secret_key = random_key();
            let real_path = provision(outside.path(), "real-secret", secret_key);
            std::os::unix::fs::symlink(&real_path, dir.join("com.company.orders")).unwrap();

            match provider.load_kek("com.company.orders", true) {
                Err(Error::Provider(msg)) => assert!(msg.contains("outside"), "unexpected message: {msg}"),
                Err(other) => panic!("expected Provider(..outside..), got {other:?}"),
                Ok(_) => panic!("must not load a key from outside the mount"),
            }
            // And kek_exists reports the misconfiguration, not "absent".
            assert!(provider.kek_exists("com.company.orders").is_err());
        });
    }

    #[test]
    #[serial]
    fn refuses_group_or_world_accessible_files_as_errors_not_absence() {
        with_dir(|provider, dir| {
            let secret_key = random_key();
            let path = provision(dir, "com.company.orders", secret_key);

            // Group read is allowed only on a root-owned file, and the
            // fixture is owned by whoever runs the tests.
            // SAFETY: geteuid has no preconditions.
            let root_owned = unsafe { libc::geteuid() } == 0;
            let group_read: &[u32] = if root_owned { &[] } else { &[0o640, 0o440] };
            for &mode in [0o644u32, 0o604, 0o660, 0o444].iter().chain(group_read) {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                match provider.load_kek("com.company.orders", true) {
                    Err(Error::Provider(msg)) => assert!(msg.contains("permissions"), "mode {mode:o}: {msg}"),
                    Err(other) => panic!("mode {mode:o}: expected Provider(..permissions..), got {other:?}"),
                    Ok(_) => panic!("mode {mode:o}: a group/world-accessible KEK must be refused"),
                }
                assert!(
                    provider.kek_exists("com.company.orders").is_err(),
                    "mode {mode:o}: kek_exists must surface the misconfiguration, not report absence"
                );
            }

            // Owner-only modes are accepted, and root:<group> 0440 / 0640.
            let group_read: &[u32] = if root_owned { &[0o640, 0o440] } else { &[] };
            for &mode in [0o600u32, 0o400].iter().chain(group_read) {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                assert!(provider.kek_exists("com.company.orders").unwrap(), "mode {mode:o}");
                provider.load_kek("com.company.orders", true).unwrap();
            }
        });
    }

    #[test]
    fn opened_file_is_verified_without_proc() {
        // `/proc` masked or not mounted: the descriptor is still checked,
        // by device and inode, and a failure is never `NotFound` (which
        // the chain would read as "not provisioned").
        let mount = crate::secure_file::private_tempdir();
        let mount_real = std::fs::canonicalize(mount.path()).unwrap();
        let no_proc = mount_real.join("no-proc-here");
        let a = provision(&mount_real, "a", [1u8; 32]);
        let b = provision(&mount_real, "b", [2u8; 32]);

        let file_a = File::open(&a).unwrap();
        crate::secure_file::verify_opened(&file_a, &a, &mount_real, &no_proc).expect("the opened file is the resolved one");

        let err = crate::secure_file::verify_opened(&file_a, &b, &mount_real, &no_proc).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "a mismatch is a refusal");

        std::fs::remove_file(&a).unwrap();
        let err = crate::secure_file::verify_opened(&file_a, &a, &mount_real, &no_proc).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "must never read as 'not provisioned'");
    }

    #[test]
    #[serial]
    fn refuses_a_writable_directory_inside_the_mount() {
        with_dir(|provider, dir| {
            // Kubernetes-style `..data/<key>`, but with the inner directory
            // writable by others: they could swap the key underneath.
            let inner = dir.join("..2026_10_01");
            std::fs::create_dir(&inner).unwrap();
            provision(&inner, "com.company.orders", random_key());
            std::os::unix::fs::symlink("..2026_10_01/com.company.orders", dir.join("com.company.orders")).unwrap();

            std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
            provider.load_kek("com.company.orders", false).unwrap();

            std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(matches!(provider.load_kek("com.company.orders", false), Err(Error::Provider(_))));
            assert!(provider.kek_exists("com.company.orders").is_err());
            std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
    }

    #[test]
    #[serial]
    fn refuses_a_mount_others_can_write_to() {
        with_dir(|provider, dir| {
            let secret_key = random_key();
            provision(dir, "com.company.orders", secret_key);
            provider.load_kek("com.company.orders", false).unwrap();

            for mode in [0o777u32, 0o770, 0o1777] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
                match provider.load_kek("com.company.orders", false) {
                    Err(Error::Provider(msg)) => assert!(msg.contains("writable by group or others"), "mode {mode:o}: {msg}"),
                    Err(other) => panic!("mode {mode:o}: expected Provider(..writable..), got {other:?}"),
                    Ok(_) => panic!("mode {mode:o}: a KEK from a mount others can write to must be refused"),
                }
                assert!(provider.kek_exists("com.company.orders").is_err(), "mode {mode:o}: an error, not absence");
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
    }

    #[test]
    #[serial]
    fn refuses_a_private_mount_under_a_sticky_ancestor() {
        // A 0700 mount inside a /tmp-style (1777) directory: the layout of
        // `mktemp -d` under /tmp. Refused like any shared directory -- a
        // KEK belongs in a mount nobody else can write to, all the way up.
        let base = crate::secure_file::private_tempdir();
        let mount = base.path().join("secrets");
        std::fs::create_dir(&mount).unwrap();
        std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o700)).unwrap();
        provision(&mount, "com.company.orders", random_key());
        let _secret_mount = crate::policy::test_support::secret_mount(&mount);
        let provider = ExternalSecretProvider::new();
        provider.load_kek("com.company.orders", false).unwrap();

        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        match provider.load_kek("com.company.orders", false) {
            Err(Error::Provider(msg)) => assert!(msg.contains("sticky"), "says why: {msg}"),
            Err(other) => panic!("expected Provider(..sticky..), got {other:?}"),
            Ok(_) => panic!("a KEK under a sticky, world-writable directory must be refused"),
        }
        assert!(provider.kek_exists("com.company.orders").is_err(), "an error, not absence");
        // Nothing provisioned for this one either: still an error, never "not provisioned".
        assert!(provider.kek_exists("com.company.other").is_err());
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        provider.load_kek("com.company.orders", false).unwrap();
    }

    #[test]
    #[serial]
    fn refuses_a_symlink_target_under_a_sticky_directory_inside_the_mount() {
        with_dir(|provider, dir| {
            // `<key>` -> `..2026_10_02/keys/<key>`, with `..2026_10_02`
            // sticky and world-writable: the directory the file sits in is
            // private, but one above it, inside the mount, is not.
            let shared = dir.join("..2026_10_02");
            let keys = shared.join("keys");
            std::fs::create_dir_all(&keys).unwrap();
            std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
            provision(&keys, "com.company.orders", random_key());
            std::os::unix::fs::symlink("..2026_10_02/keys/com.company.orders", dir.join("com.company.orders")).unwrap();
            provider.load_kek("com.company.orders", false).unwrap();

            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
            match provider.load_kek("com.company.orders", false) {
                Err(Error::Provider(msg)) => assert!(msg.contains("sticky"), "says why: {msg}"),
                Err(other) => panic!("expected Provider(..sticky..), got {other:?}"),
                Ok(_) => panic!("a KEK under a sticky directory inside the mount must be refused"),
            }
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
    }

    #[test]
    #[serial]
    fn refuses_a_directory_at_the_service_name() {
        with_dir(|provider, dir| {
            std::fs::create_dir(dir.join("com.company.orders")).unwrap();
            assert!(provider.kek_exists("com.company.orders").is_err());
            assert!(matches!(provider.load_kek("com.company.orders", true), Err(Error::Provider(_))));
        });
    }

    #[test]
    #[serial]
    fn different_provisioned_keys_produce_different_fingerprints() {
        with_dir(|provider, dir| {
            let key_a = random_key();
            let key_b = random_key();
            provision(dir, "com.company.orders", key_a);
            provision(dir, "com.company.billing", key_b);

            let fingerprint_a = loaded_fingerprint(&*provider.load_kek("com.company.orders", true).unwrap());
            let fingerprint_b = loaded_fingerprint(&*provider.load_kek("com.company.billing", true).unwrap());

            // Each handle must use its own provisioned secret, not just
            // differ from the other one.
            assert_eq!(fingerprint_a, software_kek_fingerprint(&key_a));
            assert_eq!(fingerprint_b, software_kek_fingerprint(&key_b));
            assert_ne!(fingerprint_a, fingerprint_b, "different provisioned keys must produce different fingerprints");
        });
    }

    #[test]
    #[serial]
    fn the_prf_is_hmac_sha256_keyed_with_the_file_contents() {
        use hmac::{Hmac, KeyInit, Mac};
        with_dir(|provider, dir| {
            let key = random_key();
            provision(dir, "com.company.orders", key);
            let handle = provider.load_kek("com.company.orders", false).unwrap();
            let outputs = handle.prf(&[b"first", b"second"]).unwrap();
            for (input, output) in [&b"first"[..], &b"second"[..]].iter().zip(&outputs) {
                // Computed independently of `software_prf`.
                let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
                mac.update(input);
                assert_eq!(output.as_slice(), mac.finalize().into_bytes().as_slice());
            }
        });
    }

    #[test]
    #[serial]
    fn refuses_a_secret_in_any_form_but_32_raw_bytes() {
        use base64::Engine as _;
        let key = random_key();
        let base64_text = base64::engine::general_purpose::STANDARD.encode(key);
        let hex_text = hex(&key);
        let with_newline = [&key[..], b"\n"].concat();
        let cases: [(&str, &[u8]); 6] = [
            ("too short", &key[..31]),
            ("trailing newline", &with_newline),
            ("base64 text", base64_text.as_bytes()),
            ("hex text", hex_text.as_bytes()),
            ("a PEM key", b"-----BEGIN EC PRIVATE KEY-----\nnot a key\n-----END EC PRIVATE KEY-----\n"),
            ("empty", b""),
        ];
        with_dir(|provider, dir| {
            for (what, contents) in cases {
                provision(dir, "com.company.orders", contents);
                // kek_exists is what `provision` asks; it must not report a
                // key the first wrap would then reject.
                let err = provider.kek_exists("com.company.orders").unwrap_err();
                assert!(err.to_string().contains("exactly 32 raw random bytes"), "{what}: {err}");
                assert!(matches!(provider.load_kek("com.company.orders", true), Err(Error::Provider(_))), "{what}");
            }
        });
    }

    #[test]
    #[serial]
    fn refuses_an_all_zero_secret() {
        with_dir(|provider, dir| {
            provision(dir, "com.company.orders", [0u8; KEK_LEN]);
            let err = provider.kek_exists("com.company.orders").unwrap_err();
            assert!(err.to_string().contains("all zero"), "{err}");
        });
    }

    #[test]
    fn text_is_refused_as_a_key_and_random_bytes_are_not() {
        let refused = |bytes: &[u8]| match parse_secret_key(bytes) {
            Err(Error::Provider(msg)) => msg.contains("characters of text"),
            _ => false,
        };
        assert!(refused(b"correct horse battery staple 2026"[..KEK_LEN].as_ref()), "a passphrase");
        assert!(refused(b"0123456789abcdef0123456789abcdef"), "32 hex digits: a 16-byte key");
        assert!(refused(b"q83vEjRWeJCrze8BI0VniavN7wEjRWeJ"), "base64 text");
        assert!(refused(&[b'A'; KEK_LEN]), "one character, repeated");
        assert!(refused(b"                                "), "spaces");

        // A line ending or a tab is still text: what `echo` or an editor
        // leaves in a 32-byte file.
        assert!(refused(b"0123456789abcdef0123456789abcde\n"), "31 characters and a newline");
        assert!(refused(b"my-30-character-long-passphras\r\n"), "30 characters and CRLF");
        assert!(refused(b"a passphrase\twith a tab in it.\n\n"), "tabs and blank lines");
        // One byte that is neither is not text: any random key.
        let mut with_del = *b"0123456789abcdef0123456789abcde\n";
        with_del[31] = 0x7f;
        assert!(parse_secret_key(&with_del).is_ok());
        for _ in 0..64 {
            assert!(parse_secret_key(&random_key()).is_ok());
        }
        // The frozen known-answer key, in this build only.
        assert_eq!(KNOWN_ANSWER_KEK, [b'*'; KEK_LEN]);
        assert!(parse_secret_key(&KNOWN_ANSWER_KEK).is_ok());
    }

    #[test]
    fn a_secret_its_group_can_read_must_not_belong_to_an_over_broad_group() {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::secure_file::private_tempdir();
        let path = provision(dir.path(), "com.company.orders", random_key());
        // Owner-only: the group is never looked at.
        check_reader_group(&std::fs::metadata(&path).unwrap()).unwrap();

        // Group-readable: fine unless this account's group is one of the
        // over-broad ones (`users`, on some hosts), and then refused by name.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o440)).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        match crate::security_model::over_broad_reader_group(meta.gid()).unwrap() {
            None => check_reader_group(&meta).unwrap(),
            Some(group) => {
                let err = check_reader_group(&meta).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(err.to_string().contains(group), "{err}");
            }
        }
    }

    #[test]
    #[serial]
    fn the_policy_dir_is_used_with_no_fallback() {
        use crate::policy::test_support::{secret_mount, TestPolicy};
        let mount = crate::secure_file::private_tempdir();
        {
            let _policy = secret_mount(mount.path());
            assert_eq!(resolve_dir(), Backend::Ready(mount.path().to_path_buf()));
        }

        // A configured directory that doesn't exist: refused -- an outage of
        // the provider the administrator chose, never a fallback to the
        // conventional mounts or the next provider.
        {
            let _policy = secret_mount(Path::new("/nonexistent-hkdfguard-mount"));
            assert!(matches!(resolve_dir(), Backend::Refused(_)));
        }

        // A broken policy: refused, not a fallback to the search.
        {
            let _policy = TestPolicy::exact("[selection]\nmode = \"require\"\n");
            assert!(matches!(resolve_dir(), Backend::Refused(_)));
        }

        // Only no mount configured, and none of the conventional ones
        // present, means "not here".
        let _policy = TestPolicy::minimal();
        if !CANDIDATE_MOUNTS.iter().any(|m| Path::new(m).is_dir()) {
            assert_eq!(resolve_dir(), Backend::Absent);
        }
    }

    fn fingerprint_hex(key: &[u8; KEK_LEN]) -> String {
        hex(&software_kek_fingerprint(key))
    }

    // Layers `[external_secret.pinned_keys]` / `require_pinned_keys` over
    // the mount `with_dir` configured.
    fn pin_policy(require: bool, pins: &str) -> crate::policy::test_support::TestPolicy {
        crate::policy::test_support::TestPolicy::write(&format!(
            "[external_secret]\nrequire_pinned_keys = {require}\n[external_secret.pinned_keys]\n{pins}\n"
        ))
    }

    #[test]
    #[serial]
    fn under_the_production_model_only_root_or_a_pin_vouches_for_a_secret() {
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // as root every file here is root's own
        }
        with_dir(|provider, dir| {
            // A secret this (non-root) user wrote, in a mount it owns: the
            // developer model's own, and accepted there.
            let key = random_key();
            provision(dir, "com.company.orders", key);
            assert!(provider.kek_exists("com.company.orders").unwrap());

            // Under the production model only root creates a KEK, and a
            // file put in the mount is one: refused, loudly, saying why.
            // (The allowlist, on by default there, is switched off: it
            // would decline the unpinned service before its file was read.)
            let _production = crate::policy::test_support::TestPolicy::write(
                "security_model = \"production\"\n[external_secret]\nrequire_pinned_keys = false\n",
            );
            for refused in [provider.kek_exists("com.company.orders").map(|_| ()), provider.load_kek("com.company.orders", false).map(|_| ())] {
                match refused {
                    Err(Error::Provider(msg)) => {
                        assert!(msg.contains("production security model") && msg.contains("pinned_keys"), "{msg}");
                    }
                    other => panic!("expected a refusal, got {other:?}"),
                }
            }
            // A service with nothing mounted is still just "not provisioned".
            assert!(!provider.kek_exists("com.company.billing").unwrap());

            // Root's policy pinning the key says which key it is, whoever
            // wrote the file: accepted -- and no other key is.
            let _pin = pin_policy(false, &format!("\"com.company.orders\" = \"{}\"", fingerprint_hex(&key)));
            assert!(provider.kek_exists("com.company.orders").unwrap());
            provision(dir, "com.company.orders", random_key());
            assert!(matches!(provider.load_kek("com.company.orders", false), Err(Error::Provider(_))));
        });
    }

    #[test]
    #[serial]
    fn a_pinned_key_loads_and_any_other_key_is_refused() {
        with_dir(|provider, dir| {
            let real = random_key();
            let _policy = pin_policy(false, &format!("\"com.company.orders\" = \"{}\"", fingerprint_hex(&real)));

            provision(dir, "com.company.orders", real);
            assert!(provider.kek_exists("com.company.orders").unwrap());
            let handle = provider.load_kek("com.company.orders", false).unwrap();
            assert_eq!(loaded_fingerprint(&*handle), software_kek_fingerprint(&real));

            // A well-formed key, correctly owned and moded -- what a writer
            // sharing the volume could mount first -- is still refused, and
            // as an error, so the chain doesn't move on to another provider.
            let planted = random_key();
            provision(dir, "com.company.orders", planted);
            for create_if_missing in [false, true] {
                match provider.load_kek("com.company.orders", create_if_missing) {
                    Err(Error::Provider(msg)) => {
                        assert!(msg.contains("not the one pinned"), "{msg}");
                        assert!(msg.contains(&fingerprint_hex(&planted)), "names the key it found: {msg}");
                    }
                    Err(other) => panic!("expected Provider(..pinned..), got {other:?}"),
                    Ok(_) => panic!("a key that isn't the pinned one must be refused"),
                }
            }
            assert!(provider.kek_exists("com.company.orders").is_err(), "an error, not absence");

            // Pins are per service: an unpinned one is unaffected without the allowlist.
            provision(dir, "com.company.billing", planted);
            provider.load_kek("com.company.billing", false).unwrap();
        });
    }

    #[test]
    #[serial]
    fn a_pinned_service_with_no_secret_mounted_is_an_error_not_unprovisioned() {
        // The pin is the administrator saying this service's KEK is an
        // external secret. One that isn't mounted -- not yet, or not any
        // more -- is an outage; read as "not provisioned", the chain would
        // move on and wrap under whatever provider comes next.
        let refused = |result: Result<()>| match result {
            Err(Error::Provider(msg)) => assert!(msg.contains("pins an external secret") && msg.contains("none is mounted"), "{msg}"),
            other => panic!("expected an error, got {other:?}"),
        };
        with_dir(|provider, _dir| {
            let _policy = pin_policy(false, &format!("\"com.company.orders\" = \"{}\"", fingerprint_hex(&random_key())));
            refused(provider.kek_exists("com.company.orders").map(|_| ()));
            for create_if_missing in [false, true] {
                refused(provider.load_kek("com.company.orders", create_if_missing).map(|_| ()));
            }
            // An unpinned service with nothing mounted still just declines.
            assert!(!provider.kek_exists("com.company.billing").unwrap());
            assert!(matches!(provider.load_kek("com.company.billing", false), Err(Error::KeyNotProvisioned(_))));

            // And with no mount at all, where the provider is otherwise
            // skipped without being asked about any service.
            let absent = ExternalSecretProvider { dir: None, refused: None };
            assert!(!absent.probe());
            refused(absent.claims_while_absent("com.company.orders"));
            refused(absent.kek_exists("com.company.orders").map(|_| ()));
            refused(absent.load_kek("com.company.orders", false).map(|_| ()));
            absent.claims_while_absent("com.company.billing").unwrap();
            assert!(!absent.kek_exists("com.company.billing").unwrap());
        });
    }

    #[test]
    #[serial]
    fn a_list_of_pins_accepts_either_key_during_a_rotation() {
        with_dir(|provider, dir| {
            let old = random_key();
            let new = random_key();
            let _policy = pin_policy(
                true,
                &format!("\"com.company.orders\" = [\"{}\", \"{}\"]", fingerprint_hex(&old), fingerprint_hex(&new)),
            );
            for key in [&old, &new] {
                provision(dir, "com.company.orders", key);
                assert_eq!(loaded_fingerprint(&*provider.load_kek("com.company.orders", false).unwrap()), software_kek_fingerprint(key));
            }
            provision(dir, "com.company.orders", random_key());
            assert!(matches!(provider.load_kek("com.company.orders", false), Err(Error::Provider(_))));
        });
    }

    #[test]
    #[serial]
    fn require_pinned_keys_serves_only_pinned_services_and_reports_the_pin_to_add() {
        with_dir(|provider, dir| {
            let pinned = random_key();
            let unpinned = random_key();
            let _policy = pin_policy(true, &format!("\"com.company.orders\" = \"{}\"", fingerprint_hex(&pinned)));
            provision(dir, "com.company.orders", pinned);
            provision(dir, "com.company.billing", unpinned);

            provider.load_kek("com.company.orders", false).unwrap();

            // Mounted but unpinned: no KEK here, for a load...
            assert!(!provider.kek_exists("com.company.billing").unwrap());
            assert!(matches!(provider.load_kek("com.company.billing", false), Err(Error::KeyNotProvisioned(_))));
            // ...and, for `provision`, the line that would pin the mounted key.
            match provider.load_kek("com.company.billing", true) {
                Err(Error::Provider(msg)) => assert!(
                    msg.contains(&format!("\"com.company.billing\" = \"{}\"", fingerprint_hex(&unpinned))),
                    "paste-ready pin: {msg}"
                ),
                Err(other) => panic!("expected Provider(..instructions..), got {other:?}"),
                Ok(_) => panic!("an unpinned service must not load under require_pinned_keys"),
            }
            // Nothing mounted at all: the ordinary decline, even when provisioning.
            assert!(matches!(provider.load_kek("com.company.other", true), Err(Error::KeyNotProvisioned(_))));
        });
    }

    #[test]
    #[serial]
    fn production_serves_only_pinned_services_unless_policy_says_otherwise() {
        with_dir(|provider, dir| {
            let key = random_key();
            provision(dir, "com.company.orders", key);

            // Nothing said about the allowlist: under production it is on,
            // and a mounted but unpinned key is no KEK.
            let production = crate::policy::test_support::TestPolicy::write("security_model = \"production\"\n");
            assert!(!provider.kek_exists("com.company.orders").unwrap());
            assert!(matches!(provider.load_kek("com.company.orders", false), Err(Error::KeyNotProvisioned(_))));

            // Pinned, it is the service's KEK.
            {
                let _pin = crate::policy::test_support::TestPolicy::write(&format!(
                    "[external_secret.pinned_keys]\n\"com.company.orders\" = \"{}\"\n",
                    fingerprint_hex(&key)
                ));
                assert!(provider.kek_exists("com.company.orders").unwrap());
                provider.load_kek("com.company.orders", false).unwrap();
            }
            drop(production);

            // The developer model leaves the allowlist off unless asked.
            assert!(provider.kek_exists("com.company.orders").unwrap());
        });
    }

    #[test]
    #[serial]
    fn the_fingerprint_is_the_documented_hmac() {
        // What the documented OpenSSL command computes from the secret file:
        //   printf '\0\0\0\001hkdfguard-kek-fingerprint-v1\0\0\0\001\0' |
        //     openssl dgst -sha256 -mac HMAC -macopt hexkey:$(od -An -v -tx1 <file> | tr -d ' \n')
        // i.e. HMAC-SHA-256 over the SP 800-108 block, built here by hand.
        use hmac::{Hmac, KeyInit, Mac};
        with_dir(|provider, dir| {
            let key = random_key();
            let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(b"\x00\x00\x00\x01hkdfguard-kek-fingerprint-v1\x00\x00\x00\x01\x00");
            let expected = hex(&mac.finalize().into_bytes());
            let _policy = pin_policy(true, &format!("\"com.company.orders\" = \"{expected}\""));
            provision(dir, "com.company.orders", key);
            provider.load_kek("com.company.orders", false).unwrap();
        });
    }

    #[test]
    #[serial]
    fn a_broken_policy_refuses_rather_than_dropping_the_pins() {
        let mount = crate::secure_file::private_tempdir();
        provision(mount.path(), "com.company.orders", random_key());
        let _secret_mount = crate::policy::test_support::secret_mount(mount.path());
        let provider = ExternalSecretProvider::new();
        // Read per call, so a policy that breaks after construction must
        // still stop the pin check from being skipped.
        let _broken = crate::policy::test_support::TestPolicy::exact("[selection]\nmode = \"require\"\n");
        assert!(provider.kek_exists("com.company.orders").is_err());
        assert!(matches!(provider.load_kek("com.company.orders", false), Err(Error::Policy(_))));
    }

    #[test]
    #[serial]
    fn probe_and_provider_type() {
        with_dir(|provider, _dir| {
            assert!(provider.probe());
            assert_eq!(provider.provider_type(), ProviderType::ExternalSecret);
        });

        let _policy = crate::policy::test_support::TestPolicy::minimal();
        let provider = ExternalSecretProvider::new();
        assert!(!provider.probe());
    }

    #[test]
    #[serial]
    fn key_id_format() {
        with_dir(|provider, dir| {
            let secret_key = random_key();
            provision(dir, "com.company.orders", secret_key);

            let handle = provider.load_kek("com.company.orders", true).unwrap();
            assert_eq!(handle.key_id(), b"external:com.company.orders");
        });
    }

    // A Kubernetes Secret volume as kubelet lays it out, holding `key`
    // for `service` in `..<stamp>`.
    fn secret_volume(dir: &Path, stamp: &str, service: &str, key: [u8; KEK_LEN]) -> PathBuf {
        let versioned = dir.join(format!("..{stamp}"));
        std::fs::create_dir(&versioned).unwrap();
        std::fs::set_permissions(&versioned, std::fs::Permissions::from_mode(0o755)).unwrap();
        provision(&versioned, service, key);
        versioned
    }

    // F2: kubelet updates a Secret by writing a new `..<stamp>` directory,
    // swapping `..data` to it, and removing the old one. A read that
    // resolved through the old one meanwhile reads again, rather than
    // calling the service unprovisioned.
    #[test]
    #[serial]
    fn a_secret_updated_between_resolution_and_open_is_read_again() {
        with_dir(|provider, dir| {
            let (old, new) = (random_key(), random_key());
            let first = secret_volume(dir, "2026_12_17_00_00_00.1", "com.company.orders", old);
            std::os::unix::fs::symlink(&first, dir.join("..data")).unwrap();
            std::os::unix::fs::symlink(Path::new("..data").join("com.company.orders"), dir.join("com.company.orders")).unwrap();
            let mount = dir.to_path_buf();
            let mut updated = false;
            seam::set(move |_| {
                if std::mem::replace(&mut updated, true) {
                    return;
                }
                let second = secret_volume(&mount, "2026_12_17_00_01_00.2", "com.company.orders", new);
                std::os::unix::fs::symlink(&second, mount.join("..data_tmp")).unwrap();
                std::fs::rename(mount.join("..data_tmp"), mount.join("..data")).unwrap();
                std::fs::remove_dir_all(&first).unwrap();
            });
            let loaded = provider.load_kek("com.company.orders", false).map(|h| loaded_fingerprint(&*h));
            seam::clear();
            assert_eq!(loaded.map_err(|e| e.to_string()), Ok(software_kek_fingerprint(&new)));
        });
    }

    // F2: an entry for the service that names nothing is not "nothing
    // provisioned": it is a mount mid-update, or broken, and the chain must
    // not move on to a weaker provider.
    #[test]
    #[serial]
    fn a_secret_entry_that_names_nothing_is_an_error_not_absent() {
        with_dir(|provider, dir| {
            std::os::unix::fs::symlink(Path::new("..data").join("com.company.orders"), dir.join("com.company.orders")).unwrap();
            for result in [provider.kek_exists("com.company.orders").map(|_| ()), provider.load_kek("com.company.orders", false).map(|_| ())] {
                match result {
                    Err(Error::Provider(msg)) => assert!(msg.contains("com.company.orders"), "{msg}"),
                    other => panic!("expected a provider error, got {:?}", other.map_err(|e| e.to_string())),
                }
            }
            // No entry at all is still "not provisioned".
            assert!(!provider.kek_exists("com.company.billing").unwrap());
        });
    }

    // F2, through the chain: nothing is created on a later provider for a
    // service whose secret entry names nothing.
    #[test]
    #[serial]
    #[cfg(feature = "ephemeral")]
    fn a_dangling_secret_creates_nothing_on_a_later_provider() {
        use crate::policy::test_support::TestPolicy;
        let _order = TestPolicy::write("preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n");
        with_dir(|_, dir| {
            let service = "com.company.dangling";
            std::os::unix::fs::symlink(Path::new("..data").join(service), dir.join(service)).unwrap();
            assert!(matches!(crate::provider::create_kek(service).map(|_| ()), Err(Error::Provider(_))));
            let ephemeral = crate::provider::ephemeral::EphemeralProvider::new();
            assert!(!ephemeral.kek_exists(service).unwrap(), "no key was made on Ephemeral");
        });
    }

    // F2: a conventional mount is passed over only when it isn't there
    // (or, D3, can't be looked at). Any other error -- a dead FUSE or NFS
    // mount -- is an outage, not an absence.
    #[test]
    fn a_conventional_mount_that_cannot_be_examined_is_refused() {
        let here = crate::secure_file::private_tempdir();
        let real = here.path().to_str().unwrap().to_string();
        let stat = |errno: i32| {
            let real = real.clone();
            move |p: &Path| if p == Path::new(&real) { std::fs::metadata(p) } else { Err(std::io::Error::from_raw_os_error(errno)) }
        };
        for errno in [libc::ENOENT, libc::ENOTDIR, libc::EACCES] {
            assert!(matches!(conventional_mount(&["/x/first", &real], &stat(errno)), Backend::Ready(p) if p == Path::new(&real)), "errno {errno}: passed over");
        }
        for errno in [libc::EIO, libc::ENOTCONN, libc::ESTALE] {
            match conventional_mount(&["/x/first", &real], &stat(errno)) {
                Backend::Refused(msg) => assert!(msg.contains("/x/first"), "{msg}"),
                _ => panic!("errno {errno}: expected Refused"),
            }
        }
        assert!(matches!(conventional_mount(&["/x/first"], &stat(libc::ENOENT)), Backend::Absent));
    }
}
