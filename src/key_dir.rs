//! A directory of key files only the KEK administrator may change: the
//! checks on the directory, its lock, and the writer that never leaves a
//! partial file under a real name.
//!
//! Lifted out of the TPM provider, which keeps its key and authValue files
//! in one (`tpm.key_dir`), so that the delivery directory of
//! docs/specs/dek-delivery-v1.md §5.1 (`[delivery] key_dir`) is held to
//! exactly the same rules on every host, with or without the `tpm2`
//! feature. Each user describes its own directory with a [`Kind`], which
//! only words the messages.

use crate::error::{Error, Result};
use crate::secure_file::{FileIdentity, FileRequirements, Owner, PrincipalTrust};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd; // the lock file's descriptor, for flock
use std::path::{Path, PathBuf};

/// Which key directory this is, for messages.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Kind {
    /// What the directory is called at the start of a sentence: "TPM key
    /// directory".
    pub noun: &'static str,
    /// What its files hold, in the plural: "TPM keys".
    pub keys: &'static str,
    /// How to create a missing directory: the sentence after "does not
    /// exist.", given the configured path.
    pub how_to_create: fn(&Path) -> String,
    /// What a process holding the lock is doing: "provisioning or retiring
    /// a key".
    pub lock_held_for: &'static str,
}

/// Who may own key files, and the directories above them: whoever may
/// create KEKs. Root under the production model; root or this process's
/// user under the developer model (and in test builds -- see
/// [`crate::secure_file::config_owner`]). A key file anyone else could have
/// written could hold a key they also hold a copy of.
pub(crate) fn key_owner() -> Result<Owner> {
    if crate::secure_file::config_owner() == Owner::RootOrCurrentUser {
        return Ok(Owner::RootOrCurrentUser);
    }
    Ok(match crate::security_model::current()? {
        crate::security_model::SecurityModel::Developer => Owner::RootOrCurrentUser,
        crate::security_model::SecurityModel::Production => Owner::Root,
    })
}

/// What every file in a key directory must satisfy: owned by
/// [`key_owner`], readable by nobody else except the group of a root-owned
/// file (`root:<group> 0440`), and not a symlink.
pub(crate) fn file_requirements() -> Result<FileRequirements> {
    Ok(FileRequirements {
        owner: Some(key_owner()?),
        forbidden_mode_bits: 0o077, // no access at all for group or others...
        follow_symlinks: false,
        allow_group_read_if_root_owned: true, // ...but root:<group> 0440, for a service that doesn't run as root
    })
}

pub(crate) fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The key directory `configured` names, resolved and checked: it must
/// already exist, set up by an administrator, and nobody but [`key_owner`]
/// may be able to change it or anything above it.
#[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
pub(crate) fn checked(kind: &Kind, configured: &Path) -> Result<PathBuf> {
    let dir = match std::fs::canonicalize(configured) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Provider(format!(
                "{} {} does not exist. {}",
                kind.noun,
                configured.display(),
                (kind.how_to_create)(configured)
            )));
        }
        Err(e) => return Err(Error::Provider(format!("{} {}: {e}", kind.noun, configured.display()))),
    };
    crate::secure_file::check_dir_chain(&dir, key_owner()?)
        .map_err(|e| Error::Provider(format!("{} {} can't be trusted: {e}", kind.noun, dir.display())))?;
    Ok(dir)
}

/// The lock file's name in a key directory. Hidden, like the temporary
/// files [`write_file`] makes: a service name never starts with '.'.
pub(crate) const LOCK_FILE_NAME: &str = ".lock";

/// How long [`Lock::acquire`] waits for another holder to finish before
/// giving up. Each holds the lock for a handful of provider commands, so
/// this is far longer than any honest wait.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Who may take a key directory's lock, which decides how its lock file is
/// opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockFile {
    /// Only [`key_owner`]: the file is opened for writing, created if this
    /// is the first lock taken here, and kept at mode `0600` with no ACL.
    /// `flock` needs no more than a descriptor opened for reading, and
    /// every service using the directory's keys can open the directory
    /// itself: locking that would let any one of them hold the lock for as
    /// long as it liked.
    #[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
    Private,
    /// [`key_owner`] and the directory's group: the file is `0440`, with
    /// the directory's group, and opened read-only, so a member of that
    /// group can hold the lock. `create`: make it if it is missing (only
    /// [`key_owner`] can); otherwise a missing file is "nothing here yet".
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    Shared { create: bool },
}

/// An exclusive `flock` on a key directory's lock file, held while its
/// files are created, replaced or deleted, so each such operation is one
/// step as far as every other process doing the same is concerned. Readers
/// that only ever see whole files don't take it. Released when dropped (the
/// descriptor closes). The wait is bounded: after `wait` it fails, saying
/// so.
#[derive(Debug)]
pub(crate) struct Lock {
    _file: std::fs::File,
}

impl Lock {
    /// Takes the lock of `dir`, which [`checked`] returned. `Ok(None)` only
    /// for `LockFile::Shared { create: false }` when there is no lock file.
    pub(crate) fn acquire(kind: &Kind, dir: &Path, how: LockFile, wait: std::time::Duration) -> Result<Option<Lock>> {
        let path = dir.join(LOCK_FILE_NAME);
        let Some(file) = open_lock_file(kind, dir, &path, how)? else {
            return Ok(None);
        };
        let deadline = std::time::Instant::now() + wait;
        loop {
            // SAFETY: `file` is an open descriptor for the life of this call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(Lock { _file: file }));
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EWOULDBLOCK) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Some(libc::EWOULDBLOCK) => {
                    return Err(Error::Provider(format!(
                        "the {}'s lock ({}) is still held after {} seconds, by another process {}; nothing was \
                         changed. Run this again once that process has finished",
                        kind.noun,
                        path.display(),
                        wait.as_secs(),
                        kind.lock_held_for
                    )));
                }
                _ => return Err(Error::Provider(format!("could not lock {}: {e}", path.display()))),
            }
        }
    }
}

/// Opens a key directory's lock file. The directory is already known to be
/// writable by nobody but [`key_owner`] (see [`checked`]), so whatever is
/// at the name was put there by them; it is checked all the same, on the
/// opened descriptor. A file this call creates, and a private one every
/// time, is given its mode explicitly with no ACL -- a default ACL on the
/// directory would otherwise let whoever it names open the file, and so
/// hold the lock.
fn open_lock_file(kind: &Kind, dir: &Path, path: &Path, how: LockFile) -> Result<Option<std::fs::File>> {
    let fail = |why: String| Error::Provider(format!("{} lock file {}: {why}", kind.noun, path.display()));
    // O_NOFOLLOW: never through a symlink. O_NONBLOCK: a FIFO at the name
    // can't hang the open; the regular-file check then refuses it.
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let (file, created) = match how {
        LockFile::Private => {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true) // `create` needs it; nothing is ever written
                .create(true)
                .mode(0o600)
                .custom_flags(flags)
                .open(path)
                .map_err(|e| {
                    fail(format!(
                        "could not be opened ({e}). Only the account that may create {} here can take the lock: root, \
                         under the production security model",
                        kind.keys
                    ))
                })?;
            (file, false)
        }
        LockFile::Shared { create } => match std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path) {
            Ok(file) => (file, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // O_EXCL, then opened again read-only: a file created
                // 0440 can't be opened for writing a second time by a
                // non-root owner, and nothing is ever written to it.
                match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o400).custom_flags(flags).open(path) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {} // another setup call made it first
                    Err(e) => return Err(fail(format!("could not be created ({e})"))),
                }
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(flags)
                    .open(path)
                    .map_err(|e| fail(format!("could not be opened ({e})")))?;
                (file, true)
            }
            Err(e) => {
                return Err(fail(format!(
                    "could not be opened ({e}). Only root and the directory's group can take the lock"
                )))
            }
        },
    };
    let meta = file.metadata().map_err(|e| fail(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(fail("is not a regular file".into()));
    }
    if !key_owner()?.trusts_owner(meta.uid()) {
        return Err(fail(format!("is owned by uid {}, which may not create {} here", meta.uid(), kind.keys)));
    }
    match how {
        LockFile::Private => {
            crate::secure_file::strip_acl(&file).map_err(|e| fail(format!("could not remove its ACL: {e}")))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| fail(format!("could not set its mode to 0600: {e}")))?;
        }
        LockFile::Shared { .. } if created => {
            crate::secure_file::strip_acl(&file).map_err(|e| fail(format!("could not remove its ACL: {e}")))?;
            let mode = if running_as_root() {
                let dir_gid = std::fs::metadata(dir).map_err(|e| fail(format!("its directory: {e}")))?.gid();
                std::os::unix::fs::fchown(&file, None, Some(dir_gid)).map_err(|e| fail(format!("could not set its group: {e}")))?;
                0o440
            } else {
                0o400
            };
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| fail(format!("could not set its mode to {mode:04o}: {e}")))?;
        }
        LockFile::Shared { .. } => {}
    }
    Ok(Some(file))
}

/// Who besides its owner may read a file root writes into a key directory.
/// A file anyone else writes is always `0400`: a group-readable file its
/// own (non-root) user owns is refused when read (see
/// [`file_requirements`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Readers {
    /// The key directory's group (`root:<key-users> 0440`): for files that
    /// are useless by themselves.
    DirGroup,
    /// One named group (`root:<group> 0440`).
    #[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
    Group(libc::gid_t),
    /// Nobody (`root:root 0400`).
    #[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
    OwnerOnly,
}

/// What [`write_file`] does when the name is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Publish {
    /// Fail with [`WriteError::Exists`], leaving the file there as it is
    /// and discarding what was to be written: the name is given by a hard
    /// link, which never replaces.
    New,
    /// Replace it in one step, by `rename(2)`.
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    Replace,
}

/// Why [`write_file`] wrote nothing.
#[derive(Debug)]
pub(crate) enum WriteError {
    /// `Publish::New`, and a file already has the name (this path).
    Exists(PathBuf),
    Failed(Error),
}

/// Writes `name` into `dir`, which [`checked`] returned. `what` names the
/// file in messages; `readers` says who besides its owner may read it,
/// when root writes it.
///
/// The file is written to a hidden temporary name and synced, then given
/// its real name as `publish` says. A crash never leaves a partial file
/// under the real name. Returns the identity of the file written.
pub(crate) fn write_file(
    kind: &Kind,
    dir: &Path,
    name: &str,
    what: &str,
    contents: &[u8],
    readers: Readers,
    publish: Publish,
) -> std::result::Result<FileIdentity, WriteError> {
    use std::io::Write;

    let dir_gid = std::fs::metadata(dir)
        .map_err(|e| WriteError::Failed(Error::Provider(format!("{} {}: {e}", kind.noun, dir.display()))))?
        .gid();

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| WriteError::Failed(Error::Crypto("the OS random number generator failed")))?;
    let temp = dir.join(format!(".{name}.{:016x}", u64::from_ne_bytes(nonce)));
    let target = dir.join(name);
    let fail = |doing: &str, e: std::io::Error| {
        WriteError::Failed(Error::Provider(format!("could not {doing} {what} file {}: {e}", target.display())))
    };

    let written = (|| -> std::io::Result<FileIdentity> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // O_EXCL: never through an existing file or symlink
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        // A default ACL on the key directory is copied onto every file made
        // in it: removed before a byte is written, so the file is readable
        // by exactly its owner and group below, never by someone that ACL
        // names. Its mode is then set explicitly, since the ACL also decides
        // the mode a new file is created with.
        crate::secure_file::strip_acl(&file)?;
        let mode = if running_as_root() {
            // Explicitly, whatever group a setgid directory or root's own
            // primary group would have given the file.
            let (gid, mode) = match readers {
                Readers::DirGroup => (dir_gid, 0o440),
                Readers::Group(gid) => (gid, 0o440),
                Readers::OwnerOnly => (0, 0o400),
            };
            std::os::unix::fs::fchown(&file, None, Some(gid))?;
            mode
        } else {
            0o400
        };
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(contents)?;
        file.sync_all()?;
        // Read once everything that changes it is done: giving the file its
        // real name, below, changes none of what an identity holds.
        FileIdentity::of_file(&file).ok_or_else(|| std::io::Error::other("the file just written can't be examined"))
    })();
    let identity = match written {
        Ok(identity) => identity,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(fail("write", e));
        }
    };
    match publish {
        Publish::New => {
            let linked = std::fs::hard_link(&temp, &target);
            let _ = std::fs::remove_file(&temp);
            match linked {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(WriteError::Exists(target)),
                Err(e) => return Err(fail("create", e)),
            }
            if let Err(e) = sync_dir(dir) {
                // The name exists but may not survive a crash, and the
                // caller is about to be told the file was not written: make
                // that true. Nothing else can have put a file at this name
                // meanwhile: writers hold the directory's lock, and the
                // link above never replaces.
                let _ = std::fs::remove_file(&target);
                let _ = sync_dir(dir);
                return Err(fail("persist", e));
            }
        }
        Publish::Replace => {
            if let Err(e) = std::fs::rename(&temp, &target) {
                let _ = std::fs::remove_file(&temp);
                return Err(fail("replace", e));
            }
            // Not undone if this fails: the file it replaced is gone either
            // way, and the new one is whole.
            sync_dir(dir).map_err(|e| fail("persist", e))?;
        }
    }
    Ok(identity)
}

/// Flushes `dir`'s entries to disk, so a created or deleted file survives
/// a crash.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}
