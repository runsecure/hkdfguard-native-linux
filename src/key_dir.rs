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
    resolve(kind, configured, key_owner()?).map_err(|refusal| Error::Provider(refusal.into_message()))
}

/// Why [`resolve`] refused a directory, with the message to give.
#[derive(Debug)]
pub(crate) enum DirRefusal {
    /// It isn't there: the message says how to create it.
    Missing(String),
    /// Someone `owner` doesn't trust could change it, or what its path names.
    Untrusted(String),
    /// The path can't be followed (`ENOTDIR`, `EACCES`, `ELOOP`).
    Unresolvable(String),
}

impl DirRefusal {
    pub(crate) fn into_message(self) -> String {
        match self {
            DirRefusal::Missing(m) | DirRefusal::Untrusted(m) | DirRefusal::Unresolvable(m) => m,
        }
    }
}

/// Resolves `configured` as the kernel would, judging every directory a
/// lookup happens in on the way -- the ones the path passes through and
/// the ones its symbolic links live in -- and then the directory reached,
/// with all of its ancestors, under `owner`. Never canonicalizes first: a
/// link whose directory someone else can write could be retargeted to a
/// directory of their choosing after the check.
pub(crate) fn resolve(kind: &Kind, configured: &Path, owner: Owner) -> std::result::Result<PathBuf, DirRefusal> {
    use crate::secure_file::{check_dir_chain, resolve_trusted};
    let missing = || {
        DirRefusal::Missing(format!("{} {} does not exist. {}", kind.noun, configured.display(), (kind.how_to_create)(configured)))
    };
    let untrusted = |dir: &Path, e: std::io::Error| DirRefusal::Untrusted(format!("{} {} can't be trusted: {e}", kind.noun, dir.display()));
    let dir = match resolve_trusted(configured, &owner) {
        Ok(Some(dir)) => dir,
        Ok(None) => return Err(missing()),
        // A trust refusal carries no OS error.
        Err(e) if e.raw_os_error().is_none() => return Err(untrusted(configured, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(e) => return Err(DirRefusal::Unresolvable(format!("{} {}: {e}", kind.noun, configured.display()))),
    };
    check_dir_chain(&dir, owner).map_err(|e| untrusted(&dir, e))?;
    Ok(dir)
}

/// The lock file's name in a key directory. Hidden, like the temporary
/// files [`write_file`] makes: a service name never starts with '.'.
pub(crate) const LOCK_FILE_NAME: &str = ".lock";

/// How long [`Lock::acquire`] waits for another holder to finish before
/// giving up. Each holds the lock for a handful of provider commands, so
/// this is far longer than any honest wait.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// An exclusive `flock` on a lock file, held while a directory's files are
/// created, replaced or deleted, so each such operation is one step as far
/// as every other process doing the same is concerned. Readers that only
/// ever see whole files don't take it. Released when dropped, explicitly
/// (see [`release`]). The wait is bounded: after `wait` it fails, saying
/// so.
#[derive(Debug)]
pub(crate) struct Lock {
    file: std::fs::File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        release(&self.file);
    }
}

/// Releases a `flock` taken on `file`, before the descriptor closes.
/// Closing alone is not enough: the lock belongs to the open file, which a
/// child forked while the lock was held shares through its copy of the
/// descriptor. Some other thread of the process may fork at any time (the
/// library runs inside its caller's process), and the child would then go
/// on holding the lock after its holder had finished, until it exited or
/// exec'd. `LOCK_UN` releases it for every copy.
pub(crate) fn release(file: &std::fs::File) {
    // SAFETY: `file` is an open descriptor for the life of this call. A
    // failure leaves the lock to be released when the descriptor closes,
    // as before; there is nothing better to do with it.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
}

impl Lock {
    /// Takes the lock of `dir`, which [`checked`] returned: on a file of
    /// its own there, `.lock`, which only [`key_owner`] can open (mode
    /// `0600`) -- not on the directory. `flock` needs no more than a
    /// descriptor opened for reading, and every account that uses the
    /// directory's keys can open the directory, and could open a
    /// group-readable lock file: any one of them could then hold the lock
    /// for as long as it liked, and its owner could neither create nor
    /// retire a key.
    pub(crate) fn acquire(kind: &Kind, dir: &Path, wait: std::time::Duration) -> Result<Lock> {
        let path = dir.join(LOCK_FILE_NAME);
        let file = open_lock_file(kind, &path)?;
        Self::wait_for(file, &path, &format!("the {}'s lock", kind.noun), kind.lock_held_for, wait)
    }

    /// Takes the lock on `file`, an open lock file at `path`, waiting up to
    /// `wait` for another holder. `what` names the lock at the start of the
    /// timeout message ("the TPM key directory's lock"), and `held_for`
    /// says what a process holding it is doing.
    /// Takes the lock on `file` if nobody holds it, without waiting:
    /// `Ok(None)` when someone does.
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    pub(crate) fn try_take(file: std::fs::File) -> std::io::Result<Option<Lock>> {
        loop {
            // SAFETY: `file` is an open descriptor for the life of this call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(Lock { file }));
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EWOULDBLOCK) => return Ok(None),
                _ => return Err(e),
            }
        }
    }

    pub(crate) fn wait_for(file: std::fs::File, path: &Path, what: &str, held_for: &str, wait: std::time::Duration) -> Result<Lock> {
        let deadline = std::time::Instant::now() + wait;
        loop {
            // SAFETY: `file` is an open descriptor for the life of this call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Lock { file });
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EWOULDBLOCK) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Some(libc::EWOULDBLOCK) => {
                    return Err(Error::Provider(format!(
                        "{what} ({}) is still held after {} seconds, by another process {held_for}; nothing was changed. \
                         Run this again once that process has finished",
                        path.display(),
                        wait.as_secs()
                    )));
                }
                _ => return Err(Error::Provider(format!("could not lock {}: {e}", path.display()))),
            }
        }
    }
}

/// Opens a key directory's lock file, creating it if this is the first
/// lock taken there. The directory is already known to be writable by
/// nobody but [`key_owner`] (see [`checked`]), so whatever is at the name
/// was put there by them; it is checked all the same, on the opened
/// descriptor, and given mode `0600` with no ACL -- a default ACL on the
/// directory would otherwise let whoever it names open the file, and so
/// hold the lock.
fn open_lock_file(kind: &Kind, path: &Path) -> Result<std::fs::File> {
    let fail = |why: String| Error::Provider(format!("{} lock file {}: {why}", kind.noun, path.display()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true) // `create` needs it; nothing is ever written
        .create(true)
        .mode(0o600)
        // O_NOFOLLOW: never through a symlink. O_NONBLOCK: a FIFO at the
        // name can't hang the open; the regular-file check then refuses it.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            fail(format!(
                "could not be opened ({e}). Only the account that may create {} here can take the lock: root, under the \
                 production security model",
                kind.keys
            ))
        })?;
    let meta = file.metadata().map_err(|e| fail(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(fail("is not a regular file".into()));
    }
    if !key_owner()?.trusts_owner(meta.uid()) {
        return Err(fail(format!("is owned by uid {}, which may not create {} here", meta.uid(), kind.keys)));
    }
    crate::secure_file::strip_acl(&file).map_err(|e| fail(format!("could not remove its ACL: {e}")))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| fail(format!("could not set its mode to 0600: {e}")))?;
    Ok(file)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_support::TestPolicy;
    use serial_test::serial;

    const KIND: Kind = Kind { noun: "test key directory", keys: "test keys", how_to_create: |dir| format!("Create {}.", dir.display()), lock_held_for: "testing" };

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn message(e: Error) -> String {
        e.to_string()
    }

    #[test]
    #[serial]
    fn a_key_directory_must_exist_and_be_its_owner_s_alone() {
        let _policy = TestPolicy::minimal();
        let dir = crate::secure_file::private_tempdir();
        assert_eq!(checked(&KIND, dir.path()).unwrap(), std::fs::canonicalize(dir.path()).unwrap());
        // Missing: the message says how to create it.
        let missing = dir.path().join("missing");
        let e = message(checked(&KIND, &missing).unwrap_err());
        assert!(e.contains("test key directory") && e.contains("does not exist. Create "), "{e}");
        // A path that can't be resolved for another reason.
        std::fs::write(dir.path().join("file"), b"").unwrap();
        let e = message(checked(&KIND, &dir.path().join("file/below")).unwrap_err());
        assert!(e.contains("test key directory") && !e.contains("does not exist"), "{e}");
        // Writable by its group.
        chmod(dir.path(), 0o770);
        let e = message(checked(&KIND, dir.path()).unwrap_err());
        chmod(dir.path(), 0o700);
        assert!(e.contains("can't be trusted"), "{e}");
    }

    // F12 of the December 2026 review: the directories a path's symbolic
    // links live in decide what it names, and were never judged -- the
    // path was canonicalized first and only its end checked.
    #[test]
    #[serial]
    fn a_key_directory_reached_through_a_link_others_could_retarget_is_refused() {
        let _policy = TestPolicy::minimal();
        let trusted = crate::secure_file::private_tempdir();
        let shared = crate::secure_file::private_tempdir();
        let link = shared.path().join("keys");
        std::os::unix::fs::symlink(trusted.path(), &link).unwrap();
        assert!(checked(&KIND, &link).is_ok(), "the link's directory is private: fine");
        chmod(shared.path(), 0o777); // anyone could now point `keys` elsewhere
        let e = checked(&KIND, &link).map(|_| ()).map_err(message);
        chmod(shared.path(), 0o700);
        let e = e.expect_err("a link in a directory others can write must be refused");
        assert!(e.contains("test key directory") && e.contains("can't be trusted"), "{e}");
        // Absent beyond the link: still "does not exist", with how to create it.
        let e = message(checked(&KIND, &link.join("missing")).unwrap_err());
        assert!(e.contains("does not exist. Create "), "{e}");
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "opens with flags Miri doesn't support (0x900)")]
    fn the_lock_is_its_owner_s_file_and_the_wait_for_it_is_bounded() {
        let _policy = TestPolicy::minimal();
        let dir = crate::secure_file::private_tempdir();
        let short = std::time::Duration::from_millis(120);
        let held = Lock::acquire(&KIND, dir.path(), short).unwrap();
        let lock_file = dir.path().join(LOCK_FILE_NAME);
        assert_eq!(std::fs::metadata(&lock_file).unwrap().mode() & 0o7777, 0o600);
        let started = std::time::Instant::now();
        let e = message(Lock::acquire(&KIND, dir.path(), short).unwrap_err());
        assert!(started.elapsed() >= short);
        assert!(e.contains("the test key directory's lock") && e.contains("still held after 0 seconds") && e.contains("testing"), "{e}");
        drop(held);
        Lock::acquire(&KIND, dir.path(), short).expect("released, it can be taken again");

        // A directory where the lock file belongs can't be opened as one...
        std::fs::remove_file(&lock_file).unwrap();
        std::fs::create_dir(&lock_file).unwrap();
        let e = message(Lock::acquire(&KIND, dir.path(), short).unwrap_err());
        assert!(e.contains("could not be opened") && e.contains("test keys"), "{e}");
        std::fs::remove_dir(&lock_file).unwrap();
        // ...and a FIFO there is opened without blocking, and refused.
        let c_path = std::ffi::CString::new(lock_file.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY (test only): a NUL-terminated path this test owns, and a mode.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let e = message(Lock::acquire(&KIND, dir.path(), short).unwrap_err());
        assert!(e.contains("is not a regular file"), "{e}");
    }

    // The December 2026 Docker run: a delivery test found its service's
    // lock still held after the delivery that took it had returned. A test
    // on another thread had forked meanwhile, and the child's copy of the
    // descriptor kept the lock.
    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "forks, which Miri can't")]
    fn a_child_forked_while_the_lock_is_held_does_not_keep_it() {
        let _policy = TestPolicy::minimal();
        let dir = crate::secure_file::private_tempdir();
        let short = std::time::Duration::from_millis(120);
        let held = Lock::acquire(&KIND, dir.path(), short).unwrap();
        let mut fds = [0; 2];
        // SAFETY (test only): a two-element array for pipe to fill.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY (test only): the child calls only read and _exit, both
        // async-signal-safe, so forking a threaded process is sound here.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            let mut byte = 0u8;
            // SAFETY: in the child, a descriptor it inherited and a one-byte buffer.
            unsafe {
                libc::read(fds[0], (&mut byte as *mut u8).cast(), 1);
                libc::_exit(0);
            }
        }
        drop(held);
        let retaken = Lock::acquire(&KIND, dir.path(), short);
        // SAFETY (test only): descriptors this test owns, and its own child.
        unsafe {
            libc::write(fds[1], [0u8].as_ptr().cast(), 1);
            libc::close(fds[0]);
            libc::close(fds[1]);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        retaken.expect("released by its holder, the lock is free while the child still has its descriptor");
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "fsyncs a directory, which Miri can't")]
    fn the_writer_never_leaves_a_partial_file_and_replaces_only_when_asked() {
        let _policy = TestPolicy::minimal();
        let dir = crate::secure_file::private_tempdir();
        let write = |name: &str, contents: &[u8], publish| write_file(&KIND, dir.path(), name, "test key", contents, Readers::DirGroup, publish);
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            names
        };
        write("a.key", b"first", Publish::New).unwrap();
        assert_eq!(std::fs::metadata(dir.path().join("a.key")).unwrap().mode() & 0o7737, 0o400);
        // The name is taken: left as it is, and what was to be written discarded.
        assert!(matches!(write("a.key", b"second", Publish::New), Err(WriteError::Exists(path)) if path.ends_with("a.key")));
        assert_eq!(std::fs::read(dir.path().join("a.key")).unwrap(), b"first");
        write("a.key", b"third", Publish::Replace).unwrap();
        assert_eq!(std::fs::read(dir.path().join("a.key")).unwrap(), b"third");
        // Who may read a file besides its owner is root's to say: written
        // by anyone else it is the writer's alone, whatever was asked.
        // SAFETY: getegid takes no arguments and cannot fail.
        let gid = unsafe { libc::getegid() };
        for (name, readers, as_root) in [("group.key", Readers::Group(gid), 0o440), ("owner.key", Readers::OwnerOnly, 0o400)] {
            write_file(&KIND, dir.path(), name, "test key", b"x", readers, Publish::New).unwrap();
            let meta = std::fs::metadata(dir.path().join(name)).unwrap();
            assert_eq!(meta.mode() & 0o7777, if running_as_root() { as_root } else { 0o400 }, "{name}");
            std::fs::remove_file(dir.path().join(name)).unwrap();
        }
        // A directory can't be replaced by a file.
        std::fs::create_dir(dir.path().join("b.key")).unwrap();
        let refused = write("b.key", b"x", Publish::Replace);
        assert!(matches!(refused, Err(WriteError::Failed(e)) if e.to_string().contains("could not replace test key file")));
        assert_eq!(names(), ["a.key", "b.key"], "no temporary file is left behind");
        // Nothing can be written at all.
        (!crate::secure_file::skip_as_root()).then(|| {
            chmod(dir.path(), 0o500);
            let refused = write("c.key", b"x", Publish::New);
            chmod(dir.path(), 0o700);
            assert!(matches!(refused, Err(WriteError::Failed(e)) if e.to_string().contains("could not write test key file")));
        });
    }
}
