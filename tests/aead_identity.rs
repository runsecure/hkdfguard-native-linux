//! A session belongs to the identity that opened it
//! (docs/specs/aead-sessions-v1.md §5.1, §5.4; ADR-0003 decision 9), with
//! real credentials: its own test binary, run as root by the container job
//! (docker/entrypoint-test.sh), since only root can change them.
//!
//! The test opens a session as root, then switches its effective uid, gid
//! and groups to an unprivileged account, keeping the saved uid 0 so it can
//! come back. The files are made readable by that account, so nothing but
//! the identity rules tells the two apart:
//!
//! - the other identity's calls never use root's session: they open their
//!   own, which keeps working;
//! - root's session, refreshed while the process runs as the other
//!   identity, fails those refreshes (IDENTITY_CHANGED) and is suspended,
//!   though the files would have let it read them;
//! - back as root, the session is suspended until a refresh, now as root,
//!   succeeds.
//!
//! Without the identity in the session's key, the other identity would use
//! and keep alive root's session; without the refresh check, root's session
//! would still be active on return.

mod common_aead;

use common_aead::{decrypt, encrypt, world, AES};
use hkdfguard::status;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::Path;
use std::time::Duration;

const R: u64 = 1; // refresh_seconds
const F: u64 = 2; // max_refresh_failures

fn env_id(name: &str) -> u32 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(65534)
}

/// `path` owned by root and group `gid`, with `mode`.
fn share_with_group(path: &Path, gid: u32, mode: u32) {
    chown(path, Some(0), Some(gid)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn groups() -> Vec<libc::gid_t> {
    // SAFETY: a size query, then a read into a buffer of that size.
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut());
        let mut g = vec![0; n.max(0) as usize];
        let n = libc::getgroups(g.len() as libc::c_int, g.as_mut_ptr());
        assert!(n >= 0);
        g.truncate(n as usize);
        g
    }
}

/// Switches the effective ids to `uid`/`gid` (groups first, while still
/// privileged). The real and saved uid stay 0.
fn become_other(uid: u32, gid: u32) {
    // SAFETY: plain credential calls; glibc applies them to every thread.
    unsafe {
        assert_eq!(libc::setgroups(1, &gid), 0, "setgroups: {}", std::io::Error::last_os_error());
        assert_eq!(libc::setresgid(libc::gid_t::MAX, gid, libc::gid_t::MAX), 0);
        assert_eq!(libc::setresuid(libc::uid_t::MAX, uid, libc::uid_t::MAX), 0);
    }
}

/// Back to root, with root's own groups.
fn become_root(groups: &[libc::gid_t]) {
    // SAFETY: as above; the saved uid 0 allows the first call.
    unsafe {
        assert_eq!(libc::setresuid(libc::uid_t::MAX, 0, libc::uid_t::MAX), 0);
        assert_eq!(libc::setgroups(groups.len(), groups.as_ptr()), 0);
        assert_eq!(libc::setresgid(libc::gid_t::MAX, 0, libc::gid_t::MAX), 0);
    }
}

#[test]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\"")]
fn a_session_is_never_another_identitys_and_stops_when_credentials_change() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            std::env::var_os("HKDFGUARD_REQUIRE_ROOT_TESTS").is_none(),
            "HKDFGUARD_REQUIRE_ROOT_TESTS is set, but this test is not running as root"
        );
        eprintln!("skipping: changing credentials needs root (docker/entrypoint-test.sh runs this as root)");
        return;
    }
    // As root, but not in the environment made for it: a temp root the
    // unprivileged account can reach, and that account's ids
    // (docker/entrypoint-test.sh sets all three, and this variable). A
    // plain `sudo cargo test` has none of them; under /root, say, the
    // other identity could not even reach the key file.
    if std::env::var_os("HKDFGUARD_REQUIRE_ROOT_TESTS").is_none() {
        eprintln!(
            "skipping: as root, this test runs only where HKDFGUARD_REQUIRE_ROOT_TESTS is set, with \
             HKDFGUARD_TEST_TMPDIR, HKDFGUARD_TEST_DROP_UID and HKDFGUARD_TEST_DROP_GID (docker/entrypoint-test.sh)"
        );
        return;
    }
    // The test changes the owner and mode of its temp root: only one made
    // for it (docker/entrypoint-test.sh), never a default location.
    let Some(tmp_root) = std::env::var_os("HKDFGUARD_TEST_TMPDIR") else {
        panic!("as root, this test needs HKDFGUARD_TEST_TMPDIR: a root-owned directory made for it");
    };
    let (uid, gid) = (env_id("HKDFGUARD_TEST_DROP_UID"), env_id("HKDFGUARD_TEST_DROP_GID"));
    let root_groups = groups();

    let w = world(
        "com.company.aead.identity",
        &format!("refresh_seconds = {R}\nmax_refresh_failures = {F}\nidle_seconds = 600\nrequire_locked_memory = false\n"),
    );
    let path = w.key_file(&[0x66; 32], "identity.key");

    // Root opens its session.
    let value = encrypt(&w.service, &path, AES, b"", b"opened by root").unwrap();

    // Everything the other identity needs, readable by its group, still
    // root's (a root-owned file is trusted by every caller): the test's
    // directories, the KEK (root:<group> 0440, as an external-secret mount
    // allows) and the key file.
    let dir = w.dir.path();
    assert_eq!(dir.parent(), Some(Path::new(&tmp_root)), "the world is made directly in HKDFGUARD_TEST_TMPDIR");
    share_with_group(Path::new(&tmp_root), gid, 0o750);
    share_with_group(dir, gid, 0o750);
    share_with_group(&dir.join("mount"), gid, 0o750);
    share_with_group(&dir.join("mount").join("com.company.aead.identity"), gid, 0o440);
    share_with_group(&w.path_of("identity.key"), gid, 0o640);

    become_other(uid, gid);
    // Not root's session: the other identity opens its own, with every
    // check run for it, and it works.
    assert_eq!(decrypt(&w.service, &path, AES, b"", value.as_bytes()).unwrap(), b"opened by root");
    // Several refresh periods: root's session fails each refresh (the
    // process no longer runs as root) and is suspended after F; the other
    // identity's refreshes succeed.
    std::thread::sleep(Duration::from_secs(R * (F + 2) + 1));
    assert_eq!(
        decrypt(&w.service, &path, AES, b"", value.as_bytes()).unwrap(),
        b"opened by root",
        "the other identity's own session refreshed as itself"
    );

    become_root(&root_groups);
    assert_eq!(
        encrypt(&w.service, &path, AES, b"", b"x"),
        Err(status::SESSION_SUSPENDED),
        "root's session was suspended while the process ran as another identity"
    );
    // Running as root again, its next refresh succeeds and resumes it.
    std::thread::sleep(Duration::from_secs(R * 2 + 1));
    assert_eq!(decrypt(&w.service, &path, AES, b"", value.as_bytes()).unwrap(), b"opened by root");
}
