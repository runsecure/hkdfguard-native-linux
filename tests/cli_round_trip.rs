//! Integration test for the `hkdfguard` CLI tool
//! (`src/bin/hkdfguard.rs`): runs it as a real, separate
//! process -- `provision` and then `wrap` -- then loads this crate as a
//! library (in *this* process) and confirms `hkdfguard_unwrap_dek`
//! recovers exactly the DEK that was fed to it. The DEK goes in on stdin
//! (or via `--dek-file`), never on the command line -- argv is readable by
//! any process of the same user via `/proc/<pid>/cmdline`. Deliberately
//! spans two processes -- the CLI's wrap and this test's unwrap -- rather
//! than calling the library twice in one process, so it also exercises a
//! genuinely persistent (not per-process, in-memory) KEK.
//!
//! There is no software-backed (locally-generated, filesystem-encrypted-
//! at-rest) provider on this platform, so the persistent provider used
//! here is external-secret: each test pre-provisions its own service's
//! secret file into an isolated temp directory, and writes a policy pinning
//! the chain to external-secret at that directory, before invoking the CLI,
//! mimicking how a real deployment platform (Vault Agent, a Kubernetes
//! Secret, ...) would have already dropped the file before the app starts
//! -- external-secret never creates one itself. For that provider,
//! `provision` therefore always reports "already provisioned": the mounted
//! file *is* the provisioning. The create path is covered in-process by
//! the binary's own unit tests against the ephemeral provider.
//!
//! Both the CLI and this process must read the test's own policy, which a
//! library only does when built with `--cfg hkdfguard_test_paths` (never
//! anything that ships). Without it, the tests that need one are ignored.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serial_test::serial;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
// Only this user can write to it, whatever the umask, and not under the
// sticky /tmp: the library refuses a policy, a secret, or a key file in or
// under any directory others can write to, sticky or not -- so `wrap`
// refuses to write a key file there, and --dek-file to read one.
// `tempfile::tempdir()` creates `0777 & !umask` under /tmp. See
// src/test_tmp.rs.
#[path = "../src/test_tmp.rs"]
mod test_tmp;

fn tempdir() -> std::io::Result<tempfile::TempDir> {
    Ok(test_tmp::private_tempdir())
}
use hkdfguard::{hkdfguard_open_file, hkdfguard_open_secret_file, hkdfguard_unwrap_dek, hkdfguard_unwrap_secret, status};

// Runs `f` with `doc` as the policy -- read by this process's library and,
// through the inherited environment, by every CLI process it spawns --
// then restores whatever policy (if any) the harness had set. A `doc`
// that doesn't set `security_model` gets the developer model.
fn with_policy<F: FnOnce()>(doc: &str, f: F) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("policy.toml");
    // These tests run as an ordinary user, provisioning and writing key
    // files of their own: the developer model, unless `doc` names one.
    let doc = if doc.contains("security_model") { doc.to_string() } else { format!("security_model = \"developer\"\n{doc}") };
    // Key files are made under the test root (`key_files.roots`).
    fs::write(&path, test_tmp::with_key_roots(&doc)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(); // not the umask: a group-writable policy is refused
    let saved = std::env::var_os("HKDFGUARD_POLICY_FILE");
    std::env::set_var("HKDFGUARD_POLICY_FILE", &path);
    f();
    match saved {
        Some(v) => std::env::set_var("HKDFGUARD_POLICY_FILE", v),
        None => std::env::remove_var("HKDFGUARD_POLICY_FILE"),
    }
}

// A policy pinning the chain to external-secret, at `mount`.
fn external_secret_policy(mount: &Path) -> String {
    format!(
        "[selection]\nmode = \"require\"\nprovider = \"external-secret\"\n[external_secret]\ndir = \"{}\"\n",
        mount.display()
    )
}

// Points the external-secret provider at a fresh temp directory, isolated
// from any real host KEK storage, and pre-provisions a secret file for
// `service` inside it -- external-secret never creates one itself, so
// `wrap` only finds a KEK because this is already here. The policy pins
// the chain to it: with `tpm2` compiled in and a TPM reachable, the TPM
// would otherwise serve the service and this would test the wrong thing.
fn with_provisioned_external_secret<F: FnOnce()>(service: &str, f: F) {
    let dir = tempdir().unwrap();
    let mut secret_key = [0u8; 32]; // a KEK, as an operator provisions one: 32 random bytes
    getrandom::fill(&mut secret_key).unwrap();
    let secret_path = dir.path().join(service);
    fs::write(&secret_path, secret_key).unwrap();
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap(); // owner-only, as the provider requires of a KEK file
    with_policy(&external_secret_policy(dir.path()), f);
}

// key_files.roots: `wrap` writes a key file only beneath a root, and
// refuses anywhere else before the DEK is read or a provider reached --
// the library would never open what it wrote there.
#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_writes_key_files_only_beneath_the_policys_roots() {
    let service = "com.example.cli.roots";
    let secrets = tempdir().unwrap();
    let mut kek = [0u8; 32];
    getrandom::fill(&mut kek).unwrap();
    fs::write(secrets.path().join(service), kek).unwrap();
    fs::set_permissions(secrets.path().join(service), fs::Permissions::from_mode(0o600)).unwrap();
    let (allowed, outside) = (tempdir().unwrap(), tempdir().unwrap());
    let policy = format!(
        "{}[key_files]\nroots = [\"{}\"]\n",
        external_secret_policy(secrets.path()),
        fs::canonicalize(allowed.path()).unwrap().display()
    );
    with_policy(&policy, || {
        // Refused before the DEK is read: this DEK file doesn't exist.
        let refused = outside.path().join("refused.key");
        let output = run_wrap_dek_file(&refused, service, &outside.path().join("no-such-dek.b64"));
        let stderr = stderr_of(&output);
        assert!(!output.status.success());
        assert!(
            stderr.contains("not under a folder the policy allows key files in")
                && stderr.contains("HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS")
                && !stderr.contains("--dek-file"),
            "{stderr}"
        );
        let output = run_wrap_stdin(&refused, service, &[0x11; 32], &[]);
        assert!(!output.status.success(), "{}", stderr_of(&output));
        assert!(!refused.exists(), "nothing was written");

        // Beneath the root, it is written, and the library opens it.
        let written = allowed.path().join("orders.key");
        let output = run_wrap_stdin(&written, service, &[0x11; 32], &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        let c_path = CString::new(written.to_str().unwrap()).unwrap();
        let mut out = [0u8; 512];
        let mut out_len = out.len() as c_int;
        assert_eq!(hkdfguard_open_file(c_path.as_ptr(), out.as_mut_ptr(), &mut out_len), status::OK);

        // The same file moved out of the root: the library refuses it, and
        // `rewrap` with it.
        fs::rename(&written, &refused).unwrap();
        let c_path = CString::new(refused.to_str().unwrap()).unwrap();
        let mut out_len = out.len() as c_int;
        assert_eq!(hkdfguard_open_file(c_path.as_ptr(), out.as_mut_ptr(), &mut out_len), status::FILE_OUTSIDE_ROOTS);
        let output = cli().args(["rewrap", "--key-file-path", refused.to_str().unwrap(), "--service-name", service]).output().unwrap();
        assert!(!output.status.success());
        assert!(stderr_of(&output).contains("not under a folder the policy allows key files in"), "{}", stderr_of(&output));
    });
}

// HKDFGUARD_TEST_CLI: the CLI to drive instead of the one cargo built
// alongside this test, whose path is compiled in -- for a test executable
// copied to another machine (scripts/hardware-tests/make-bundle.sh).
fn cli() -> Command {
    match std::env::var_os("HKDFGUARD_TEST_CLI") {
        Some(path) => Command::new(path),
        None => Command::new(env!("CARGO_BIN_EXE_hkdfguard")),
    }
}

// `hkdfguard provision --service-name <service>`
fn run_provision(service: &str) -> Output {
    cli()
        .arg("provision")
        .args(["--service-name", service])
        .output()
        .expect("failed to run hkdfguard provision")
}

// `hkdfguard wrap --key-file-path <path> --service-name
// <service> --dek-stdin [extra]`, with the base64 DEK written to the
// subprocess's stdin -- how a deployment pipeline is expected to supply it.
fn run_wrap_stdin(key_path: &Path, service: &str, dek: &[u8; 32], extra_args: &[&str]) -> Output {
    let dek_b64 = STANDARD.encode(dek);
    let mut child = cli()
        .arg("wrap")
        .args(["--key-file-path", key_path.to_str().unwrap()])
        .args(["--service-name", service])
        .arg("--dek-stdin")
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn hkdfguard wrap");
    // A CLI that refuses before reading stdin (e.g. an existing key file
    // without --force) may already have exited, closing the pipe: that is
    // a BrokenPipe here, not a test failure. The caller judges the outcome
    // from the exit status and output; any other write error is a failure.
    match child.stdin.as_mut().expect("stdin was piped").write_all(dek_b64.as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("failed to write the DEK to the CLI's stdin: {e}"),
    }
    drop(child.stdin.take()); // close stdin so the child sees EOF
    child.wait_with_output().expect("failed to run hkdfguard wrap")
}

fn unwrap_via_library(service: &str, wrapped: &[u8]) -> (c_int, [u8; 32]) {
    let service = CString::new(service).unwrap();
    let mut recovered = [0u8; 32];
    let mut recovered_len: c_int = recovered.len() as c_int;
    let rc = hkdfguard_unwrap_dek(
        service.as_ptr(),
        wrapped.as_ptr(),
        wrapped.len() as c_int,
        recovered.as_mut_ptr(),
        &mut recovered_len,
    );
    (rc, recovered)
}

// Whether a test that only proves anything as a non-root user should skip,
// because this process is root: root reads what modes forbid others,
// owns every file it makes, and is not bound by resource limits. As the
// library's own tests do (`secure_file::skip_as_root`): where the suite is
// meant to run unprivileged, HKDFGUARD_TESTS_MUST_NOT_RUN_AS_ROOT makes
// such a test fail instead of passing without having run.
fn skip_as_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    assert!(
        std::env::var_os("HKDFGUARD_TESTS_MUST_NOT_RUN_AS_ROOT").is_none(),
        "running as root, but HKDFGUARD_TESTS_MUST_NOT_RUN_AS_ROOT is set: this test only proves anything as a non-root user"
    );
    true
}

fn stderr_of(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_provision_then_wrap_unwraps_to_original_input() {
    with_provisioned_external_secret("com.example.orders", || {
        let original_dek: [u8; 32] = core::array::from_fn(|i| i as u8);
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("wrapped.key");

        // provision: for external-secret the mounted file is the
        // provisioning, so this reports "already" and exits 0.
        let provisioned = run_provision("com.example.orders");
        assert!(provisioned.status.success(), "provision failed: {}", stderr_of(&provisioned));
        assert!(
            String::from_utf8_lossy(&provisioned.stdout).contains("already provisioned")
                && String::from_utf8_lossy(&provisioned.stdout).contains("verified"),
            "external-secret must report the mounted file as already provisioned, and verified"
        );

        let output = run_wrap_stdin(&key_path, "com.example.orders", &original_dek, &[]);
        assert!(
            output.status.success(),
            "wrap failed (status {:?}): stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            stderr_of(&output)
        );

        let wrapped = fs::read(&key_path).expect("wrapped key file should exist");
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "wrapped key file must be written owner-only (0600)");

        let (rc, recovered) = unwrap_via_library("com.example.orders", &wrapped);
        assert_eq!(rc, status::OK, "hkdfguard_unwrap_dek failed with status {rc}");
        assert_eq!(recovered, original_dek, "unwrapped DEK must match the DEK fed in on stdin");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_force_overwrite_secure_deletes_then_rewraps() {
    with_provisioned_external_secret("com.example.rotation", || {
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("wrapped.key");

        let first_dek: [u8; 32] = core::array::from_fn(|i| i as u8);
        let first = run_wrap_stdin(&key_path, "com.example.rotation", &first_dek, &[]);
        assert!(first.status.success(), "initial write should succeed: {}", stderr_of(&first));

        let second_dek: [u8; 32] = core::array::from_fn(|i| 255 - i as u8);
        let second = run_wrap_stdin(&key_path, "com.example.rotation", &second_dek, &["--force"]);
        assert!(second.status.success(), "forced overwrite should succeed: {}", stderr_of(&second));

        // The file on disk must now unwrap to the *second* DEK, not the first.
        // (Whether the overwrite actually delete-and-recreated the file
        // rather than truncating it in place is covered separately by the
        // secure_delete unit tests in src/bin/hkdfguard.rs --
        // inode number isn't a reliable signal for that here, since some
        // filesystems immediately reuse a just-freed inode for a new file.)
        let wrapped = fs::read(&key_path).unwrap();
        let (rc, recovered) = unwrap_via_library("com.example.rotation", &wrapped);
        assert_eq!(rc, status::OK);
        assert_eq!(recovered, second_dek, "file must contain the second wrap, not the first");
    });
}

#[test]
#[serial]
fn cli_refuses_a_key_path_through_a_symlinked_folder() {
    // Refused before the DEK is read or any provider reached, so no
    // external secret is needed.
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, base.join("link")).unwrap();

    let output = run_wrap_stdin(&base.join("link/wrapped.key"), "com.example.linked", &[0x42u8; 32], &[]);
    assert!(!output.status.success(), "a key path through a symlinked folder must be refused");
    assert!(stderr_of(&output).contains("symbolic link"), "says why: {}", stderr_of(&output));
    assert!(!real.join("wrapped.key").exists(), "nothing is created in the folder the link points at");
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_wrap_writes_where_the_path_was_checked_not_where_a_link_before_dotdot_leads() {
    // keys/link -> elsewhere/deep: the kernel would resolve keys/link/.. to
    // `elsewhere`. The folder check resolves `..` as text, to `keys`, and the
    // CLI must then write exactly there.
    with_provisioned_external_secret("com.example.dotdot", || {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let keys = base.join("keys");
        let elsewhere = base.join("elsewhere");
        // 0700 whatever the umask: a 002 umask would leave these group-writable, and refused.
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).recursive(true).create(elsewhere.join("deep")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("deep"), keys.join("link")).unwrap();

        let output = run_wrap_stdin(&keys.join("link/../wrapped.key"), "com.example.dotdot", &[7u8; 32], &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert!(keys.join("wrapped.key").exists(), "written in the checked folder");
        assert!(!elsewhere.join("wrapped.key").exists(), "nothing written where the link leads");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_force_refuses_a_hard_linked_key_file() {
    with_provisioned_external_secret("com.example.hardlink", || {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let key_path = base.join("wrapped.key");
        let first = run_wrap_stdin(&key_path, "com.example.hardlink", &[1u8; 32], &[]);
        assert!(first.status.success(), "initial wrap: {}", stderr_of(&first));
        let original = fs::read(&key_path).unwrap();

        // A second name for the key file, as someone able to link into the
        // folder could make; overwriting the key would destroy it too.
        let other = base.join("someone-elses.dat");
        fs::hard_link(&key_path, &other).unwrap();
        let forced = run_wrap_stdin(&key_path, "com.example.hardlink", &[2u8; 32], &["--force"]);
        assert!(!forced.status.success(), "--force onto a hard-linked key file must be refused");
        assert!(stderr_of(&forced).contains("hard links"), "says why: {}", stderr_of(&forced));
        assert_eq!(fs::read(&other).unwrap(), original, "the other name's contents are untouched");
        assert_eq!(fs::read(&key_path).unwrap(), original, "the key file is untouched");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_group_makes_the_key_file_group_readable_and_it_still_opens() {
    use std::os::unix::fs::MetadataExt;
    with_provisioned_external_secret("com.example.grouped", || {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();

        // Without --group: owner-only.
        let plain = base.join("plain.key");
        let out = run_wrap_stdin(&plain, "com.example.grouped", &[3u8; 32], &[]);
        assert!(out.status.success(), "{}", stderr_of(&out));
        assert_eq!(fs::metadata(&plain).unwrap().mode() & 0o777, 0o600);
        assert!(String::from_utf8_lossy(&out.stdout).contains("owner read/write,"), "{}", String::from_utf8_lossy(&out.stdout));

        // With --group (this process's own group, which it may give):
        // 0640, that group, and the library still opens and unwraps it.
        // SAFETY: no arguments, cannot fail.
        let gid = unsafe { libc::getegid() };
        if gid == 0 {
            eprintln!("skipping: running as root, whose group --group refuses");
            return;
        }
        let grouped = base.join("grouped.key");
        let out = run_wrap_stdin(&grouped, "com.example.grouped", &[4u8; 32], &["--group", &gid.to_string()]);
        assert!(out.status.success(), "{}", stderr_of(&out));
        let meta = fs::metadata(&grouped).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o640, "owner rw, group r");
        assert_eq!(meta.gid(), gid);
        assert!(String::from_utf8_lossy(&out.stdout).contains("read-only"), "{}", String::from_utf8_lossy(&out.stdout));
        let (rc, wrapped) = open_via_library(&grouped);
        assert_eq!(rc, status::OK, "a group-readable key file is trusted (it is ciphertext)");
        let (rc, recovered) = unwrap_via_library("com.example.grouped", &wrapped);
        assert_eq!((rc, recovered), (status::OK, [4u8; 32]));

        // An over-broad group is refused before anything is written.
        let broad = base.join("broad.key");
        let out = run_wrap_stdin(&broad, "com.example.grouped", &[5u8; 32], &["--group", "root"]);
        assert!(!out.status.success());
        assert!(stderr_of(&out).contains("over-broad"), "{}", stderr_of(&out));
        assert!(!broad.exists(), "nothing written");
    });
}

// `wrap -kf <path> --dek-file <dek>`, no stdin.
fn run_wrap_dek_file(key_path: &Path, service: &str, dek_file: &Path) -> Output {
    cli()
        .arg("wrap")
        .args(["--key-file-path", key_path.to_str().unwrap()])
        .args(["--service-name", service])
        .args(["--dek-file", dek_file.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("failed to run hkdfguard wrap")
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_a_shared_key_folder_up_front() {
    // Under the production model (the default) an ordinary account is
    // refused before any of this is reached: these are the developer
    // model's checks.
    with_policy("[selection]\nmode = \"prefer\"\n", cli_refuses_a_shared_key_folder_up_front_under_the_developer_model);
}

fn cli_refuses_a_shared_key_folder_up_front_under_the_developer_model() {
    // A key file the library would refuse to open (FILE_UNTRUSTED) is not
    // written in the first place: a folder anyone else can write to --
    // sticky /tmp-style or plain group/other-writable, the folder itself
    // or one above it -- is refused before the DEK is read or a provider
    // reached. The --dek-file does not exist, so reaching it would fail
    // with a DEK error instead, and no KEK is provisioned for the service.
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    let missing_dek = base.join("no-such-dek.b64");
    let outer = base.join("outer");
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let chmod = |p: &Path, mode: u32| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    chmod(&outer, 0o755);
    chmod(&inner, 0o700);
    let key_path = inner.join("wrapped.key");

    let cases: [(&Path, u32, bool); 4] =
        [(&inner, 0o1777, true), (&inner, 0o770, false), (&outer, 0o1777, true), (&outer, 0o777, false)];
    for (folder, mode, sticky) in cases {
        chmod(folder, mode);
        let output = run_wrap_dek_file(&key_path, "com.example.sharedfolder", &missing_dek);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{} mode {mode:o} must be refused: {stderr}", folder.display());
        assert!(
            stderr.contains(&format!("{}, is writable by group or others (mode {mode:o})", folder.display()))
                && stderr.contains("the library would refuse to read a key file"),
            "names the folder, its mode and why: {stderr}"
        );
        assert_eq!(stderr.contains("sticky"), sticky, "{stderr}");
        assert!(!stderr.contains("--dek-file") && !stderr.contains("provision"), "refused before the DEK or a provider: {stderr}");
        assert!(!key_path.exists(), "nothing is created");
        chmod(folder, if folder == outer.as_path() { 0o755 } else { 0o700 });
    }

    // The same folder, private again, gets past the check -- to the DEK.
    let output = run_wrap_dek_file(&key_path, "com.example.sharedfolder", &missing_dek);
    assert!(stderr_of(&output).contains("--dek-file"), "{}", stderr_of(&output));
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_checks_the_key_folder_mode_not_its_owner() {
    // Under the production model (the default) an ordinary account is
    // refused before any of this is reached: these are the developer
    // model's checks. As a non-root run, the folder owned by someone else
    // is /usr, which key_files.roots must then allow beside the test root.
    let roots = format!("[key_files]\nroots = [\"{}\", \"/usr\"]\n", fs::canonicalize(test_tmp::root()).unwrap().display());
    with_policy(&format!("[selection]\nmode = \"prefer\"\n{roots}"), cli_checks_the_key_folder_mode_not_its_owner_under_the_developer_model);
}

fn cli_checks_the_key_folder_mode_not_its_owner_under_the_developer_model() {
    // wrap often runs as root into a folder the application's account
    // owns. Only the mode is checked: a folder owned by someone else that
    // nobody else can write to gets past the check (to the missing DEK
    // file here). As a non-root run, `/usr` is such a folder (root's,
    // 0755); as root, a 0700 and a 0755 folder owned by `nobody`.
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    let missing_dek = base.join("no-such-dek.b64");
    let mut folders = vec![];
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        for mode in [0o700, 0o755] {
            let theirs = base.join(format!("app-owned-{mode:o}"));
            fs::create_dir(&theirs).unwrap();
            fs::set_permissions(&theirs, fs::Permissions::from_mode(mode)).unwrap();
            std::os::unix::fs::chown(&theirs, Some(65534), Some(65534)).unwrap();
            folders.push(theirs);
        }
    } else {
        folders.push(Path::new("/usr").to_path_buf());
    }
    for folder in folders {
        let key_path = folder.join("hkdfguard-test-never-written.key");
        let output = run_wrap_dek_file(&key_path, "com.example.otherowner", &missing_dek);
        let stderr = stderr_of(&output);
        assert!(!output.status.success());
        assert!(stderr.contains("--dek-file") && !stderr.contains("writable by group"), "{}: {stderr}", folder.display());
        assert!(!key_path.exists());
    }
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_to_read_the_dek_from_a_terminal() {
    // Under the production model (the default) an ordinary account is
    // refused before any of this is reached: these are the developer
    // model's checks.
    with_policy("[selection]\nmode = \"prefer\"\n", cli_refuses_to_read_the_dek_from_a_terminal_under_the_developer_model);
}

fn cli_refuses_to_read_the_dek_from_a_terminal_under_the_developer_model() {
    // A real pseudo-terminal as stdin: what an operator typing or pasting
    // the DEK would give the CLI. Refused before anything is read, so no
    // provider is needed and nothing is written.
    use std::os::fd::FromRawFd;
    let (mut controller, mut device) = (-1, -1);
    // SAFETY: openpty writes two descriptors into the given ints; the rest are optional (NULL).
    let rc = unsafe {
        libc::openpty(&mut controller, &mut device, std::ptr::null_mut(), std::ptr::null(), std::ptr::null())
    };
    if rc != 0 {
        eprintln!("skipping: no pseudo-terminal available ({})", std::io::Error::last_os_error());
        return;
    }
    // SAFETY: both descriptors were just returned by openpty and are owned here.
    let (controller, device) = unsafe { (std::fs::File::from_raw_fd(controller), std::fs::File::from_raw_fd(device)) };

    let dir = tempdir().unwrap();
    let key_path = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
    let output = cli()
        .arg("wrap")
        .args(["--key-file-path", key_path.to_str().unwrap()])
        .args(["--service-name", "com.example.terminal"])
        .arg("--dek-stdin")
        .stdin(Stdio::from(device))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("failed to run hkdfguard wrap");
    drop(controller);
    assert!(!output.status.success(), "reading the DEK from a terminal must be refused");
    assert!(stderr_of(&output).contains("interactive terminal"), "says why: {}", stderr_of(&output));
    assert!(!key_path.exists(), "nothing written");
}

#[test]
#[serial]
fn cli_rejects_pre_existing_file_without_force() {
    // This scenario never reaches the KEK provider at all -- `wrap`'s own
    // pre-check refuses an existing output file before reading the DEK or
    // touching the library -- so no external secret needs to be provisioned.
    let out_dir = tempdir().unwrap();
    let key_path = out_dir.path().join("wrapped.key");
    fs::write(&key_path, b"pre-existing content").unwrap();

    let output = run_wrap_stdin(&key_path, "com.example.billing", &[0x42u8; 32], &[]);

    assert!(!output.status.success(), "wrap should refuse to overwrite an existing file");
    assert_eq!(
        fs::read(&key_path).unwrap(),
        b"pre-existing content",
        "existing file must be left untouched without --force"
    );
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_wrap_without_a_provisioned_kek_fails_and_preserves_the_existing_file() {
    // An external-secret mount that exists but holds nothing for this
    // service, and a policy that pins the chain to external-secret. The
    // pin matters: with `tpm2` compiled in and a TPM reachable (the Docker
    // harness runs this against swtpm), the TPM provider derives every
    // service's KEK on demand and would legitimately serve this one --
    // which is correct behavior, but not the scenario under test.
    // Relying on "no provider happens to be available" would make this
    // test track the host's hardware instead of the CLI's behavior.
    let empty_mount = tempdir().unwrap();
    with_policy(&external_secret_policy(empty_mount.path()), || {
    let out_dir = tempdir().unwrap();
    let key_path = out_dir.path().join("wrapped.key");
    fs::write(&key_path, b"the key file that was already here").unwrap();

    // `wrap` never provisions: it must fail, name the fix, and -- even
    // with --force -- leave the existing key file exactly as it was,
    // because the wrap fails before the old file is ever touched.
    let output = run_wrap_stdin(&key_path, "com.example.unprovisioned", &[0x42u8; 32], &["--force"]);
    assert!(!output.status.success(), "wrap must fail without a provisioned KEK");
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("provision --service-name com.example.unprovisioned"),
        "error must point at the provision command: {stderr}"
    );
    assert_eq!(
        fs::read(&key_path).unwrap(),
        b"the key file that was already here",
        "a failed wrap must never destroy the existing key file, even with --force"
    );

    // And `provision` for that service fails too: external-secret cannot
    // create a KEK, and nothing else is allowed to.
    let provisioned = run_provision("com.example.unprovisioned");
    assert!(!provisioned.status.success(), "provision must fail when no provider can create a KEK");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_ephemeral_keys_with_an_explanation() {
    // An ephemeral key would live only inside the CLI process: provision
    // would "succeed" with a key gone on exit, and wrap would write a
    // payload nothing could unwrap. Both must refuse and say why, whether
    // ephemeral is required or reached as a fallback.
    let empty_mount = tempdir().unwrap();
    let policies = [
        "[selection]\nmode = \"require\"\nprovider = \"ephemeral\"\n".to_string(),
        format!(
            "preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[external_secret]\ndir = \"{}\"\n",
            empty_mount.path().display()
        ),
    ];
    for policy in &policies {
        with_policy(policy, || {
            let provisioned = run_provision("com.example.ephemeral");
            assert!(!provisioned.status.success(), "provision must refuse an ephemeral KEK under {policy:?}");
            let stderr = stderr_of(&provisioned);
            assert!(stderr.contains("exist only inside the process"), "provision must explain why: {stderr}");

            let out_dir = tempdir().unwrap();
            let key_path = out_dir.path().join("wrapped.key");
            fs::write(&key_path, b"the key file that was already here").unwrap();
            let wrapped = run_wrap_stdin(&key_path, "com.example.ephemeral", &[0x42u8; 32], &["--force"]);
            assert!(!wrapped.status.success(), "wrap must refuse an ephemeral KEK under {policy:?}");
            let stderr = stderr_of(&wrapped);
            assert!(stderr.contains("exist only inside the process"), "wrap must explain why: {stderr}");
            assert_eq!(fs::read(&key_path).unwrap(), b"the key file that was already here");
        });
    }
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_accepts_the_dek_from_a_file_and_refuses_a_loose_one() {
    with_provisioned_external_secret("com.example.fileinput", || {
        let original_dek = [0x7Bu8; 32];
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("wrapped.key");

        // A root-or-owner-only file, as a secret mount or a systemd
        // credential would provide. A trailing newline is tolerated, since
        // that is what `printf '%s\n'` and most editors produce.
        let dek_path = out_dir.path().join("dek.b64");
        fs::write(&dek_path, format!("{}\n", STANDARD.encode(original_dek))).unwrap();
        fs::set_permissions(&dek_path, fs::Permissions::from_mode(0o600)).unwrap();

        let output = cli()
            .arg("wrap")
            .args(["--key-file-path", key_path.to_str().unwrap()])
            .args(["--service-name", "com.example.fileinput"])
            .args(["--dek-file", dek_path.to_str().unwrap()])
            .output()
            .expect("failed to run hkdfguard");
        assert!(output.status.success(), "--dek-file should succeed: {}", stderr_of(&output));

        // Round-trips through the library, exactly as the stdin path does.
        let wrapped = fs::read(&key_path).expect("wrapped key file should exist");
        let (rc, recovered) = unwrap_via_library("com.example.fileinput", &wrapped);
        assert_eq!(rc, status::OK);
        assert_eq!(recovered, original_dek);

        // A group-readable DEK file is refused rather than used.
        let loose_path = out_dir.path().join("loose.b64");
        fs::write(&loose_path, STANDARD.encode(original_dek)).unwrap();
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_key_path = out_dir.path().join("loose.key");
        let output = cli()
            .arg("wrap")
            .args(["--key-file-path", loose_key_path.to_str().unwrap()])
            .args(["--service-name", "com.example.fileinput"])
            .args(["--dek-file", loose_path.to_str().unwrap()])
            .output()
            .expect("failed to run hkdfguard");
        assert!(!output.status.success(), "a group-readable DEK file must be refused");
        assert!(!loose_key_path.exists(), "nothing should have been written");
    });
}

// Reads `path` through the library's own key-file reader, as an
// application would at startup.
fn open_via_library(path: &Path) -> (c_int, Vec<u8>) {
    let path = CString::new(path.to_str().unwrap()).unwrap();
    let mut out = vec![0u8; 284]; // HKDFGUARD_WRAPPED_MAX_LEN
    let mut out_len = out.len() as c_int;
    let rc = hkdfguard_open_file(path.as_ptr(), out.as_mut_ptr(), &mut out_len);
    out.truncate(out_len.max(0) as usize);
    (rc, out)
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_key_file_opens_through_the_library_and_its_dek_input_is_refused() {
    with_provisioned_external_secret("com.example.openfile", || {
        let original_dek = [0x3Cu8; 32];
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("wrapped.key");
        let output = run_wrap_stdin(&key_path, "com.example.openfile", &original_dek, &[]);
        assert!(output.status.success(), "wrap failed: {}", stderr_of(&output));

        // The file the CLI wrote, read by hkdfguard_open_file: byte for
        // byte what is on disk, and it unwraps to the original DEK.
        let (rc, wrapped) = open_via_library(&key_path);
        assert_eq!(rc, status::OK, "hkdfguard_open_file failed with status {rc}");
        assert_eq!(wrapped, fs::read(&key_path).unwrap());
        let (rc, recovered) = unwrap_via_library("com.example.openfile", &wrapped);
        assert_eq!(rc, status::OK);
        assert_eq!(recovered, original_dek);

        // The likeliest mix-up: pointing the application at the CLI's DEK
        // *input* file instead of its output. That is the plaintext key.
        let dek_path = out_dir.path().join("dek.b64");
        fs::write(&dek_path, format!("{}\n", STANDARD.encode(original_dek))).unwrap();
        fs::set_permissions(&dek_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(open_via_library(&dek_path).0, status::FILE_PLAINTEXT_KEY);

        // A truncated or extended copy of the key file.
        let full = fs::read(&key_path).unwrap();
        let copy = out_dir.path().join("copy.key");
        fs::write(&copy, &full[..full.len() - 1]).unwrap();
        // Owner-only, like the CLI's own key file: under a umask of 002 the
        // copy would be group-writable and refused as FILE_UNTRUSTED before
        // its length is judged. (The rewrite below keeps this mode.)
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(open_via_library(&copy).0, status::FILE_TOO_SHORT);
        fs::write(&copy, [&full[..], b"\n".as_slice()].concat()).unwrap();
        assert_eq!(open_via_library(&copy).0, status::FILE_TOO_LONG);

        // The CLI's 0600 key file, loosened so another group member could
        // replace it: refused, until the mode is restored.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(open_via_library(&key_path).0, status::FILE_UNTRUSTED);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(open_via_library(&key_path).0, status::OK);
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn production_trusts_only_key_files_a_deployer_wrote() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root holds every role, so there is nothing to refuse");
        return;
    }
    let service = "com.example.production";
    with_provisioned_external_secret(service, || {
        // Under the developer model this account wraps a key file of its
        // own, and the library opens it...
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("wrapped.key");
        let dek = [0x6Du8; 32];
        let wrapped = run_wrap_stdin(&key_path, service, &dek, &[]);
        assert!(wrapped.status.success(), "{}", stderr_of(&wrapped));
        assert_eq!(open_via_library(&key_path).0, status::OK);
        // The KEK's fingerprint, for the pin production needs below.
        let fingerprint = {
            let c_service = std::ffi::CString::new(service).unwrap();
            let mut fp = [0u8; 32];
            let mut fp_len = fp.len() as c_int;
            assert_eq!(hkdfguard::hkdfguard_kek_fingerprint(c_service.as_ptr(), fp.as_mut_ptr(), &mut fp_len), status::OK);
            fp.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };

        // ...but under production the same account is just the
        // application: the file it wrote is refused, and the CLI won't
        // write another.
        let mut policy = fs::read_to_string(std::env::var_os("HKDFGUARD_POLICY_FILE").unwrap()).unwrap();
        policy = policy.replace("security_model = \"developer\"", "security_model = \"production\"");
        with_policy(&policy, || {
            let (mut model, mut may_write) = (-1, -1);
            assert_eq!(hkdfguard::hkdfguard_security_model(&mut model, &mut may_write), status::OK);
            assert_eq!(model, 0, "production");
            if may_write == 1 {
                eprintln!("skipping: this account is a deployer on this host");
                return;
            }
            assert_eq!(open_via_library(&key_path).0, status::FILE_UNTRUSTED, "a key file the application could have planted");

            let second = out_dir.path().join("second.key");
            let refused = run_wrap_stdin(&second, service, &dek, &[]);
            assert!(!refused.status.success());
            let stderr = stderr_of(&refused);
            assert!(stderr.contains("may not persist key files") && stderr.contains("Nothing was written"), "{stderr}");
            assert!(!second.exists());

            // Provisioning a KEK that doesn't exist yet is root's; one that
            // does is only verified, which anyone may.
            let provisioned = run_provision("com.example.production.unprovisioned");
            assert!(!provisioned.status.success(), "creating a KEK needs root under production");
            let stderr = stderr_of(&provisioned);
            assert!(stderr.contains("only root creates or retires a KEK"), "{stderr}");
            // Nor is a secret this account mounted for itself a KEK: under
            // production only root creates one, and for external-secret
            // putting a file in the mount is creating one.
            let unvouched = run_provision(service);
            assert!(!unvouched.status.success(), "a secret the application wrote, with nothing from root naming it");
            let c_service = std::ffi::CString::new(service).unwrap();
            let bytes = fs::read(&key_path).unwrap();
            let mut out = [0u8; 32];
            let mut out_len = out.len() as c_int;
            assert_ne!(
                hkdfguard_unwrap_dek(c_service.as_ptr(), bytes.as_ptr(), bytes.len() as c_int, out.as_mut_ptr(), &mut out_len),
                status::OK,
                "and nothing unwraps under it"
            );

            // Root pinning its fingerprint in policy says which key it is,
            // whoever wrote the file. Verifying a KEK that exists then
            // needs no role...
            let pinned = format!("{policy}[external_secret.pinned_keys]\n\"{service}\" = \"{fingerprint}\"\n");
            with_policy(&pinned, || {
                assert!(run_provision(service).status.success(), "verifying an existing KEK needs no role");

                // ...and unwrapping is the same in both models: the payload
                // itself still opens, for whoever the provider lets use the KEK.
                let mut out = [0u8; 32];
                let mut out_len = out.len() as c_int;
                assert_eq!(
                    hkdfguard_unwrap_dek(c_service.as_ptr(), bytes.as_ptr(), bytes.len() as c_int, out.as_mut_ptr(), &mut out_len),
                    status::OK
                );
                assert_eq!(out, dek);
            });
        });
    });
}

// `hkdfguard protect -sn <service> -sid <name> --secret-stdin [extra]`,
// with `input` written to the subprocess's stdin.
fn run_protect_stdin(service: &str, name: &str, input: &[u8], extra_args: &[&str]) -> Output {
    let mut child = cli()
        .arg("protect")
        .args(["--service-name", service, "--secret-name", name, "--secret-stdin"])
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn hkdfguard protect");
    match child.stdin.as_mut().expect("stdin was piped").write_all(input) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("failed to write the secret to the CLI's stdin: {e}"),
    }
    drop(child.stdin.take());
    child.wait_with_output().expect("failed to run hkdfguard protect")
}

fn unwrap_secret_via_library(service: &str, name: &str, wrapped: &[u8]) -> (c_int, Vec<u8>) {
    let service = CString::new(service).unwrap();
    let name = CString::new(name).unwrap();
    let mut out = [0u8; 256];
    let mut out_len = out.len() as c_int;
    let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped.as_ptr(), wrapped.len() as c_int, out.as_mut_ptr(), &mut out_len);
    (rc, if rc == status::OK { out[..out_len as usize].to_vec() } else { Vec::new() })
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_to_a_key_file_opens_and_unwraps_under_its_secret_name_only() {
    with_provisioned_external_secret("com.example.certs", || {
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("cert.pass");
        let output = run_protect_stdin(
            "com.example.certs",
            "ssl.certificate",
            b"pkcs12 passphrase\n",
            &["--key-file-path", key_path.to_str().unwrap()],
        );
        assert!(output.status.success(), "protect failed: {}", stderr_of(&output));
        assert!(String::from_utf8_lossy(&output.stdout).contains("fingerprint: "));
        assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);

        let path = CString::new(key_path.to_str().unwrap()).unwrap();
        let mut wrapped = [0u8; 510];
        let mut wrapped_len = wrapped.len() as c_int;
        assert_eq!(hkdfguard_open_secret_file(path.as_ptr(), wrapped.as_mut_ptr(), &mut wrapped_len), status::OK);
        let wrapped = &wrapped[..wrapped_len as usize];

        assert_eq!(
            unwrap_secret_via_library("com.example.certs", "ssl.certificate", wrapped),
            (status::OK, b"pkcs12 passphrase".to_vec()),
            "one trailing newline is framing, not part of the secret"
        );
        assert_eq!(unwrap_secret_via_library("com.example.certs", "vault.password", wrapped).0, status::PAYLOAD_AUTH_FAILED);
        assert_eq!(unwrap_via_library("com.example.certs", wrapped).0, status::PAYLOAD_MALFORMED, "not a DEK");
        let mut buf = [0u8; 512];
        let mut buf_len = buf.len() as c_int;
        assert_eq!(hkdfguard_open_file(path.as_ptr(), buf.as_mut_ptr(), &mut buf_len), status::FILE_TOO_LONG, "not a DEK file");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_to_stdout_prints_only_the_payload_and_takes_base64_input() {
    with_provisioned_external_secret("com.example.vault", || {
        let secret = [0u8, 1, 2, b'\n', 0xFF]; // binary, with a newline inside: needs --base64
        let output = run_protect_stdin("com.example.vault", "vault.password", STANDARD.encode(secret).as_bytes(), &["--base64", "--stdout"]);
        assert!(output.status.success(), "protect failed: {}", stderr_of(&output));
        assert!(stderr_of(&output).contains("fingerprint: "), "status goes to stderr");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let wrapped = STANDARD.decode(stdout.trim_end()).expect("stdout is exactly the base64 payload");
        assert_eq!(unwrap_secret_via_library("com.example.vault", "vault.password", &wrapped), (status::OK, secret.to_vec()));

        // Without a provisioned KEK nothing is printed, and the fix is named.
        let output = run_protect_stdin("com.example.unprovisioned", "vault.password", b"x", &["--stdout"]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(stderr_of(&output).contains("provision"), "{}", stderr_of(&output));
    });
}

// /dev/full accepts the open and fails every write: a full disk behind a
// redirect. `println!` would panic there (exit status 101).
#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_reports_an_unwritable_stdout_instead_of_panicking() {
    let Ok(full) = fs::OpenOptions::new().write(true).open("/dev/full") else {
        eprintln!("skipping: no /dev/full here");
        return;
    };
    with_provisioned_external_secret("com.example.fullstdout", || {
        // `provision`: the work is done, so its report -- the fingerprint
        // included, which is printed nowhere else -- goes to stderr instead.
        let output = cli()
            .args(["provision", "--service-name", "com.example.fullstdout"])
            .stdout(full.try_clone().unwrap())
            .output()
            .expect("failed to run hkdfguard provision");
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "an ordinary failure, not a panic: {stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert!(stderr.contains("fingerprint: "), "the report is not lost: {stderr}");
        assert!(stderr.contains("could not be written to standard output"), "{stderr}");

        // `protect --stdout`: the payload is the product, so nothing was produced.
        let mut child = cli()
            .arg("protect")
            .args(["-sn", "com.example.fullstdout", "-sid", "vault.password", "--secret-stdin", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(full.try_clone().unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn hkdfguard protect");
        child.stdin.as_mut().unwrap().write_all(b"hunter2").unwrap();
        drop(child.stdin.take());
        let output = child.wait_with_output().unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert!(stderr.contains("could not write the protected secret to standard output"), "{stderr}");
    });
}

// `protect` with `input` on stdin, after `pre_exec` has run in the child --
// for resource limits that make one step of the run fail.
fn run_protect_stdin_in(service: &str, name: &str, input: &[u8], extra_args: &[&str], pre_exec: fn() -> std::io::Result<()>) -> Output {
    use std::os::unix::process::CommandExt;
    let mut command = cli();
    command
        .arg("protect")
        .args(["--service-name", service, "--secret-name", name, "--secret-stdin"])
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: `pre_exec` callers below only call setrlimit and signal, both async-signal-safe.
    unsafe { command.pre_exec(pre_exec) };
    let mut child = command.spawn().expect("failed to spawn hkdfguard protect");
    let _ = child.stdin.as_mut().expect("stdin was piped").write_all(input);
    drop(child.stdin.take());
    child.wait_with_output().expect("failed to run hkdfguard protect")
}

// The type of a `RLIMIT_*` constant, which is libc's first argument to
// setrlimit: glibc's own enum type there, a plain int on musl (Alpine).
#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

fn set_limit(resource: RlimitResource, value: libc::rlim_t) -> std::io::Result<()> {
    let limit = libc::rlimit { rlim_cur: value, rlim_max: value };
    // SAFETY: setrlimit reads a valid rlimit.
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_reads_a_private_secret_file_and_refuses_a_loose_one() {
    with_provisioned_external_secret("com.example.secretfile", || {
        let dir = tempdir().unwrap();
        let secret_path = dir.path().join("vault.pass");
        fs::write(&secret_path, b"correct horse\n").unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        let protect = |path: &Path| {
            cli()
                .arg("protect")
                .args(["-sn", "com.example.secretfile", "-sid", "vault.password", "--stdout"])
                .args(["--secret-file", path.to_str().unwrap()])
                .output()
                .expect("failed to run hkdfguard protect")
        };

        let output = protect(&secret_path);
        assert!(output.status.success(), "protect failed: {}", stderr_of(&output));
        let wrapped = STANDARD.decode(String::from_utf8(output.stdout).unwrap().trim_end()).unwrap();
        assert_eq!(
            unwrap_secret_via_library("com.example.secretfile", "vault.password", &wrapped),
            (status::OK, b"correct horse".to_vec())
        );

        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).unwrap();
        let output = protect(&secret_path);
        assert!(!output.status.success(), "a group-readable secret file is refused");
        assert!(output.stdout.is_empty());
        assert!(stderr_of(&output).contains("--secret-file") && stderr_of(&output).contains("too broad"), "{}", stderr_of(&output));
        assert!(!stderr_of(&output).contains("correct horse"), "the secret never appears in a message");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_refuses_to_read_the_secret_from_a_terminal() {
    with_policy("[selection]\nmode = \"prefer\"\n", || {
        use std::os::fd::FromRawFd;
        let (mut controller, mut device) = (-1, -1);
        // SAFETY: openpty writes two descriptors into the given ints; the rest are optional (NULL).
        let rc = unsafe { libc::openpty(&mut controller, &mut device, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
        if rc != 0 {
            eprintln!("skipping: no pseudo-terminal available ({})", std::io::Error::last_os_error());
            return;
        }
        // SAFETY: both descriptors were just returned by openpty and are owned here.
        let (controller, device) = unsafe { (std::fs::File::from_raw_fd(controller), std::fs::File::from_raw_fd(device)) };
        let output = cli()
            .arg("protect")
            .args(["-sn", "com.example.terminal", "-sid", "vault.password", "--secret-stdin", "--stdout"])
            .stdin(Stdio::from(device))
            .output()
            .expect("failed to run hkdfguard protect");
        drop(controller);
        assert!(!output.status.success(), "reading the secret from a terminal must be refused");
        assert!(stderr_of(&output).contains("interactive terminal"), "says why: {}", stderr_of(&output));
        assert!(output.stdout.is_empty());
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_reports_a_provider_failure_by_its_status() {
    // A KEK file the provider refuses (group-readable): not "no KEK", so
    // no advice to provision -- the library's status, described.
    // Root's own group-readable secret is allowed (root:<group> 0440 is how
    // a service that isn't root is given one), so as root nothing fails.
    if skip_as_root() {
        return;
    }
    let dir = tempdir().unwrap();
    let kek = dir.path().join("com.example.loosekek");
    fs::write(&kek, [7u8; 32]).unwrap();
    fs::set_permissions(&kek, fs::Permissions::from_mode(0o640)).unwrap();
    with_policy(&external_secret_policy(dir.path()), || {
        let output = run_protect_stdin("com.example.loosekek", "vault.password", b"hunter2", &["--stdout"]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = stderr_of(&output);
        assert!(stderr.contains("hkdfguard_wrap_secret failed: ") && !stderr.contains("provision --service-name"), "{stderr}");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_warns_when_the_secret_buffer_cannot_be_locked() {
    // RLIMIT_MEMLOCK 0: mlock of the scratch buffer fails. The run goes on
    // (the buffer is still wiped), and says the secret could reach swap.
    // Root holds CAP_IPC_LOCK, which the limit does not bind: nothing fails.
    if skip_as_root() {
        return;
    }
    with_provisioned_external_secret("com.example.nomlock", || {
        let output = run_protect_stdin_in("com.example.nomlock", "vault.password", b"hunter2", &["--stdout"], || {
            set_limit(libc::RLIMIT_MEMLOCK, 0)
        });
        assert!(output.status.success(), "protect failed: {}", stderr_of(&output));
        assert!(stderr_of(&output).contains("could not lock the key material's buffer into memory"), "{}", stderr_of(&output));
        let wrapped = STANDARD.decode(String::from_utf8(output.stdout).unwrap().trim_end()).unwrap();
        assert_eq!(unwrap_secret_via_library("com.example.nomlock", "vault.password", &wrapped).0, status::OK);
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_force_warns_when_the_old_file_cannot_be_overwritten() {
    // RLIMIT_FSIZE below the old file's size, SIGXFSZ ignored: the new key
    // file is written and published, then the overwrite of the old one
    // fails with EFBIG. The replace stands; the warning says the old bytes
    // were not destroyed.
    with_provisioned_external_secret("com.example.noshred", || {
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("cert.pass");
        fs::write(&key_path, [0x5Au8; 4096]).unwrap();
        let output = run_protect_stdin_in(
            "com.example.noshred",
            "ssl.certificate",
            b"hunter2",
            &["-kf", key_path.to_str().unwrap(), "--force"],
            || {
                // SAFETY: setting a signal's disposition to SIG_IGN is async-signal-safe.
                unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
                set_limit(libc::RLIMIT_FSIZE, 1024)
            },
        );
        assert!(output.status.success(), "protect failed: {}", stderr_of(&output));
        assert!(stderr_of(&output).contains("was replaced, but the old file was not securely overwritten"), "{}", stderr_of(&output));
        let wrapped = fs::read(&key_path).unwrap();
        assert_eq!(unwrap_secret_via_library("com.example.noshred", "ssl.certificate", &wrapped), (status::OK, b"hunter2".to_vec()));
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protect_refuses_bad_input_a_wrong_fingerprint_and_an_unwritable_folder() {
    with_provisioned_external_secret("com.example.refusals", || {
        // More on stdin than any secret or its base64: refused, never truncated.
        let output = run_protect_stdin("com.example.refusals", "vault.password", &[b'x'; 1024], &["--stdout"]);
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(stderr_of(&output).contains("the secret on stdin"), "{}", stderr_of(&output));

        // A fingerprint that isn't this KEK's: nothing printed, nothing written.
        let out_dir = tempdir().unwrap();
        let key_path = out_dir.path().join("cert.pass");
        let wrong = "00".repeat(32);
        let output = run_protect_stdin("com.example.refusals", "ssl.certificate", b"hunter2", &["-kf", key_path.to_str().unwrap(), "-fp", &wrong]);
        assert!(!output.status.success());
        assert!(stderr_of(&output).contains("fingerprint"), "{}", stderr_of(&output));
        assert!(!key_path.exists(), "nothing written");

        // The right fingerprint is confirmed.
        let output = run_protect_stdin("com.example.refusals", "ssl.certificate", b"hunter2", &["--stdout"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        let stderr = stderr_of(&output);
        let fp = stderr.lines().find_map(|l| l.strip_prefix("fingerprint: ")).unwrap().split_whitespace().next().unwrap().to_string();
        let output = run_protect_stdin("com.example.refusals", "ssl.certificate", b"hunter2", &["-kf", key_path.to_str().unwrap(), "-fp", &fp]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert!(String::from_utf8_lossy(&output.stdout).contains("(confirmed)"));

        // A folder this user can't write to (root could): the wrap is
        // done, the write fails, and nothing is left behind.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let locked = tempdir().unwrap();
            fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o500)).unwrap();
            let key_path = locked.path().join("cert.pass");
            let output = run_protect_stdin("com.example.refusals", "ssl.certificate", b"hunter2", &["-kf", key_path.to_str().unwrap()]);
            fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!output.status.success());
            assert!(stderr_of(&output).contains(key_path.to_str().unwrap()), "{}", stderr_of(&output));
            assert_eq!(fs::read_dir(locked.path()).unwrap().count(), 0, "nothing left behind");
        }
    });
}

// ---- decrypt (docs/specs/aead-sessions-v1.md §15) ----

// The `cli` vectors of docs/specs/aead-sessions-v1-vectors.json, copied
// as they are there (dek, then each valid case's id, algorithm, purpose,
// secret name, value, plaintext as hex, plaintext_is_text). Keep in step.
const VECTOR_DEK_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct CliCase {
    id: &'static str,
    algorithm: &'static str,
    purpose: &'static str,
    secret_name: &'static str,
    value: &'static str,
    plaintext_hex: &'static str,
    is_text: bool,
}

const CLI_VALID: &[CliCase] = &[
    CliCase {
        id: "aesgcm256-configuration",
        algorithm: "aesgcm256",
        purpose: "configuration",
        secret_name: "ConnectionStrings:Db",
        value: "cHFyc3R1dnd4eXp7ROLIUda7oVAmBF+8pSXDucxb/t1l6D/NyvxdeSfYZEwKdQ7xo7dETfTBER5G9o2bgd3DP59sa9I+wmG+SdqDDbZ6PcDkDcVa",
        plaintext_hex: "5365727665723d64622e696e7465726e616c3b50617373776f72643d636f727265637420686f727365206261747465727920737461706c65",
        is_text: true,
    },
    CliCase {
        id: "aesgcm256-short",
        algorithm: "aesgcm256",
        purpose: "configuration",
        secret_name: "Api:Key",
        value: "gIGCg4SFhoeIiYqLC4hfKXKjWwpwe8oRAVIoMnuYtQUo",
        plaintext_hex: "6b2d313233",
        is_text: true,
    },
    CliCase {
        id: "aesgcm256-cache",
        algorithm: "aesgcm256",
        purpose: "cache",
        secret_name: "session-token",
        value: "kJGSk5SVlpeYmZqbgqWeYFn7nQFWOvyUIZZnrGgE6QgVmok=",
        plaintext_hex: "746f6b5f616263",
        is_text: true,
    },
    CliCase {
        id: "chachapoly-configuration",
        algorithm: "chachapoly",
        purpose: "configuration",
        secret_name: "ConnectionStrings:Db",
        value: "oKGio6SlpqeoqaqriZrIPSLNsso830rJyf1nPPjlNRJob7oVBS6AH3Bb0zoc1Row+GSwGgUd2Se9hAc+xqLCEYPGCMHwn31P0O6x7ImW2pXPnYHz",
        plaintext_hex: "5365727665723d64622e696e7465726e616c3b50617373776f72643d636f727265637420686f727365206261747465727920737461706c65",
        is_text: true,
    },
    CliCase {
        id: "aesgcm256-non-ascii-name",
        algorithm: "aesgcm256",
        purpose: "configuration",
        secret_name: "Caf\u{e9}",
        value: "sLGys7S1tre4ubq7+ieZA4GoGI9idCja3T+Esolg2vE7rg==",
        plaintext_hex: "6372c3a86d65",
        is_text: true,
    },
    CliCase {
        id: "aesgcm256-binary-plaintext",
        algorithm: "aesgcm256",
        purpose: "configuration",
        secret_name: "Blob",
        value: "wMHCw8TFxsfIycrLALc8PEUyFo9pLaqRM4pLoqcqd3sPXqI=",
        plaintext_hex: "00ff1b5b324a80",
        is_text: false,
    },
];

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

fn case(id: &str) -> &'static CliCase {
    CLI_VALID.iter().find(|c| c.id == id).unwrap()
}

const DECRYPT_SERVICE: &str = "com.example.decrypt";

// Runs `f` with a key file holding the vectors' DEK, wrapped by the CLI's
// own `wrap` for DECRYPT_SERVICE under external-secret. Session memory
// locking is not required: whether RLIMIT_MEMLOCK allows it depends on
// where the tests run, and the library's tests cover it.
fn with_vector_key_file<F: FnOnce(&Path)>(f: F) {
    let kek_dir = tempdir().unwrap();
    let mut kek = [0u8; 32];
    getrandom::fill(&mut kek).unwrap();
    let kek_path = kek_dir.path().join(DECRYPT_SERVICE);
    fs::write(&kek_path, kek).unwrap();
    fs::set_permissions(&kek_path, fs::Permissions::from_mode(0o600)).unwrap();
    let doc = format!("{}[session]\nrequire_locked_memory = false\n", external_secret_policy(kek_dir.path()));
    with_policy(&doc, || {
        let dir = tempdir().unwrap();
        let key_path = fs::canonicalize(dir.path()).unwrap().join("vectors.key");
        let dek: [u8; 32] = from_hex(VECTOR_DEK_HEX).try_into().unwrap();
        let wrapped = run_wrap_stdin(&key_path, DECRYPT_SERVICE, &dek, &[]);
        assert!(wrapped.status.success(), "wrap failed: {}", stderr_of(&wrapped));
        f(&key_path);
    });
}

enum Source<'a> {
    Arg,
    Stdin(&'a [u8]),
    File(&'a Path),
}

// `hkdfguard decrypt -kf <key> -sn DECRYPT_SERVICE <args>`, with the value
// from `source`.
fn run_decrypt(key_path: &Path, value: &str, source: Source, args: &[&str]) -> Output {
    let mut cmd = cli();
    cmd.arg("decrypt").args(["-kf", key_path.to_str().unwrap(), "-sn", DECRYPT_SERVICE]).args(args);
    match source {
        Source::Arg => {
            cmd.args(["--value", value]);
        }
        Source::Stdin(_) => {
            cmd.arg("--value-stdin");
        }
        Source::File(path) => {
            cmd.args(["--value-file", path.to_str().unwrap()]);
        }
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let input: &[u8] = match source {
        Source::Stdin(bytes) => bytes,
        _ => b"",
    };
    match child.stdin.as_mut().unwrap().write_all(input) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("{e}"),
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn case_args(c: &CliCase) -> Vec<&str> {
    vec!["-alg", c.algorithm, "--purpose", c.purpose, "-sid", c.secret_name]
}

// The plaintext never shows on stderr (as bytes or hex), whatever happened.
fn assert_stderr_clean(o: &Output, plaintext: &[u8]) {
    let stderr = stderr_of(o);
    if plaintext.len() >= 3 {
        assert!(!o.stderr.windows(plaintext.len()).any(|w| w == plaintext), "plaintext on stderr: {stderr}");
    }
    assert!(!stderr.contains(&STANDARD.encode(plaintext)) || plaintext.is_empty(), "plaintext base64 on stderr: {stderr}");
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_decrypt_vectors_from_every_source_in_every_mode() {
    with_vector_key_file(|key_path| {
        let dir = tempdir().unwrap();
        for c in CLI_VALID {
            let plaintext = from_hex(c.plaintext_hex);
            let file = dir.path().join(format!("{}.value", c.id));
            fs::write(&file, format!("{}\n", c.value)).unwrap();
            let stdin_crlf = format!("{}\r\n", c.value);
            let sources = [Source::Arg, Source::Stdin(c.value.as_bytes()), Source::Stdin(stdin_crlf.as_bytes()), Source::File(&file)];
            for source in sources {
                let label = match &source {
                    Source::Arg => "argument",
                    Source::Stdin(b) if b.ends_with(b"\r\n") => "stdin (CRLF)",
                    Source::Stdin(_) => "stdin",
                    Source::File(_) => "file",
                };
                // Text mode.
                let mut args = case_args(c);
                let text = run_decrypt(key_path, c.value, source_again(&source), &args);
                if c.is_text {
                    assert!(text.status.success(), "{} {label}: {}", c.id, stderr_of(&text));
                    let mut expected = plaintext.clone();
                    expected.push(b'\n');
                    assert_eq!(text.stdout, expected, "{} {label}: text", c.id);
                } else {
                    assert_eq!(text.status.code(), Some(1), "{} {label}: binary plaintext refused in text mode", c.id);
                    assert!(text.stdout.is_empty(), "{} {label}: nothing written", c.id);
                    assert!(stderr_of(&text).contains("plaintext is not printable text; use --raw or --base64"), "{}", stderr_of(&text));
                }
                assert_stderr_clean(&text, &plaintext);

                args.push("--raw");
                let raw = run_decrypt(key_path, c.value, source_again(&source), &args);
                assert!(raw.status.success(), "{} {label}: {}", c.id, stderr_of(&raw));
                assert_eq!(raw.stdout, plaintext, "{} {label}: --raw is the exact bytes", c.id);

                args.pop();
                args.push("--base64");
                let b64 = run_decrypt(key_path, c.value, source, &args);
                assert!(b64.status.success(), "{} {label}: {}", c.id, stderr_of(&b64));
                assert_eq!(b64.stdout, format!("{}\n", STANDARD.encode(&plaintext)).into_bytes(), "{} {label}: --base64", c.id);
            }
        }

        // cli.equivalent_names: only ASCII a-z is upper-cased.
        let c = case("aesgcm256-configuration");
        let o = run_decrypt(key_path, c.value, Source::Arg, &["-alg", "aesgcm256", "-sid", "connectionstrings:db"]);
        assert!(o.status.success(), "ascii-case-folds: {}", stderr_of(&o));
        assert_eq!(o.stdout, [from_hex(c.plaintext_hex), b"\n".to_vec()].concat());

        // The AAD given outright, and none.
        let aad_hex: String = format!("HkdfGuard.Cache:{}", "SESSION-TOKEN").bytes().map(|b| format!("{b:02x}")).collect();
        let c = case("aesgcm256-cache");
        let o = run_decrypt(key_path, c.value, Source::Arg, &["-alg", "aesgcm256", "--aad-hex", &aad_hex]);
        assert!(o.status.success(), "--aad-hex: {}", stderr_of(&o));
        let o = run_decrypt(key_path, c.value, Source::Arg, &["-alg", "aesgcm256", "--aad-hex", ""]);
        assert_eq!(o.status.code(), Some(1), "empty AAD is a different AAD");
        assert!(stderr_of(&o).contains("HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED"), "{}", stderr_of(&o));
    });
}

// A Source can't be Clone with a borrowed path in an enum literal above
// without noise; this re-borrows it.
fn source_again<'a>(s: &Source<'a>) -> Source<'a> {
    match s {
        Source::Arg => Source::Arg,
        Source::Stdin(b) => Source::Stdin(b),
        Source::File(p) => Source::File(p),
    }
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_decrypt_invalid_vectors_exit_1_with_their_category_and_empty_stdout() {
    with_vector_key_file(|key_path| {
        let auth = "HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED";
        let malformed = "value is not a valid encrypted value";
        let cfg = case("aesgcm256-configuration");
        let cases: Vec<(&str, String, Vec<&str>, &str)> = vec![
            ("wrong-secret-name", cfg.value.to_string(), vec!["-alg", "aesgcm256", "-sid", "ConnectionStrings:Other"], auth),
            (
                "non-ascii-case-differs",
                case("aesgcm256-non-ascii-name").value.to_string(),
                vec!["-alg", "aesgcm256", "-sid", "CAF\u{c9}"],
                auth,
            ),
            (
                "wrong-purpose",
                case("aesgcm256-cache").value.to_string(),
                vec!["-alg", "aesgcm256", "--purpose", "configuration", "-sid", "session-token"],
                auth,
            ),
            (
                "wrong-algorithm",
                case("chachapoly-configuration").value.to_string(),
                vec!["-alg", "aesgcm256", "-sid", "ConnectionStrings:Db"],
                auth,
            ),
            ("enc-prefix", format!("enc::v3::{}", cfg.value), vec!["-alg", "aesgcm256", "-sid", "ConnectionStrings:Db"], malformed),
            ("bad-base64", "not*base64".to_string(), vec!["-alg", "aesgcm256", "-sid", "ConnectionStrings:Db"], malformed),
        ];
        for (id, value, args, expect) in &cases {
            let o = run_decrypt(key_path, value, Source::Arg, args);
            assert_eq!(o.status.code(), Some(1), "{id}: {}", stderr_of(&o));
            assert!(o.stdout.is_empty(), "{id}: stdout must be empty");
            let stderr = stderr_of(&o);
            assert!(stderr.lines().any(|l| l.starts_with("error: ") && l.contains(expect)), "{id}: {stderr}");
            assert!(!stderr.contains(value.as_str()), "{id}: the value is never echoed: {stderr}");
        }
        let o = run_decrypt(key_path, "", Source::Stdin(b"\n"), &["-alg", "aesgcm256", "-sid", "X"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr_of(&o).contains(malformed), "empty input: {}", stderr_of(&o));
        let big = vec![b'A'; (1 << 20) + 4];
        let o = run_decrypt(key_path, "", Source::Stdin(&big), &["-alg", "aesgcm256", "-sid", "X"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr_of(&o).contains(malformed), "oversized input: {}", stderr_of(&o));
        let o = run_decrypt(key_path, "", Source::Stdin(format!("{}\n\n", cfg.value).as_bytes()), &["-alg", "aesgcm256", "-sid", "ConnectionStrings:Db"]);
        assert!(stderr_of(&o).contains(malformed), "only one trailing newline is stripped: {}", stderr_of(&o));

        // A symlinked --value-file is refused; so is a directory.
        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        fs::write(&real, cfg.value).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for path in [link.as_path(), dir.path()] {
            let o = run_decrypt(key_path, "", Source::File(path), &["-alg", "aesgcm256", "-sid", "ConnectionStrings:Db"]);
            assert_eq!(o.status.code(), Some(1), "{}: {}", path.display(), stderr_of(&o));
            assert!(o.stdout.is_empty());
        }
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_decrypt_usage_errors_exit_2() {
    let v = case("aesgcm256-short").value;
    let usage: &[&[&str]] = &[
        &["-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v],
        &["-kf", "/k", "-alg", "aesgcm256", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x"],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v, "--value-stdin"],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v, "--raw", "--base64"],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "--aad-hex", "00", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "--purpose", "cache", "--aad-hex", "00", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "--aad-hex", "0", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "--purpose", "none", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aes-256-gcm", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aes-256-gcm-legacy", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "--purpose", "secrets", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-alg", "aesgcm256", "-sid", "x", "-v", v],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v, "--dek-stdin"],
        &["-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v, "--force"],
    ];
    for args in usage {
        let o = cli().arg("decrypt").args(*args).output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr_of(&o));
        assert!(o.stdout.is_empty(), "{args:?}");
    }
    let o = cli().args(["decrypt", "-kf", "/k", "-sn", "s", "-alg", "aesgcm256", "-sid", "x", "-v", v, "--group", "g"]).output().unwrap();
    assert!(stderr_of(&o).contains("`decrypt`"), "another command's flag names decrypt: {}", stderr_of(&o));
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_decrypt_refuses_terminal_controls_on_a_terminal_but_not_through_a_pipe() {
    // The binary vector's plaintext holds ESC [ 2 J (and is not UTF-8);
    // this one is valid UTF-8 with only the escape sequence in it.
    use std::io::Read;
    use std::os::fd::FromRawFd;
    with_vector_key_file(|key_path| {
        let value = encrypt_for_cli(key_path, b"clear\x1b[2Jme", b"HkdfGuard.EncryptedConfiguration:ESC");
        let args = ["-alg", "aesgcm256", "-sid", "esc"];

        let piped = run_decrypt(key_path, &value, Source::Arg, &args);
        assert!(piped.status.success(), "through a pipe: {}", stderr_of(&piped));
        assert_eq!(piped.stdout, b"clear\x1b[2Jme\n");

        let (mut controller, mut device) = (-1, -1);
        // SAFETY: openpty writes two descriptors into the given ints; the rest are optional (NULL).
        let rc = unsafe { libc::openpty(&mut controller, &mut device, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
        if rc != 0 {
            eprintln!("skipping the terminal half: no pseudo-terminal available ({})", std::io::Error::last_os_error());
            return;
        }
        // SAFETY: both descriptors were just returned by openpty and are owned here.
        let (mut controller, device) = unsafe { (fs::File::from_raw_fd(controller), fs::File::from_raw_fd(device)) };
        let o = cli()
            .arg("decrypt")
            .args(["-kf", key_path.to_str().unwrap(), "-sn", DECRYPT_SERVICE, "-v", &value])
            .args(args)
            .stdout(Stdio::from(device))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "on a terminal: {}", stderr_of(&o));
        assert!(stderr_of(&o).contains("plaintext is not printable text; use --raw or --base64"), "{}", stderr_of(&o));
        // Nothing reached the terminal: the controller side has no data.
        // SAFETY: fcntl on a descriptor this function owns.
        unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&controller), libc::F_SETFL, libc::O_NONBLOCK) };
        let mut buf = [0u8; 64];
        match controller.read(&mut buf) {
            Ok(n) => assert_eq!(n, 0, "nothing written to the terminal: {:?}", &buf[..n]),
            Err(e) => assert!(matches!(e.kind(), std::io::ErrorKind::WouldBlock) || e.raw_os_error() == Some(libc::EIO), "{e}"),
        }
    });
}

// Seals `plaintext` under the key file's DEK through the library, as an
// application would, for a value the vectors don't hold.
fn encrypt_for_cli(key_path: &Path, plaintext: &[u8], aad: &[u8]) -> String {
    let service = CString::new(DECRYPT_SERVICE).unwrap();
    let path = CString::new(key_path.to_str().unwrap()).unwrap();
    let mut out = vec![0u8; 4 * (plaintext.len() + 28).div_ceil(3) + 1]; // and the NUL
    let mut out_len = out.len() as c_int;
    let rc = hkdfguard::hkdfguard_encrypt(
        service.as_ptr(),
        path.as_ptr(),
        1,
        aad.as_ptr(),
        aad.len() as c_int,
        plaintext.as_ptr(),
        plaintext.len() as c_int,
        out.as_mut_ptr().cast(),
        &mut out_len,
    );
    assert_eq!(rc, status::OK);
    out.truncate(out_len as usize);
    String::from_utf8(out).unwrap()
}

// ======================================================================
// Envelope delivery (ADR-0004; docs/specs/dek-delivery-v1.md §12.3): the
// pipeline commands, `delivery-key`, and `wrap --dek-envelope-*`, each run
// as the real tool in a process of its own.
// ======================================================================

fn run(args: &[&str]) -> Output {
    cli().args(args).stdin(Stdio::null()).output().expect("failed to run hkdfguard")
}

fn stdout_of(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[cfg(feature = "delivery")]
fn assert_ok(o: &Output, what: &str) {
    assert!(o.status.success(), "{what} failed (status {:?}): stdout={} stderr={}", o.status.code(), stdout_of(o), stderr_of(o));
}

// Exit status 1 -- an ordinary failure, not a usage error -- naming `reason`.
fn assert_refused(o: &Output, reason: &str) {
    assert_eq!(o.status.code(), Some(1), "expected exit 1 with {reason}: stdout={} stderr={}", stdout_of(o), stderr_of(o));
    assert!(stderr_of(o).contains(reason), "expected {reason} in: {}", stderr_of(o));
    assert!(stderr_of(o).contains("error: "), "{}", stderr_of(o));
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[cfg(feature = "delivery")]
fn mode_of(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[cfg(feature = "delivery")]
fn is_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(feature = "delivery")]
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

// The first `"name": "<hex>"` in the envelope vectors: enough to borrow
// their delivery key (an encapsulation key no host on this machine holds)
// without a JSON parser.
#[cfg(feature = "delivery")]
fn delivery_vector(name: &str) -> String {
    let text = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/specs/dek-delivery-v1-vectors.json")).unwrap();
    let key = format!("\"{name}\": \"");
    let start = text.find(&key).unwrap_or_else(|| panic!("no {name} in the vectors")) + key.len();
    text[start..start + text[start..].find('"').unwrap()].to_string()
}

// What a pipeline holds: a signer key pair made by `signer-key create`,
// and somewhere to put envelopes.
#[cfg(feature = "delivery")]
struct Pipeline {
    dir: tempfile::TempDir,
    fingerprint: String,
}

#[cfg(feature = "delivery")]
impl Pipeline {
    fn new() -> Pipeline {
        let dir = tempdir().unwrap();
        let (private, public) = (dir.path().join("signer.key"), dir.path().join("signer.pub"));
        let created = run(&["signer-key", "create", "--private-key-out", path_str(&private), "--public-key-out", path_str(&public)]);
        assert_ok(&created, "signer-key create");
        assert_eq!((fs::read(&private).unwrap().len(), mode_of(&private)), (32, 0o600), "the signing key: its 32-byte seed, owner-only");
        assert_eq!((fs::read(&public).unwrap().len(), mode_of(&public)), (2592, 0o644));
        let printed = run(&["delivery-signer", "fingerprint", "--public-key", path_str(&public)]);
        assert_ok(&printed, "delivery-signer fingerprint");
        let fingerprint = stdout_of(&printed).trim_end_matches('\n').to_string();
        assert!(is_fingerprint(&fingerprint), "{fingerprint:?}");
        assert!(stdout_of(&created).contains(&fingerprint), "signer-key create prints the same fingerprint");
        Pipeline { dir, fingerprint }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    // `seal-dek ... --sign-key`, with the DEK on stdin; `name` is the
    // envelope's file name here.
    fn seal(&self, name: &str, service: &str, ek: &Path, ek_fingerprint: &str, expires_in: &str, dek: &[u8; 32]) -> Output {
        let out = self.path(name);
        let mut child = cli()
            .args(["seal-dek", "--service-name", service, "--to", path_str(ek), "--to-fingerprint", ek_fingerprint])
            .args(["--expires-in", expires_in, "--dek-stdin", "--out", path_str(&out)])
            .args(["--sign-key", path_str(&self.path("signer.key"))])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn hkdfguard seal-dek");
        let _ = child.stdin.as_mut().unwrap().write_all(STANDARD.encode(dek).as_bytes());
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    }

    // `unsigned` with this signer's signature over `label || unsigned`, by
    // the ml-dsa crate and not the tool.
    fn sign(&self, label: &[u8], mut unsigned: Vec<u8>) -> Vec<u8> {
        let seed: [u8; 32] = fs::read(self.path("signer.key")).unwrap().try_into().unwrap();
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(seed));
        // An empty context, as FIPS 204 encodes it, and no randomness.
        let signature = key.expanded_key().sign_internal(&[&[0, 0], label, &unsigned], &[0u8; 32].into());
        unsigned.extend_from_slice(&signature.encode());
        unsigned
    }

    // A sealed secret as docs/specs/secret-delivery-v1.md §4 lays it out,
    // made here from the primitives: `hkdfguard` itself seals none.
    fn sealed_secret(&self, file: &str, service: &str, name: &str, secret: &[u8], ek: &Path, (created_at, expires_at): (u64, u64)) -> PathBuf {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use hmac::Mac;
        use sha2::{Digest, Sha256};
        let ek_bytes = fs::read(ek).unwrap();
        let key = ml_kem::EncapsulationKey::<ml_kem::MlKem1024>::new(ek_bytes[..].try_into().unwrap()).unwrap();
        let mut random = [0u8; 60];
        getrandom::fill(&mut random).unwrap();
        let (kem_ciphertext, shared_secret) = key.encapsulate_deterministic(random[..32].try_into().unwrap());

        let mut out = b"HKSE\x01\x01".to_vec();
        out.extend_from_slice(&(service.len() as u16).to_le_bytes());
        out.extend_from_slice(service.as_bytes());
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&Sha256::digest(&ek_bytes));
        out.extend_from_slice(&fs::read(self.path("signer.pub")).unwrap());
        out.extend_from_slice(&random[32..48]);
        out.extend_from_slice(&created_at.to_le_bytes());
        out.extend_from_slice(&expires_at.to_le_bytes());
        out.extend_from_slice(&kem_ciphertext);
        let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&shared_secret).unwrap();
        for part in [&[0, 0, 0, 1][..], b"hkdfguard-sealed-secret-v1\0", &Sha256::digest(&out), &[0, 0, 1, 0]] {
            mac.update(part);
        }
        let k: [u8; 32] = mac.finalize().into_bytes().into();
        let nonce: [u8; 12] = random[48..].try_into().unwrap();
        out.extend_from_slice(&nonce);
        let mut block = [0u8; 258];
        block[..2].copy_from_slice(&(secret.len() as u16).to_le_bytes());
        block[2..2 + secret.len()].copy_from_slice(secret);
        let encrypted = aes_gcm::Aes256Gcm::new(&k.into()).encrypt(&nonce.into(), Payload { msg: &block, aad: &out }).unwrap();
        out.extend_from_slice(&encrypted);
        let path = self.path(file);
        fs::write(&path, self.sign(b"hkdfguard-secret-delivery-v1\0", out)).unwrap();
        path
    }

    fn sealed(&self, name: &str, service: &str, ek: &Path, ek_fingerprint: &str, dek: &[u8; 32]) -> std::path::PathBuf {
        assert_ok(&self.seal(name, service, ek, ek_fingerprint, "15m", dek), "seal-dek");
        self.path(name)
    }
}

// A host: external-secret KEKs for `services`, a delivery directory, and a
// policy naming both. `delivery` is extra `[delivery]` lines; `pinned`
// lists (service, signer fingerprint).
#[cfg(feature = "delivery")]
struct DeliveryHost {
    secrets: tempfile::TempDir,
    delivery: tempfile::TempDir,
    keys: tempfile::TempDir,
}

#[cfg(feature = "delivery")]
impl DeliveryHost {
    fn new(services: &[&str]) -> DeliveryHost {
        let host = DeliveryHost { secrets: tempdir().unwrap(), delivery: tempdir().unwrap(), keys: tempdir().unwrap() };
        for service in services {
            let mut kek = [0u8; 32];
            getrandom::fill(&mut kek).unwrap();
            let path = host.secrets.path().join(service);
            fs::write(&path, kek).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::create_dir(host.delivery.path().join("state")).unwrap();
        fs::set_permissions(host.delivery.path().join("state"), fs::Permissions::from_mode(0o700)).unwrap();
        host
    }

    fn policy(&self, delivery: &str, pinned: &[(&str, &str)]) -> String {
        let mut doc = format!(
            "{}[startup_behavior]\nsetup_min_delay_ms = 0\n[delivery]\nkey_dir = \"{}\"\n{delivery}\n[delivery.pinned_signers]\n",
            external_secret_policy(self.secrets.path()),
            self.delivery.path().display()
        );
        for (service, fingerprint) in pinned {
            doc.push_str(&format!("\"{service}\" = [\"{fingerprint}\"]\n"));
        }
        doc
    }

    fn key(&self, name: &str) -> std::path::PathBuf {
        self.keys.path().join(name)
    }

    // `delivery-key create`: the public key file and the fingerprint printed.
    fn create_delivery_key(&self, service: &str, out: &str) -> (std::path::PathBuf, String) {
        let path = self.key(out);
        let created = run(&["delivery-key", "create", "--service-name", service, "--public-key-out", path_str(&path)]);
        assert_ok(&created, "delivery-key create");
        let fingerprint = stdout_of(&created);
        assert!(fingerprint.ends_with('\n') && is_fingerprint(fingerprint.trim_end()), "stdout is the fingerprint and nothing else: {fingerprint:?}");
        assert_eq!((fs::read(&path).unwrap().len(), mode_of(&path)), (1568, 0o644));
        (path, fingerprint.trim_end().to_string())
    }
}

#[cfg(feature = "delivery")]
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

#[cfg(feature = "delivery")]
fn protect_envelope(service: &str, name: &str, sealed: &Path, extra: &[&str]) -> Output {
    run(&[&["protect", "-sn", service, "-sid", name, "--secret-envelope-file", path_str(sealed)], extra].concat())
}

#[cfg(feature = "delivery")]
fn wrap_envelope_file(key_path: &Path, service: &str, envelope: &Path, extra: &[&str]) -> Output {
    cli()
        .args(["wrap", "--key-file-path", path_str(key_path), "--service-name", service])
        .args(["--dek-envelope-file", path_str(envelope)])
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[cfg(feature = "delivery")]
const DELIVERY_SERVICE: &str = "com.example.delivery";
#[cfg(feature = "delivery")]
const DELIVERY_DEK: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
    0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

// The four pipeline commands need no policy, no provider and no delivery
// directory: this test gives them none (it runs in every build, where the
// only policy the tool could read is one in /etc).
#[test]
#[cfg(feature = "delivery")]
fn delivery_pipeline_commands_need_no_policy_and_no_provider() {
    let pipeline = Pipeline::new();
    let public = pipeline.path("signer.pub");

    // delivery-signer fingerprint: the policy line, and both key forms.
    let line = run(&["delivery-signer", "fingerprint", "--public-key", path_str(&public), "-sn", "Com.Company.Orders"]);
    assert_ok(&line, "delivery-signer fingerprint --service-name");
    assert_eq!(stdout_of(&line), format!("\"com.company.orders\" = [\"{}\"]\n", pipeline.fingerprint));
    let der = pipeline.path("signer.der");
    fs::write(&der, [&unhex("30820a32300b060960864801650304031303820a2100")[..], &fs::read(&public).unwrap()[..]].concat()).unwrap();
    let from_der = run(&["delivery-signer", "fingerprint", "--public-key", path_str(&der)]);
    assert_eq!(stdout_of(&from_der).trim_end(), pipeline.fingerprint, "the DER form gives the same fingerprint");
    assert_refused(&run(&["delivery-signer", "fingerprint", "--public-key", path_str(&pipeline.path("signer.key"))]), "INVALID_ARGUMENT");
    // signer-key create never replaces a file.
    let again = run(&["signer-key", "create", "--private-key-out", path_str(&pipeline.path("signer.key")), "--public-key-out", path_str(&pipeline.path("other.pub"))]);
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr_of(&again).contains("already exists") && !pipeline.path("other.pub").exists());

    // seal-dek, to the vectors' delivery key.
    let ek = pipeline.path("host.ek");
    fs::write(&ek, unhex(&delivery_vector("ek"))).unwrap();
    let id = delivery_vector("id");
    let sealed = pipeline.seal("dek.envelope", "Com.Company.Orders", &ek, &id, "15m", &DELIVERY_DEK);
    assert_ok(&sealed, "seal-dek");
    let envelope = pipeline.path("dek.envelope");
    assert_eq!((fs::read(&envelope).unwrap().len(), mode_of(&envelope)), (8919 + "com.company.orders".len(), 0o600));
    assert!(fs::read(&envelope).unwrap().starts_with(b"HKDE\x01\x01"));
    // Nothing secret on either stream.
    for stream in [stdout_of(&sealed), stderr_of(&sealed)] {
        assert!(!stream.contains(&STANDARD.encode(DELIVERY_DEK)) && !stream.contains("000102030405060708090a0b0c0d0e0f"), "{stream}");
    }
    // It never replaces a file, and pins the host by fingerprint.
    assert!(stderr_of(&pipeline.seal("dek.envelope", "com.company.orders", &ek, &id, "15m", &DELIVERY_DEK)).contains("already exists"));
    let wrong = "11".repeat(32);
    let refused = pipeline.seal("wrong.envelope", "com.company.orders", &ek, &wrong, "15m", &DELIVERY_DEK);
    assert_refused(&refused, "fingerprint");
    assert!(!pipeline.path("wrong.envelope").exists());
    // An encapsulation key that fails the FIPS 203 check.
    let invalid = pipeline.path("invalid.ek");
    fs::write(&invalid, [0xffu8; 1568]).unwrap();
    assert_refused(&pipeline.seal("invalid.envelope", "com.company.orders", &invalid, &id, "15m", &DELIVERY_DEK), "not a valid ML-KEM-1024 key");
    // A lifetime outside 60 seconds to 24 hours is a usage error.
    for lifetime in ["59", "59s", "25h", "1441m", "86401", "1d", "m", ""] {
        let o = pipeline.seal("lifetime.envelope", "com.company.orders", &ek, &id, lifetime, &DELIVERY_DEK);
        assert_eq!(o.status.code(), Some(2), "--expires-in {lifetime:?}: {}", stderr_of(&o));
    }
    for (n, lifetime) in ["60", "60s", "1m", "24h", "86400"].iter().enumerate() {
        assert_ok(&pipeline.seal(&format!("ok{n}.envelope"), "com.company.orders", &ek, &id, lifetime, &DELIVERY_DEK), "seal-dek");
    }

    // --unsigned: the unsigned envelope, M and mu; attach-signature
    // refuses a signature that does not verify, and writes nothing.
    let (unsigned, message, mu) = (pipeline.path("unsigned"), pipeline.path("message"), pipeline.path("mu"));
    let mut child = cli()
        .args(["seal-dek", "-sn", "com.company.orders", "--to", path_str(&ek), "--to-fingerprint", &id, "--expires-in", "1h"])
        .args(["--dek-stdin", "--out", path_str(&unsigned), "--unsigned", "--signer-public-key", path_str(&der)])
        .args(["--message-out", path_str(&message), "--mu-out", path_str(&mu)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(STANDARD.encode(DELIVERY_DEK).as_bytes()).unwrap();
    drop(child.stdin.take());
    assert_ok(&child.wait_with_output().unwrap(), "seal-dek --unsigned");
    let unsigned_bytes = fs::read(&unsigned).unwrap();
    assert_eq!(unsigned_bytes.len(), 4292 + "com.company.orders".len());
    assert_eq!(fs::read(&message).unwrap(), [&b"hkdfguard-dek-delivery-v1\0"[..], &unsigned_bytes[..]].concat());
    assert_eq!(fs::read(&mu).unwrap().len(), 64);
    assert_eq!((mode_of(&unsigned), mode_of(&message), mode_of(&mu)), (0o600, 0o600, 0o600));
    let bad_signature = pipeline.path("bad.sig");
    fs::write(&bad_signature, [0x5au8; 4627]).unwrap();
    let attached = run(&["attach-signature", "--envelope", path_str(&unsigned), "--signature", path_str(&bad_signature), "--out", path_str(&pipeline.path("attached"))]);
    assert_refused(&attached, "ENVELOPE_SIGNATURE_INVALID");
    assert!(stderr_of(&attached).contains("non-empty context") && !pipeline.path("attached").exists());

    // A genuine signature completes the envelope: here the one seal-dek
    // made itself, taken off a signed envelope over the same bytes.
    let signed = fs::read(&envelope).unwrap();
    let (body, signature) = signed.split_at(signed.len() - 4627);
    let (body_file, signature_file, completed) = (pipeline.path("body"), pipeline.path("good.sig"), pipeline.path("completed"));
    fs::write(&body_file, body).unwrap();
    fs::write(&signature_file, signature).unwrap();
    let attached = run(&["attach-signature", "--envelope", path_str(&body_file), "--signature", path_str(&signature_file), "--out", path_str(&completed)]);
    assert_ok(&attached, "attach-signature");
    assert!(stdout_of(&attached).contains("signature verified"));
    assert_eq!((fs::read(&completed).unwrap(), mode_of(&completed)), (signed.clone(), 0o600));
    // It belongs to that envelope only.
    let mismatched = run(&["attach-signature", "--envelope", path_str(&unsigned), "--signature", path_str(&signature_file), "--out", path_str(&pipeline.path("mismatched"))]);
    assert_refused(&mismatched, "ENVELOPE_SIGNATURE_INVALID");

    // A signing key file that is not the 32-byte seed.
    let short_key = pipeline.path("short.key");
    fs::write(&short_key, [1u8; 31]).unwrap();
    fs::set_permissions(&short_key, fs::Permissions::from_mode(0o600)).unwrap();
    let mut child = cli()
        .args(["seal-dek", "-sn", "com.company.orders", "--to", path_str(&ek), "--to-fingerprint", &id, "--expires-in", "1h"])
        .args(["--dek-stdin", "--out", path_str(&pipeline.path("short.envelope")), "--sign-key", path_str(&short_key)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    let refused = child.wait_with_output().unwrap();
    assert!(refused.status.code() == Some(1) && stderr_of(&refused).contains("is 31 bytes"), "{}", stderr_of(&refused));
    assert!(!pipeline.path("short.envelope").exists());

    // Usage errors exit 2 and print the usage text.
    for args in [
        &["seal-dek", "--service-name", "svc"][..],
        &["seal-dek", "-sn", "svc", "--to", "k", "--to-fingerprint", &id, "--expires-in", "1h", "--dek-stdin", "--out", "o", "--sign-key", "k", "--unsigned"],
        &["seal-dek", "-sn", "svc", "--key-file-path", "k"],
        &["delivery-key"],
        &["delivery-key", "destroy", "-sn", "svc"],
        &["delivery-key", "create", "-sn", "svc"],
        &["delivery-key", "create", "-sn", "svc", "--public-key-out", "a", "--fingerprint", &id],
        &["delivery-key", "retire", "-sn", "svc"],
        &["delivery-signer", "fingerprint"],
        &["signer-key", "create", "--private-key-out", "a"],
        &["attach-signature", "--envelope", "a", "--signature", "b"],
        &["attach-signature", "--envelope", "a", "--envelope", "b", "--signature", "c", "--out", "d"],
        &["wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--dek-envelope-stdin"],
        &["wrap", "-kf", "k", "-sn", "svc", "--dek-envelope-file", "a", "--dek-envelope-file", "b"],
        &["wrap", "-kf", "k", "-sn", "svc", "--dek-envelope-file", "a", "--dek-file", "b"],
        &["wrap", "-kf", "k", "-sn", "svc", "--dek-envelope-file"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr_of(&o));
        assert!(stderr_of(&o).contains("Usage:") && stdout_of(&o).is_empty(), "{args:?}");
    }
    assert!(stderr_of(&run(&["seal-dek", "-sn", "svc", "--key-file-path", "k"])).contains("--key-file-path is not valid for `seal-dek`"));
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_delivers_a_dek_in_an_envelope_and_it_unwraps_as_a_plaintext_one_does() {
    let pipeline = Pipeline::new();
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("", &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        // The host: a delivery key, created once.
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let (again, same) = host.create_delivery_key(DELIVERY_SERVICE, "host-again.ek");
        assert_eq!(same, ek_fingerprint, "create returns the key the service has");
        assert_eq!(fs::read(&again).unwrap(), fs::read(&ek).unwrap());
        let taken = run(&["delivery-key", "create", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&ek)]);
        assert!(taken.status.code() == Some(1) && stderr_of(&taken).contains("already exists"), "{}", stderr_of(&taken));
        assert_eq!(mode_of(&host.delivery.path().join(format!("{DELIVERY_SERVICE}.dk"))) & 0o7737, 0o400);

        // The pipeline seals; the host wraps from the envelope.
        let envelope = pipeline.sealed("first.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);
        let from_envelope = host.key("from-envelope.key");
        let wrapped = wrap_envelope_file(&from_envelope, DELIVERY_SERVICE, &envelope, &[]);
        assert_ok(&wrapped, "wrap --dek-envelope-file");
        // The same DEK, delivered in plaintext.
        let from_plaintext = host.key("from-plaintext.key");
        let plain = run_wrap_stdin(&from_plaintext, DELIVERY_SERVICE, &DELIVERY_DEK, &[]);
        assert_ok(&plain, "wrap --dek-stdin");

        // Same output, same file, same DEK.
        let shape = |o: &Output, path: &Path| stdout_of(o).replace(path_str(path), "<key file>");
        assert_eq!(shape(&wrapped, &from_envelope), shape(&plain, &from_plaintext), "wrap prints what it always has");
        assert_eq!(mode_of(&from_envelope), 0o600);
        let (a, b) = (fs::read(&from_envelope).unwrap(), fs::read(&from_plaintext).unwrap());
        assert_eq!(a.len(), b.len());
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &a), (status::OK, DELIVERY_DEK));
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &b), (status::OK, DELIVERY_DEK));
        assert_eq!(open_via_library(&from_envelope).0, status::OK, "hkdfguard_open_file reads it like any key file");
        // Neither the DEK nor anything else secret reaches the terminal.
        for stream in [stdout_of(&wrapped), stderr_of(&wrapped)] {
            assert!(!stream.contains(&STANDARD.encode(DELIVERY_DEK)), "{stream}");
        }

        // Delivered once: a second time it is a replay, and nothing changes.
        let replay = wrap_envelope_file(&from_envelope, DELIVERY_SERVICE, &envelope, &["--force"]);
        assert_refused(&replay, "ENVELOPE_REPLAYED");
        assert_eq!(fs::read(&from_envelope).unwrap(), a, "the key file is untouched");
        assert_refused(&wrap_envelope_file(&host.key("replayed.key"), DELIVERY_SERVICE, &envelope, &[]), "ENVELOPE_REPLAYED");
        assert!(!host.key("replayed.key").exists());
        assert_eq!(mode_of(&host.delivery.path().join(format!("state/{DELIVERY_SERVICE}.state"))), 0o640);

        // --force and --fingerprint mean what they mean for a plaintext DEK.
        std::thread::sleep(std::time::Duration::from_millis(1100)); // a later second: envelopes are delivered in sealing order
        let second_dek = [0xabu8; 32];
        let second = pipeline.sealed("second.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &second_dek);
        let existing = wrap_envelope_file(&from_envelope, DELIVERY_SERVICE, &second, &[]);
        assert!(existing.status.code() == Some(1) && stderr_of(&existing).contains("pass --force"), "{}", stderr_of(&existing));
        let wrong_kek = "22".repeat(32);
        let mismatch = wrap_envelope_file(&from_envelope, DELIVERY_SERVICE, &second, &["--force", "--fingerprint", &wrong_kek]);
        assert!(mismatch.status.code() == Some(1) && stderr_of(&mismatch).contains("fingerprint mismatch"), "{}", stderr_of(&mismatch));
        assert_eq!(fs::read(&from_envelope).unwrap(), a, "nothing was written");
        // ...and an envelope whose key file was not written is not used up.
        let kek_fingerprint = stdout_of(&wrapped).lines().find_map(|l| l.strip_prefix("fingerprint: ")).unwrap()[..64].to_string();
        let forced = wrap_envelope_file(&from_envelope, DELIVERY_SERVICE, &second, &["--force", "--fingerprint", &kek_fingerprint]);
        assert_ok(&forced, "wrap --dek-envelope-file --force --fingerprint");
        assert!(stdout_of(&forced).contains("(confirmed)"));
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &fs::read(&from_envelope).unwrap()), (status::OK, second_dek));

        // From standard input: raw bytes, not base64.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let third = pipeline.sealed("third.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);
        let from_stdin = host.key("from-stdin.key");
        let piped = cli()
            .args(["wrap", "-kf", path_str(&from_stdin), "-sn", DELIVERY_SERVICE, "--dek-envelope-stdin"])
            .stdin(fs::File::open(&third).unwrap())
            .output()
            .unwrap();
        assert_ok(&piped, "wrap --dek-envelope-stdin");
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &fs::read(&from_stdin).unwrap()), (status::OK, DELIVERY_DEK));
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_an_envelope_with_its_reason_and_leaves_the_key_file_alone() {
    let (pipeline, stranger) = (Pipeline::new(), Pipeline::new());
    let other_service = "com.example.delivery.other";
    let host = DeliveryHost::new(&[DELIVERY_SERVICE, other_service, "com.example.delivery.nokey"]);
    let pins = [(DELIVERY_SERVICE, pipeline.fingerprint.as_str()), ("com.example.delivery.nokey", pipeline.fingerprint.as_str())];
    with_policy(&host.policy("max_envelope_lifetime_seconds = 60", &pins), || {
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let (other_ek, other_fingerprint) = host.create_delivery_key(other_service, "other.ek");
        // The key file every refusal must leave exactly as it was.
        let key_file = host.key("existing.key");
        assert_ok(&run_wrap_stdin(&key_file, DELIVERY_SERVICE, &[7u8; 32], &[]), "wrap --dek-stdin");
        let before = fs::read(&key_file).unwrap();
        let seal = |p: &Pipeline, name: &str, service: &str, ek: &Path, fingerprint: &str, lifetime: &str| {
            assert_ok(&p.seal(name, service, ek, fingerprint, lifetime, &DELIVERY_DEK), "seal-dek");
            p.path(name)
        };

        let good = seal(&pipeline, "good", DELIVERY_SERVICE, &ek, &ek_fingerprint, "60");
        let truncated = pipeline.path("truncated");
        fs::write(&truncated, &fs::read(&good).unwrap()[..5000]).unwrap();
        let mut tampered_bytes = fs::read(&good).unwrap();
        tampered_bytes[4000] ^= 1;
        let tampered = pipeline.path("tampered");
        fs::write(&tampered, tampered_bytes).unwrap();
        let vector_ek = pipeline.path("vector.ek");
        fs::write(&vector_ek, unhex(&delivery_vector("ek"))).unwrap();
        // As old as the policy allows none to be, with an hour of its own
        // left: its times rewritten, and signed again.
        let mut aged_bytes = fs::read(&good).unwrap();
        aged_bytes.truncate(aged_bytes.len() - 4627);
        let times = 8 + DELIVERY_SERVICE.len() + 32 + 2592 + 16;
        aged_bytes[times..times + 8].copy_from_slice(&(unix_now() - 60).to_le_bytes());
        aged_bytes[times + 8..times + 16].copy_from_slice(&(unix_now() + 3600).to_le_bytes());
        let aged = pipeline.path("aged");
        fs::write(&aged, pipeline.sign(b"hkdfguard-dek-delivery-v1\0", aged_bytes)).unwrap();

        let cases = [
            ("ENVELOPE_MALFORMED", truncated, DELIVERY_SERVICE),
            ("ENVELOPE_WRONG_SERVICE", seal(&pipeline, "other-service", other_service, &other_ek, &other_fingerprint, "60"), DELIVERY_SERVICE),
            ("ENVELOPE_WRONG_DELIVERY_KEY", seal(&pipeline, "other-key", DELIVERY_SERVICE, &vector_ek, &delivery_vector("id"), "60"), DELIVERY_SERVICE),
            ("ENVELOPE_SIGNER_UNTRUSTED", seal(&stranger, "stranger", DELIVERY_SERVICE, &ek, &ek_fingerprint, "60"), DELIVERY_SERVICE),
            ("ENVELOPE_SIGNATURE_INVALID", tampered, DELIVERY_SERVICE),
            ("ENVELOPE_EXPIRED", aged, DELIVERY_SERVICE),
            // Pinned, with a KEK, and no delivery key.
            ("DELIVERY_KEY_NOT_FOUND", seal(&pipeline, "no-key", "com.example.delivery.nokey", &vector_ek, &delivery_vector("id"), "60"), "com.example.delivery.nokey"),
            // A service with no pinned signer accepts no envelope.
            ("ENVELOPE_SIGNER_UNTRUSTED", seal(&pipeline, "unpinned", other_service, &other_ek, &other_fingerprint, "60"), other_service),
        ];
        for (reason, envelope, service) in &cases {
            let refused = wrap_envelope_file(&key_file, service, envelope, &["--force"]);
            assert_refused(&refused, reason);
            assert!(stdout_of(&refused).is_empty(), "{reason}: nothing on stdout");
            assert!(stderr_of(&refused).contains("nothing was written"), "{reason}: {}", stderr_of(&refused));
            assert_eq!(fs::read(&key_file).unwrap(), before, "{reason}: the key file is untouched");
            let fresh = host.key(&format!("{reason}-{service}.key"));
            assert_eq!(wrap_envelope_file(&fresh, service, envelope, &[]).status.code(), Some(1));
            assert!(!fresh.exists(), "{reason}: no key file is created");
        }
        assert!(!host.delivery.path().join(format!("state/{DELIVERY_SERVICE}.state")).exists(), "a refused envelope is not recorded");

        // An envelope file that is a symlink, or not a regular file.
        let link = pipeline.path("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let through_link = wrap_envelope_file(&host.key("link.key"), DELIVERY_SERVICE, &link, &[]);
        assert!(through_link.status.code() == Some(1) && stderr_of(&through_link).contains("symlink"), "{}", stderr_of(&through_link));
        assert_eq!(wrap_envelope_file(&host.key("dir.key"), DELIVERY_SERVICE, pipeline.dir.path(), &[]).status.code(), Some(1));

        // And the good one is still good.
        assert_ok(&wrap_envelope_file(&host.key("good.key"), DELIVERY_SERVICE, &good, &[]), "wrap --dek-envelope-file");
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_protects_a_sealed_secret_as_it_does_a_plaintext_one() {
    let pipeline = Pipeline::new();
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("", &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        let (ek, _) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let now = unix_now();
        let seal = |file: &str, name: &str, secret: &[u8], created_at: u64| {
            pipeline.sealed_secret(file, DELIVERY_SERVICE, name, secret, &ek, (created_at, now + 600))
        };
        let opened = |wrapped: &[u8], name: &str| unwrap_secret_via_library(DELIVERY_SERVICE, name, wrapped);

        // To a key file, which the application's own calls open.
        let cert = seal("cert.sealed", "ssl.certificate", b"pkcs12 passphrase\n", now - 5);
        let key_file = host.key("cert.pass");
        let done = protect_envelope(DELIVERY_SERVICE, "ssl.certificate", &cert, &["-kf", path_str(&key_file)]);
        assert_ok(&done, "protect --secret-envelope-file");
        assert_eq!(mode_of(&key_file), 0o600);
        let path = CString::new(path_str(&key_file)).unwrap();
        let (mut wrapped, mut len) = ([0u8; 510], 510 as c_int);
        assert_eq!(hkdfguard_open_secret_file(path.as_ptr(), wrapped.as_mut_ptr(), &mut len), status::OK);
        let secret = (status::OK, b"pkcs12 passphrase\n".to_vec());
        assert_eq!(opened(&wrapped[..len as usize], "ssl.certificate"), secret, "the newline was sealed, and is kept");
        assert_eq!(opened(&wrapped[..len as usize], "vault.password").0, status::PAYLOAD_AUTH_FAILED);
        for output in [stdout_of(&done), stderr_of(&done)] {
            assert!(!output.contains("passphrase"), "{output}");
        }

        // An existing key file: not without --force, and that refusal
        // leaves the sealed secret deliverable. So does a wrong --fingerprint.
        let before = fs::read(&key_file).unwrap();
        let next = seal("next.sealed", "ssl.certificate", b"next", now - 4);
        let to_key_file = ["-kf", path_str(&key_file), "--force"];
        assert_eq!(protect_envelope(DELIVERY_SERVICE, "ssl.certificate", &next, &to_key_file[..2]).status.code(), Some(1));
        let wrong = ["-kf", path_str(&key_file), "--force", "--fingerprint", &"ab".repeat(32)];
        assert_eq!(protect_envelope(DELIVERY_SERVICE, "ssl.certificate", &next, &wrong).status.code(), Some(1));
        assert_eq!(fs::read(&key_file).unwrap(), before);
        assert_ok(&protect_envelope(DELIVERY_SERVICE, "ssl.certificate", &next, &to_key_file), "protect --force");
        assert_ne!(fs::read(&key_file).unwrap(), before);
        // Once only, and never the older one again.
        for replay in [&next, &cert] {
            let before = fs::read(&key_file).unwrap();
            assert_refused(&protect_envelope(DELIVERY_SERVICE, "ssl.certificate", replay, &to_key_file), "ENVELOPE_REPLAYED");
            assert_eq!(fs::read(&key_file).unwrap(), before);
        }

        // From standard input to standard output, under another name whose
        // order is its own; 256 bytes that end in zeros.
        let long = [&[b'x'; 250][..], &[0; 6]].concat();
        let vault = seal("vault.sealed", "vault.password", &long, now - 60);
        let printed = cli()
            .args(["protect", "-sn", DELIVERY_SERVICE, "-sid", "vault.password", "--secret-envelope-stdin", "--stdout"])
            .stdin(Stdio::from(fs::File::open(&vault).unwrap()))
            .output()
            .unwrap();
        assert_ok(&printed, "protect --secret-envelope-stdin --stdout");
        let payload = STANDARD.decode(stdout_of(&printed).trim_end()).expect("the base64 payload, as for a plaintext secret");
        assert_eq!(opened(&payload, "vault.password"), (status::OK, long));
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_a_sealed_secret_with_its_reason_and_leaves_the_key_file_alone() {
    let (pipeline, stranger) = (Pipeline::new(), Pipeline::new());
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("max_envelope_lifetime_seconds = 120", &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let vector_ek = pipeline.path("vector.ek");
        fs::write(&vector_ek, unhex(&delivery_vector("ek"))).unwrap();
        let key_file = host.key("existing.pass");
        assert_ok(&run_protect_stdin(DELIVERY_SERVICE, "pw", b"before", &["-kf", path_str(&key_file)]), "protect --secret-stdin");
        let before = fs::read(&key_file).unwrap();
        let now = unix_now();
        let seal = |p: &Pipeline, file: &str, service: &str, name: &str, ek: &Path, age: u64, expires_at: u64| {
            p.sealed_secret(file, service, name, b"hunter2", ek, (now - age, expires_at))
        };
        let good = seal(&pipeline, "good", DELIVERY_SERVICE, "pw", &ek, 1, now + 600);
        let mut bytes = fs::read(&good).unwrap();
        bytes[4000] ^= 1;
        let tampered = pipeline.path("tampered");
        fs::write(&tampered, bytes).unwrap();
        let too_long = pipeline.path("too-long");
        fs::write(&too_long, vec![b'H'; 20_000]).unwrap();
        let envelope = pipeline.sealed("dek.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);

        for (reason, sealed) in [
            ("ENVELOPE_MALFORMED", &too_long),
            ("ENVELOPE_MALFORMED", &envelope),
            ("ENVELOPE_WRONG_SERVICE", &seal(&pipeline, "svc", "com.example.delivery.other", "pw", &ek, 1, now + 600)),
            ("ENVELOPE_WRONG_SECRET", &seal(&pipeline, "name", DELIVERY_SERVICE, "pw2", &ek, 1, now + 600)),
            ("ENVELOPE_WRONG_DELIVERY_KEY", &seal(&pipeline, "key", DELIVERY_SERVICE, "pw", &vector_ek, 1, now + 600)),
            ("ENVELOPE_SIGNER_UNTRUSTED", &seal(&stranger, "stranger", DELIVERY_SERVICE, "pw", &ek, 1, now + 600)),
            ("ENVELOPE_SIGNATURE_INVALID", &tampered),
            ("ENVELOPE_EXPIRED", &seal(&pipeline, "expired", DELIVERY_SERVICE, "pw", &ek, 60, now)),
            ("ENVELOPE_EXPIRED", &seal(&pipeline, "old", DELIVERY_SERVICE, "pw", &ek, 120, now + 6000)),
        ] {
            let refused = protect_envelope(DELIVERY_SERVICE, "pw", sealed, &["-kf", path_str(&key_file), "--force"]);
            assert_refused(&refused, reason);
            assert!(stdout_of(&refused).is_empty() && stderr_of(&refused).contains("nothing was written"), "{}", stderr_of(&refused));
            assert_eq!(fs::read(&key_file).unwrap(), before, "{reason}: the key file is untouched");
        }
        assert!(!host.delivery.path().join(format!("state/{DELIVERY_SERVICE}@pw.state")).exists(), "a refused one is not recorded");

        // Each file given to the other command: the refusal says which to use.
        let misplaced = protect_envelope(DELIVERY_SERVICE, "pw", &envelope, &["--stdout"]);
        assert!(stderr_of(&misplaced).contains("wrap --dek-envelope-file"), "{}", stderr_of(&misplaced));
        let misplaced = wrap_envelope_file(&host.key("dek.key"), DELIVERY_SERVICE, &good, &[]);
        assert_refused(&misplaced, "ENVELOPE_MALFORMED");
        assert!(stderr_of(&misplaced).contains("protect --secret-envelope-file"), "{}", stderr_of(&misplaced));

        assert_ok(&protect_envelope(DELIVERY_SERVICE, "pw", &good, &["-kf", path_str(&key_file), "--force"]), "the good one");
        let link = pipeline.path("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(stderr_of(&protect_envelope(DELIVERY_SERVICE, "pw", &link, &["--stdout"])).contains("symlink"));

        // attach-signature completes one, and says which bytes it wants.
        let signed = fs::read(&good).unwrap();
        let (body, signature) = signed.split_at(signed.len() - 4627);
        let (body_file, signature_file, out) = (pipeline.path("body"), pipeline.path("sig"), pipeline.path("completed"));
        fs::write(&body_file, body).unwrap();
        fs::write(&signature_file, signature).unwrap();
        let attached =
            run(&["attach-signature", "--envelope", path_str(&body_file), "--signature", path_str(&signature_file), "--out", path_str(&out)]);
        assert_ok(&attached, "attach-signature");
        assert_eq!(fs::read(&out).unwrap(), signed);
    });
    for args in [
        &["protect", "-sn", "s", "-sid", "n", "--stdout", "--secret-envelope-stdin", "--base64"][..],
        &["protect", "-sn", "s", "-sid", "n", "--stdout", "--secret-envelope-stdin", "--secret-stdin"],
        &["protect", "-sn", "s", "-sid", "n", "--stdout", "--secret-envelope-stdin", "--secret-envelope-file", "f"],
        &["protect", "-sn", "s", "-sid", "n", "--stdout", "--secret-envelope-file"],
        &["wrap", "-sn", "s", "-kf", "k", "--secret-envelope-stdin"],
    ] {
        assert_eq!(run(args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_a_plaintext_secret_where_the_policy_requires_a_sealed_one_before_reading_it() {
    let pipeline = Pipeline::new();
    let free_service = "com.example.delivery.free";
    let host = DeliveryHost::new(&[DELIVERY_SERVICE, free_service]);
    let line = format!("require_signed_secrets = [\"{DELIVERY_SERVICE}\"]");
    with_policy(&host.policy(&line, &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        // As for `wrap`: a pipe nobody writes to or closes.
        let mut child = cli()
            .args(["protect", "-sn", "Com.Example.Delivery", "-sid", "pw", "--secret-stdin", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let held_open = child.stdin.take().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "protect read the secret it must refuse");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(held_open);
        let refused = child.wait_with_output().unwrap();
        assert_refused(&refused, "SIGNED_DELIVERY_REQUIRED");
        assert!(stderr_of(&refused).contains("require_signed_secrets") && refused.stdout.is_empty(), "{}", stderr_of(&refused));
        // Its DEK, and another service's secret: as before.
        assert_ok(&run_wrap_stdin(&host.key("dek.key"), DELIVERY_SERVICE, &DELIVERY_DEK, &[]), "wrap --dek-stdin");
        assert_ok(&run_protect_stdin(free_service, "pw", b"x", &["--stdout"]), "protect for another service");
        let (ek, _) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let sealed = pipeline.sealed_secret("s", DELIVERY_SERVICE, "pw", b"x", &ek, (unix_now(), unix_now() + 60));
        assert_ok(&protect_envelope(DELIVERY_SERVICE, "pw", &sealed, &["--stdout"]), "protect --secret-envelope-file");
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_a_plaintext_dek_where_the_policy_requires_an_envelope_before_reading_it() {
    let pipeline = Pipeline::new();
    let free_service = "com.example.delivery.free";
    let host = DeliveryHost::new(&[DELIVERY_SERVICE, free_service]);
    let pins = [(DELIVERY_SERVICE, pipeline.fingerprint.as_str())];

    // Before the setting: a key file, by plaintext delivery.
    let key_file = host.key("existing.key");
    with_policy(&host.policy("", &pins), || {
        assert_ok(&run_wrap_stdin(&key_file, DELIVERY_SERVICE, &[7u8; 32], &[]), "wrap --dek-stdin");
    });
    let before = fs::read(&key_file).unwrap();

    with_policy(&host.policy(&format!("require_signed_delivery = [\"{DELIVERY_SERVICE}\"]"), &pins), || {
        // Standard input is a pipe nobody writes to or closes: a tool that
        // read it would wait for ever. It must refuse without reading.
        let mut child = cli()
            .args(["wrap", "-kf", path_str(&key_file), "-sn", "Com.Example.Delivery", "--dek-stdin", "--force"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let held_open = child.stdin.take().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "wrap is waiting on standard input: it read the DEK it must refuse");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(held_open);
        let refused = child.wait_with_output().unwrap();
        assert_refused(&refused, "SIGNED_DELIVERY_REQUIRED");
        for needle in [DELIVERY_SERVICE, "require_signed_delivery", "--dek-envelope-stdin", "--dek-envelope-file"] {
            assert!(stderr_of(&refused).contains(needle), "{needle}: {}", stderr_of(&refused));
        }
        assert!(!stderr_of(&refused).contains("Usage:"), "an ordinary failure, not a usage error");
        assert_eq!(fs::read(&key_file).unwrap(), before, "the existing key file is left exactly as it was");

        // --dek-file: the DEK file is not opened, and the key file's
        // folder not looked at -- neither exists.
        let nowhere = host.key("no-such-folder/key");
        let refused = cli()
            .args(["wrap", "-kf", path_str(&nowhere), "-sn", DELIVERY_SERVICE, "--dek-file", "/nonexistent/dek"])
            .output()
            .unwrap();
        assert_refused(&refused, "SIGNED_DELIVERY_REQUIRED");

        // A service the setting does not name: exactly as before.
        let free = run_wrap_stdin(&host.key("free.key"), free_service, &DELIVERY_DEK, &[]);
        assert_ok(&free, "wrap --dek-stdin for another service");
        assert!(!stderr_of(&free).contains("envelope") && !stderr_of(&free).contains("deprecated"), "no extra output: {}", stderr_of(&free));
        assert_eq!(unwrap_via_library(free_service, &fs::read(host.key("free.key")).unwrap()), (status::OK, DELIVERY_DEK));

        // For the service it names, an envelope works as for any other...
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let envelope = pipeline.sealed("dek.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);
        assert_ok(&wrap_envelope_file(&key_file, DELIVERY_SERVICE, &envelope, &["--force"]), "wrap --dek-envelope-file");
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &fs::read(&key_file).unwrap()), (status::OK, DELIVERY_DEK));
        // ...and an application calling the C ABI is not bound by it.
        let service = CString::new(DELIVERY_SERVICE).unwrap();
        let mut out = [0u8; 512];
        let mut out_len = out.len() as c_int;
        assert_eq!(hkdfguard::hkdfguard_wrap_dek(service.as_ptr(), DELIVERY_DEK.as_ptr(), 32, out.as_mut_ptr(), &mut out_len), status::OK);
    });

    // `true` covers every service.
    with_policy(&host.policy("require_signed_delivery = true", &pins), || {
        for service in [DELIVERY_SERVICE, free_service] {
            assert_refused(&run_wrap_stdin(&host.key("all.key"), service, &DELIVERY_DEK, &[]), "SIGNED_DELIVERY_REQUIRED");
        }
        assert!(!host.key("all.key").exists());
    });
    // Requiring it for a service with no pinned signer is an invalid policy: every call fails.
    with_policy(&host.policy(&format!("require_signed_delivery = [\"{free_service}\"]"), &pins), || {
        let refused = run_wrap_stdin(&host.key("invalid.key"), DELIVERY_SERVICE, &DELIVERY_DEK, &[]);
        assert_eq!(refused.status.code(), Some(1));
        assert!(stderr_of(&refused).contains(free_service) && stderr_of(&refused).contains("pinned_signers"), "{}", stderr_of(&refused));
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rotates_and_retires_a_delivery_key() {
    let pipeline = Pipeline::new();
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("", &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        // No KEK, no delivery key.
        let no_kek = run(&["delivery-key", "create", "-sn", "com.example.delivery.nokek", "--public-key-out", path_str(&host.key("nokek.ek"))]);
        assert_refused(&no_kek, "KEK_NOT_FOUND");
        assert!(!host.key("nokek.ek").exists());

        let (old_ek, old) = host.create_delivery_key(DELIVERY_SERVICE, "old.ek");
        let new_ek = host.key("new.ek");
        let rotated = run(&["delivery-key", "rotate", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&new_ek)]);
        assert_ok(&rotated, "delivery-key rotate");
        let new = stdout_of(&rotated).trim_end().to_string();
        assert!(is_fingerprint(&new) && new != old, "stdout is the new fingerprint: {:?}", stdout_of(&rotated));
        assert!(stderr_of(&rotated).contains(&old), "the previous key's fingerprint: {}", stderr_of(&rotated));
        assert!(stderr_of(&rotated).contains(&format!("delivery-key retire --service-name {DELIVERY_SERVICE} --fingerprint {old}")));
        assert_eq!(fs::read(&new_ek).unwrap().len(), 1568);

        // show reveals each key again, and changes nothing: to a file with
        // the fingerprint on stdout, or as base64 on stdout.
        let shown = host.key("shown.ek");
        let to_file = run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&shown)]);
        assert_ok(&to_file, "delivery-key show");
        assert_eq!(stdout_of(&to_file), format!("{new}\n"), "stdout is the fingerprint and nothing else");
        assert_eq!((fs::read(&shown).unwrap(), mode_of(&shown)), (fs::read(&new_ek).unwrap(), 0o644));
        let taken = run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&shown)]);
        assert!(taken.status.code() == Some(1) && stderr_of(&taken).contains("already exists"), "{}", stderr_of(&taken));
        let previous = run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE, "--stdout", "--previous"]);
        assert_ok(&previous, "delivery-key show --stdout --previous");
        assert_eq!(STANDARD.decode(stdout_of(&previous).trim_end()).unwrap(), fs::read(&old_ek).unwrap(), "stdout is the key, base64");
        assert!(stderr_of(&previous).contains(&old) && stderr_of(&previous).contains("previous"), "{}", stderr_of(&previous));
        let current = run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE, "--stdout"]);
        assert_eq!(STANDARD.decode(stdout_of(&current).trim_end()).unwrap(), fs::read(&new_ek).unwrap());
        assert_refused(&run(&["delivery-key", "show", "-sn", "com.example.delivery.nokek", "--stdout"]), "DELIVERY_KEY_NOT_FOUND");
        assert_eq!(run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE]).status.code(), Some(2));

        // In-flight deliveries survive the rotation: both keys are accepted.
        let to_old = pipeline.sealed("to-old", DELIVERY_SERVICE, &old_ek, &old, &DELIVERY_DEK);
        assert_ok(&wrap_envelope_file(&host.key("old.key"), DELIVERY_SERVICE, &to_old, &[]), "an envelope to the previous key");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let to_new = pipeline.sealed("to-new", DELIVERY_SERVICE, &new_ek, &new, &DELIVERY_DEK);
        assert_ok(&wrap_envelope_file(&host.key("new.key"), DELIVERY_SERVICE, &to_new, &[]), "an envelope to the current key");

        // One previous key at most; the current key is never retired.
        let second = run(&["delivery-key", "rotate", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&host.key("third.ek"))]);
        assert_eq!(second.status.code(), Some(1));
        assert!(stderr_of(&second).contains("retire") && !host.key("third.ek").exists(), "{}", stderr_of(&second));
        let current = run(&["delivery-key", "retire", "-sn", DELIVERY_SERVICE, "--fingerprint", &new]);
        assert!(current.status.code() == Some(1) && stderr_of(&current).contains("current delivery key"), "{}", stderr_of(&current));

        let retired = run(&["delivery-key", "retire", "-sn", DELIVERY_SERVICE, "-fp", &old]);
        assert_ok(&retired, "delivery-key retire");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let late = pipeline.sealed("late-to-old", DELIVERY_SERVICE, &old_ek, &old, &DELIVERY_DEK);
        assert_refused(&wrap_envelope_file(&host.key("late.key"), DELIVERY_SERVICE, &late, &[]), "ENVELOPE_WRONG_DELIVERY_KEY");
        assert_refused(&run(&["delivery-key", "retire", "-sn", DELIVERY_SERVICE, "-fp", &old]), "DELIVERY_KEY_NOT_FOUND");
        assert_refused(&run(&["delivery-key", "show", "-sn", DELIVERY_SERVICE, "--stdout", "--previous"]), "DELIVERY_KEY_NOT_FOUND");
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn two_processes_delivering_one_envelope_at_once_and_exactly_one_succeeds() {
    let pipeline = Pipeline::new();
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("", &[(DELIVERY_SERVICE, &pipeline.fingerprint)]), || {
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let envelope = pipeline.sealed("dek.envelope", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);
        let children: Vec<_> = (0..4)
            .map(|n| {
                cli()
                    .args(["wrap", "-kf", path_str(&host.key(&format!("racer-{n}.key"))), "-sn", DELIVERY_SERVICE])
                    .args(["--dek-envelope-file", path_str(&envelope)])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let outputs: Vec<Output> = children.into_iter().map(|c| c.wait_with_output().unwrap()).collect();
        let winners: Vec<usize> = (0..4).filter(|&n| outputs[n].status.success()).collect();
        assert_eq!(winners.len(), 1, "{:?}", outputs.iter().map(stderr_of).collect::<Vec<_>>());
        for (n, output) in outputs.iter().enumerate() {
            let key_file = host.key(&format!("racer-{n}.key"));
            if n == winners[0] {
                assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &fs::read(&key_file).unwrap()), (status::OK, DELIVERY_DEK));
            } else {
                assert_refused(output, "ENVELOPE_REPLAYED");
                assert!(!key_file.exists());
            }
        }
    });
}

// A build without the `delivery` feature still knows every command and
// flag of envelope delivery, and fails each with DELIVERY_UNSUPPORTED:
// exit 1, never a usage error.
#[test]
#[cfg(not(feature = "delivery"))]
fn without_the_delivery_feature_every_delivery_command_is_unsupported() {
    let dir = tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    fs::write(file("ek"), [0u8; 1568]).unwrap();
    fs::write(file("pub"), [0u8; 2592]).unwrap();
    fs::write(file("unsigned"), [0u8; 4300]).unwrap();
    fs::write(file("sig"), [0u8; 4627]).unwrap();
    let fingerprint = "00".repeat(32);
    let (ek, public, unsigned, signature) = (file("ek"), file("pub"), file("unsigned"), file("sig"));
    let (out_a, out_b) = (file("out-a"), file("out-b"));
    for args in [
        &["delivery-key", "create", "-sn", "svc", "--public-key-out", path_str(&out_a)][..],
        &["delivery-key", "rotate", "-sn", "svc", "--public-key-out", path_str(&out_a)],
        &["delivery-key", "retire", "-sn", "svc", "-fp", &fingerprint],
        &["delivery-key", "show", "-sn", "svc", "--stdout"],
        &["delivery-signer", "fingerprint", "--public-key", path_str(&public)],
        &["signer-key", "create", "--private-key-out", path_str(&out_a), "--public-key-out", path_str(&out_b)],
        &["attach-signature", "--envelope", path_str(&unsigned), "--signature", path_str(&signature), "--out", path_str(&out_a)],
    ] {
        let o = run(args);
        assert_refused(&o, "DELIVERY_UNSUPPORTED");
        assert!(stderr_of(&o).contains("`delivery` feature"), "{args:?}: {}", stderr_of(&o));
    }
    assert!(!out_a.exists() && !out_b.exists(), "nothing is written");
    // The flags are recognized: a second source is still a usage error.
    assert_eq!(run(&["wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--dek-envelope-stdin"]).status.code(), Some(2));
    let _ = ek;
}

#[test]
#[serial]
#[cfg(not(feature = "delivery"))]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn without_the_delivery_feature_plaintext_wrap_works_and_an_envelope_is_unsupported() {
    with_provisioned_external_secret("com.example.nodelivery", || {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("wrapped.key");
        assert!(run_wrap_stdin(&key_path, "com.example.nodelivery", &[1u8; 32], &[]).status.success());
        let envelope = dir.path().join("envelope");
        fs::write(&envelope, [0u8; 9000]).unwrap();
        let o = cli()
            .args(["wrap", "-kf", dir.path().join("other.key").to_str().unwrap(), "-sn", "com.example.nodelivery"])
            .args(["--dek-envelope-file", envelope.to_str().unwrap()])
            .output()
            .unwrap();
        assert_refused(&o, "DELIVERY_UNSUPPORTED");
        assert!(!dir.path().join("other.key").exists());
        // So for `protect`.
        assert!(run_protect_stdin("com.example.nodelivery", "pw", b"x", &["--stdout"]).status.success());
        let sealed = envelope.to_str().unwrap();
        let o = run(&["protect", "-sn", "com.example.nodelivery", "-sid", "pw", "--stdout", "--secret-envelope-file", sealed]);
        assert_refused(&o, "DELIVERY_UNSUPPORTED");
        assert!(o.stdout.is_empty());
    });
    // A policy that requires signed delivery is invalid in this build.
    let dir = tempdir().unwrap();
    let policy = format!(
        "{}[delivery]\nrequire_signed_delivery = true\n[delivery.pinned_signers]\n\"com.example.nodelivery\" = [\"{}\"]\n",
        external_secret_policy(dir.path()),
        "ab".repeat(32)
    );
    with_policy(&policy, || {
        let o = run_wrap_stdin(&dir.path().join("k"), "com.example.nodelivery", &[1u8; 32], &[]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr_of(&o).contains("policy"), "{}", stderr_of(&o));
    });
}

// An envelope is binary: typed or pasted at a terminal it could only be
// garbage, so a terminal on standard input is refused before it is read.
#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_refuses_to_read_an_envelope_from_a_terminal() {
    use std::os::fd::FromRawFd;
    let (mut controller, mut device) = (-1, -1);
    // SAFETY: openpty writes two descriptors into the given ints; the rest are optional (NULL).
    let rc = unsafe { libc::openpty(&mut controller, &mut device, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
    assert_eq!(rc, 0, "no pseudo-terminal available: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors were just returned by openpty and are owned here.
    let (controller, device) = unsafe { (fs::File::from_raw_fd(controller), fs::File::from_raw_fd(device)) };
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    with_policy(&host.policy("", &[]), || {
        let key_path = host.key("terminal.key");
        let output = cli()
            .args(["wrap", "-kf", path_str(&key_path), "-sn", DELIVERY_SERVICE, "--dek-envelope-stdin"])
            .stdin(Stdio::from(device))
            .output()
            .unwrap();
        drop(controller);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr_of(&output).contains("interactive terminal") && stderr_of(&output).contains("--dek-envelope-file"), "{}", stderr_of(&output));
        assert!(!key_path.exists(), "nothing written");
    });
}

#[test]
#[serial]
#[cfg(feature = "delivery")]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_reports_what_the_host_could_not_do_for_a_delivery() {
    let pipeline = Pipeline::new();
    let host = DeliveryHost::new(&[DELIVERY_SERVICE]);
    let pins = [(DELIVERY_SERVICE, pipeline.fingerprint.as_str())];

    // No delivery directory: the library's own sentence, and its code.
    let nowhere = host.policy("", &pins).replace(path_str(host.delivery.path()), path_str(&host.delivery.path().join("not-here")));
    with_policy(&nowhere, || {
        let refused = run(&["delivery-key", "create", "-sn", DELIVERY_SERVICE, "--public-key-out", path_str(&host.key("nowhere.ek"))]);
        assert_refused(&refused, "PROVIDER_ERROR");
        assert!(stderr_of(&refused).contains("could not create a delivery key") && stderr_of(&refused).contains("install -d -m 0750"), "{}", stderr_of(&refused));
        assert!(!host.key("nowhere.ek").exists());
    });

    with_policy(&host.policy("", &pins), || {
        let (ek, ek_fingerprint) = host.create_delivery_key(DELIVERY_SERVICE, "host.ek");
        let first = pipeline.sealed("first", DELIVERY_SERVICE, &ek, &ek_fingerprint, &DELIVERY_DEK);
        assert_ok(&wrap_envelope_file(&host.key("first.key"), DELIVERY_SERVICE, &first, &[]), "wrap --dek-envelope-file");

        // The key file is written, and then the envelope can't be
        // recorded: exit 1, saying both, and the key file stays.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let second = pipeline.sealed("second", DELIVERY_SERVICE, &ek, &ek_fingerprint, &[0x5a; 32]);
        let state = host.delivery.path().join("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();
        let unrecorded = wrap_envelope_file(&host.key("second.key"), DELIVERY_SERVICE, &second, &[]);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(unrecorded.status.code(), Some(1), "{}", stderr_of(&unrecorded));
            assert!(stderr_of(&unrecorded).contains("the wrapped key was written to") && stderr_of(&unrecorded).contains("was not recorded as accepted"), "{}", stderr_of(&unrecorded));
            assert!(stdout_of(&unrecorded).is_empty());
        }
        assert_eq!(unwrap_via_library(DELIVERY_SERVICE, &fs::read(host.key("second.key")).unwrap()), (status::OK, [0x5a; 32]));

        // The service's KEK is gone: its delivery key can no longer be
        // opened, and the provider's own reason is given.
        // (A fresh envelope: as root the read-only state directory above
        // stops nothing, and the second one was recorded after all.)
        let third = pipeline.sealed("third", DELIVERY_SERVICE, &ek, &ek_fingerprint, &[0x5b; 32]);
        fs::remove_file(host.secrets.path().join(DELIVERY_SERVICE)).unwrap();
        let no_kek = wrap_envelope_file(&host.key("third.key"), DELIVERY_SERVICE, &third, &[]);
        assert_refused(&no_kek, "PROVIDER_ERROR");
        assert!(stderr_of(&no_kek).contains("no secret file provisioned for this service"), "{}", stderr_of(&no_kek));
        assert!(!host.key("third.key").exists());
    });
}

// ---------------------------------------------------------------------
// `rewrap` (docs/specs/aead-sessions-v1.md §17.6, §17.8 "CLI rewrap").
// ---------------------------------------------------------------------

fn run_rewrap(args: &[&str]) -> Output {
    cli().arg("rewrap").args(args).output().expect("failed to run hkdfguard rewrap")
}

// The payload's dek_created_at (offset 48 + key_id_len, little-endian u64).
fn dek_created_at(payload: &[u8]) -> u64 {
    let n = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    u64::from_le_bytes(payload[48 + n..56 + n].try_into().unwrap())
}

// Names in `dir` other than `expected`: a temporary file left behind.
fn leftovers(dir: &Path, expected: &[&str]) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| !expected.contains(&n.as_str()))
        .collect()
}

#[test]
fn cli_rewrap_usage_errors_exit_2() {
    let (fp, short, not_hex) = ("ab".repeat(32), "ab".repeat(31), "zz".repeat(32));
    for args in [
        &[][..],
        &["-sn", "com.example.rewrap"][..],
        &["-kf", "x.key"][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "-kf", "y.key"][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--force"][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--dek-stdin"][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--group", "g"][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--unknown"][..],
        &["-kf", "-sn", "com.example.rewrap"][..],
        // --fingerprint at most once, and 64 hex characters (F1).
        &["-kf", "x.key", "-sn", "com.example.rewrap", "-fp", fp.as_str(), "-fp", fp.as_str()][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--fingerprint", short.as_str()][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--fingerprint", not_hex.as_str()][..],
        &["-kf", "x.key", "-sn", "com.example.rewrap", "--fingerprint"][..],
    ] {
        let out = run_rewrap(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr_of(&out));
        assert!(stderr_of(&out).contains("rewrap --key-file-path|-kf <path> --service-name|-sn <name>"), "usage printed");
    }
    let help = run_rewrap(&["--help"]);
    assert!(help.status.success());
}

// The KEK fingerprint a payload names: its last 32 bytes.
fn payload_fp(payload: &[u8]) -> String {
    payload[payload.len() - 32..].iter().map(|b| format!("{b:02x}")).collect()
}

// `rewrap`, with the library's audit records sent to a socket this test
// binds instead of /dev/log (HKDFGUARD_TEST_AUDIT_SOCKET, honored only by
// a --cfg hkdfguard_test_paths build). Returns the run and every record
// it wrote.
fn run_rewrap_audited(args: &[&str]) -> (Output, Vec<String>) {
    use std::os::unix::net::UnixDatagram;
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("audit.sock");
    let socket = UnixDatagram::bind(&socket_path).expect("bind the audit socket (path too long for sun_path?)");
    socket.set_nonblocking(true).unwrap();
    let out = cli()
        .arg("rewrap")
        .args(args)
        .env("HKDFGUARD_TEST_AUDIT_SOCKET", &socket_path)
        .output()
        .expect("failed to run hkdfguard rewrap");
    let mut records = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(n) = socket.recv(&mut buf) {
        records.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    (out, records)
}

fn with_event(records: &[String], event: u32) -> Vec<&String> {
    let tag = format!("event={event} ");
    records.iter().filter(|r| r.contains(&tag)).collect()
}

// A key file's bytes and identity, to show a command left it alone.
fn snapshot(path: &Path) -> (Vec<u8>, u64, u32) {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).unwrap();
    (fs::read(path).unwrap(), meta.ino(), meta.mode() & 0o7777)
}

// A service whose KEK moves from an external secret to a SoftHSM2 token,
// for the `rewrap` cases that need the KEK to change: a key file wrapped
// under the external secret, and a policy that resolves the service to the
// token while still unwrapping what the external secret wrapped. Needs
// HKDFGUARD_TEST_PKCS11_MODULE / _PIN_FILE (token label hkdfguard-test,
// SOFTHSM2_CONF set) and a build with `--features pkcs11`; reports itself
// skipped without them.
struct KekMove {
    service: String,
    mount: PathBuf,
    pkcs11: String,
    // The token's fingerprint for the service, as `provision` printed it.
    new_fp: String,
    _dirs: Vec<tempfile::TempDir>,
}

impl KekMove {
    fn new(name: &str) -> Option<Self> {
        let (Ok(module), Ok(pin_file)) = (std::env::var("HKDFGUARD_TEST_PKCS11_MODULE"), std::env::var("HKDFGUARD_TEST_PKCS11_PIN_FILE")) else {
            eprintln!("SKIP: HKDFGUARD_TEST_PKCS11_MODULE / _PIN_FILE not set: a KEK move needs a second provider");
            return None;
        };
        if !cfg!(feature = "pkcs11") {
            eprintln!("SKIP: built without --features pkcs11");
            return None;
        }
        // A fresh service each run: the token keeps what earlier runs made.
        let service = format!("{name}.{}.{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
        let mount = tempdir().unwrap();
        let mut kek = [0u8; 32];
        getrandom::fill(&mut kek).unwrap();
        let secret = mount.path().join(&service);
        fs::write(&secret, kek).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        let pkcs11 = format!(
            "[startup_behavior]\nsetup_min_delay_ms = 0\n[pkcs11]\nmodule = \"{module}\"\npin_file = \"{pin_file}\"\ntoken_label = \"hkdfguard-test\"\n"
        );
        let mut new_fp = String::new();
        with_policy(&format!("[selection]\nmode = \"require\"\nprovider = \"pkcs11\"\n{pkcs11}"), || {
            let out = run_provision(&service);
            assert!(out.status.success(), "provision on the token: {}", stderr_of(&out));
            let stdout = stdout_of(&out);
            new_fp = stdout.split("fingerprint: ").nth(1).expect("provision prints the fingerprint")[..64].to_string();
        });
        let mount_path = fs::canonicalize(mount.path()).unwrap();
        Some(KekMove { service, mount: mount_path, pkcs11, new_fp, _dirs: vec![mount] })
    }

    // Wraps `dek` into `path` under the external secret, as before the move.
    fn wrap_before(&self, path: &Path, dek: &[u8; 32], extra: &[&str]) {
        with_policy(&external_secret_policy(&self.mount), || {
            let out = run_wrap_stdin(path, &self.service, dek, extra);
            assert!(out.status.success(), "{}", stderr_of(&out));
        });
    }

    // Runs `f` under the policy after the move: the token first, the
    // external secret still allowed to unwrap.
    fn after<F: FnOnce()>(&self, f: F) {
        with_policy(
            &format!(
                "preferred_order = [\"pkcs11\", \"external-secret\"]\n[selection]\nmode = \"prefer\"\n\
                 allow_unwrap_from_lower_provider = true\n{}[external_secret]\ndir = \"{}\"\n",
                self.pkcs11,
                self.mount.display()
            ),
            f,
        );
    }
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_moves_the_key_file_atomically_keeping_its_dek_age_owner_and_group() {
    use std::os::unix::fs::MetadataExt;
    let Some(mv) = KekMove::new("com.example.rewrap.moves") else { return };
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    // SAFETY: no arguments, cannot fail.
    let gid = unsafe { libc::getegid() };
    let grouped = gid != 0; // root's own group is refused by --group
    let extra: Vec<String> = if grouped { vec!["--group".into(), gid.to_string()] } else { vec![] };
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    let (plain, fingerprinted) = (base.join("wrapped.key"), base.join("confirmed.key"));
    mv.wrap_before(&plain, &[0x5Au8; 32], &extra);
    mv.wrap_before(&fingerprinted, &[0x5Du8; 32], &[]);
    mv.after(|| {
        // Without --fingerprint and with it: both move.
        for (path, args) in [(&plain, vec![]), (&fingerprinted, vec!["--fingerprint", mv.new_fp.as_str()])] {
            let (old, before) = (fs::read(path).unwrap(), fs::metadata(path).unwrap());
            let mut argv = vec!["-kf", path.to_str().unwrap(), "-sn", &mv.service];
            argv.extend(args);
            let (out, records) = run_rewrap_audited(&argv);
            assert!(out.status.success(), "{}", stderr_of(&out));
            let new = fs::read(path).unwrap();
            let after = fs::metadata(path).unwrap();
            assert_eq!(new[1], 2, "now under the token (provider tag 2)");
            assert_eq!(payload_fp(&new), mv.new_fp);
            assert_eq!(unwrap_via_library(&mv.service, &new).0, status::OK, "the same DEK opens");
            assert_eq!(dek_created_at(&new), dek_created_at(&old), "the same age");
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
            assert_ne!(after.ino(), before.ino(), "replaced by rename, not rewritten in place");
            // One line: the file, both fingerprints (different), the creation time.
            let stdout = stdout_of(&out);
            assert_eq!(stdout.lines().count(), 1, "{stdout}");
            let line = format!("old KEK {}, new KEK {}", payload_fp(&old), mv.new_fp);
            assert!(stdout.contains(path.to_str().unwrap()) && stdout.contains(&line), "{stdout}");
            assert!(stdout.contains("dek_created_at 20") && stdout.trim_end().ends_with('Z'), "RFC 3339 UTC: {stdout}");
            // Event 1016, once, naming the file, written after it was replaced.
            let rewrapped = with_event(&records, 1016);
            assert_eq!(rewrapped.len(), 1, "{records:?}");
            assert!(rewrapped[0].contains(&format!("key_file=\"{}\"", path.display())), "{}", rewrapped[0]);
        }
        assert!(leftovers(&base, &["wrapped.key", "confirmed.key"]).is_empty(), "no temporary file");
    });
}

// F1: `rewrap` under the KEK the file is already under changes nothing. It
// fails unless --fingerprint says that is the KEK meant, and a
// --fingerprint naming another KEK fails before any unwrap.
#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_refuses_a_no_op_unless_its_fingerprint_is_named() {
    let service = "com.example.rewrap.noop";
    with_provisioned_external_secret(service, || {
        let dir = tempdir().unwrap();
        let key_path = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        assert!(run_wrap_stdin(&key_path, service, &[0x5Eu8; 32], &[]).status.success());
        let before = snapshot(&key_path);
        let fp = payload_fp(&before.0);
        let path = key_path.to_str().unwrap();

        // No --fingerprint: exit 1, saying how to make the new KEK or confirm this one.
        let (out, records) = run_rewrap_audited(&["-kf", path, "-sn", service]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        let said = format!("{}{}", stdout_of(&out), stderr_of(&out));
        assert!(said.contains("unchanged") && said.contains(&fp), "{said}");
        assert!(stderr_of(&out).contains("provision") && stderr_of(&out).contains("--fingerprint"), "{}", stderr_of(&out));
        assert_eq!(snapshot(&key_path), before, "bytes, inode and mode untouched");
        assert!(with_event(&records, 1016).is_empty(), "{records:?}");

        // --fingerprint naming that KEK: exit 0, still nothing done.
        let (out, records) = run_rewrap_audited(&["-kf", path, "-sn", service, "-fp", &fp]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
        assert!(stdout_of(&out).contains("unchanged") && stdout_of(&out).contains(&fp), "{}", stdout_of(&out));
        assert_eq!(snapshot(&key_path), before);
        assert!(with_event(&records, 1016).is_empty(), "{records:?}");

        // --fingerprint naming a KEK the service isn't under: exit 1 before
        // the library is asked to re-wrap (it audits every attempt).
        let other = "ab".repeat(32);
        let (out, records) = run_rewrap_audited(&["-kf", path, "-sn", service, "--fingerprint", &other]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert!(stderr_of(&out).contains(&other) && stderr_of(&out).contains(&fp), "{}", stderr_of(&out));
        assert_eq!(snapshot(&key_path), before);
        assert!(!records.iter().any(|r| r.contains("op=hkdfguard_rewrap_dek")), "no re-wrap attempted: {records:?}");
    });
}

// N5: the new file keeps the old one's permission bits, owner read/write
// and group read at most: none added, "other" and group write dropped.
#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_keeps_the_mode_narrowed_never_widened() {
    use std::os::unix::fs::MetadataExt;
    let Some(mv) = KekMove::new("com.example.rewrap.mode") else { return };
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    // 0660 never gets this far: a group-writable key file is one someone
    // else could have replaced, and the library refuses to open it.
    let cases = [(0o400, Some(0o400)), (0o440, Some(0o440)), (0o600, Some(0o600)), (0o640, Some(0o640)), (0o644, Some(0o640)), (0o660, None)];
    for (mode, _) in cases {
        let path = base.join(format!("{mode:o}.key"));
        mv.wrap_before(&path, &[0x5Fu8; 32], &[]);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
    mv.after(|| {
        for (mode, expected) in cases {
            let path = base.join(format!("{mode:o}.key"));
            let before = snapshot(&path);
            let out = run_rewrap(&["-kf", path.to_str().unwrap(), "-sn", &mv.service]);
            match expected {
                Some(expected) => {
                    assert!(out.status.success(), "{mode:o}: {}", stderr_of(&out));
                    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, expected, "from {mode:o}");
                }
                None => {
                    assert_refused(&out, "HKDFGUARD_ERR_FILE_UNTRUSTED");
                    assert_eq!(snapshot(&path), before, "untouched");
                }
            }
        }
    });
}

// F9: event 1016 is written only once the key file has been replaced. A
// re-wrap whose file can't be written leaves an operation-failed record
// naming the file instead, and the file as it was.
#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_writes_event_1016_only_once_the_key_file_is_replaced() {
    // SAFETY: no arguments, cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: as root, a read-only folder doesn't stop the write");
        return;
    }
    let Some(mv) = KekMove::new("com.example.rewrap.unpublished") else { return };
    let dir = tempdir().unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    let key_path = base.join("wrapped.key");
    mv.wrap_before(&key_path, &[0x60u8; 32], &[]);
    let before = snapshot(&key_path);
    mv.after(|| {
        fs::set_permissions(&base, fs::Permissions::from_mode(0o500)).unwrap();
        let (out, records) = run_rewrap_audited(&["-kf", key_path.to_str().unwrap(), "-sn", &mv.service]);
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert!(stderr_of(&out).contains("temporary file"), "{}", stderr_of(&out));
        assert_eq!(snapshot(&key_path), before, "untouched");
        assert!(with_event(&records, 1016).is_empty(), "no record of a payload that exists nowhere: {records:?}");
        let failed: Vec<_> = records.iter().filter(|r| r.contains("op=hkdfguard_rewrap_dek") && !r.contains("result=OK")).collect();
        assert_eq!(failed.len(), 1, "{records:?}");
        assert!(failed[0].contains(&format!("key_file=\"{}\"", key_path.display())), "{}", failed[0]);
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_failures_leave_the_key_file_byte_identical() {
    let service = "com.example.rewrap.fails";
    with_provisioned_external_secret(service, || {
        let dir = tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let key_path = base.join("wrapped.key");
        assert!(run_wrap_stdin(&key_path, service, &[0x5Bu8; 32], &[]).status.success());
        let original = fs::read(&key_path).unwrap();
        let path = key_path.to_str().unwrap();

        // The library refuses: the wrong service (another KEK, or none).
        let out = run_rewrap(&["-kf", path, "-sn", "com.example.other"]);
        assert_eq!(out.status.code(), Some(1));
        let last = stderr_of(&out).lines().last().unwrap_or("").to_string();
        assert!(last.starts_with("error: ") && last.contains(": HKDFGUARD_ERR_"), "{}", stderr_of(&out));
        // No key file there, and a file that isn't one.
        let missing = run_rewrap(&["-kf", base.join("missing.key").to_str().unwrap(), "-sn", service]);
        assert!(stderr_of(&missing).contains("HKDFGUARD_ERR_FILE_NOT_FOUND"), "{}", stderr_of(&missing));
        let junk = base.join("junk.key");
        fs::write(&junk, [7u8; 300]).unwrap();
        fs::set_permissions(&junk, fs::Permissions::from_mode(0o600)).unwrap();
        let out = run_rewrap(&["-kf", junk.to_str().unwrap(), "-sn", service]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert_eq!(fs::read(&junk).unwrap(), [7u8; 300]);

        // Staging that fails after the re-wrap needs the KEK to change
        // first: cli_rewrap_writes_event_1016_only_once_the_key_file_is_replaced.
        assert_eq!(fs::read(&key_path).unwrap(), original, "untouched");
        assert!(leftovers(&base, &["wrapped.key", "junk.key"]).is_empty(), "no temporary file");
    });
}

#[test]
#[serial]
#[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
fn cli_rewrap_is_refused_to_a_non_deployer_under_production() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root holds every role, so there is nothing to refuse");
        return;
    }
    let service = "com.example.rewrap.production";
    with_provisioned_external_secret(service, || {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("wrapped.key");
        assert!(run_wrap_stdin(&key_path, service, &[0x5Cu8; 32], &[]).status.success());
        let original = fs::read(&key_path).unwrap();
        let mut policy = fs::read_to_string(std::env::var_os("HKDFGUARD_POLICY_FILE").unwrap()).unwrap();
        policy = policy.replace("security_model = \"developer\"", "security_model = \"production\"");
        with_policy(&policy, || {
            let (mut model, mut may_write) = (-1, -1);
            assert_eq!(hkdfguard::hkdfguard_security_model(&mut model, &mut may_write), status::OK);
            if may_write == 1 {
                eprintln!("skipping: this account is a deployer on this host");
                return;
            }
            let out = run_rewrap(&["-kf", key_path.to_str().unwrap(), "-sn", service]);
            assert_eq!(out.status.code(), Some(1));
            assert!(stderr_of(&out).contains("may not persist key files"), "{}", stderr_of(&out));
        });
        assert_eq!(fs::read(&key_path).unwrap(), original);
    });
}
