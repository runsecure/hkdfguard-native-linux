//! The agent as a pipeline uses it (ADR-0006): `start`, `encrypt`,
//! `export`, `status` and `stop`, each a real process of the
//! `hkdfguard-pipeline` binary.
//!
//! Plain mode is checked to the end: every value opens under the exported
//! DEK with its AAD. Sealed mode is checked to the files and the manifest
//! here; the envelopes' cryptography is the library's own tests'
//! (`pipeline::tests`), and a real host's `wrap --dek-envelope-file` then
//! `decrypt` is `scripts/pipeline-e2e.sh`'s.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[path = "../../src/test_tmp.rs"]
mod test_tmp;

const SERVICE: &str = "com.example.orders";

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hkdfguard-pipeline"));
    c.env_remove("HKDFGUARD_PIPELINE_AGENT");
    c
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn ok(o: &Output, what: &str) {
    assert!(o.status.success(), "{what}: status {:?}\nstdout: {}\nstderr: {}", o.status.code(), text(&o.stdout), text(&o.stderr));
}

fn refused(o: &Output, needle: &str) {
    assert!(!o.status.success(), "expected a refusal naming {needle:?}; stdout: {}", text(&o.stdout));
    assert!(text(&o.stderr).contains(needle), "expected {needle:?} in: {}", text(&o.stderr));
}

/// A started agent: its socket, and the private folder it lives under.
struct Agent {
    socket: String,
    dir: tempfile::TempDir,
}

impl Agent {
    fn start(extra: &[&str]) -> Agent {
        let dir = test_tmp::private_tempdir();
        let agent_dir = dir.path().join("run");
        fs::create_dir(&agent_dir).unwrap();
        fs::set_permissions(&agent_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let out = bin()
            .args(["start", "--service-name", SERVICE, "--agent-dir", agent_dir.to_str().unwrap()])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        ok(&out, "start");
        let line = text(&out.stdout);
        let socket = line.trim_end().strip_prefix("HKDFGUARD_PIPELINE_AGENT=").unwrap_or_else(|| panic!("{line:?}")).to_string();
        assert!(Path::new(&socket).starts_with(&agent_dir));
        assert_eq!(fs::metadata(Path::new(&socket).parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        Agent { socket, dir }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = bin();
        c.args(args).env("HKDFGUARD_PIPELINE_AGENT", &self.socket);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).stdin(Stdio::null()).output().unwrap()
    }

    fn encrypt(&self, args: &[&str], value: &[u8]) -> Output {
        let mut child =
            self.cmd(&[&["encrypt", "--value-stdin"], args].concat()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(value).unwrap();
        child.wait_with_output().unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn gone(&self) -> bool {
        !Path::new(&self.socket).exists() && !Path::new(&self.socket).parent().unwrap().exists()
    }
}

/// Waits a little for an agent that was told to end to finish ending.
fn eventually(f: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

fn decrypt(algorithm: &str, dek: &[u8; 32], aad: &[u8], value: &str) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use base64ct::{Base64, Encoding};
    let bytes = Base64::decode_vec(value).expect("strict base64");
    let (nonce, ct) = bytes.split_at(12);
    let nonce: &[u8; 12] = nonce.try_into().unwrap();
    let payload = Payload { msg: ct, aad };
    match algorithm {
        "aesgcm256" => aes_gcm::Aes256Gcm::new(dek.into()).decrypt(nonce.into(), payload).expect("opens"),
        "chachapoly" => {
            use hmac::{Hmac, Mac};
            let mut mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(dek).unwrap();
            mac.update(&[0, 0, 0, 1]);
            mac.update(b"hkdfguard-aead-v1\x00\x02");
            mac.update(&[0, 0, 1, 0]);
            let key: [u8; 32] = mac.finalize().into_bytes().into();
            chacha20poly1305::ChaCha20Poly1305::new(&key.into()).decrypt(nonce.into(), payload).expect("opens")
        }
        _ => unreachable!(),
    }
}

#[test]
fn plain_mode_values_open_under_the_exported_dek() {
    let agent = Agent::start(&["--export", "plain"]);
    let a = agent.encrypt(&["--secret-name", "ConnectionStrings:Orders"], b"Server=db;Password=p");
    ok(&a, "encrypt aes");
    let b = agent.encrypt(&["--secret-name", "k", "--purpose", "cache", "--algorithm", "chachapoly", "--key-version", "3"], b"v2");
    ok(&b, "encrypt chacha");
    let c = agent.encrypt(&["--purpose", "none"], b"");
    ok(&c, "encrypt none, empty");
    let status = agent.run(&["status"]);
    ok(&status, "status");
    assert!(text(&status.stdout).contains("export plain, 3 value(s) encrypted"), "{}", text(&status.stdout));

    let out = agent.path("release");
    let dek_file = agent.path("dek.b64");
    let exported = agent.run(&["export", "--out", out.to_str().unwrap(), "--plain-dek-file", dek_file.to_str().unwrap()]);
    ok(&exported, "export plain");
    assert!(exported.stdout.is_empty(), "nothing but the stated result on stdout");
    assert_eq!(fs::metadata(&dek_file).unwrap().permissions().mode() & 0o777, 0o600);
    let line = fs::read_to_string(&dek_file).unwrap();
    assert!(line.ends_with('\n') && line.len() == 45, "base64 and one LF, as wrap --dek-stdin reads: {:?}", line.len());
    let dek: [u8; 32] = base64ct::Base64::decode_vec(line.trim_end()).unwrap().try_into().unwrap();
    use base64ct::Encoding;

    let value_a = text(&a.stdout);
    assert_eq!(decrypt("aesgcm256", &dek, b"HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:ORDERS", value_a.trim_end()), b"Server=db;Password=p");
    let value_b = text(&b.stdout);
    let bare = value_b.trim_end().strip_prefix("enc::v3::").expect("the key-version prefix");
    assert_eq!(decrypt("chachapoly", &dek, b"HkdfGuard.Cache:K", bare), b"v2");
    assert_eq!(decrypt("aesgcm256", &dek, b"", text(&c.stdout).trim_end()), b"");

    let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
    assert_eq!(fs::metadata(out.join("manifest.json")).unwrap().permissions().mode() & 0o777, 0o644);
    for needle in ["\"mode\": \"plain\"", "\"dek_exported\": \"plaintext\"", "\"value_count\": 3", "\"name\": \"ConnectionStrings:Orders\"", "\"key_version\": 3"] {
        assert!(manifest.contains(needle), "{needle} in {manifest}");
    }
    assert!(!manifest.contains(line.trim_end()), "the manifest never holds the DEK");
    assert!(!fs::read_dir(&out).unwrap().any(|e| e.unwrap().file_name() != "manifest.json"), "the DEK is not under --out");

    // The agent ended with the export: a second export is not possible.
    assert!(eventually(|| agent.gone()), "the agent removes its socket and folder");
    refused(&agent.run(&["export", "--out", agent.path("again").to_str().unwrap(), "--plain-dek-stdout"]), "no agent answers");
}

#[test]
fn the_mode_chosen_at_start_is_the_only_export() {
    let plain = Agent::start(&["--export", "plain"]);
    let signer = plain.path("signer.key");
    fs::write(&signer, [1u8; 32]).unwrap();
    fs::set_permissions(&signer, fs::Permissions::from_mode(0o600)).unwrap();
    let refused_sealed =
        plain.run(&["export", "--out", plain.path("o").to_str().unwrap(), "--expires-in", "10m", "--sign-key", signer.to_str().unwrap()]);
    refused(&refused_sealed, "started with --export plain");
    assert!(!plain.path("o").exists());
    // Still alive, and still able to export as it was started to.
    ok(&plain.run(&["status"]), "status after a refused export");
    ok(&plain.run(&["stop"]), "stop");
    assert!(eventually(|| plain.gone()));
}

#[test]
fn plain_dek_to_stdout_and_never_to_a_terminal_or_into_out() {
    let agent = Agent::start(&["--export", "plain"]);
    let out = agent.path("rel");
    let inside = out.join("dek");
    refused(
        &agent.run(&["export", "--out", out.to_str().unwrap(), "--plain-dek-file", inside.to_str().unwrap()]),
        "must not be inside --out",
    );
    let printed = agent.run(&["export", "--out", out.to_str().unwrap(), "--plain-dek-stdout"]);
    ok(&printed, "export --plain-dek-stdout");
    assert_eq!(printed.stdout.len(), 45, "the DEK line and nothing else");
}

#[test]
fn values_are_refused_when_their_input_is_wrong() {
    let agent = Agent::start(&["--export", "plain"]);
    // A value file others can read is refused, as --dek-file is.
    let open = agent.path("open");
    fs::write(&open, b"x").unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
    refused(&agent.run(&["encrypt", "--secret-name", "n", "--value-file", open.to_str().unwrap()]), "can't be used");
    let private = agent.path("private");
    fs::write(&private, b"secret").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    ok(&agent.run(&["encrypt", "--secret-name", "n", "--value-file", private.to_str().unwrap()]), "encrypt --value-file");
    // Usage errors exit 2.
    assert_eq!(agent.run(&["encrypt", "--value-stdin"]).status.code(), Some(2), "a name is required");
    assert_eq!(agent.run(&["encrypt", "--purpose", "none", "--secret-name", "n", "--value-stdin"]).status.code(), Some(2));
    assert_eq!(agent.run(&["encrypt", "--secret-name", "n"]).status.code(), Some(2), "a value source is required");
    ok(&agent.run(&["stop"]), "stop");
}

#[test]
fn start_refuses_before_any_dek_exists() {
    let dir = test_tmp::private_tempdir();
    let run_dir = dir.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let start = |args: &[&str]| bin().args(["start", "--agent-dir", run_dir.to_str().unwrap()]).args(args).stdin(Stdio::null()).output().unwrap();

    assert_eq!(start(&["--service-name", "a/b", "--export", "plain"]).status.code(), Some(2));
    assert_eq!(start(&["--service-name", SERVICE, "--export", "sealed"]).status.code(), Some(2), "sealed needs --hosts");
    assert_eq!(start(&["--service-name", SERVICE, "--export", "plain", "--ttl", "25h"]).status.code(), Some(2));

    // A hosts file whose key is not the pinned one.
    let ek = dir.path().join("h.ek");
    fs::write(&ek, vec![0u8; 1568]).unwrap();
    let hosts = dir.path().join("hosts.toml");
    fs::write(&hosts, format!("[[hosts]]\nname = \"h\"\nencapsulation_key = \"h.ek\"\nfingerprint = \"{}\"\n", "ab".repeat(32))).unwrap();
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o644)).unwrap();
    refused(&start(&["--service-name", SERVICE, "--export", "sealed", "--hosts", hosts.to_str().unwrap()]), "host h");
    // A hosts file others can write is refused: it decides where the DEK goes.
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o666)).unwrap();
    refused(&start(&["--service-name", SERVICE, "--export", "sealed", "--hosts", hosts.to_str().unwrap()]), "can't be used");

    // An agent folder others can write is refused.
    let open = dir.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let o = bin().args(["start", "--service-name", SERVICE, "--export", "plain", "--agent-dir", open.to_str().unwrap()]).output().unwrap();
    refused(&o, "not a folder only this user or root can change");
    assert_eq!(fs::read_dir(&run_dir).unwrap().count(), 0, "no agent was left behind");
}

#[test]
fn stop_ends_the_agent_and_status_shows_its_time_left() {
    let agent = Agent::start(&["--export", "plain", "--ttl", "60"]);
    let status = agent.run(&["status"]);
    ok(&status, "status");
    assert!(text(&status.stdout).contains("ends in"), "{}", text(&status.stdout));
    // The TTL itself is waited for in the ignored test below; it ends the agent by the same path as `stop`.
    ok(&agent.run(&["stop"]), "stop");
    assert!(eventually(|| agent.gone()));
    refused(&agent.run(&["status"]), "no agent answers");
}

#[test]
fn a_malformed_request_is_refused_and_the_agent_carries_on() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    let agent = Agent::start(&["--export", "plain"]);
    let mut s = UnixStream::connect(&agent.socket).unwrap();
    s.write_all(&[0, 0, 0, 2, 2, 99]).unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).unwrap();
    assert!(text(&answer).contains("malformed request"), "{answer:?}");
    // A frame that claims too much is dropped without an answer.
    let mut s = UnixStream::connect(&agent.socket).unwrap();
    s.write_all(&[0xff, 0xff, 0xff, 0xff]).unwrap();
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer);
    assert!(answer.is_empty());
    ok(&agent.run(&["status"]), "still serving");
    ok(&agent.run(&["stop"]), "stop");
}

/// A host's encapsulation key from a seed, as `delivery-key create` makes one.
fn encapsulation_key(seed: u8) -> Vec<u8> {
    use ml_kem::KeyExport;
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(ml_kem::Seed::from([seed; 64]));
    dk.encapsulation_key().to_bytes().to_vec()
}

#[test]
fn sealed_mode_writes_an_envelope_per_host_and_a_manifest() {
    let dir = test_tmp::private_tempdir();
    // Two hosts' delivery keys, made from seeds as `delivery-key create` would.
    let mut entries = String::new();
    let mut fingerprints = Vec::new();
    for (i, name) in ["web-01", "web-02"].iter().enumerate() {
        let ek = encapsulation_key(i as u8 + 1);
        let fp: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&ek[..]).into();
        fs::write(dir.path().join(format!("{name}.ek")), &ek[..]).unwrap();
        let hex: String = fp.iter().map(|b| format!("{b:02x}")).collect();
        entries += &format!("[[hosts]]\nname = \"{name}\"\nencapsulation_key = \"{name}.ek\"\nfingerprint = \"{hex}\"\n");
        fingerprints.push(hex);
    }
    let hosts = dir.path().join("hosts.toml");
    fs::write(&hosts, entries).unwrap();
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o644)).unwrap();

    let agent = Agent::start(&["--export", "sealed", "--hosts", hosts.to_str().unwrap()]);
    ok(&agent.encrypt(&["--secret-name", "Stripe:ApiKey"], b"sk_live"), "encrypt");
    // A plaintext export is refused, whoever asks: the mode was fixed at start.
    refused(&agent.run(&["export", "--out", agent.path("x").to_str().unwrap(), "--plain-dek-stdout"]), "never exported in plaintext");

    let signer = agent.path("signer.key");
    fs::write(&signer, [7u8; 32]).unwrap();
    fs::set_permissions(&signer, fs::Permissions::from_mode(0o600)).unwrap();
    let out = agent.path("release");
    let exported = agent.run(&["export", "--out", out.to_str().unwrap(), "--expires-in", "10m", "--sign-key", signer.to_str().unwrap()]);
    ok(&exported, "export sealed");
    for name in ["web-01", "web-02"] {
        let envelope = out.join("hosts").join(name).join("dek.envelope");
        let len = fs::metadata(&envelope).unwrap().len();
        assert!(len > 4627 + 1568, "a signed envelope: {len} bytes");
        assert_eq!(fs::metadata(&envelope).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!out.join("hosts").join(name).join("dek.message").exists(), "signed: no message to sign");
    }
    let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
    for needle in ["\"mode\": \"sealed\"", "\"signed\": true", "\"name\": \"Stripe:ApiKey\"", &fingerprints[0], &fingerprints[1]] {
        assert!(manifest.contains(needle), "{needle} in {manifest}");
    }
    assert!(manifest.contains("\"expires_at\""));
    assert!(eventually(|| agent.gone()));
}

#[test]
fn sealed_mode_with_an_external_signer_writes_what_to_sign() {
    let dir = test_tmp::private_tempdir();
    let ek = encapsulation_key(9);
    let fp: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&ek[..]).into();
    fs::write(dir.path().join("h.ek"), &ek[..]).unwrap();
    let hex: String = fp.iter().map(|b| format!("{b:02x}")).collect();
    let hosts = dir.path().join("hosts.toml");
    fs::write(&hosts, format!("[[hosts]]\nname = \"h\"\nencapsulation_key = \"h.ek\"\nfingerprint = \"{hex}\"\n")).unwrap();

    // The signer's public key, from the seed, as `signer-key create` writes it.
    let public = {
        use ml_dsa::signature::Keypair;
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from([3u8; 32]));
        key.verifying_key().encode().to_vec()
    };
    let public_path = dir.path().join("signer.pub");
    fs::write(&public_path, &public).unwrap();

    let agent = Agent::start(&["--export", "sealed", "--hosts", hosts.to_str().unwrap()]);
    let out = agent.path("release");
    let exported = agent.run(&[
        "export",
        "--out",
        out.to_str().unwrap(),
        "--expires-in",
        "1h",
        "--unsigned",
        "--signer-public-key",
        public_path.to_str().unwrap(),
    ]);
    ok(&exported, "export --unsigned");
    let host = out.join("hosts").join("h");
    assert_eq!(fs::metadata(host.join("dek.mu")).unwrap().len(), 64);
    assert!(fs::metadata(host.join("dek.message")).unwrap().len() > 0);
    assert!(text(&exported.stderr).contains("attach-signature"));
    assert!(fs::read_to_string(out.join("manifest.json")).unwrap().contains("\"signed\": false"));
}

/// The agent's process, found by its socket folder in its command line.
fn agent_pid(agent: &Agent) -> u32 {
    let dir = Path::new(&agent.socket).parent().unwrap().parent().unwrap().to_str().unwrap().to_string();
    for entry in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else { continue };
        let args: Vec<&[u8]> = cmdline.split(|&b| b == 0).collect();
        if args.contains(&&b"__agent"[..]) && args.contains(&dir.as_bytes()) {
            return pid;
        }
    }
    panic!("no agent process for {dir}");
}

#[test]
fn another_process_of_this_user_cannot_read_the_agents_memory() {
    let agent = Agent::start(&["--export", "plain"]);
    let pid = agent_pid(&agent);
    // Non-dumpable: /proc/<pid>/mem and environ are root's, so this user
    // can open neither (and ptrace attach is refused the same way).
    for file in ["mem", "environ"] {
        let e = fs::File::open(format!("/proc/{pid}/{file}")).expect_err(file);
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{file}: {e}");
    }
    ok(&agent.run(&["stop"]), "stop");
}

#[test]
fn start_refuses_a_memlock_limit_too_low_before_making_a_dek() {
    let dir = test_tmp::private_tempdir();
    let run_dir = dir.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let o = Command::new("sh")
        .arg("-c")
        .arg("ulimit -l 64 && exec \"$0\" start --service-name com.example.orders --export plain --agent-dir \"$1\"")
        .arg(env!("CARGO_BIN_EXE_hkdfguard-pipeline"))
        .arg(&run_dir)
        .output()
        .unwrap();
    refused(&o, "RLIMIT_MEMLOCK is 64 KiB");
    assert_eq!(fs::read_dir(&run_dir).unwrap().count(), 0, "no socket was made");
}

#[test]
#[ignore = "waits 60 s for the shortest TTL; run with --ignored"]
fn the_agent_wipes_and_ends_when_its_ttl_runs_out() {
    let agent = Agent::start(&["--export", "plain", "--ttl", "60"]);
    ok(&agent.encrypt(&["--secret-name", "n"], b"v"), "encrypt");
    std::thread::sleep(std::time::Duration::from_secs(62));
    assert!(agent.gone(), "the socket and its folder are removed");
    refused(&agent.run(&["export", "--out", agent.path("o").to_str().unwrap(), "--plain-dek-stdout"]), "no agent answers");
}

#[test]
fn a_termination_signal_wipes_the_dek_and_removes_the_socket() {
    // The default action of these signals would end the process with its
    // socket left behind; the agent's own handling removes it after the wipe.
    for signal in ["TERM", "INT", "HUP"] {
        let agent = Agent::start(&["--export", "plain"]);
        let pid = agent_pid(&agent);
        let killed = Command::new("kill").args([&format!("-{signal}"), &pid.to_string()]).status().unwrap();
        assert!(killed.success());
        assert!(eventually(|| agent.gone()), "SIG{signal}: the agent cleaned up before ending");
        assert!(eventually(|| !Path::new(&format!("/proc/{pid}")).exists() || fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |s| s.contains("State:\tZ"))));
    }
}

#[test]
fn an_agent_killed_outright_leaves_only_what_the_next_start_removes() {
    let first = Agent::start(&["--export", "plain"]);
    let pid = agent_pid(&first);
    assert!(Command::new("kill").args(["-KILL", &pid.to_string()]).status().unwrap().success());
    assert!(eventually(|| std::os::unix::net::UnixStream::connect(&first.socket).is_err()));
    assert!(Path::new(&first.socket).exists(), "SIGKILL leaves the dead socket");
    let run_dir = Path::new(&first.socket).parent().unwrap().parent().unwrap().to_path_buf();
    let second = bin()
        .args(["start", "--service-name", SERVICE, "--export", "plain", "--agent-dir", run_dir.to_str().unwrap()])
        .output()
        .unwrap();
    ok(&second, "start");
    assert!(!Path::new(&first.socket).exists(), "the next start removed the leftover");
    let socket = text(&second.stdout).trim_end().split_once('=').unwrap().1.to_string();
    ok(&bin().args(["stop", "--agent", &socket]).output().unwrap(), "stop");
}
