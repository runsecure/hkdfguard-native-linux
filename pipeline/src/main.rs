//! `hkdfguard-pipeline` (ADR-0006): a per-job agent that holds a DEK in
//! protected memory between a pipeline's steps.
//!
//! ```text
//! hkdfguard-pipeline start   --service-name <name> --export sealed --hosts <hosts.toml> [--ttl <d>] [--agent-dir <dir>] [--print-as <VAR>]
//! hkdfguard-pipeline start   --service-name <name> --export plain [--ttl <d>] [--agent-dir <dir>] [--print-as <VAR>]
//! hkdfguard-pipeline encrypt [--secret-name <name>] [--purpose configuration|cache|none] [--algorithm aesgcm256|chachapoly]
//!                            [--key-version <n>] (--value-stdin | --value-file <path>)
//! hkdfguard-pipeline export  --out <dir> --expires-in <d> (--sign-key <path> | --unsigned --signer-public-key <path>)
//! hkdfguard-pipeline export  --out <dir> (--plain-dek-file <path> | --plain-dek-stdout)
//! hkdfguard-pipeline stop | status
//! hkdfguard-pipeline seal-secret --service-name <name> --secret-name <name> --hosts <hosts.toml> --expires-in <d> --out <dir>
//!                            (--value-stdin | --value-file <path>) (--sign-key <path> | --unsigned --signer-public-key <path>)
//! ```
//!
//! `seal-secret` (docs/specs/secret-delivery-v1.md §8.1) is one shot: it
//! has nothing to do with an agent. Every other call but `start` finds the agent through `--agent <socket>` or
//! `$HKDFGUARD_PIPELINE_AGENT`.

#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("error: hkdfguard-pipeline runs on Linux only (ADR-0006)");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use hkdfguard::admin::{
        self, PipelineSealRequest, PipelineSecretSealRequest, PipelineSigner, ProtectedDek, ProtectedSecret, ProtectedSigningKey,
        ValueAlgorithm,
    };
    use hkdfguard_pipeline::hosts::{self, Host};
    use hkdfguard_pipeline::manifest::{Export, HostRecord, Manifest, ValueRecord};
    use hkdfguard_pipeline::protocol::{self, HostEnvelope, Request, Response, Signer};
    use hkdfguard_pipeline::values::{self, Purpose};
    use hkdfguard_pipeline::{hex, now, parse_duration, AGENT_VARIABLE, DEFAULT_TTL_SECONDS, MAX_TTL_SECONDS, MIN_MEMLOCK_BYTES};
    use std::io::{BufRead, IsTerminal, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
        use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const PROGRAM: &str = "hkdfguard-pipeline";
    /// The internal argument that makes this executable the agent.
    const AGENT_ARG: &str = "__agent";
    /// The longest socket path `sockaddr_un` holds.
    const MAX_SOCKET_PATH: usize = 107;
    /// How long one connection may take to send its request or read its answer.
    const IO_TIMEOUT: Duration = Duration::from_secs(30);

    enum Failure {
        Usage(String),
        Error(String),
    }

    type Outcome = Result<(), Failure>;

    fn usage(message: impl Into<String>) -> Failure {
        Failure::Usage(message.into())
    }

    fn fail(message: impl Into<String>) -> Failure {
        Failure::Error(message.into())
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let code = match run(args) {
            Ok(()) => 0,
            Err(Failure::Usage(m)) => {
                eprintln!("error: {m}\nrun `{PROGRAM} help` for usage");
                2
            }
            Err(Failure::Error(m)) => {
                eprintln!("error: {m}");
                1
            }
        };
        std::process::exit(code);
    }

    const HELP: &str = "\
usage:
  hkdfguard-pipeline start --service-name <name> --export sealed --hosts <hosts.toml>
                           [--ttl <d>] [--agent-dir <dir>] [--print-as <VAR>]
  hkdfguard-pipeline start --service-name <name> --export plain
                           [--ttl <d>] [--agent-dir <dir>] [--print-as <VAR>]
  hkdfguard-pipeline encrypt [--secret-name <name>] [--purpose configuration|cache|none]
                           [--algorithm aesgcm256|chachapoly] [--key-version <n>]
                           (--value-stdin | --value-file <path>)
  hkdfguard-pipeline export --out <dir> --expires-in <d>
                           (--sign-key <path> | --unsigned --signer-public-key <path>)
  hkdfguard-pipeline export --out <dir> (--plain-dek-file <path> | --plain-dek-stdout)
  hkdfguard-pipeline status | stop
  hkdfguard-pipeline seal-secret --service-name <name> --secret-name <name>
                           --hosts <hosts.toml> --expires-in <d> --out <dir>
                           (--value-stdin | --value-file <path>)
                           (--sign-key <path> | --unsigned --signer-public-key <path>)

seal-secret seals one secret of 1 to 256 bytes (a password, say) to every host in
--hosts, in one shot and with no agent: <out>/hosts/<host>/<secret name>.sealed, for
hkdfguard protect --secret-envelope-file. --out may exist; no file is replaced. Every
byte of the value is kept, a trailing newline included: use printf '%s', not echo.

Every other command but start takes --agent <socket>, or reads $HKDFGUARD_PIPELINE_AGENT,
which start prints as VAR=<socket> (append it to $GITHUB_ENV or the like).
Durations: <seconds | Ns | Nm | Nh>. The agent ends after one export, on stop,
or when --ttl (default 1h, at most 24h) runs out, wiping the DEK.
";

    fn run(mut args: Vec<String>) -> Outcome {
        if args.is_empty() {
            return Err(usage("missing a command"));
        }
        let command = args.remove(0);
        match command.as_str() {
            "help" | "--help" | "-h" => {
                print!("{HELP}");
                Ok(())
            }
            "start" => start(args),
            AGENT_ARG => agent(args),
            "encrypt" => encrypt(args),
            "export" => export(args),
            "status" => status(args),
            "stop" => stop(args),
            "seal-secret" => seal_secret(args),
            other => Err(usage(format!("unknown command {other:?}"))),
        }
    }

    /// `--flag value` and bare `--flag` arguments, each at most once.
    struct Args {
        values: Vec<(String, Option<String>)>,
    }

    impl Args {
        fn parse(args: Vec<String>, with_value: &[&str], bare: &[&str]) -> Result<Self, Failure> {
            let mut values: Vec<(String, Option<String>)> = Vec::new();
            let mut it = args.into_iter();
            while let Some(arg) = it.next() {
                let entry = if with_value.contains(&arg.as_str()) {
                    let value = it.next().ok_or_else(|| usage(format!("{arg} needs a value")))?;
                    (arg, Some(value))
                } else if bare.contains(&arg.as_str()) {
                    (arg, None)
                } else {
                    return Err(usage(format!("unknown argument {arg:?}")));
                };
                if values.iter().any(|(k, _)| *k == entry.0) {
                    return Err(usage(format!("{} given twice", entry.0)));
                }
                values.push(entry);
            }
            Ok(Args { values })
        }

        fn get(&self, flag: &str) -> Option<&str> {
            self.values.iter().find(|(k, _)| k == flag).and_then(|(_, v)| v.as_deref())
        }

        fn has(&self, flag: &str) -> bool {
            self.values.iter().any(|(k, _)| k == flag)
        }

        fn require(&self, flag: &str) -> Result<&str, Failure> {
            self.get(flag).ok_or_else(|| usage(format!("missing required {flag}")))
        }
    }

    fn absolute(path: &str) -> Result<PathBuf, Failure> {
        let path = Path::new(path);
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            let cwd = std::env::current_dir().map_err(|e| fail(format!("can't read the current folder: {e}")))?;
            Ok(cwd.join(path))
        }
    }

    // -----------------------------------------------------------------
    // start
    // -----------------------------------------------------------------

    fn start(args: Vec<String>) -> Outcome {
        let a = Args::parse(args, &["--service-name", "--export", "--hosts", "--ttl", "--agent-dir", "--print-as"], &[])?;
        let service = a.require("--service-name")?;
        admin::normalize_service_name(service).map_err(|e| usage(e.message))?;
        let mode = a.require("--export")?;
        let hosts = match (mode, a.get("--hosts")) {
            ("sealed", Some(h)) => Some(absolute(h)?),
            ("sealed", None) => return Err(usage("--export sealed needs --hosts <hosts.toml>")),
            ("plain", Some(_)) => return Err(usage("--hosts goes with --export sealed, not plain")),
            ("plain", None) => None,
            _ => return Err(usage("--export is sealed or plain")),
        };
        let ttl = match a.get("--ttl") {
            None => DEFAULT_TTL_SECONDS,
            Some(t) => parse_duration(t)
                .filter(|&s| (60..=MAX_TTL_SECONDS).contains(&s))
                .ok_or_else(|| usage("--ttl is 60 seconds to 24 hours: <seconds | Ns | Nm | Nh>"))?,
        };
        let agent_dir = match a.get("--agent-dir") {
            Some(d) => absolute(d)?,
            None => match std::env::var_os("XDG_RUNTIME_DIR") {
                Some(d) if !d.is_empty() => PathBuf::from(d),
                _ => return Err(usage("there is no $XDG_RUNTIME_DIR here: give --agent-dir <dir>, a folder only this user can write")),
            },
        };
        let variable = a.get("--print-as").unwrap_or(AGENT_VARIABLE);
        if variable.is_empty() || !variable.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || variable.as_bytes()[0].is_ascii_digit() {
            return Err(usage("--print-as must be an environment variable name"));
        }

        // The agent is this executable again, in a process group of its
        // own, with nothing of this step's standard streams but a pipe on
        // which it reports ready. No fork in this crate.
        let exe = std::env::current_exe().map_err(|e| fail(format!("can't find this executable: {e}")))?;
        let mut command = std::process::Command::new(exe);
        command.arg(AGENT_ARG).arg("--service-name").arg(service).arg("--export").arg(mode);
        command.arg("--ttl").arg(ttl.to_string()).arg("--agent-dir").arg(&agent_dir);
        if let Some(h) = &hosts {
            command.arg("--hosts").arg(h);
        }
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
        command.current_dir("/");
        let mut child = command.spawn().map_err(|e| fail(format!("could not start the agent: {e}")))?;
        let mut line = String::new();
        let read = std::io::BufReader::new(child.stdout.take().expect("piped")).read_line(&mut line);
        match (read, line.strip_suffix('\n')) {
            (Ok(_), Some(rest)) if rest.starts_with("ready ") => {
                let socket = &rest["ready ".len()..];
                println!("{variable}={socket}");
                Ok(())
            }
            (Ok(_), Some(rest)) if rest.starts_with("error ") => {
                let _ = child.wait();
                Err(fail(rest["error ".len()..].to_string()))
            }
            _ => {
                let status = child.wait().map(|s| s.to_string()).unwrap_or_default();
                Err(fail(format!("the agent ended before it was ready ({status})")))
            }
        }
    }

    // -----------------------------------------------------------------
    // The agent
    // -----------------------------------------------------------------

    enum Mode {
        Sealed(Vec<Host>),
        Plain,
    }

    struct Agent {
        service: String,
        mode: Mode,
        dek: ProtectedDek,
        values: Vec<ValueRecord>,
        started_at: u64,
        deadline: Instant,
    }

    struct Place {
        dir: PathBuf,
        socket: PathBuf,
    }

    impl Place {
        fn remove(&self) {
            let _ = std::fs::remove_file(&self.socket);
            let _ = std::fs::remove_dir(&self.dir);
        }
    }

    /// Reports to `start` on the agent's standard output, once.
    fn report(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn agent(args: Vec<String>) -> Outcome {
        let set_up = (|| -> Result<(Agent, UnixListener, Place), String> {
            let a = Args::parse(args, &["--service-name", "--export", "--hosts", "--ttl", "--agent-dir"], &[]).map_err(|f| match f {
                Failure::Usage(m) | Failure::Error(m) => m,
            })?;
            // SIGTERM, SIGINT and SIGHUP wait for the thread `serve`
            // starts, which wipes the DEK before the process ends. Blocked
            // now, before any thread exists, so every thread inherits it.
            admin::block_termination_signals().map_err(|e| format!("could not block termination signals: {e}"))?;
            // Non-dumpable, no core dumps, and not while being traced:
            // from here on no process of this user can read this memory.
            let hardened = hkdfguard::hkdfguard_harden_process_with_flags(hkdfguard::harden_flags::REQUIRE_PROTECTED_SIGNATURE);
            if hardened != hkdfguard::status::OK {
                return Err(format!("could not harden the agent process (status {hardened}); is it being traced?"));
            }
            let service = admin::normalize_service_name(a.get("--service-name").unwrap_or_default()).map_err(|e| e.message)?;
            let ttl: u64 = a.get("--ttl").and_then(|t| t.parse().ok()).ok_or("bad --ttl")?;
            check_memlock("the agent")?;
            // Everything public is checked before a DEK exists.
            let mode = match a.get("--export") {
                Some("sealed") => Mode::Sealed(hosts::load(Path::new(a.get("--hosts").ok_or("missing --hosts")?))?),
                Some("plain") => Mode::Plain,
                _ => return Err("bad --export".into()),
            };
            let place = make_place(Path::new(a.get("--agent-dir").ok_or("missing --agent-dir")?))?;
            let listener = UnixListener::bind(&place.socket).map_err(|e| {
                place.remove();
                format!("could not listen on {}: {e}", place.socket.display())
            })?;
            let dek = ProtectedDek::generate().map_err(|e| {
                place.remove();
                format!("could not generate the DEK: {}", e.message)
            })?;
            let agent = Agent { service, mode, dek, values: Vec::new(), started_at: now(), deadline: Instant::now() + Duration::from_secs(ttl) };
            Ok((agent, listener, place))
        })();
        let (agent, listener, place) = match set_up {
            Ok(x) => x,
            Err(message) => {
                report(&format!("error {}", message.replace('\n', " ")));
                return Err(fail(message));
            }
        };
        report(&format!("ready {}", place.socket.display()));
        serve(agent, listener, place)
    }

    /// Whether `who` may lock the memory its secrets and stacks take.
    fn check_memlock(who: &str) -> Result<(), String> {
        match admin::memlock_limit() {
            Ok(Some(limit)) if limit < MIN_MEMLOCK_BYTES => Err(format!(
                "RLIMIT_MEMLOCK is {} KiB; {who} needs at least {} MiB of lockable memory. Raise it (ulimit -l, \
                 docker run --ulimit memlock=..., a Kubernetes securityContext) or grant CAP_IPC_LOCK",
                limit >> 10,
                MIN_MEMLOCK_BYTES >> 20
            )),
            Ok(_) => Ok(()),
            Err(e) => Err(format!("could not read RLIMIT_MEMLOCK: {e}")),
        }
    }

    /// A new `0700` folder for the socket, in a folder only this user (or
    /// root) can change, all the way up. Leftovers of agents that ended
    /// without cleaning up are removed first.
    fn make_place(parent: &Path) -> Result<Place, String> {
        let parent = std::fs::canonicalize(parent).map_err(|e| format!("--agent-dir {}: {e}", parent.display()))?;
        if let Some((dir, problem)) = admin::first_untrusted_dir(&parent, &admin::Owner::RootOrCurrentUser) {
            return Err(format!(
                "--agent-dir {}: {} is not a folder only this user or root can change ({problem:?}); use a private folder such \
                 as $XDG_RUNTIME_DIR, or one made with mkdir -m 700",
                parent.display(),
                dir.display()
            ));
        }
        remove_leftovers(&parent);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let dir = parent.join(format!("hkp-{}-{nanos:x}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| format!("could not make {}: {e}", dir.display()))?;
        let socket = dir.join("agent.sock");
        if socket.as_os_str().len() > MAX_SOCKET_PATH {
            let _ = std::fs::remove_dir(&dir);
            return Err(format!("the socket path {} is over {MAX_SOCKET_PATH} bytes; use a shorter --agent-dir", socket.display()));
        }
        Ok(Place { dir, socket })
    }

    /// `hkp-*` folders of this user whose socket no agent answers on.
    fn remove_leftovers(parent: &Path) {
        let Ok(entries) = std::fs::read_dir(parent) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("hkp-") {
                continue;
            }
            let dir = entry.path();
            let owned = std::fs::symlink_metadata(&dir)
                .map(|m| m.is_dir() && std::os::unix::fs::MetadataExt::uid(&m) == admin::effective_uid())
                .unwrap_or(false);
            if !owned {
                continue;
            }
            let socket = dir.join("agent.sock");
            match UnixStream::connect(&socket) {
                Ok(_) => continue, // a live agent
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused || e.kind() == std::io::ErrorKind::NotFound => {
                    let _ = std::fs::remove_file(&socket);
                    let _ = std::fs::remove_dir(&dir);
                }
                Err(_) => continue,
            }
        }
    }

    /// Ends the agent: wipes the DEK (dropping it), removes the socket, exits.
    fn end(state: &Mutex<Option<Agent>>, place: &Place) -> ! {
        let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
        drop(guard.take()); // ProtectedDek's Drop wipes and unmaps
        place.remove();
        std::process::exit(0);
    }

    fn serve(agent: Agent, listener: UnixListener, place: Place) -> Outcome {
        let deadline = agent.deadline;
        let state = Arc::new(Mutex::new(Some(agent)));
        let place = Arc::new(place);
        {
            let (state, place) = (Arc::clone(&state), Arc::clone(&place));
            std::thread::spawn(move || {
                while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                    std::thread::sleep(left.min(Duration::from_secs(1)));
                }
                end(&state, &place);
            });
        }
        {
            let (state, place) = (Arc::clone(&state), Arc::clone(&place));
            std::thread::spawn(move || {
                // Any error here leaves the signals blocked, and the TTL still ends the agent.
                if admin::wait_for_termination_signal().is_ok() {
                    end(&state, &place);
                }
            });
        }
        let me = admin::effective_uid();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // Before a byte is read: only this user's processes.
            match admin::peer_uid(&stream) {
                Ok(uid) if uid == me => {}
                _ => continue,
            }
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let request = match protocol::read_frame(&mut stream) {
                Ok(body) => Request::decode(&body),
                Err(_) => continue,
            };
            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
            let Some(agent) = guard.as_mut() else { break };
            let (response, done) = match request {
                Ok(request) => agent.handle(request),
                Err(why) => (Response::Error(format!("the agent refused a malformed request: {why}")), false),
            };
            let _ = protocol::write_frame(&mut stream, &response.encode());
            drop(response);
            drop(stream);
            if done {
                drop(guard);
                end(&state, &place);
            }
        }
        end(&state, &place)
    }

    impl Agent {
        /// Answers one request; `true` when the agent is to end.
        fn handle(&mut self, request: Request) -> (Response, bool) {
            match request {
                Request::Status => (
                    Response::Status {
                        service: self.service.clone(),
                        mode: match self.mode {
                            Mode::Sealed(_) => "sealed".into(),
                            Mode::Plain => "plain".into(),
                        },
                        encryptions: self.dek.encryptions(),
                        seconds_left: self.deadline.saturating_duration_since(Instant::now()).as_secs(),
                    },
                    false,
                ),
                Request::Encrypt { algorithm, purpose, key_version, name, plaintext } => {
                    let checked = values::check_secret_name(purpose, if purpose == Purpose::None { None } else { Some(&name) });
                    if purpose == Purpose::None && !name.is_empty() {
                        return (Response::Error("a name does not go with purpose none".into()), false);
                    }
                    if let Err(e) = checked {
                        return (Response::Error(e), false);
                    }
                    match self.dek.encrypt_value(algorithm, &purpose.aad(&name), &plaintext) {
                        Ok(value) => {
                            self.values.push(ValueRecord { name, purpose: purpose.name(), algorithm: algorithm.name(), key_version });
                            (Response::Value(values::with_key_version(&value, key_version)), false)
                        }
                        Err(e) => (Response::Error(format!("could not encrypt the value: {}", e.message)), false),
                    }
                }
                Request::ExportSealed { lifetime_seconds, signer } => match self.export_sealed(lifetime_seconds, signer) {
                    Ok(response) => (response, true),
                    Err(message) => (Response::Error(message), false),
                },
                Request::ExportPlain => match self.export_plain() {
                    Ok(response) => (response, true),
                    Err(message) => (Response::Error(message), false),
                },
                Request::Stop => (Response::Stopped, true),
            }
        }

        fn export_sealed(&mut self, lifetime_seconds: u64, signer: Signer) -> Result<Response, String> {
            let Mode::Sealed(hosts) = &self.mode else {
                return Err("this agent was started with --export plain: its DEK is never sealed".into());
            };
            if !(admin::MIN_LIFETIME_SECONDS..=admin::MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) {
                return Err("--expires-in is 60 seconds to 24 hours".into());
            }
            // The signing key, read by the agent into protected memory.
            let key;
            let (pipeline_signer, signer_fingerprint, signed) = match &signer {
                Signer::KeyFile(path) => {
                    key = ProtectedSigningKey::read_file(Path::new(path)).map_err(|e| e.message)?;
                    let fingerprint = key.fingerprint().map_err(|e| e.message)?;
                    (PipelineSigner::Key(&key), fingerprint, true)
                }
                Signer::External(public) => {
                    let fingerprint = admin::signer_fingerprint(public).map_err(|e| format!("--signer-public-key: {}", e.message))?;
                    (PipelineSigner::External(public), fingerprint, false)
                }
            };
            let mut envelopes = Vec::with_capacity(hosts.len());
            let mut records = Vec::with_capacity(hosts.len());
            for host in hosts {
                let signer = match &pipeline_signer {
                    PipelineSigner::Key(k) => PipelineSigner::Key(k),
                    PipelineSigner::External(p) => PipelineSigner::External(p),
                };
                let sealed = self
                    .dek
                    .seal(&PipelineSealRequest {
                        service: &self.service,
                        encapsulation_key: &host.encapsulation_key,
                        encapsulation_key_fingerprint: &host.fingerprint,
                        lifetime_seconds,
                        signer,
                    })
                    .map_err(|e| format!("could not seal the DEK for host {}: {}", host.name, e.message))?;
                records.push(HostRecord {
                    name: host.name.clone(),
                    delivery_key_id: host.fingerprint,
                    envelope_id: sealed.envelope_id,
                    created_at: sealed.created_at,
                    expires_at: sealed.expires_at,
                });
                envelopes.push(HostEnvelope {
                    name: host.name.clone(),
                    envelope: sealed.envelope,
                    signing_input: sealed.signing_input.map(|(m, mu)| (m, mu.to_vec())),
                });
            }
            let manifest = Manifest {
                service: &self.service,
                started_at: self.started_at,
                exported_at: now(),
                values: &self.values,
                export: Export::Sealed { signer_fingerprint, signed, hosts: records },
            };
            Ok(Response::Sealed { manifest: manifest.to_json(), hosts: envelopes })
        }

        fn export_plain(&mut self) -> Result<Response, String> {
            if !matches!(self.mode, Mode::Plain) {
                return Err("this agent was started with --export sealed: its DEK is never exported in plaintext".into());
            }
            let dek = self.dek.export_plaintext().map_err(|e| e.message)?;
            let manifest =
                Manifest { service: &self.service, started_at: self.started_at, exported_at: now(), values: &self.values, export: Export::Plain };
            Ok(Response::Plain { manifest: manifest.to_json(), dek })
        }
    }

    // -----------------------------------------------------------------
    // The client commands
    // -----------------------------------------------------------------

    fn socket_of(a: &Args) -> Result<PathBuf, Failure> {
        match a.get("--agent") {
            Some(s) => Ok(PathBuf::from(s)),
            None => match std::env::var_os(AGENT_VARIABLE) {
                Some(s) if !s.is_empty() => Ok(PathBuf::from(s)),
                _ => Err(usage(format!("no agent: give --agent <socket> or set ${AGENT_VARIABLE} from `{PROGRAM} start`"))),
            },
        }
    }

    /// Whether the process that listens on the agent's socket runs as this
    /// user, given its UID (`SO_PEERCRED`).
    fn check_agent(peer: std::io::Result<u32>, me: u32) -> Result<(), String> {
        match peer {
            Ok(uid) if uid == me => Ok(()),
            Ok(uid) => Err(format!("it is served by uid {uid}, not {me}")),
            Err(e) => Err(format!("who serves it can't be determined ({e})")),
        }
    }

    fn ask(socket: &Path, request: &Request) -> Result<Response, Failure> {
        let mut stream = UnixStream::connect(socket).map_err(|e| {
            fail(format!(
                "no agent answers at {} ({e}): it has ended (after an export, a stop, or its --ttl) or never started",
                socket.display()
            ))
        })?;
        // Before a byte is sent, which may be a secret: only this user's
        // own agent, as the agent answers only this user.
        check_agent(admin::peer_uid(&stream), admin::effective_uid())
            .map_err(|why| fail(format!("{} is not this user's agent: {why}; nothing was sent to it", socket.display())))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
        protocol::write_frame(&mut stream, &request.encode()).map_err(|e| fail(format!("could not send the request: {e}")))?;
        let body = protocol::read_frame(&mut stream).map_err(|e| fail(format!("the agent did not answer: {e}")))?;
        match Response::decode(&body).map_err(|why| fail(format!("the agent's answer is malformed: {why}")))? {
            Response::Error(message) => Err(fail(message)),
            response => Ok(response),
        }
    }

    /// The client processes hold a secret too (a value, or an exported
    /// DEK): no core dumps, no same-user debugger.
    fn harden_client() -> Outcome {
        match hkdfguard::hkdfguard_harden_process_with_flags(0) {
            hkdfguard::status::OK => Ok(()),
            code => Err(fail(format!("could not harden this process (status {code})"))),
        }
    }

    fn encrypt(args: Vec<String>) -> Outcome {
        let a = Args::parse(
            args,
            &["--agent", "--secret-name", "--purpose", "--algorithm", "--key-version", "--value-file"],
            &["--value-stdin"],
        )?;
        let socket = socket_of(&a)?;
        let purpose = match a.get("--purpose") {
            None => Purpose::Configuration,
            Some(p) => Purpose::from_name(p).ok_or_else(|| usage("--purpose is configuration, cache or none"))?,
        };
        let name = a.get("--secret-name");
        values::check_secret_name(purpose, name).map_err(usage)?;
        let algorithm = match a.get("--algorithm") {
            None => ValueAlgorithm::AesGcm256,
            Some(n) => ValueAlgorithm::from_name(n).ok_or_else(|| usage("--algorithm is aesgcm256 or chachapoly"))?,
        };
        let key_version = match a.get("--key-version") {
            None => None,
            Some(v) => Some(values::parse_key_version(v).map_err(usage)?),
        };
        harden_client()?;
        let plaintext = match (a.has("--value-stdin"), a.get("--value-file")) {
            (true, None) => {
                if std::io::stdin().is_terminal() {
                    return Err(fail(
                        "refusing to read the value from an interactive terminal, where it would be echoed; pipe it in, \
                         e.g. printf '%s' \"$SECRET\" | hkdfguard-pipeline encrypt ... --value-stdin",
                    ));
                }
                let mut buf = Zeroizing::new(Vec::with_capacity(protocol::MAX_VALUE_LEN + 1));
                std::io::stdin()
                    .lock()
                    .take(protocol::MAX_VALUE_LEN as u64 + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| fail(format!("could not read standard input: {e}")))?;
                buf
            }
            (false, Some(path)) => {
                let mut file = admin::open_checked(Path::new(path), &admin::private_file_requirements())
                    .map_err(|e| fail(format!("--value-file {path} can't be used: {e}")))?;
                let buffer = admin::SecretBuffer::read_from(&mut file, protocol::MAX_VALUE_LEN)
                    .map_err(|e| fail(format!("could not read --value-file {path}: {e}")))?;
                let mut copy = Zeroizing::new(Vec::with_capacity(buffer.as_slice().len()));
                copy.extend_from_slice(buffer.as_slice());
                copy
            }
            _ => return Err(usage("give exactly one of --value-stdin or --value-file <path>")),
        };
        if plaintext.len() > protocol::MAX_VALUE_LEN {
            return Err(fail("the value is over 1 MiB"));
        }
        let request = Request::Encrypt { algorithm, purpose, key_version, name: name.unwrap_or("").to_string(), plaintext };
        match ask(&socket, &request)? {
            Response::Value(value) => {
                println!("{value}");
                Ok(())
            }
            _ => Err(fail("the agent answered something other than a value")),
        }
    }

    /// A path that must not exist yet, in a folder that does.
    fn require_free(flag: &str, path: &Path) -> Outcome {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Err(fail(format!("{flag} {} already exists; nothing was exported", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
                if parent.is_dir() {
                    Ok(())
                } else {
                    Err(fail(format!("{flag} {}: the folder {} does not exist", path.display(), parent.display())))
                }
            }
            Err(e) => Err(fail(format!("{flag} {}: {e}", path.display()))),
        }
    }

    /// Creates `path`, never replacing anything. A file it created but could
    /// not write in full is removed.
    fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Failure> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| fail(format!("could not create {}: {e}", path.display())))?;
        // The mode is set, not left to the umask: 0600 for an envelope or
        // a DEK whatever it is, and 0644 for the manifest.
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .and_then(|()| f.write_all(bytes))
            .and_then(|()| f.sync_all())
            .map_err(|e| {
                let _ = std::fs::remove_file(path);
                fail(format!("could not write {}: {e}", path.display()))
            })
    }

    fn export(args: Vec<String>) -> Outcome {
        let a = Args::parse(
            args,
            &["--agent", "--out", "--expires-in", "--sign-key", "--signer-public-key", "--plain-dek-file"],
            &["--unsigned", "--plain-dek-stdout"],
        )?;
        let socket = socket_of(&a)?;
        let out = absolute(a.require("--out")?)?;
        let plain = a.has("--plain-dek-file") || a.has("--plain-dek-stdout");
        let sealed = a.has("--expires-in") || a.has("--sign-key") || a.has("--unsigned") || a.has("--signer-public-key");
        if plain && sealed {
            return Err(usage("the plain-DEK options and the sealing options do not go together"));
        }
        if !plain && !sealed {
            return Err(usage("give --expires-in and a signer (sealed), or --plain-dek-file / --plain-dek-stdout (plain)"));
        }
        require_free("--out", &out)?;
        harden_client()?;
        if sealed {
            export_sealed(&a, &socket, &out)
        } else {
            export_plain(&a, &socket, &out)
        }
    }

    fn lifetime(a: &Args) -> Result<u64, Failure> {
        parse_duration(a.require("--expires-in")?)
            .filter(|s| (admin::MIN_LIFETIME_SECONDS..=admin::MAX_LIFETIME_SECONDS).contains(s))
            .ok_or_else(|| usage("--expires-in is 60 seconds to 24 hours: <seconds | Ns | Nm | Nh>"))
    }

    fn export_sealed(a: &Args, socket: &Path, out: &Path) -> Outcome {
        let lifetime = lifetime(a)?;
        let signer = match (a.get("--sign-key"), a.has("--unsigned"), a.get("--signer-public-key")) {
            (Some(key), false, None) => Signer::KeyFile(absolute(key)?.to_string_lossy().into_owned()),
            (None, true, Some(public)) => {
                Signer::External(hosts::read_public(&absolute(public)?).map_err(|e| fail(format!("--signer-public-key: {e}")))?)
            }
            (None, true, None) => return Err(usage("--unsigned needs --signer-public-key <path>")),
            _ => return Err(usage("give exactly one of --sign-key <path> or --unsigned --signer-public-key <path>")),
        };
        let response = ask(socket, &Request::ExportSealed { lifetime_seconds: lifetime, signer })?;
        let Response::Sealed { manifest, hosts } = response else {
            return Err(fail("the agent answered something other than envelopes"));
        };
        let failed_after = |e: Failure| match e {
            Failure::Usage(m) | Failure::Error(m) => fail(format!(
                "{m}. The agent has sealed the DEK and ended; run the pipeline's agent steps again for a new release"
            )),
        };
        std::fs::DirBuilder::new().mode(0o755).create(out).map_err(|e| failed_after(fail(format!("could not create {}: {e}", out.display()))))?;
        std::fs::DirBuilder::new().mode(0o755).create(out.join("hosts")).map_err(|e| failed_after(fail(e.to_string())))?;
        for host in &hosts {
            if !hosts::valid_host_name(&host.name) {
                return Err(failed_after(fail(format!("the agent named a host {:?}", host.name))));
            }
            let dir = out.join("hosts").join(&host.name);
            std::fs::DirBuilder::new().mode(0o755).create(&dir).map_err(|e| failed_after(fail(e.to_string())))?;
            write_new(&dir.join("dek.envelope"), &host.envelope, 0o600).map_err(failed_after)?;
            if let Some((message, mu)) = &host.signing_input {
                write_new(&dir.join("dek.message"), message, 0o600).map_err(failed_after)?;
                write_new(&dir.join("dek.mu"), mu, 0o600).map_err(failed_after)?;
            }
        }
        write_new(&out.join("manifest.json"), manifest.as_bytes(), 0o644).map_err(failed_after)?;
        let unsigned = hosts.iter().any(|h| h.signing_input.is_some());
        eprintln!(
            "sealed the DEK for {} host(s) into {}{}; the agent has ended and wiped the DEK",
            hosts.len(),
            out.display(),
            if unsigned {
                "; each envelope is unsigned: sign hosts/<name>/dek.message (or dek.mu) and run hkdfguard attach-signature"
            } else {
                ""
            }
        );
        Ok(())
    }

    fn export_plain(a: &Args, socket: &Path, out: &Path) -> Outcome {
        let file = match (a.get("--plain-dek-file"), a.has("--plain-dek-stdout")) {
            (Some(path), false) => {
                let path = absolute(path)?;
                // Never inside --out, which a pipeline may upload as a build
                // artefact: compared as written and with symlinks resolved.
                let resolved_parent = path.parent().and_then(|p| std::fs::canonicalize(p).ok());
                let resolved_out = out.parent().and_then(|p| std::fs::canonicalize(p).ok()).zip(out.file_name()).map(|(p, n)| p.join(n));
                let inside = path.starts_with(out)
                    || matches!((&resolved_parent, &resolved_out), (Some(p), Some(o)) if p.starts_with(o));
                if inside {
                    return Err(usage("--plain-dek-file must not be inside --out, which may be uploaded as a build artefact"));
                }
                require_free("--plain-dek-file", &path)?;
                Some(path)
            }
            (None, true) => {
                if std::io::stdout().is_terminal() {
                    return Err(fail("refusing to print the DEK to an interactive terminal; redirect standard output"));
                }
                None
            }
            _ => return Err(usage("give exactly one of --plain-dek-file <path> or --plain-dek-stdout")),
        };
        let response = ask(socket, &Request::ExportPlain)?;
        let Response::Plain { manifest, dek } = response else {
            return Err(fail("the agent answered something other than a DEK"));
        };
        let mut line = Zeroizing::new(String::with_capacity(dek.len() + 1));
        line.push_str(&dek);
        line.push('\n');
        drop(dek);
        let lost = |e: Failure| match e {
            Failure::Usage(m) | Failure::Error(m) => fail(format!("{m}. The agent has exported the DEK and ended; start a new agent")),
        };
        // The DEK is written last: whatever fails before it, no plaintext DEK
        // is left behind for a later step or an artefact upload to pick up.
        std::fs::DirBuilder::new().mode(0o755).create(out).map_err(|e| lost(fail(format!("could not create {}: {e}", out.display()))))?;
        let manifest_path = out.join("manifest.json");
        let written = write_new(&manifest_path, manifest.as_bytes(), 0o644).and_then(|()| match &file {
            Some(path) => write_new(path, line.as_bytes(), 0o600), // removes the file itself if it can't be written whole
            None => {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(line.as_bytes()).and_then(|()| stdout.flush()).map_err(|e| fail(format!("could not write the DEK: {e}")))
            }
        });
        drop(line);
        if let Err(e) = written {
            // No release was made, so none is described: --out, which this
            // call made, goes too. Only what is known to be in it.
            let _ = std::fs::remove_file(&manifest_path);
            let _ = std::fs::remove_dir(out);
            return Err(lost(e));
        }
        // Not eprintln!, which panics if standard error is closed: the export
        // is done, and a DEK file must not be left by a call that failed.
        let _ = writeln!(
            std::io::stderr(),
            "exported the DEK in plaintext{}; the agent has ended. Wrap it on the legacy host (hkdfguard wrap --dek-stdin or \
             --dek-file) and then delete it",
            file.as_ref().map(|p| format!(" to {}", p.display())).unwrap_or_default()
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // seal-secret (docs/specs/secret-delivery-v1.md §8.1)
    // -----------------------------------------------------------------

    /// Standard input as a file of its own, read directly: `std::io::stdin`
    /// would keep a copy of the secret in a buffer nothing wipes.
    fn unbuffered_stdin() -> std::io::Result<std::fs::File> {
        use std::os::fd::AsFd;
        std::io::stdin().as_fd().try_clone_to_owned().map(std::fs::File::from)
    }

    /// `dir` as a real folder: made (`0755`) if missing. Never a symlink,
    /// except that `--out` itself may be one (`follow`).
    fn ensure_folder(dir: &Path, follow: bool) -> Outcome {
        if let Err(e) = std::fs::DirBuilder::new().mode(0o755).create(dir) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(fail(format!("could not create {}: {e}", dir.display())));
            }
        }
        existing_folder(dir, follow).map(|_| ())
    }

    /// Whether `dir` exists; an error if it does but is not a folder that
    /// may be written into.
    fn existing_folder(dir: &Path, follow: bool) -> Result<bool, Failure> {
        let meta = if follow { std::fs::metadata(dir) } else { std::fs::symlink_metadata(dir) };
        match meta {
            Ok(m) if m.is_dir() => Ok(true),
            Ok(m) if m.is_symlink() => Err(fail(format!("{} is a symlink; refusing to write through it", dir.display()))),
            Ok(_) => Err(fail(format!("{} is not a folder", dir.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(fail(format!("{}: {e}", dir.display()))),
        }
    }

    fn seal_secret(args: Vec<String>) -> Outcome {
        let a = Args::parse(
            args,
            &["--service-name", "--secret-name", "--hosts", "--expires-in", "--out", "--value-file", "--sign-key", "--signer-public-key"],
            &["--value-stdin", "--unsigned"],
        )?;
        // Everything public first.
        let service = admin::normalize_service_name(a.require("--service-name")?).map_err(|e| usage(e.message))?;
        let secret_name = a.require("--secret-name")?;
        admin::check_secret_name(secret_name).map_err(|e| usage(format!("--secret-name: {}", e.message)))?;
        let lifetime_seconds = lifetime(&a)?;
        let hosts_file = absolute(a.require("--hosts")?)?;
        let out = absolute(a.require("--out")?)?;
        let value_file = match (a.has("--value-stdin"), a.get("--value-file")) {
            (true, None) => None,
            (false, Some(path)) => Some(path),
            _ => return Err(usage("give exactly one of --value-stdin or --value-file <path>")),
        };
        let unsigned = match (a.has("--sign-key"), a.has("--unsigned"), a.has("--signer-public-key")) {
            (true, false, false) => false,
            (false, true, true) => true,
            (false, true, false) => return Err(usage("--unsigned needs --signer-public-key <path>")),
            _ => return Err(usage("give exactly one of --sign-key <path> or --unsigned --signer-public-key <path>")),
        };
        let hosts = hosts::load(&hosts_file).map_err(fail)?;
        let endings: &[&str] = if unsigned { &["", ".message", ".mu"] } else { &[""] };
        let folder = |host: &Host| out.join("hosts").join(&host.name);
        let target = |host: &Host, ending: &str| folder(host).join(format!("{secret_name}.sealed{ending}"));
        if existing_folder(&out, true)? && existing_folder(&out.join("hosts"), false)? {
            for host in &hosts {
                if existing_folder(&folder(host), false)? {
                    for ending in endings {
                        let path = target(host, ending);
                        if std::fs::symlink_metadata(&path).is_ok() {
                            return Err(fail(format!("{} already exists; nothing was sealed", path.display())));
                        }
                    }
                }
            }
        }

        harden_client()?;
        check_memlock("seal-secret").map_err(fail)?;
        let mut secret = match value_file {
            None => {
                if std::io::stdin().is_terminal() {
                    return Err(fail(
                        "refusing to read the secret from an interactive terminal, where it would be echoed; pipe it in, \
                         e.g. printf '%s' \"$SECRET\" | hkdfguard-pipeline seal-secret ... --value-stdin",
                    ));
                }
                let mut stdin = unbuffered_stdin().map_err(|e| fail(format!("could not read standard input: {e}")))?;
                ProtectedSecret::read_from(&mut stdin).map_err(|e| fail(e.message))?
            }
            Some(path) => {
                let mut file = admin::open_checked(Path::new(path), &admin::private_file_requirements())
                    .map_err(|e| fail(format!("--value-file {path} can't be used: {e}")))?;
                ProtectedSecret::read_from(&mut file).map_err(|e| fail(format!("--value-file {path}: {}", e.message)))?
            }
        };
        let key;
        let public;
        let signer = match a.get("--sign-key") {
            Some(path) => {
                key = ProtectedSigningKey::read_file(&absolute(path)?).map_err(|e| fail(e.message))?;
                PipelineSigner::Key(&key)
            }
            None => {
                public = hosts::read_public(&absolute(a.require("--signer-public-key")?)?)
                    .map_err(|e| fail(format!("--signer-public-key: {e}")))?;
                PipelineSigner::External(&public)
            }
        };

        // Every host's file is made before any is written.
        let created_at = now();
        let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(hosts.len() * endings.len());
        let mut summary = String::new();
        for host in &hosts {
            let sealed = secret
                .seal(&PipelineSecretSealRequest {
                    service: &service,
                    secret_name,
                    encapsulation_key: &host.encapsulation_key,
                    encapsulation_key_fingerprint: &host.fingerprint,
                    created_at,
                    lifetime_seconds,
                    signer: match &signer {
                        PipelineSigner::Key(k) => PipelineSigner::Key(k),
                        PipelineSigner::External(p) => PipelineSigner::External(p),
                    },
                })
                .map_err(|e| fail(format!("could not seal the secret for host {}: {}", host.name, e.message)))?;
            let path = target(host, "");
            summary += &format!("{}: envelope_id {}, expires_at {}\n", path.display(), hex(&sealed.envelope_id), sealed.expires_at);
            files.push((path, sealed.envelope));
            if let Some((message, mu)) = sealed.signing_input {
                files.push((target(host, ".message"), message));
                files.push((target(host, ".mu"), mu.to_vec()));
            }
        }
        let ends_with_newline = secret.ends_with_newline();
        drop(secret); // wiped, as is the signing key when this returns

        let mut written = 0;
        let result = (|| -> Outcome {
            ensure_folder(&out, true)?;
            ensure_folder(&out.join("hosts"), false)?;
            for host in &hosts {
                ensure_folder(&folder(host), false)?;
            }
            for (path, bytes) in &files {
                write_new(path, bytes, 0o600)?;
                written += 1;
            }
            Ok(())
        })();
        if let Err(e) = result {
            for (path, _) in &files[..written] {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
        if ends_with_newline {
            eprintln!(
                "{PROGRAM}: warning: the secret ends in a newline, which was sealed as part of it; if it is not, pipe the \
                 value with printf '%s' instead of echo"
            );
        }
        eprint!("{summary}");
        eprintln!(
            "sealed secret \"{secret_name}\" of service \"{service}\" for {} host(s){}",
            hosts.len(),
            if unsigned {
                "; each file is unsigned: sign its .message (or .mu) and run hkdfguard attach-signature"
            } else {
                ""
            }
        );
        Ok(())
    }

    fn status(args: Vec<String>) -> Outcome {
        let a = Args::parse(args, &["--agent"], &[])?;
        match ask(&socket_of(&a)?, &Request::Status)? {
            Response::Status { service, mode, encryptions, seconds_left } => {
                println!("service {service}, export {mode}, {encryptions} value(s) encrypted, ends in {seconds_left} s");
                Ok(())
            }
            _ => Err(fail("the agent answered something other than its status")),
        }
    }

    fn stop(args: Vec<String>) -> Outcome {
        let a = Args::parse(args, &["--agent"], &[])?;
        match ask(&socket_of(&a)?, &Request::Stop)? {
            Response::Stopped => {
                eprintln!("the agent has ended and wiped the DEK");
                Ok(())
            }
            _ => Err(fail("the agent answered something other than stopped")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::check_agent;

        #[test]
        fn only_this_user_s_agent_is_asked() {
            assert_eq!(check_agent(Ok(1000), 1000), Ok(()));
            assert!(check_agent(Ok(0), 1000).unwrap_err().contains("uid 0"), "not even root's");
            assert!(check_agent(Ok(1001), 1000).unwrap_err().contains("uid 1001"));
            assert!(check_agent(Err(std::io::Error::other("no")), 1000).is_err());
        }
    }
}
