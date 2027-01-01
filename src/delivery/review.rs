//! Regression tests for the security review of envelope delivery
//! (December 2026). Each began as a repro that asserted what the review
//! reported (R1 to R5); the findings are fixed, and each now asserts the
//! fix -- beside a control showing that the thing fixed is real, where
//! one can be shown. Run with `-- --nocapture` to see what each found:
//!
//! ```sh
//! cargo test --lib delivery::review -- --nocapture --test-threads=1
//! CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test --lib delivery::review -- --nocapture --test-threads=1
//! ```

use super::files::ReplayState;
use super::format;
use super::host::test_seams;
use super::seal::{self, SealInputs};
use super::*;
use crate::aead::format::vectors::serde_json_lite::{self, Value};
use crate::aead::format::vectors::unhex;
use crate::policy::test_support::TestPolicy;
use crate::{crypto, provider};
use serial_test::serial;
use std::os::unix::fs::PermissionsExt;

fn vectors() -> Value {
    serde_json_lite::parse(include_str!("../../docs/specs/dek-delivery-v1-vectors.json"))
}

// ---------------------------------------------------------------------
// Stack residue: what a call leaves in its dead stack frames.
// ---------------------------------------------------------------------

/// How far below the caller the scan looks. ML-DSA-87 and ML-KEM-1024 use
/// deep frames; the thread running these tests has a 16 MiB stack.
const SCAN: usize = 2 << 20;

#[inline(never)]
fn scrub_stack() {
    let mut a = vec_on_stack();
    for b in a.iter_mut() {
        // SAFETY: a valid, writable byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(&a);
}

#[inline(always)]
fn vec_on_stack() -> [u8; SCAN] {
    [0u8; SCAN]
}

/// Runs `f` 64 KiB further down the stack, so the frames it leaves behind
/// lie clear of `stack_holds`'s own frame.
#[inline(never)]
fn deep<R>(f: impl FnOnce() -> R) -> R {
    let mut pad = [0u8; 64 * 1024];
    // SAFETY: a valid, writable byte.
    unsafe { std::ptr::write_volatile(&mut pad[0], 1) };
    let r = f();
    std::hint::black_box(&pad);
    r
}

/// Which needles the dead stack below this frame holds.
#[inline(never)]
fn stack_holds(needles: &[(&str, &[u8])]) -> Vec<String> {
    let marker = 0u8;
    let top = std::hint::black_box(&marker as *const u8 as usize);
    let mut copy: Vec<u8> = Vec::with_capacity(SCAN);
    for addr in (top - SCAN)..top {
        // SAFETY (test only): mapped stack memory below the live frames of
        // this thread; the read is volatile and its value unspecified.
        copy.push(unsafe { std::ptr::read_volatile(addr as *const u8) });
    }
    needles.iter().filter(|(_, n)| copy.windows(n.len()).any(|w| w == *n)).map(|(name, _)| name.to_string()).collect()
}

fn on_a_big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

fn report(what: &str, left: &[String]) {
    eprintln!("STACK RESIDUE after {what} ({}): {left:?}", if cfg!(debug_assertions) { "debug" } else { "optimised" });
}

/// Everything secret of the vectors' third envelope, on the heap.
struct Secrets {
    seed: Vec<u8>,
    d: Vec<u8>,
    z: Vec<u8>,
    m: Vec<u8>,
    shared_secret: Vec<u8>,
    key: Vec<u8>,
    dek: Vec<u8>,
    signer_seed: Vec<u8>,
    ek: Vec<u8>,
    signer_public: Vec<u8>,
    envelope: Vec<u8>,
    message: Vec<u8>,
    case: Value,
}

fn secrets() -> Secrets {
    let v = vectors();
    let case = v["valid"].as_array()[2].clone();
    let seed = unhex(v["delivery_key"]["seed"].as_str());
    Secrets {
        d: seed[..32].to_vec(),
        z: seed[32..].to_vec(),
        seed,
        m: unhex(case["encapsulation_randomness"].as_str()),
        shared_secret: unhex(case["shared_secret"].as_str()),
        key: unhex(case["key"].as_str()),
        dek: unhex(v["dek"].as_str()),
        signer_seed: unhex(v["signer"]["seed"].as_str()),
        ek: unhex(v["delivery_key"]["ek"].as_str()),
        signer_public: unhex(v["signer"]["public_key"].as_str()),
        envelope: unhex(case["envelope"].as_str()),
        message: unhex(case["message"].as_str()),
        case,
    }
}

impl Secrets {
    fn needles(&self) -> Vec<(&str, &[u8])> {
        vec![
            ("seed d", &self.d),
            ("seed z", &self.z),
            ("encapsulated m", &self.m),
            ("shared secret", &self.shared_secret),
            ("K", &self.key),
            ("DEK", &self.dek),
            ("signer seed", &self.signer_seed),
        ]
    }
}

/// R1 (fixed). `ml-kem` takes a delivery key's seed and returns the shared
/// secret by value, and moves both halves of the seed onto the heap from
/// the stack: called directly, deriving the key pair and decapsulating
/// leave the seed and the shared secret in dead stack frames, outside the
/// protected mapping of spec §7.2, in memory that is neither locked
/// (unless the whole process is) nor wiped. The library now makes those
/// calls on a stack of its own that is wiped when they return
/// (`wiped_stack::run`), and nothing is left on the caller's.
#[test]
#[serial]
fn r1_ml_kem_calls_leave_nothing_in_the_caller_s_dead_stack_frames() {
    on_a_big_stack(|| {
        let s = secrets();
        let seed: Box<[u8; 64]> = Box::new(s.seed.clone().try_into().unwrap());
        let ek: Box<[u8; 1568]> = Box::new(s.ek.clone().try_into().unwrap());
        let ct: Box<[u8; 1568]> = Box::new(format::parse(&s.envelope).unwrap().kem_ciphertext().to_owned());

        scrub_stack();
        assert!(stack_holds(&s.needles()).is_empty(), "the scrub leaves nothing to find");

        // The control: called directly, on this stack, they leave it behind.
        let _ = deep(|| Box::new(seal::delivery_ek_from_seed(&seed)));
        let direct_keygen = stack_holds(&s.needles());
        report("seal::delivery_ek_from_seed, called directly (the control)", &direct_keygen);
        scrub_stack();
        let mut shared = Box::new([0u8; 32]);
        deep(|| seal::decapsulate(&seed, &ek, &ct, &mut shared)).unwrap();
        let direct_decapsulation = stack_holds(&s.needles());
        report("seal::decapsulate, called directly (the control)", &direct_decapsulation);
        assert!(!direct_keygen.is_empty() && !direct_decapsulation.is_empty(), "the scan finds what R1 reported");

        // As the library calls them: `delivery-key create` and `rotate`...
        scrub_stack();
        let derived = deep(|| wiped_stack::run(|| Box::new(seal::delivery_ek_from_seed(&seed)))).unwrap();
        let after_keygen = stack_holds(&s.needles());
        report("delivery_ek_from_seed on the wiped stack (delivery-key create)", &after_keygen);
        assert_eq!(derived[..], ek[..]);
        assert!(after_keygen.is_empty(), "key generation left {after_keygen:?} in dead stack frames");

        // ...and step 8's decapsulation.
        scrub_stack();
        let mut shared = Box::new([0u8; 32]);
        deep(|| wiped_stack::run(|| seal::decapsulate(&seed, &ek, &ct, &mut shared))).unwrap().unwrap();
        let after_decapsulation = stack_holds(&s.needles());
        report("decapsulate on the wiped stack (wrap from an envelope, step 8)", &after_decapsulation);
        assert_eq!(shared[..], s.shared_secret[..]);
        assert!(after_decapsulation.is_empty(), "decapsulation left {after_decapsulation:?} in dead stack frames");
    });
}

/// R1, end to end (fixed): once `wrap` from an envelope has returned, the
/// calling thread's dead stack holds no secret of the delivery.
#[test]
#[serial]
fn r1_a_whole_delivery_leaves_nothing_in_dead_stack_frames() {
    on_a_big_stack(|| {
        let s = secrets();
        let service = "com.company.orders";
        let dir = crate::secure_file::private_tempdir();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        std::fs::set_permissions(dir.path().join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _policy = TestPolicy::write(&format!(
            "preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[delivery]\nkey_dir = \
             \"{}\"\n[delivery.pinned_signers]\n\"{service}\" = [\"{}\"]\n",
            dir.path().display(),
            vectors()["signer"]["fingerprint"].as_str()
        ));
        provider::create_kek(service).unwrap();
        let seed: Box<[u8; 64]> = Box::new(s.seed.clone().try_into().unwrap());
        let file = super::files::DeliveryKeyFile {
            created_at: 1,
            ek: Box::new(s.ek.clone().try_into().unwrap()),
            wrapped_seed: crypto::wrap_delivery_seed(service, &mut (*seed).clone(), &mut [[0; 32]; 2]).unwrap(),
        };
        let path = dir.path().join(format!("{service}.dk"));
        std::fs::write(&path, file.to_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let _now = test_seams::set_now(vectors()["host"]["now"].as_i64() as u64);

        scrub_stack();
        let delivered = deep(|| wrap_from_envelope(service, &s.envelope).map(|(wrapped, pending)| (wrapped, Box::new(pending))));
        let left = stack_holds(&s.needles());
        report("admin::wrap_from_envelope", &left);
        let (wrapped, _pending) = delivered.unwrap();
        assert_eq!(*crypto::unwrap(service, &wrapped).unwrap(), s.dek[..]);
        assert!(left.is_empty(), "a delivery left {left:?} in dead stack frames");
    });
}

/// R2 (fixed), the pipeline's side of R1: sealing left the shared secret
/// and K, and in an unoptimised build the DEK and the signing key's seed,
/// in dead stack frames of the `seal-dek` process. `seal_dek` and
/// `generate_signer_key` now make those calls on the wiped stack.
#[test]
#[serial]
fn r2_sealing_and_signing_leave_nothing_in_the_caller_s_dead_stack_frames() {
    on_a_big_stack(|| {
        let s = secrets();
        let case = &s.case;
        let ek: Box<[u8; 1568]> = Box::new(s.ek.clone().try_into().unwrap());
        let signer_public: Box<[u8; 2592]> = Box::new(s.signer_public.clone().try_into().unwrap());
        let signer_seed: Box<[u8; 32]> = Box::new(s.signer_seed.clone().try_into().unwrap());
        let m: Box<[u8; 32]> = Box::new(s.m.clone().try_into().unwrap());
        let dek: Box<[u8; 32]> = Box::new(s.dek.clone().try_into().unwrap());
        let envelope_id: Box<[u8; 16]> = Box::new(unhex(case["envelope_id"].as_str()).try_into().unwrap());
        let nonce: Box<[u8; 12]> = Box::new(unhex(case["nonce"].as_str()).try_into().unwrap());
        let inputs = SealInputs {
            service: "com.company.orders",
            ek: &ek,
            signer_pubkey: &signer_public,
            envelope_id: &envelope_id,
            created_at: case["created_at"].as_i64() as u64,
            expires_at: case["expires_at"].as_i64() as u64,
            encapsulation_randomness: &m,
            nonce: &nonce,
            dek: &dek,
        };

        // The control: sealing called directly leaves secrets behind.
        scrub_stack();
        let _ = deep(|| seal::seal_unsigned(&inputs)).unwrap();
        let direct = stack_holds(&s.needles());
        report("seal::seal_unsigned, called directly (the control)", &direct);
        assert!(!direct.is_empty(), "the scan finds what R2 reported");

        // The three calls, as the library makes them.
        scrub_stack();
        let unsigned = deep(|| wiped_stack::run(|| seal::seal_unsigned(&inputs))).unwrap().unwrap();
        let after_seal = stack_holds(&s.needles());
        report("seal_unsigned on the wiped stack (seal-dek)", &after_seal);
        assert_eq!(format::message(&unsigned), s.message);

        scrub_stack();
        let signature = deep(|| wiped_stack::run(|| Box::new(seal::sign(&signer_seed, &s.message, &[0; 32])))).unwrap();
        let after_sign = stack_holds(&s.needles());
        report("sign on the wiped stack (seal-dek --sign-key)", &after_sign);
        assert!(seal::verify(&signer_public, &s.message, &signature));

        scrub_stack();
        let public = deep(|| wiped_stack::run(|| Box::new(seal::signer_public_from_seed(&signer_seed)))).unwrap();
        let after_keygen = stack_holds(&s.needles());
        report("signer_public_from_seed on the wiped stack (signer-key create)", &after_keygen);
        assert_eq!(public[..], signer_public[..]);

        for (what, left) in [("sealing", &after_seal), ("signing", &after_sign), ("signer key generation", &after_keygen)] {
            assert!(left.is_empty(), "{what} left {left:?} in dead stack frames");
        }

        // And through the public operations themselves, end to end.
        let id: [u8; 32] = seal::fingerprint(&ek[..]);
        scrub_stack();
        let sealed = deep(|| {
            seal_dek(&SealRequest {
                service: "com.company.orders",
                encapsulation_key: &ek[..],
                encapsulation_key_fingerprint: &id,
                lifetime_seconds: 600,
                dek: &dek,
                signer: SealSigner::Key(&signer_seed),
            })
            .map(|sealed| sealed.envelope.len())
        });
        let after_seal_dek = stack_holds(&s.needles());
        report("admin::seal_dek", &after_seal_dek);
        assert_eq!(sealed.unwrap(), 8919 + "com.company.orders".len());
        assert!(after_seal_dek.is_empty(), "seal_dek left {after_seal_dek:?} in dead stack frames");
    });
}

// ---------------------------------------------------------------------
// The replay state and the lock.
// ---------------------------------------------------------------------

struct Host {
    dir: tempfile::TempDir,
    _policy: TestPolicy,
}

const SERVICE: &str = "com.company.orders";

/// The vectors' delivery key and pinned signer, for `SERVICE`.
fn vector_host() -> Host {
    let v = vectors();
    let dir = crate::secure_file::private_tempdir();
    std::fs::create_dir(dir.path().join("state")).unwrap();
    std::fs::set_permissions(dir.path().join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let policy = TestPolicy::write(&format!(
        "preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[delivery]\nkey_dir = \
         \"{}\"\n[delivery.pinned_signers]\n\"{SERVICE}\" = [\"{}\"]\n",
        dir.path().display(),
        v["signer"]["fingerprint"].as_str()
    ));
    provider::create_kek(SERVICE).unwrap();
    let seed: [u8; 64] = unhex(v["delivery_key"]["seed"].as_str()).try_into().unwrap();
    let file = super::files::DeliveryKeyFile {
        created_at: 1,
        ek: Box::new(seal::delivery_ek_from_seed(&seed)),
        wrapped_seed: crypto::wrap_delivery_seed(SERVICE, &mut seed.clone(), &mut [[0; 32]; 2]).unwrap(),
    };
    let path = dir.path().join(format!("{SERVICE}.dk"));
    std::fs::write(&path, file.to_bytes()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    Host { dir, _policy: policy }
}

/// An envelope to the vector key, signed by the vector signer.
fn envelope(id: u8, created_at: u64, expires_at: u64) -> Vec<u8> {
    let v = vectors();
    let signer_seed: [u8; 32] = unhex(v["signer"]["seed"].as_str()).try_into().unwrap();
    let ek: Box<[u8; 1568]> = Box::new(unhex(v["delivery_key"]["ek"].as_str()).try_into().unwrap());
    let mut envelope = seal::seal_unsigned(&SealInputs {
        service: SERVICE,
        ek: &ek,
        signer_pubkey: &seal::signer_public_from_seed(&signer_seed),
        envelope_id: &[id; 16],
        created_at,
        expires_at,
        encapsulation_randomness: &[id; 32],
        nonce: &[id; 12],
        dek: &[id; 32],
    })
    .unwrap();
    let signature = seal::sign(&signer_seed, &format::message(&envelope), &[0; 32]);
    envelope.extend_from_slice(&signature);
    envelope
}

/// R3 (fixed as far as it can be). Whoever may write the replay state (a
/// deployer) could stop every later delivery to a service with a state
/// file naming a time far in the future: obeyed, it made every genuine
/// envelope "older than one already accepted", for as long as it claimed
/// -- for ever, at `u64::MAX` -- with nothing to say why. A floor, or
/// a remembered envelope, dated ahead of the host's clock by more than the
/// allowed skew is now recognised
/// as nothing this library wrote: refused as `FILE_MALFORMED`, audited as
/// an integrity failure, with the way out in the message, and never
/// obeyed as a replay verdict.
///
/// What remains, by design (spec §5.3: deployers write the state): a
/// deployer can still plant a floor of "now", which refuses the envelopes
/// in flight, or simply not deliver. Only root-owned state would end that.
#[test]
#[serial]
fn r3_a_planted_replay_state_is_recognised_not_obeyed() {
    let host = vector_host();
    let now = vectors()["host"]["now"].as_i64() as u64;
    let _now = test_seams::set_now(now);
    let state = host.dir.path().join(format!("state/{SERVICE}.state"));
    let plant = |floor: u64, newest: u64| {
        let _ = std::fs::remove_file(&state);
        std::fs::write(&state, ReplayState { floor, entries: vec![(floor, [0; 16]), (newest, [9; 16])] }.to_bytes()).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o640)).unwrap();
    };

    // The floor itself, and an entry alone above a floor that is not ahead:
    // the entry refuses every envelope older than it just the same.
    for (floor, newest) in [(u64::MAX, u64::MAX), (now + 301, now + 301), (now - 100, now + 301), (0, u64::MAX)] {
        plant(floor, newest);
        let refused = wrap_from_envelope(SERVICE, &envelope(1, now - 10, now + 600)).expect_err("refused");
        eprintln!("R3: {} ({})", refused.message, crate::audit::code_name(refused.status));
        assert_eq!(refused.status, status::FILE_MALFORMED, "not a replay verdict: {}", refused.message);
        assert!(refused.message.contains("have root delete the state file"), "{}", refused.message);
        assert!(refused.message.contains(&format!("created before {newest} ")), "{}", refused.message);
    }
    let record = crate::audit::captured_containing("op=wrap_envelope result=FILE_MALFORMED").pop().unwrap();
    assert!(record.contains("event=2003 ") && record.contains(SERVICE), "{record}");
    // Up to the skew ahead it is a state a fast sender's envelope could
    // not have produced either (a floor is never past the clock), but the
    // clock may have been corrected: within the skew it is obeyed.
    for floor in [now + 300, now - 100] {
        plant(floor, now + 300);
        let refused = wrap_from_envelope(SERVICE, &envelope(2, now - 10, now + 600)).expect_err("refused");
        assert_eq!(refused.status, status::ENVELOPE_REPLAYED, "{}", refused.message);
    }
    // With the planted file gone, deliveries go on.
    std::fs::remove_file(&state).unwrap();
    wrap_from_envelope(SERVICE, &envelope(3, now - 10, now + 600)).unwrap().1.commit().unwrap();
}

/// R4, as revised by F8 of the second December 2026 review (D5). A
/// pinned signer whose clock ran ahead, within the allowed skew, used to
/// raise the floor into the future. The floor is now raised only to the
/// earlier of an envelope's `created_at` and the time it was accepted, and
/// an envelope dated past the floor is remembered by ID, so it is never
/// accepted twice. R4's fix also let an envelope older than the fast one,
/// never delivered, through afterwards, replacing the newer DEK with an
/// older one. So an envelope created before one already accepted is
/// refused too. Correctly timed envelopes are then shut out until the
/// host's clock reaches the fast one's time: at most the skew, and over by
/// itself.
#[test]
#[serial]
fn r4_an_envelope_from_a_fast_clock_shuts_out_older_ones_only_until_its_time() {
    let host = vector_host();
    let now = vectors()["host"]["now"].as_i64() as u64;
    let _now = test_seams::set_now(now);
    let fast = envelope(1, now + 300, now + 900);
    wrap_from_envelope(SERVICE, &fast).unwrap().1.commit().unwrap();
    let state_path = host.dir.path().join(format!("state/{SERVICE}.state"));
    let state = ReplayState::from_bytes(&std::fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state, ReplayState { floor: now, entries: vec![(now + 300, [1; 16])] }, "the floor stops at the clock");
    // Sealed now, by a correct clock: refused, as older than the fast one.
    let refused = wrap_from_envelope(SERVICE, &envelope(2, now, now + 600)).expect_err("older than one accepted");
    assert_eq!(refused.status, status::ENVELOPE_REPLAYED);
    assert!(refused.message.contains(&format!("once this host's clock reaches {}", now + 300)), "{}", refused.message);
    // The fast envelope is never accepted twice: now, or when its own time comes.
    assert_eq!(wrap_from_envelope(SERVICE, &fast).expect_err("replay").status, status::ENVELOPE_REPLAYED);
    let _at = test_seams::set_now(now + 300);
    assert_eq!(wrap_from_envelope(SERVICE, &fast).expect_err("replay").status, status::ENVELOPE_REPLAYED);
    // Once the clock reaches its time, correctly timed envelopes are accepted again.
    wrap_from_envelope(SERVICE, &envelope(3, now + 300, now + 900)).unwrap().1.commit().unwrap();
    let _later = test_seams::set_now(now + 500);
    wrap_from_envelope(SERVICE, &envelope(4, now + 450, now + 950)).unwrap().1.commit().unwrap();
    assert_eq!(wrap_from_envelope(SERVICE, &fast).expect_err("replay").status, status::ENVELOPE_REPLAYED);
    // Rollback is still refused: nothing sealed before an accepted envelope's time.
    assert_eq!(wrap_from_envelope(SERVICE, &envelope(5, now + 449, now + 950)).expect_err("older").status, status::ENVELOPE_REPLAYED);
}

/// R5 (fixed). Every member of the delivery directory's group could open
/// its one lock file and hold the lock for as long as it liked; while it
/// did, root could neither create, rotate nor retire a delivery key, and
/// retiring a KEK waited 30 seconds on it. Key management now takes a
/// lock only its owner can open (`.lock`, mode 0600), and deliveries take
/// one per service in the state directory, which stalls deliveries to that
/// service alone -- as a deployer who declines to deliver does anyway.
#[test]
#[serial]
fn r5_holding_a_delivery_lock_blocks_nothing_of_root_s() {
    use std::os::unix::io::AsRawFd;
    let host = vector_host();
    let now = vectors()["host"]["now"].as_i64() as u64;
    let _now = test_seams::set_now(now);
    // A first delivery makes the service's lock file.
    wrap_from_envelope(SERVICE, &envelope(1, now - 10, now + 600)).unwrap().1.commit().unwrap();
    let service_lock = host.dir.path().join(format!("state/{SERVICE}.lock"));
    assert_eq!(std::fs::metadata(&service_lock).unwrap().permissions().mode() & 0o7777, 0o640);

    // What any deployer can do: open it read-only and hold its lock.
    let held = std::fs::File::open(&service_lock).unwrap();
    // SAFETY (test only): a descriptor this test owns, and integer flags.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);

    // Root's key management does not wait for it...
    let started = std::time::Instant::now();
    let (new, previous) = rotate_delivery_key(SERVICE).unwrap();
    retire_delivery_key(SERVICE, &previous).unwrap();
    assert_eq!(create_delivery_key(SERVICE).unwrap().id, new.id);
    assert_eq!(show_delivery_key(SERVICE, false).unwrap().id, new.id);
    assert_eq!(super::host::remove_service_files("com.company.orders.other"), Vec::<String>::new());
    let elapsed = started.elapsed();
    eprintln!("R5: rotate, retire, create, show and a KEK retirement's cleanup took {elapsed:?} with the delivery lock held");
    assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
    // ...and its own lock is one no group member can open.
    assert_eq!(std::fs::metadata(host.dir.path().join(".lock")).unwrap().permissions().mode() & 0o7777, 0o600);
    drop(held);
}
