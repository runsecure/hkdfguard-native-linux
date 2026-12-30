//! Sealed secrets, tested against the spec's independent vectors
//! (docs/specs/secret-delivery-v1-vectors.json) and for what §12.2 of
//! docs/specs/secret-delivery-v1.md lists. The host is the DEK tests' own
//! (`super::tests`): the two deliveries share their code, and here their
//! delivery key and signer.

use super::files::ReplayState;
use super::format::{self, EK_LEN};
use super::host::{self, test_seams};
use super::seal::{self, Content, SealFields};
use super::tests::{
    self as dek, arr, hexs, vector_delivery_seed, vector_ek, vector_now, vector_signer_fingerprint, vector_signer_seed, Host, ORDERS,
};
use super::{sealed_secret, *};
use crate::aead::format::vectors::serde_json_lite::{self, Value};
use crate::aead::format::vectors::unhex;
use crate::crypto::{self, SECRET_BLOCK_LEN};
use crate::policy::test_support::TestPolicy;
use crate::{audit, provider};
use serial_test::serial;
use std::ffi::CString;
use std::os::raw::c_int;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

const CERT: &str = "ssl.certificate";

fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| serde_json_lite::parse(include_str!("../../docs/specs/secret-delivery-v1-vectors.json")))
}

fn block_of(secret: &[u8]) -> [u8; SECRET_BLOCK_LEN] {
    let mut block = [0u8; SECRET_BLOCK_LEN];
    block[2..2 + secret.len()].copy_from_slice(secret);
    sealed_secret::set_block_len(&mut block, secret.len());
    block
}

/// A secret sealed to the vector delivery key and signed (deterministically)
/// by the vector signer, unless a field says otherwise.
struct SealedSecret {
    service: String,
    name: String,
    secret: Vec<u8>,
    envelope_id: [u8; 16],
    created_at: u64,
    expires_at: u64,
    ek: Box<[u8; EK_LEN]>,
    signer_seed: [u8; 32],
}

impl SealedSecret {
    fn new(name: &str, id: u8) -> SealedSecret {
        SealedSecret {
            service: ORDERS.to_string(),
            name: name.to_string(),
            secret: b"correct horse battery staple".to_vec(),
            envelope_id: [id; 16],
            created_at: vector_now() - 60,
            expires_at: vector_now() + 1740,
            ek: vector_ek(),
            signer_seed: vector_signer_seed(),
        }
    }

    fn at(self, created_at: u64, expires_at: u64) -> SealedSecret {
        SealedSecret { created_at, expires_at, ..self }
    }

    fn bytes(&self) -> Vec<u8> {
        let fields = SealFields {
            service: &self.service,
            ek: &self.ek,
            signer_pubkey: &seal::signer_public_from_seed(&self.signer_seed),
            envelope_id: &self.envelope_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            encapsulation_randomness: &[self.envelope_id[0] ^ 0x5a; 32],
            nonce: &[self.envelope_id[0] ^ 0xa5; 12],
        };
        let content = Content::Secret { name: &self.name, block: &block_of(&self.secret) };
        let mut sealed = seal::seal_content(&fields, content).unwrap();
        let signature = seal::sign(&self.signer_seed, &format::message(&sealed), &[0; 32]);
        sealed.extend_from_slice(&signature);
        sealed
    }
}

fn deliver(name: &str, sealed: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    wrap_from_sealed_secret(ORDERS, name, sealed)
}

/// Delivers and commits, as `protect` does once the key file is written.
fn accept(name: &str, sealed: &[u8]) -> Vec<u8> {
    let (wrapped, pending) = deliver(name, sealed).unwrap_or_else(|e| panic!("refused: {} ({})", e.message, e.status));
    pending.commit().unwrap();
    wrapped
}

fn refused(name: &str, sealed: &[u8]) -> AdminError {
    deliver(name, sealed).map(|_| ()).expect_err("the sealed secret was accepted")
}

fn reason(name: &str, sealed: &[u8]) -> &'static str {
    audit::code_name(refused(name, sealed).status)
}

/// `hkdfguard_unwrap_secret`, as an application calls it.
fn unwrap_by_c_abi(service: &str, name: &str, wrapped: &[u8]) -> (c_int, Vec<u8>) {
    let (service, name) = (CString::new(service).unwrap(), CString::new(name).unwrap());
    let mut out = [0u8; 256];
    let mut len = out.len() as c_int;
    let rc = crate::hkdfguard_unwrap_secret(
        service.as_ptr(),
        name.as_ptr(),
        wrapped.as_ptr(),
        wrapped.len() as c_int,
        out.as_mut_ptr(),
        &mut len,
    );
    (rc, if rc == status::OK { out[..len as usize].to_vec() } else { Vec::new() })
}

fn break_last_byte(mut bytes: Vec<u8>) -> Vec<u8> {
    *bytes.last_mut().unwrap() ^= 0x10;
    bytes
}

fn other_signer() -> [u8; 32] {
    arr(&vectors()["other_signer"]["seed"])
}

// ---------------------------------------------------------------------
// The vectors (§12.1).
// ---------------------------------------------------------------------

#[test]
fn sealing_the_vector_inputs_yields_each_valid_file_byte_for_byte() {
    let v = vectors();
    // The two formats' vectors share their keys, so the DEK tests' helpers serve.
    assert_eq!(v["delivery_key"]["seed"].as_str(), hexs(&vector_delivery_seed()));
    assert_eq!(v["signer"]["seed"].as_str(), hexs(&vector_signer_seed()));
    assert_eq!(v["host"]["now"].as_i64() as u64, vector_now());
    let public: Box<[u8; 2592]> = Box::new(arr(&v["signer"]["public_key"]));
    let valid = v["valid"].as_array();
    assert_eq!(valid.len(), 7);
    for case in valid {
        let name = case["name"].as_str();
        let block = block_of(&unhex(case["secret"].as_str()));
        assert_eq!(hexs(&block), case["block"].as_str(), "{name}: the block");
        let fields = SealFields {
            service: case["service"].as_str(),
            ek: &vector_ek(),
            signer_pubkey: &public,
            envelope_id: &arr(&case["envelope_id"]),
            created_at: case["created_at"].as_i64() as u64,
            expires_at: case["expires_at"].as_i64() as u64,
            encapsulation_randomness: &arr(&case["encapsulation_randomness"]),
            nonce: &arr(&case["nonce"]),
        };
        let unsigned = seal::seal_content(&fields, Content::Secret { name: case["secret_name"].as_str(), block: &block }).unwrap();
        assert_eq!(hexs(&unsigned), case["unsigned_envelope"].as_str(), "{name}: the unsigned file");
        let sealed = sealed_secret::parse_unsigned(&unsigned).unwrap();
        assert_eq!(hexs(sealed.header()), case["header"].as_str(), "{name}: header");
        assert_eq!(hexs(sealed.aad()), case["aad"].as_str(), "{name}: AAD");
        assert_eq!(hexs(&seal::kdf_input(sealed.header())), case["kdf_input"].as_str(), "{name}: the KDF input");
        let mut key = [0u8; 32];
        seal::derive_key(&arr(&case["shared_secret"]), sealed.header(), &mut key);
        assert_eq!(hexs(&key), case["key"].as_str(), "{name}: K");
        let message = format::message(&unsigned);
        assert_eq!(hexs(&message), case["message"].as_str(), "{name}: M");
        assert_eq!(hexs(&seal::mu(&public, &message)), case["mu"].as_str(), "{name}: mu");
        let signature = seal::sign(&vector_signer_seed(), &message, &[0; 32]);
        assert_eq!(hexs(&signature), case["signature"].as_str(), "{name}: the signature");
        assert_eq!(hexs(&[&unsigned[..], &signature[..]].concat()), case["envelope"].as_str(), "{name}: the file");
    }
}

#[test]
#[serial]
fn every_valid_vector_opens_to_its_secret() {
    let cases = vectors()["valid"].as_array();
    let mut services: Vec<&str> = cases.iter().map(|c| c["service"].as_str()).collect();
    services.dedup();
    let _host = Host::with_vector_key(&services);
    let _now = test_seams::set_now(vector_now());
    for case in cases {
        let (service, name) = (case["service"].as_str(), case["secret_name"].as_str());
        // Not committed: the vectors are not in order of their times.
        let (wrapped, _) = wrap_from_sealed_secret(service, name, &unhex(case["envelope"].as_str()))
            .unwrap_or_else(|e| panic!("{}: {}", case["name"].as_str(), e.message));
        assert_eq!(hexs(crypto::unwrap_secret(service, name, &wrapped).unwrap().as_bytes()), case["secret"].as_str());
    }
}

#[test]
#[serial]
fn every_invalid_vector_is_refused_with_its_reason() {
    let v = vectors();
    let mut services = vec![ORDERS];
    for case in v["invalid"].as_array() {
        if !services.contains(&case["service"].as_str()) {
            services.push(case["service"].as_str());
        }
    }
    let host = Host::with_vector_key(&services);
    let _now = test_seams::set_now(vector_now());
    assert_eq!(v["host"]["max_envelope_lifetime_seconds"].as_i64(), 3600);
    assert_eq!(v["host"]["clock_skew_seconds"].as_i64(), 300);
    assert_eq!(v["invalid"].as_array().len(), 51);
    for case in v["invalid"].as_array() {
        let (label, bytes) = (case["name"].as_str(), unhex(case["envelope"].as_str()));
        let (service, name) = (case["service"].as_str(), case["secret_name"].as_str());
        let e = wrap_from_sealed_secret(service, name, &bytes).map(|_| ()).expect_err(label);
        assert_eq!(audit::code_name(e.status), case["reason"].as_str(), "{label}: {}", e.message);
        // The parser refuses the malformed ones, but for a block that only
        // decryption shows.
        let parsed = sealed_secret::parse(&bytes).is_ok();
        let visible = e.status == status::ENVELOPE_MALFORMED && !matches!(case["after_decryption"], Value::Bool(true));
        assert_eq!(parsed, !visible, "{label}");
    }
    assert_eq!(std::fs::read_dir(host.path("state")).unwrap().flatten().filter(|f| f.path().extension().is_some_and(|e| e == "state")).count(), 0);
}

#[test]
fn neither_parser_takes_the_other_format() {
    for case in vectors()["valid"].as_array() {
        let bytes = unhex(case["envelope"].as_str());
        let e = format::parse(&bytes).map(|_| ()).unwrap_err();
        assert!(e.contains("protect --secret-envelope-file"), "{e}");
        assert!(format::parse_unsigned(&unhex(case["unsigned_envelope"].as_str())).is_err());
    }
    let envelope = dek::Sealed::new(ORDERS, 1);
    let e = sealed_secret::parse(&envelope.bytes()).map(|_| ()).unwrap_err();
    assert!(e.contains("wrap --dek-envelope-file"), "{e}");
    assert!(sealed_secret::parse_unsigned(&envelope.unsigned()).is_err());
}

#[test]
fn the_parser_accepts_exactly_the_lengths_the_spec_names() {
    let sealed = SealedSecret::new(CERT, 1).bytes();
    assert_eq!(sealed.len(), 9146 + ORDERS.len() + CERT.len());
    for len in 0..sealed.len() {
        assert!(sealed_secret::parse(&sealed[..len]).is_err(), "{len}");
    }
    assert!(sealed_secret::parse(&[&sealed[..], &[0]].concat()).is_err());
    assert_eq!(MAX_SEALED_SECRET_LEN, 9338);
    assert_eq!(MAX_UNSIGNED_SEALED_SECRET_LEN, 4711);
}

// ---------------------------------------------------------------------
// What an application gets (§12.2, R2).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_same_secret_delivered_both_ways_opens_alike_and_only_under_its_name() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let secret = SealedSecret::new(CERT, 1);
    let plain = crypto::wrap_secret(ORDERS, CERT, &secret.secret).unwrap();
    let delivered = accept(CERT, &secret.bytes());
    assert_eq!(plain.len(), delivered.len());
    for payload in [&plain, &delivered] {
        assert_eq!(unwrap_by_c_abi(ORDERS, CERT, payload), (status::OK, secret.secret.clone()));
        assert_eq!(unwrap_by_c_abi(ORDERS, "ssl.other", payload).0, status::PAYLOAD_AUTH_FAILED);
        assert!(crypto::unwrap(ORDERS, payload).is_err(), "never a DEK");
    }
}

#[test]
#[serial]
fn secrets_of_every_edge_length_come_back_exactly() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let cases: [Vec<u8>; 6] =
        [vec![0], vec![b'x'], vec![0; 256], (0..=255).collect(), b"ends in zeros\0\0\0".to_vec(), b"ends in a newline\n".to_vec()];
    for (i, secret) in cases.into_iter().enumerate() {
        let sealed = SealedSecret { secret: secret.clone(), ..SealedSecret::new(CERT, i as u8) };
        assert_eq!(unwrap_by_c_abi(ORDERS, CERT, &accept(CERT, &sealed.bytes())), (status::OK, secret));
    }
}

// ---------------------------------------------------------------------
// The checks and their order (§7.1).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn an_accepted_secret_is_audited_as_1017() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let sealed = SealedSecret { envelope_id: *b"audit-1017-id..!", ..SealedSecret::new(CERT, 0) };
    let (_, pending) = deliver(CERT, &sealed.bytes()).unwrap();
    let id = hexs(&sealed.envelope_id);
    assert!(audit::captured_containing(&id).is_empty(), "nothing is recorded before the commit");
    pending.commit().unwrap();
    let records = audit::captured_containing(&id);
    assert_eq!(records.len(), 1, "{records:?}");
    for field in [
        "event=1017 ",
        "op=protect_envelope ",
        "result=OK ",
        &format!("service=\"{ORDERS}\" secret=\"{CERT}\" "),
        "delivery=envelope ",
        &format!("signer={} ", vector_signer_fingerprint()),
        &format!("created_at={} ", sealed.created_at),
        &format!("expires_at={} ", sealed.expires_at),
        "kek_fingerprint=",
        "payload_sha256=",
    ] {
        assert!(records[0].contains(field), "missing {field:?} in {}", records[0]);
    }
    assert!(records[0].starts_with("<86>"), "{}", records[0]);
    for record in audit::captured_containing(CERT) {
        assert!(!record.contains("battery") && !record.contains(&hexs(&sealed.secret)), "{record}");
    }
}

/// One delivery for each refusal at steps 1 to 6, and its severity.
fn refusals() -> Vec<(Vec<u8>, &'static str, &'static str)> {
    let s = |id| SealedSecret::new(CERT, id);
    let now = vector_now();
    vec![
        (s(0x11).bytes()[..5000].to_vec(), "ENVELOPE_MALFORMED", "<84>"),
        (SealedSecret { service: "com.company.billing".into(), ..s(0x12) }.bytes(), "ENVELOPE_WRONG_SERVICE", "<84>"),
        (SealedSecret::new("ssl.other", 0x13).bytes(), "ENVELOPE_WRONG_SECRET", "<84>"),
        (SealedSecret { ek: Box::new(seal::delivery_ek_from_seed(&[7; 64])), ..s(0x14) }.bytes(), "ENVELOPE_WRONG_DELIVERY_KEY", "<84>"),
        (SealedSecret { signer_seed: other_signer(), ..s(0x15) }.bytes(), "ENVELOPE_SIGNER_UNTRUSTED", "<83>"),
        (break_last_byte(s(0x16).bytes()), "ENVELOPE_SIGNATURE_INVALID", "<83>"),
        (s(0x17).at(now - 600, now).bytes(), "ENVELOPE_EXPIRED", "<84>"),
    ]
}

#[test]
#[serial]
fn each_refusal_is_audited_as_2012_and_reaches_no_provider() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let first = SealedSecret::new(CERT, 0x10).bytes();
    accept(CERT, &first);
    let mut cases = refusals();
    cases.push((first, "ENVELOPE_REPLAYED", "<83>"));
    for (sealed, expected, priority) in cases {
        let before = audit::captured_containing("event=2012").len();
        let providers = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
        let e = refused(CERT, &sealed);
        assert_eq!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed), providers, "{expected} reached a provider");
        assert_eq!(audit::code_name(e.status), expected, "{}", e.message);
        let records = audit::captured_containing("event=2012");
        assert_eq!(records.len(), before + 1, "{expected}: exactly one record");
        let record = records.last().unwrap();
        assert!(record.starts_with(priority), "{expected}: {record}");
        assert!(record.contains(&format!("op=protect_envelope result={expected}(")), "{record}");
        assert!(record.contains(&format!("service=\"{ORDERS}\" secret=\"{CERT}\" reason={expected}")), "{record}");
        assert_eq!(record.contains(" envelope_secret=\""), expected != "ENVELOPE_MALFORMED", "{record}");
        if expected == "ENVELOPE_WRONG_SECRET" {
            assert!(record.contains("envelope_secret=\"ssl.other\"") && e.message.contains("ssl.other"), "{record} {}", e.message);
        }
        assert!(e.message.len() < 600, "{}", e.message);
    }
}

#[test]
#[serial]
fn a_secret_wrong_in_two_ways_is_refused_for_the_earlier_step() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    accept(CERT, &SealedSecret::new(CERT, 1).bytes());
    let other_ek = Box::new(seal::delivery_ek_from_seed(&[9; 64]));
    // Everything wrong, then put right one step at a time.
    let mut s = SealedSecret {
        service: "com.company.billing".into(),
        ek: other_ek,
        signer_seed: other_signer(),
        ..SealedSecret::new("ssl.other", 2)
    }
    .at(now - 600, now - 1);
    assert_eq!(reason(CERT, &break_last_byte(s.bytes())), "ENVELOPE_WRONG_SERVICE");
    s.service = ORDERS.into();
    assert_eq!(reason(CERT, &break_last_byte(s.bytes())), "ENVELOPE_WRONG_SECRET");
    s.name = CERT.into();
    assert_eq!(reason(CERT, &break_last_byte(s.bytes())), "ENVELOPE_WRONG_DELIVERY_KEY");
    s.ek = vector_ek();
    assert_eq!(reason(CERT, &break_last_byte(s.bytes())), "ENVELOPE_SIGNER_UNTRUSTED");
    s.signer_seed = vector_signer_seed();
    assert_eq!(reason(CERT, &break_last_byte(s.bytes())), "ENVELOPE_SIGNATURE_INVALID");
    assert_eq!(reason(CERT, &s.bytes()), "ENVELOPE_EXPIRED");
    s.expires_at = now + 600; // and still older than the one accepted
    assert_eq!(reason(CERT, &s.bytes()), "ENVELOPE_REPLAYED");
}

#[test]
#[serial]
fn an_invalid_secret_name_is_an_invalid_argument() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let sealed = SealedSecret::new(CERT, 1).bytes();
    for name in ["", "SSL.Certificate", "a/b", "a@b", &"x".repeat(65)] {
        assert_eq!(refused(name, &sealed).status, status::INVALID_ARGUMENT, "{name:?}");
    }
}

#[test]
#[serial]
fn each_time_condition_holds_exactly_at_its_boundary() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let (t, s) = (3600, 300);
    for (i, (created_at, expires_at, refusal)) in [
        (now + s, now + s + 60, None),
        (now + s + 1, now + s + 61, Some("not yet valid")),
        (now - 60, now + 1, None),
        (now - 60, now, Some("has expired")),
        (now - t + 1, now + 80_000, None),
        (now - t, now + 80_000, Some("too old")),
        (now, now + 86_400, None),
    ]
    .into_iter()
    .enumerate()
    {
        let outcome = deliver(CERT, &SealedSecret::new(CERT, i as u8).at(created_at, expires_at).bytes());
        match (outcome, refusal) {
            (Ok(_), None) => {}
            (Err(e), Some(why)) => {
                assert_eq!(e.status, status::ENVELOPE_EXPIRED);
                assert!(e.message.contains(why) && e.message.contains("sealed secret"), "{why}: {}", e.message);
            }
            (outcome, _) => panic!("{created_at}..{expires_at}: {refusal:?}, got {:?}", outcome.map(|_| ()).map_err(|e| e.message)),
        }
    }
}

// ---------------------------------------------------------------------
// Replay (§6.2).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn a_secret_is_accepted_once_and_never_after_a_newer_one_of_its_name() {
    let host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let at = |id: u8, created_at: u64| SealedSecret::new(CERT, id).at(created_at, now + 600).bytes();
    let first = at(1, now - 100);
    accept(CERT, &first);
    assert_eq!(reason(CERT, &first), "ENVELOPE_REPLAYED");
    // Two of one second, in either order.
    for (a, b, second) in [(at(2, now - 50), at(3, now - 50), now - 50), (at(5, now - 40), at(4, now - 40), now - 40)] {
        accept(CERT, &a);
        accept(CERT, &b);
        assert_eq!(reason(CERT, &a), "ENVELOPE_REPLAYED");
        assert_eq!(reason(CERT, &b), "ENVELOPE_REPLAYED");
        assert_eq!(host.state(&format!("{ORDERS}@{CERT}")).unwrap().floor, second);
    }
    let e = refused(CERT, &at(6, now - 41));
    assert_eq!(e.status, status::ENVELOPE_REPLAYED);
    assert!(e.message.contains(CERT) && e.message.contains("order they were sealed"), "{}", e.message);
}

#[test]
#[serial]
fn a_secret_s_state_remembering_one_dated_past_the_skew_is_malformed_not_obeyed() {
    let host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let at = |id: u8, created_at: u64| SealedSecret::new(CERT, id).at(created_at, now + 600).bytes();
    accept(CERT, &at(1, now - 100));
    let path = host.path(&format!("state/{ORDERS}@{CERT}.state"));
    for (newest, expected) in [(now + 300, status::ENVELOPE_REPLAYED), (now + 301, status::FILE_MALFORMED)] {
        let state = ReplayState { floor: now - 100, entries: vec![(now - 100, [1; 16]), (newest, [9; 16])] };
        std::fs::write(&path, state.to_bytes()).unwrap();
        let e = refused(CERT, &at(2, now - 10));
        assert_eq!(e.status, expected, "{}", e.message);
        assert!(e.message.contains(CERT), "{}", e.message);
    }
}

#[test]
#[serial]
fn each_secret_and_the_dek_has_an_order_of_its_own() {
    let host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let secret = |name: &str, id: u8, created_at: u64| SealedSecret::new(name, id).at(created_at, now + 600).bytes();
    let envelope = |id: u8, created_at: u64| dek::Sealed { created_at, expires_at: now + 600, ..dek::Sealed::new(ORDERS, id) }.bytes();
    // Newest first, whichever comes first.
    accept(CERT, &secret(CERT, 1, now - 10));
    accept("vault.password", &secret("vault.password", 2, now - 20));
    dek::accept(ORDERS, &envelope(3, now - 30));
    dek::accept(ORDERS, &envelope(4, now - 5));
    accept("smtp.password", &secret("smtp.password", 5, now - 40));
    let state = |created_at: u64, id: u8| Some(ReplayState { floor: created_at, entries: vec![(created_at, [id; 16])] });
    assert_eq!(host.state(&format!("{ORDERS}@{CERT}")), state(now - 10, 1));
    assert_eq!(host.state(&format!("{ORDERS}@vault.password")), state(now - 20, 2));
    assert_eq!(host.state(ORDERS), state(now - 5, 4));
}

#[test]
#[serial]
fn an_uncommitted_delivery_leaves_the_secret_deliverable() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let sealed = SealedSecret::new(CERT, 1).bytes();
    for _ in 0..2 {
        drop(deliver(CERT, &sealed).unwrap());
    }
    accept(CERT, &sealed);
    assert_eq!(reason(CERT, &sealed), "ENVELOPE_REPLAYED");
}

#[test]
#[serial]
fn two_deliveries_of_one_secret_at_once_and_exactly_one_succeeds() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let sealed = SealedSecret::new(CERT, 1).bytes();
    let (_, pending) = deliver(CERT, &sealed).unwrap();
    let second = std::thread::spawn({
        let sealed = sealed.clone();
        move || {
            let _now = test_seams::set_now(now);
            deliver(CERT, &sealed).map(|_| ()).map_err(|e| e.status)
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(!second.is_finished(), "the second delivery must wait for the first");
    pending.commit().unwrap();
    assert_eq!(second.join().unwrap(), Err(status::ENVELOPE_REPLAYED));
}

// Names that a careless file name would run together: a service's secret,
// and the DEK or a secret of a service whose name extends it.
#[test]
#[serial]
fn retiring_a_kek_removes_this_service_s_state_files_and_no_other_s() {
    let (service, longer) = ("com.company.skretire", "com.company.skretire.ssl");
    let host = Host::with_vector_key(&[service, longer]);
    let _now = test_seams::set_now(vector_now());
    for (i, (service, name)) in [(service, "ssl.certificate"), (service, "state"), (longer, "certificate")].into_iter().enumerate() {
        let sealed = SealedSecret { service: service.into(), ..SealedSecret::new(name, i as u8) }.bytes();
        wrap_from_sealed_secret(service, name, &sealed).unwrap().1.commit().unwrap();
    }
    for s in [service, longer] {
        dek::accept(s, &dek::Sealed::new(s, 9).bytes());
    }
    let own = [format!("{service}@ssl.certificate"), format!("{service}@state"), service.to_string()];
    let others = [format!("{longer}@certificate"), longer.to_string()];
    assert!(own.iter().chain(&others).all(|item| host.state(item).is_some()));
    assert_eq!(host::remove_service_files(service), Vec::<String>::new());
    assert!(own.iter().all(|item| host.state(item).is_none()));
    assert!(others.iter().all(|item| host.state(item).is_some()));
}

// ---------------------------------------------------------------------
// The policy (§9).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn require_signed_secrets_refuses_plaintext_for_the_services_it_names_only() {
    let fingerprint = [vector_signer_fingerprint()];
    let pins = [(ORDERS, &fingerprint[..])];
    let host = Host::new(&format!("require_signed_secrets = [\"{ORDERS}\"]"), &pins);
    provider::create_kek(ORDERS).unwrap();
    let refusal = refuse_plaintext_secret("Com.Company.Orders", CERT).expect("orders requires sealed secrets");
    assert_eq!(refusal.status, status::SIGNED_DELIVERY_REQUIRED);
    for needle in [ORDERS, "require_signed_secrets", "--secret-envelope-stdin", "--secret-envelope-file"] {
        assert!(refusal.message.contains(needle), "{needle}: {}", refusal.message);
    }
    let record = audit::captured_containing("op=protect_plaintext_refused").pop().unwrap();
    assert!(record.starts_with("<84>") && record.contains("event=2013 "), "{record}");
    assert!(record.contains(&format!("result=SIGNED_DELIVERY_REQUIRED(-138) service=\"{ORDERS}\" secret=\"{CERT}\"")), "{record}");
    // Its DEK, and other services' secrets, are another matter.
    assert!(refuse_plaintext_delivery(ORDERS).is_none());
    assert!(refuse_plaintext_secret("com.company.billing", CERT).is_none());
    // The C ABI never consults the setting.
    let (service, name) = (CString::new(ORDERS).unwrap(), CString::new(CERT).unwrap());
    let mut out = [0u8; 1024];
    let mut len = out.len() as c_int;
    let rc = crate::hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), b"pw".as_ptr(), 2, out.as_mut_ptr(), &mut len);
    assert_eq!(rc, status::OK);

    let text = |line: &str| Host::policy_text(host.path("").as_path(), line, &pins);
    {
        let _all = TestPolicy::write(&text("require_signed_secrets = true"));
        assert!(refuse_plaintext_secret("com.company.billing", CERT).is_some());
        assert!(refuse_plaintext_delivery(ORDERS).is_none());
    }
    // And the DEK's setting says nothing about secrets.
    let _dek_only = TestPolicy::write(&text("require_signed_secrets = false\nrequire_signed_delivery = true"));
    assert!(refuse_plaintext_secret(ORDERS, CERT).is_none());
}

// ---------------------------------------------------------------------
// Memory (§7.3).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_secret_is_only_ever_inside_the_protected_mapping() {
    use crate::secure_pages::{MEMPROT_GUARD_PAGES, MEMPROT_LOCKED, MEMPROT_NO_DUMP, MEMPROT_NO_FORK};
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let sealed = SealedSecret::new(CERT, 0x91);
    let bytes = sealed.bytes();
    crate::reveal_probe::start();
    let delivered = deliver(CERT, &bytes);
    let records = crate::reveal_probe::stop();
    let (wrapped, _pending) = delivered.unwrap();
    assert_eq!(crypto::unwrap_secret(ORDERS, CERT, &wrapped).unwrap().as_bytes(), sealed.secret);

    let mapping = test_seams::last_mapping().expect("step 8 made a mapping");
    let all = MEMPROT_LOCKED | MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES;
    assert_eq!(mapping.bits & all, all);
    let flags: Vec<&str> = mapping.vm_flags.split_whitespace().collect();
    assert!(["lo", "dd", "wf"].iter().all(|f| flags.contains(f)), "{}", mapping.vm_flags);
    for what in ["delivery key seed", "ML-KEM shared secret", "K (delivery key-derivation output)", "secret (sealed secret output)"] {
        assert!(records.iter().any(|r| r.what == what), "{what} was not recorded: {records:?}");
    }
    // Every buffer of the block's size -- opened, and sealed under the KEK --
    // is the one in the mapping.
    let blocks: Vec<_> = records.iter().filter(|r| r.len == SECRET_BLOCK_LEN).collect();
    assert!(blocks.len() >= 2, "{records:?}");
    for r in blocks {
        assert!(r.addr >= mapping.base && r.addr + r.len <= mapping.base + mapping.len, "{} is outside the mapping", r.what);
    }
}

// ---------------------------------------------------------------------
// The pipeline's half (§8).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn attach_signature_completes_a_sealed_secret_signed_from_m_or_mu() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    for case in vectors()["valid"].as_array().iter().filter(|c| c["service"].as_str() == ORDERS) {
        let unsigned = unhex(case["unsigned_envelope"].as_str());
        let signature = unhex(case["signature"].as_str());
        let complete = attach_signature(&unsigned, &signature).unwrap();
        assert_eq!(hexs(&complete), case["envelope"].as_str());
        assert!(deliver(CERT, &complete).is_ok());
        let mut wrong = signature.clone();
        wrong[100] ^= 1;
        assert_eq!(attach_signature(&unsigned, &wrong).unwrap_err().status, status::ENVELOPE_SIGNATURE_INVALID);
    }
}

// The `sealed_secret` fuzz target's fixed host is the vectors' host.
#[test]
#[cfg(hkdfguard_test_paths)]
fn the_fuzz_target_s_fixed_host_is_the_vectors_host() {
    use crate::fuzz_support::{envelope_host, sealed_secret_check, sealed_secret_parse};
    let v = vectors();
    assert_eq!(hexs(&envelope_host::DELIVERY_KEY_ID), v["delivery_key"]["id"].as_str());
    assert_eq!(hexs(&envelope_host::PINNED_SIGNER), v["signer"]["fingerprint"].as_str());
    assert_eq!(envelope_host::NOW as i64, v["host"]["now"].as_i64());
    for case in v["valid"].as_array().iter().filter(|c| c["service"].as_str() == envelope_host::SERVICE) {
        let bytes = unhex(case["envelope"].as_str());
        assert_eq!(sealed_secret_check(&bytes, None), Ok(()), "{}", case["name"].as_str());
        assert_eq!(sealed_secret_parse(&bytes).unwrap().secret_name.as_deref(), Some(envelope_host::SECRET_NAME));
    }
    for case in v["invalid"].as_array() {
        let same_question = case["service"].as_str() == envelope_host::SERVICE && case["secret_name"].as_str() == envelope_host::SECRET_NAME;
        if same_question && matches!(case["after_decryption"], Value::Bool(false)) {
            let got = sealed_secret_check(&unhex(case["envelope"].as_str()), None).map_err(audit::code_name);
            assert_eq!(got, Err(case["reason"].as_str()), "{}", case["name"].as_str());
        }
    }
}
