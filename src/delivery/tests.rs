//! Envelope delivery, tested against the spec's independent vectors
//! (docs/specs/dek-delivery-v1-vectors.json; spec §12.2) and for the
//! behaviour §12.3 lists: the check order, time, replay, delivery keys,
//! the plaintext refusal, memory, and the pipeline operations.
//!
//! The host here is a private temp directory as the delivery directory,
//! the Ephemeral provider as the KEK, and a policy written for each test.

use super::files::{DeliveryKeyFile, ReplayState};
use super::format::{self, EK_LEN};
use super::host::{self, test_seams};
use super::seal::{self, SealInputs};
use super::*;
use crate::aead::format::vectors::serde_json_lite::{self, Value};
use crate::aead::format::vectors::unhex;
use crate::policy::test_support::TestPolicy;
use crate::{audit, crypto, provider};
use serial_test::serial;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

fn vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/specs/dek-delivery-v1-vectors.json");
        serde_json_lite::parse(&std::fs::read_to_string(path).expect("docs/specs/dek-delivery-v1-vectors.json"))
    })
}

pub(super) fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn arr<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str()).try_into().unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

pub(super) fn vector_dek() -> [u8; 32] {
    arr(&vectors()["dek"])
}
/// `seed` sealed under `service`'s KEK, from a copy (the library seals the
/// seed in place).
fn wrap_seed(service: &str, seed: &[u8; 64]) -> Vec<u8> {
    crypto::wrap_delivery_seed(service, &mut seed.clone(), &mut [[0; 32]; 2]).unwrap()
}

pub(super) fn vector_delivery_seed() -> [u8; 64] {
    arr(&vectors()["delivery_key"]["seed"])
}
pub(super) fn vector_ek() -> Box<[u8; EK_LEN]> {
    Box::new(arr(&vectors()["delivery_key"]["ek"]))
}
pub(super) fn vector_signer_seed() -> [u8; 32] {
    arr(&vectors()["signer"]["seed"])
}
pub(super) fn vector_signer_fingerprint() -> String {
    vectors()["signer"]["fingerprint"].as_str().to_string()
}
pub(super) fn vector_now() -> u64 {
    vectors()["host"]["now"].as_i64() as u64
}

pub(super) const ORDERS: &str = "com.company.orders";

pub(super) fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A host: a delivery directory, a policy naming it, and the Ephemeral
/// provider's KEK for each service used.
pub(super) struct Host {
    dir: tempfile::TempDir,
    _policy: TestPolicy,
}

impl Host {
    /// `delivery` is extra `[delivery]` lines; `pinned` the pinned signers.
    pub(super) fn new(delivery: &str, pinned: &[(&str, &[String])]) -> Host {
        let dir = crate::secure_file::private_tempdir();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        chmod(&dir.path().join("state"), 0o700);
        let policy = TestPolicy::write(&Self::policy_text(dir.path(), delivery, pinned));
        Host { dir, _policy: policy }
    }

    pub(super) fn policy_text(dir: &Path, delivery: &str, pinned: &[(&str, &[String])]) -> String {
        let mut text = format!(
            "preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[delivery]\nkey_dir = \
             \"{}\"\n{delivery}\n[delivery.pinned_signers]\n",
            dir.display()
        );
        for (service, fingerprints) in pinned {
            let list: Vec<String> = fingerprints.iter().map(|f| format!("\"{f}\"")).collect();
            text.push_str(&format!("\"{service}\" = [{}]\n", list.join(", ")));
        }
        text
    }

    /// The vector signer pinned for `services`, each with a KEK and the
    /// vector delivery key.
    pub(super) fn with_vector_key(services: &[&str]) -> Host {
        let fingerprint = [vector_signer_fingerprint()];
        let pinned: Vec<(&str, &[String])> = services.iter().map(|s| (*s, &fingerprint[..])).collect();
        let host = Host::new("", &pinned);
        for service in services {
            provider::create_kek(service).unwrap();
            host.install_key(service, &vector_delivery_seed(), "dk");
        }
        host
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Writes a delivery key file for `seed`, sealed under the service's
    /// KEK, as `<service>.<suffix>`, and the lock file with it.
    pub(super) fn install_key(&self, service: &str, seed: &[u8; 64], suffix: &str) -> [u8; 32] {
        let file = DeliveryKeyFile {
            created_at: 1_797_000_000,
            ek: Box::new(seal::delivery_ek_from_seed(seed)),
            wrapped_seed: wrap_seed(service, seed),
        };
        self.write_private(&format!("{service}.{suffix}"), &file.to_bytes());
        file.id()
    }

    pub(super) fn write_private(&self, name: &str, bytes: &[u8]) {
        let path = self.path(name);
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, bytes).unwrap();
        chmod(&path, 0o400);
    }

    pub(super) fn state(&self, service: &str) -> Option<ReplayState> {
        std::fs::read(self.path(&format!("state/{service}.state"))).ok().map(|b| ReplayState::from_bytes(&b).unwrap())
    }
}

/// An envelope sealed to the vector delivery key and signed (deterministically)
/// by the vector signer, unless a field says otherwise.
pub(super) struct Sealed {
    pub(super) service: String,
    pub(super) envelope_id: [u8; 16],
    pub(super) created_at: u64,
    pub(super) expires_at: u64,
    pub(super) ek: Box<[u8; EK_LEN]>,
    pub(super) signer_seed: [u8; 32],
    pub(super) dek: [u8; 32],
}

impl Sealed {
    pub(super) fn new(service: &str, id: u8) -> Sealed {
        Sealed {
            service: service.to_string(),
            envelope_id: [id; 16],
            created_at: vector_now() - 60,
            expires_at: vector_now() + 1740,
            ek: vector_ek(),
            signer_seed: vector_signer_seed(),
            dek: vector_dek(),
        }
    }

    pub(super) fn unsigned(&self) -> Vec<u8> {
        seal::seal_unsigned(&SealInputs {
            service: &self.service,
            ek: &self.ek,
            signer_pubkey: &seal::signer_public_from_seed(&self.signer_seed),
            envelope_id: &self.envelope_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            encapsulation_randomness: &[self.envelope_id[0] ^ 0x5a; 32],
            nonce: &[self.envelope_id[0] ^ 0xa5; 12],
            dek: &self.dek,
        })
        .unwrap()
    }

    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut envelope = self.unsigned();
        let signature = seal::sign(&self.signer_seed, &format::message(&envelope), &[0; 32]);
        envelope.extend_from_slice(&signature);
        envelope
    }
}

fn deliver(service: &str, envelope: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    wrap_from_envelope(service, envelope)
}

/// Delivers and commits, as `wrap` does once the key file is written.
pub(super) fn accept(service: &str, envelope: &[u8]) -> Vec<u8> {
    let (wrapped, pending) = deliver(service, envelope).unwrap_or_else(|e| panic!("refused: {} ({})", e.message, e.status));
    pending.commit().unwrap();
    wrapped
}

fn refused(service: &str, envelope: &[u8]) -> AdminError {
    deliver(service, envelope).map(|_| ()).expect_err("the envelope was accepted")
}

pub(super) fn reason(service: &str, envelope: &[u8]) -> &'static str {
    audit::code_name(refused(service, envelope).status)
}

fn opens_to(service: &str, wrapped: &[u8]) -> [u8; 32] {
    *crypto::unwrap(service, wrapped).unwrap()
}

// ---------------------------------------------------------------------
// The vectors (§12.2).
// ---------------------------------------------------------------------

#[test]
fn sealing_the_vector_inputs_yields_each_valid_envelope_byte_for_byte() {
    let v = vectors();
    let valid = v["valid"].as_array();
    assert_eq!(valid.len(), 3);
    for case in valid {
        let name = case["name"].as_str();
        let signer_pubkey: Box<[u8; 2592]> = Box::new(arr(&v["signer"]["public_key"]));
        assert_eq!(seal::signer_public_from_seed(&vector_signer_seed())[..], signer_pubkey[..], "the signer's public key");
        assert_eq!(seal::delivery_ek_from_seed(&vector_delivery_seed())[..], vector_ek()[..], "the delivery key");
        let unsigned = seal::seal_unsigned(&SealInputs {
            service: case["service"].as_str(),
            ek: &vector_ek(),
            signer_pubkey: &signer_pubkey,
            envelope_id: &arr(&case["envelope_id"]),
            created_at: case["created_at"].as_i64() as u64,
            expires_at: case["expires_at"].as_i64() as u64,
            encapsulation_randomness: &arr(&case["encapsulation_randomness"]),
            nonce: &arr(&case["nonce"]),
            dek: &vector_dek(),
        })
        .unwrap();
        assert_eq!(hexs(&unsigned), case["unsigned_envelope"].as_str(), "{name}: the unsigned envelope");

        // Every intermediate value, as the spec defines it.
        let envelope = format::parse_unsigned(&unsigned).unwrap();
        assert_eq!(hexs(envelope.header()), case["header"].as_str(), "{name}: header");
        assert_eq!(hexs(envelope.aad()), case["aad"].as_str(), "{name}: AAD");
        assert_eq!(hexs(&seal::kdf_input(envelope.header())), case["kdf_input"].as_str(), "{name}: the KDF input");
        let mut key = [0u8; 32];
        seal::derive_key(&arr(&case["shared_secret"]), envelope.header(), &mut key);
        assert_eq!(hexs(&key), case["key"].as_str(), "{name}: K");
        let message = format::message(&unsigned);
        assert_eq!(hexs(&message), case["message"].as_str(), "{name}: M");
        assert_eq!(hexs(&seal::mu(&signer_pubkey, &message)), case["mu"].as_str(), "{name}: mu");

        // Deterministic signing reproduces the signature, whether the
        // vector's was made from M or from mu alone.
        let signature = seal::sign(&vector_signer_seed(), &message, &[0; 32]);
        assert_eq!(hexs(&signature), case["signature"].as_str(), "{name}: the signature ({})", case["signed_from"].as_str());
        let mut signed = unsigned.clone();
        signed.extend_from_slice(&signature);
        assert_eq!(hexs(&signed), case["envelope"].as_str(), "{name}: the envelope");
        assert_eq!(signed.len(), 8919 + case["service"].as_str().len());
    }
    assert_eq!(valid[0]["service"].as_str().len(), 1);
    assert_eq!(valid[1]["service"].as_str().len(), 128);
    assert_eq!(valid[2]["signed_from"].as_str(), "mu");
}

// The check that this platform's ML-DSA-87 is final FIPS 204: an
// independent implementation's signature verifies under an empty context,
// and under no other.
#[test]
fn the_vector_signature_verifies_under_an_empty_context_only() {
    use ml_dsa::MlDsa87;
    let v = vectors();
    let public: Box<[u8; 2592]> = Box::new(arr(&v["signer"]["public_key"]));
    for case in v["valid"].as_array() {
        let message = unhex(case["message"].as_str());
        let signature: Box<[u8; 4627]> = Box::new(arr(&case["signature"]));
        assert!(seal::verify(&public, &message, &signature), "{}", case["name"].as_str());
        let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(public[..].try_into().unwrap());
        let decoded = ml_dsa::Signature::<MlDsa87>::try_from(&signature[..]).unwrap();
        assert!(key.verify_with_context(&message, b"", &decoded));
        for context in [&b"\0"[..], b"hkdfguard-dek-delivery-v1", b"x"] {
            assert!(!key.verify_with_context(&message, context, &decoded), "context {context:?} must not verify");
        }
        // Nor over M without its label, nor under another key.
        assert!(!seal::verify(&public, &message[26..], &signature));
        assert!(!seal::verify(&Box::new(arr(&v["other_signer"]["public_key"])), &message, &signature));
    }
}

#[test]
fn both_forms_of_a_signer_public_key_give_the_same_fingerprint() {
    let v = vectors();
    let raw = unhex(v["signer"]["public_key"].as_str());
    let der = unhex(v["signer"]["public_key_der"].as_str());
    assert_eq!((raw.len(), der.len()), (2592, 2614));
    assert_eq!(der[..22], seal::SIGNER_SPKI_PREFIX);
    let fingerprint = signer_fingerprint(&raw).unwrap();
    assert_eq!(hexs(&fingerprint), vector_signer_fingerprint());
    assert_eq!(signer_fingerprint(&der).unwrap(), fingerprint);
    // Any other length, or the right length with another header, is refused.
    assert!(signer_fingerprint(&raw[..2591]).is_err());
    assert!(signer_fingerprint(&der[1..]).is_err());
    let mut wrong_header = der.clone();
    wrong_header[17] ^= 1; // another OID
    assert_eq!(signer_fingerprint(&wrong_header).unwrap_err().status, status::INVALID_ARGUMENT);
}

#[test]
#[serial]
fn every_valid_vector_opens_to_the_dek() {
    let v = vectors();
    let services: Vec<&str> = v["valid"].as_array().iter().map(|c| c["service"].as_str()).collect();
    let _host = Host::with_vector_key(&services);
    let _now = test_seams::set_now(vector_now());
    for case in v["valid"].as_array() {
        let service = case["service"].as_str();
        let wrapped = accept(service, &unhex(case["envelope"].as_str()));
        assert_eq!(opens_to(service, &wrapped), vector_dek(), "{}", case["name"].as_str());
    }
}

#[test]
#[serial]
fn every_invalid_vector_is_refused_with_its_reason() {
    let v = vectors();
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    assert_eq!(v["host"]["max_envelope_lifetime_seconds"].as_i64(), 3600);
    assert_eq!(v["host"]["clock_skew_seconds"].as_i64(), 300);
    let invalid = v["invalid"].as_array();
    assert!(invalid.len() >= 40);
    let mut reasons = std::collections::BTreeSet::new();
    for case in invalid {
        let envelope = unhex(case["envelope"].as_str());
        let got = reason(case["service"].as_str(), &envelope);
        assert_eq!(got, case["reason"].as_str(), "{}", case["name"].as_str());
        reasons.insert(got);
        // The pure parser agrees on which are malformed.
        assert_eq!(format::parse(&envelope).is_err(), got == "ENVELOPE_MALFORMED", "{}", case["name"].as_str());
    }
    for expected in [
        "ENVELOPE_MALFORMED",
        "ENVELOPE_WRONG_SERVICE",
        "ENVELOPE_WRONG_DELIVERY_KEY",
        "ENVELOPE_SIGNER_UNTRUSTED",
        "ENVELOPE_SIGNATURE_INVALID",
        "ENVELOPE_EXPIRED",
        "ENVELOPE_AUTH_FAILED",
    ] {
        assert!(reasons.contains(expected), "no vector is refused as {expected}");
    }
    // Nothing was recorded: no refused envelope leaves replay state.
    assert!(_host.state(ORDERS).is_none());
}

// ---------------------------------------------------------------------
// Both paths (R1, R3, R8).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn the_same_dek_delivered_both_ways_unwraps_to_the_same_dek() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let dek = vector_dek();
    let plain = crypto::wrap(ORDERS, &dek).unwrap();
    let from_envelope = accept(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    assert_eq!(opens_to(ORDERS, &plain), dek);
    assert_eq!(opens_to(ORDERS, &from_envelope), dek);
    // The same format: a key file the library's own check accepts.
    assert_eq!(plain.len(), from_envelope.len());
    crate::key_file::check(&from_envelope).unwrap();
    // And the service name is taken case-insensitively, as everywhere.
    let again = accept("Com.Company.Orders", &Sealed::new(ORDERS, 2).bytes());
    assert_eq!(opens_to(ORDERS, &again), dek);
}

#[test]
#[serial]
fn an_accepted_envelope_is_audited_as_1015_and_never_as_1002() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    // The wall clock dek_created_at comes from, set apart from both the
    // delivery clock and the envelope's created_at: the payload records
    // when this host first wrapped the DEK, never what the pipeline says.
    let wrapped_at = vector_now() + 7_777;
    let _wall = crate::wall_clock::seam::freeze(wrapped_at);
    let sealed = Sealed { envelope_id: *b"audit-1015-id..!", ..Sealed::new(ORDERS, 3) };
    let id = hexs(&sealed.envelope_id);
    let wrapped = accept(ORDERS, &sealed.bytes());
    assert_ne!(sealed.created_at, wrapped_at);
    assert_eq!(crate::payload::Payload::from_bytes(&wrapped).unwrap().dek_created_at, wrapped_at);
    let records = audit::captured_containing(&id);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    for field in [
        "event=1015 ",
        "op=wrap_envelope ",
        "delivery=envelope ",
        &format!("signer={} ", vector_signer_fingerprint()),
        &format!("delivery_key_id={} ", vectors()["delivery_key"]["id"].as_str()),
        &format!("created_at={} ", sealed.created_at),
        &format!("expires_at={} ", sealed.expires_at),
        "provider=EPHEMERAL ",
        "kek_fingerprint=",
        "payload_sha256=",
        &format!(" dek_created_at={wrapped_at}"),
    ] {
        assert!(record.contains(field), "missing {field:?} in {record}");
    }
    assert!(record.starts_with("<86>"), "1015 is info: {record}");
    // No secret in any record: not the DEK, not the seed.
    for record in audit::captured_containing(ORDERS) {
        assert!(!record.contains(&hexs(&vector_dek())) && !record.contains(&hexs(&vector_delivery_seed()[..16])), "{record}");
    }
    // A plaintext wrap through the C ABI is 1002 with delivery=plaintext.
    let service = std::ffi::CString::new(ORDERS).unwrap();
    let mut out = [0u8; 512];
    let mut len = out.len() as std::os::raw::c_int;
    assert_eq!(crate::hkdfguard_wrap_dek(service.as_ptr(), vector_dek().as_ptr(), 32, out.as_mut_ptr(), &mut len), status::OK);
    let plain = audit::captured_containing(&hexs(&{
        use sha2::Digest;
        sha2::Sha256::digest(&out[..len as usize])
    }));
    assert_eq!(plain.len(), 1);
    assert!(plain[0].contains("event=1002 ") && plain[0].contains(" delivery=plaintext uid="), "{}", plain[0]);
    assert!(plain[0].contains(&format!(" dek_created_at={wrapped_at} delivery=plaintext")), "{}", plain[0]);
    assert!(!audit::captured_containing(&format!("payload_sha256={}", hexs(&{
        use sha2::Digest;
        sha2::Sha256::digest(&wrapped)
    })))
    .iter()
    .any(|r| r.contains("event=1002")));
}

// ---------------------------------------------------------------------
// The check order (§7.1).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn each_refusal_is_audited_as_2012_with_its_severity_and_the_fields_that_parsed() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let other_signer: [u8; 32] = arr(&vectors()["other_signer"]["seed"]);

    let cases: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        ("mal", Sealed::new(ORDERS, 0x11).bytes()[..5000].to_vec(), "ENVELOPE_MALFORMED", "<84>"),
        ("svc", Sealed::new("com.company.billing", 0x12).bytes(), "ENVELOPE_WRONG_SERVICE", "<84>"),
        (
            "key",
            Sealed { ek: Box::new(seal::delivery_ek_from_seed(&[7; 64])), ..Sealed::new(ORDERS, 0x13) }.bytes(),
            "ENVELOPE_WRONG_DELIVERY_KEY",
            "<84>",
        ),
        ("pin", Sealed { signer_seed: other_signer, ..Sealed::new(ORDERS, 0x14) }.bytes(), "ENVELOPE_SIGNER_UNTRUSTED", "<83>"),
        (
            "sig",
            {
                let mut e = Sealed::new(ORDERS, 0x15).bytes();
                let last = e.len() - 1;
                e[last] ^= 1;
                e
            },
            "ENVELOPE_SIGNATURE_INVALID",
            "<83>",
        ),
        (
            "exp",
            Sealed { created_at: vector_now() - 600, expires_at: vector_now(), ..Sealed::new(ORDERS, 0x16) }.bytes(),
            "ENVELOPE_EXPIRED",
            "<84>",
        ),
    ];
    for (name, envelope, expected, priority) in cases {
        let before = audit::captured_containing("event=2012").len();
        let e = refused(ORDERS, &envelope);
        assert_eq!(audit::code_name(e.status), expected, "{name}: {}", e.message);
        let records = audit::captured_containing("event=2012");
        assert_eq!(records.len(), before + 1, "{name}: exactly one record");
        let record = records.last().unwrap();
        assert!(record.starts_with(priority), "{name}: severity in {record}");
        assert!(record.contains(&format!("reason={expected} ")) && record.contains("op=wrap_envelope "), "{record}");
        assert!(record.contains(&format!("service=\"{ORDERS}\"")), "{record}");
        // A malformed envelope has no fields to report; every other names
        // the signer, pinned or not.
        assert_eq!(record.contains(" signer="), name != "mal", "{record}");
        if name == "pin" {
            assert!(record.contains(&format!("signer={}", vectors()["other_signer"]["fingerprint"].as_str())), "{record}");
        }
        if name == "svc" {
            assert!(record.contains("envelope_service=\"com.company.billing\""), "{record}");
        }
        // No message carries envelope bytes beyond the IDs and fingerprints.
        assert!(e.message.len() < 600, "{name}: {}", e.message);
    }
}

#[test]
#[serial]
fn an_envelope_wrong_in_two_ways_is_refused_for_the_earlier_step() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let other_signer: [u8; 32] = arr(&vectors()["other_signer"]["seed"]);
    let other_key = Box::new(seal::delivery_ek_from_seed(&[9; 64]));
    let expired = |s: Sealed| Sealed { created_at: vector_now() - 600, expires_at: vector_now() - 1, ..s };
    let break_signature = |mut e: Vec<u8>| {
        let last = e.len() - 1;
        e[last] ^= 0x10;
        e
    };

    // Wrong service and everything after it.
    let all_wrong = expired(Sealed { ek: other_key.clone(), signer_seed: other_signer, ..Sealed::new("com.company.billing", 0x21) });
    assert_eq!(reason(ORDERS, &break_signature(all_wrong.bytes())), "ENVELOPE_WRONG_SERVICE");
    // Wrong delivery key, unpinned signer, bad signature, expired.
    let s = expired(Sealed { ek: other_key, signer_seed: other_signer, ..Sealed::new(ORDERS, 0x22) });
    assert_eq!(reason(ORDERS, &break_signature(s.bytes())), "ENVELOPE_WRONG_DELIVERY_KEY");
    // Unpinned signer, bad signature, expired.
    let s = expired(Sealed { signer_seed: other_signer, ..Sealed::new(ORDERS, 0x23) });
    assert_eq!(reason(ORDERS, &break_signature(s.bytes())), "ENVELOPE_SIGNER_UNTRUSTED");
    // Bad signature, expired.
    assert_eq!(reason(ORDERS, &break_signature(expired(Sealed::new(ORDERS, 0x24)).bytes())), "ENVELOPE_SIGNATURE_INVALID");
    // Expired and replayed: time comes first.
    let first = Sealed::new(ORDERS, 0x25);
    accept(ORDERS, &first.bytes());
    let s = Sealed { created_at: first.created_at - 100, expires_at: vector_now(), ..Sealed::new(ORDERS, 0x26) };
    assert_eq!(reason(ORDERS, &s.bytes()), "ENVELOPE_EXPIRED");
}

#[test]
#[serial]
fn a_refusal_at_steps_1_to_7_reaches_no_provider() {
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let first = Sealed::new(ORDERS, 0x31);
    accept(ORDERS, &first.bytes());
    let other_signer: [u8; 32] = arr(&vectors()["other_signer"]["seed"]);
    let mut bad_signature = Sealed::new(ORDERS, 0x32).bytes();
    bad_signature[5000] ^= 1;
    let refusals: Vec<(Vec<u8>, &str)> = vec![
        (vec![0u8; 9000], "ENVELOPE_MALFORMED"),
        (Sealed::new("com.company.billing", 0x33).bytes(), "ENVELOPE_WRONG_SERVICE"),
        (
            Sealed { ek: Box::new(seal::delivery_ek_from_seed(&[3; 64])), ..Sealed::new(ORDERS, 0x34) }.bytes(),
            "ENVELOPE_WRONG_DELIVERY_KEY",
        ),
        (Sealed { signer_seed: other_signer, ..Sealed::new(ORDERS, 0x35) }.bytes(), "ENVELOPE_SIGNER_UNTRUSTED"),
        (bad_signature, "ENVELOPE_SIGNATURE_INVALID"),
        (Sealed { created_at: vector_now() - 3600, ..Sealed::new(ORDERS, 0x36) }.bytes(), "ENVELOPE_EXPIRED"),
        (first.bytes(), "ENVELOPE_REPLAYED"),
    ];
    for (envelope, expected) in refusals {
        let before = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
        assert_eq!(reason(ORDERS, &envelope), expected);
        assert_eq!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed), before, "{expected} reached a provider");
    }
    // Step 8 does reach one -- the counter counts.
    let before = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
    accept(ORDERS, &Sealed::new(ORDERS, 0x37).bytes());
    assert!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed) > before);
    drop(host);
}

#[test]
#[serial]
fn each_time_condition_holds_exactly_at_its_boundary() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let (t, s) = (3600, 300); // the defaults
    let mut id = 0x40;
    let mut check = |created_at: u64, expires_at: u64, accepted: bool, what: &str| {
        id += 1;
        let envelope = Sealed { created_at, expires_at, ..Sealed::new(ORDERS, id) }.bytes();
        match deliver(ORDERS, &envelope) {
            Ok(_) => assert!(accepted, "{what}: accepted"), // dropped uncommitted: order then doesn't matter
            Err(e) => {
                assert!(!accepted, "{what}: {}", e.message);
                assert_eq!(e.status, status::ENVELOPE_EXPIRED, "{what}");
                assert!(e.message.contains(what), "{what}: {}", e.message);
            }
        }
    };
    // created_at <= now + S.
    check(now + s, now + s + 60, true, "");
    check(now + s + 1, now + s + 61, false, "not yet valid");
    // now < expires_at.
    check(now - 60, now + 1, true, "");
    check(now - 60, now, false, "has expired");
    // now < created_at + T, whatever expires_at says.
    check(now - t + 1, now + 600, true, "");
    check(now - t, now + 600, false, "too old");
    // A lifetime over T is no reason to refuse while it is young.
    check(now - 10, now + 86_390, true, "");
    // Where both limits have passed, the sender's is named.
    check(now - t, now, false, "has expired");
}

// Each refusal names what the operator needs (secret-delivery-v1 §6.1).
#[test]
#[serial]
fn each_time_refusal_names_its_times_and_its_setting() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let message = |id: u8, created_at: u64, expires_at: u64| {
        let e = refused(ORDERS, &Sealed { created_at, expires_at, ..Sealed::new(ORDERS, id) }.bytes());
        assert_eq!(e.status, status::ENVELOPE_EXPIRED);
        e.message
    };
    let clock = now.to_string();
    for (message, needles) in [
        (message(1, now + 301, now + 900), [(now + 301).to_string(), clock.clone(), "delivery.clock_skew_seconds".into()]),
        (message(2, now - 100, now - 1), [(now - 1).to_string(), clock, "--expires-in".into()]),
        (message(3, now - 4000, now + 900), ["4000".into(), "3600".into(), "delivery.max_envelope_lifetime_seconds".into()]),
    ] {
        for needle in needles {
            assert!(message.contains(&needle), "{needle}: {message}");
        }
    }
}

#[test]
#[serial]
fn the_policy_sets_the_greatest_age_and_the_skew() {
    let fingerprint = [vector_signer_fingerprint()];
    let host = Host::new("max_envelope_lifetime_seconds = 60\nclock_skew_seconds = 0", &[(ORDERS, &fingerprint[..])]);
    provider::create_kek(ORDERS).unwrap();
    host.install_key(ORDERS, &vector_delivery_seed(), "dk");
    let now = vector_now();
    let _now = test_seams::set_now(now);
    assert!(deliver(ORDERS, &Sealed { created_at: now, expires_at: now + 60, ..Sealed::new(ORDERS, 0x51) }.bytes()).is_ok());
    assert!(deliver(ORDERS, &Sealed { created_at: now - 59, expires_at: now + 600, ..Sealed::new(ORDERS, 0x54) }.bytes()).is_ok());
    assert_eq!(reason(ORDERS, &Sealed { created_at: now - 60, expires_at: now + 600, ..Sealed::new(ORDERS, 0x52) }.bytes()), "ENVELOPE_EXPIRED");
    assert_eq!(reason(ORDERS, &Sealed { created_at: now + 1, expires_at: now + 30, ..Sealed::new(ORDERS, 0x53) }.bytes()), "ENVELOPE_EXPIRED");
}

// ---------------------------------------------------------------------
// Replay (§5.3).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn an_envelope_is_accepted_once_and_never_after_a_newer_one() {
    let host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let at = |id: u8, created_at: u64| Sealed { created_at, expires_at: now + 600, ..Sealed::new(ORDERS, id) }.bytes();

    // The same envelope twice.
    let first = at(1, now - 100);
    accept(ORDERS, &first);
    assert_eq!(reason(ORDERS, &first), "ENVELOPE_REPLAYED");
    assert_eq!(host.state(ORDERS).unwrap(), ReplayState { floor: now - 100, entries: vec![(now - 100, [1; 16])] });
    // Two of the same second, in either order; each once.
    let (a, b) = (at(2, now - 50), at(3, now - 50));
    accept(ORDERS, &b);
    accept(ORDERS, &a);
    assert_eq!(reason(ORDERS, &a), "ENVELOPE_REPLAYED");
    assert_eq!(reason(ORDERS, &b), "ENVELOPE_REPLAYED");
    assert_eq!(host.state(ORDERS).unwrap(), ReplayState { floor: now - 50, entries: vec![(now - 50, [3; 16]), (now - 50, [2; 16])] });
    // An older envelope after a newer one, never seen before.
    let e = refused(ORDERS, &at(4, now - 51));
    assert_eq!(e.status, status::ENVELOPE_REPLAYED);
    assert!(e.message.contains("order they were sealed"), "{}", e.message);
    // The first one, older still.
    assert_eq!(reason(ORDERS, &first), "ENVELOPE_REPLAYED");
    // A replay is an error-severity 2012.
    let record = audit::captured_containing(&format!("envelope_id={}", hexs(&[4; 16]))).pop().unwrap();
    assert!(record.starts_with("<83>") && record.contains("reason=ENVELOPE_REPLAYED"), "{record}");
}

#[test]
#[serial]
fn an_uncommitted_delivery_leaves_the_envelope_deliverable_and_a_committed_one_does_not() {
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let envelope = Sealed::new(ORDERS, 0x61).bytes();
    // The key-file write failed, or the process died before step 11.
    for _ in 0..2 {
        let (_wrapped, pending) = deliver(ORDERS, &envelope).unwrap();
        assert_eq!(pending.envelope_id(), [0x61; 16]);
        assert_eq!(hexs(&pending.signer()), vector_signer_fingerprint());
        drop(pending);
        assert!(host.state(ORDERS).is_none(), "nothing is recorded before commit");
        assert!(audit::captured_containing(&hexs(&[0x61; 16])).iter().all(|r| !r.contains("event=1015")));
    }
    accept(ORDERS, &envelope);
    assert_eq!(reason(ORDERS, &envelope), "ENVELOPE_REPLAYED");
}

#[test]
#[serial]
fn a_state_file_that_is_missing_malformed_or_untrusted() {
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let state_file = host.path(&format!("state/{ORDERS}.state"));
    // Missing: nothing has been accepted.
    accept(ORDERS, &Sealed::new(ORDERS, 0x71).bytes());
    assert_eq!(std::fs::metadata(&state_file).unwrap().permissions().mode() & 0o7777, 0o640);

    // Malformed: never "nothing accepted".
    let good = std::fs::read(&state_file).unwrap();
    std::fs::write(&state_file, &good[..good.len() - 1]).unwrap();
    let e = refused(ORDERS, &Sealed::new(ORDERS, 0x72).bytes());
    assert_eq!(e.status, status::FILE_MALFORMED, "{}", e.message);
    // ...and audited as an integrity failure of the call, not as 2012.
    let record = audit::captured_containing("op=wrap_envelope result=FILE_MALFORMED").pop().unwrap();
    assert!(record.contains("event=2003 "), "{record}");
    std::fs::write(&state_file, &good).unwrap();

    // Untrusted: writable by others; a symlink; a state directory others can write to.
    chmod(&state_file, 0o666);
    assert_eq!(refused(ORDERS, &Sealed::new(ORDERS, 0x73).bytes()).status, status::FILE_UNTRUSTED);
    chmod(&state_file, 0o640);
    let moved = host.path("state/moved");
    std::fs::rename(&state_file, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &state_file).unwrap();
    assert_eq!(refused(ORDERS, &Sealed::new(ORDERS, 0x74).bytes()).status, status::FILE_UNTRUSTED);
    std::fs::remove_file(&state_file).unwrap();
    std::fs::rename(&moved, &state_file).unwrap();
    chmod(&host.path("state"), 0o777);
    assert_eq!(refused(ORDERS, &Sealed::new(ORDERS, 0x75).bytes()).status, status::FILE_UNTRUSTED);
    chmod(&host.path("state"), 0o700);
    // Put right, it works again -- and still remembers.
    accept(ORDERS, &Sealed::new(ORDERS, 0x76).bytes());
    assert_eq!(reason(ORDERS, &Sealed::new(ORDERS, 0x71).bytes()), "ENVELOPE_REPLAYED");

    // No state directory at all: the message says how to create it.
    std::fs::remove_file(&state_file).unwrap();
    std::fs::remove_file(host.path(&format!("state/{ORDERS}.lock"))).unwrap();
    std::fs::remove_dir(host.path("state")).unwrap();
    let e = refused(ORDERS, &Sealed::new(ORDERS, 0x77).bytes());
    assert_eq!(e.status, status::PROVIDER_ERROR);
    assert!(e.message.contains("install -d -m 2770"), "{}", e.message);
}

#[test]
#[serial]
fn two_deliveries_of_one_envelope_at_once_and_exactly_one_succeeds() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let envelope = Sealed::new(ORDERS, 0x81).bytes();
    let _now = test_seams::set_now(now);
    let (wrapped, pending) = deliver(ORDERS, &envelope).unwrap();

    // A second delivery waits for the lock the first one holds...
    let second = {
        let envelope = envelope.clone();
        std::thread::spawn(move || {
            let _now = test_seams::set_now(now);
            let started = std::time::Instant::now();
            let outcome = deliver(ORDERS, &envelope).map(|_| ()).map_err(|e| e.status);
            (outcome, started.elapsed())
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(!second.is_finished(), "the second delivery must wait for the first");
    // ...and once the first has recorded the envelope, is refused.
    pending.commit().unwrap();
    let (outcome, waited) = second.join().unwrap();
    assert_eq!(outcome, Err(status::ENVELOPE_REPLAYED));
    assert!(waited >= std::time::Duration::from_millis(300));
    assert_eq!(opens_to(ORDERS, &wrapped), vector_dek());
}

// ---------------------------------------------------------------------
// Delivery keys (§5).
// ---------------------------------------------------------------------

/// A host with a KEK for `service` and no delivery key; the vector signer
/// pinned.
fn fresh_host(service: &str) -> Host {
    let fingerprint = [vector_signer_fingerprint()];
    let host = Host::new("", &[(service, &fingerprint[..])]);
    provider::create_kek(service).unwrap();
    host
}

#[test]
#[serial]
fn create_is_idempotent_and_needs_a_kek() {
    let service = "com.company.dkcreate";
    let host = fresh_host(service);
    // No KEK: nothing is created.
    let e = create_delivery_key("com.company.dkcreate.nokek").err().unwrap();
    assert_eq!(e.status, status::KEK_NOT_FOUND);
    assert!(!host.path("com.company.dkcreate.nokek.dk").exists());
    // An envelope for a service with no delivery key.
    let _now = test_seams::set_now(vector_now());
    assert_eq!(reason(service, &Sealed::new(service, 1).bytes()), "DELIVERY_KEY_NOT_FOUND");

    let first = create_delivery_key(service).unwrap();
    assert!(first.created);
    assert_eq!(first.id, seal::fingerprint(&first.encapsulation_key[..]));
    assert!(seal::encapsulation_key_is_valid(&first.encapsulation_key));
    let again = create_delivery_key("Com.Company.DkCreate").unwrap();
    assert!(!again.created);
    assert_eq!(again.encapsulation_key, first.encapsulation_key);

    // The file: 0400 here (0440 with the directory's group, as root), and the lock beside it.
    let meta = std::fs::metadata(host.path(&format!("{service}.dk"))).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7737, 0o400);
    assert_eq!(meta.len() as usize, 1584 + wrap_seed(service, &[0; 64]).len());
    // The key-management lock is its owner's alone: nobody who merely
    // delivers envelopes can open it, and so hold it.
    assert_eq!(std::fs::metadata(host.path(".lock")).unwrap().permissions().mode() & 0o7777, 0o600);
    // Audited once: when it was generated.
    let records = audit::captured_containing(&format!("delivery_key_id={}", hexs(&first.id)));
    let created: Vec<_> = records.iter().filter(|r| r.contains("event=1013 ")).collect();
    assert_eq!(created.len(), 1, "{records:?}");
    assert!(created[0].contains("op=delivery_key_create ") && created[0].contains("provider=EPHEMERAL kek_fingerprint="), "{}", created[0]);

    // And it works: an envelope sealed to it is accepted.
    let wrapped = accept(service, &Sealed { ek: first.encapsulation_key.clone(), ..Sealed::new(service, 2) }.bytes());
    assert_eq!(opens_to(service, &wrapped), vector_dek());
}

#[test]
#[serial]
fn under_the_production_model_only_root_manages_delivery_keys() {
    (!crate::secure_file::skip_as_root()).then(only_root_manages_delivery_keys);
}

fn only_root_manages_delivery_keys() {
    let service = "com.company.dkroot";
    let host = fresh_host(service);
    let policy = Host::policy_text(host.dir.path(), "", &[]);
    let _production = TestPolicy::write(&format!("security_model = \"production\"\n{policy}"));
    for e in [
        create_delivery_key(service).err().unwrap(),
        rotate_delivery_key(service).err().unwrap(),
        retire_delivery_key(service, &[0; 32]).err().unwrap(),
    ] {
        assert_eq!(e.status, status::KEK_ACCESS_DENIED, "{}", e.message);
    }
    assert!(!host.path(&format!("{service}.dk")).exists());
    let record = audit::captured_containing("op=delivery_key_create result=KEK_ACCESS_DENIED").pop().unwrap();
    assert!(record.contains("event=2000 "), "{record}");
}

#[test]
#[serial]
fn a_sealed_seed_is_not_a_dek_or_a_secret_and_a_wrapped_dek_is_not_a_seed() {
    let service = "com.company.dklabel";
    let _host = fresh_host(service);
    let seed = [0x5a; 64];
    let wrapped_seed = wrap_seed(service, &seed);
    assert!(crypto::is_wrapped_delivery_seed(&wrapped_seed));
    // It opens as a seed...
    let (mut prf, mut out) = ([[0u8; 32]; 2], [0u8; 64]);
    crypto::unwrap_delivery_seed_into(service, &wrapped_seed, &mut prf, &mut out).unwrap();
    assert_eq!(out, seed);
    // ...never as a DEK or as a secret.
    assert!(crypto::unwrap(service, &wrapped_seed).is_err());
    assert!(crypto::unwrap_secret(service, "delivery", &wrapped_seed).is_err());
    // Nor a DEK or a secret as a seed.
    let wrapped_dek = crypto::wrap(service, &[7; 32]).unwrap();
    let wrapped_secret = crypto::wrap_secret(service, "delivery", &[7; 64]).unwrap();
    for other in [&wrapped_dek, &wrapped_secret] {
        assert!(!crypto::is_wrapped_delivery_seed(other));
        assert!(crypto::unwrap_delivery_seed_into(service, other, &mut prf, &mut out).is_err());
    }
}

#[test]
#[serial]
fn a_key_file_whose_seed_does_not_match_its_encapsulation_key_decapsulates_nothing() {
    let service = "com.company.dkmismatch";
    let host = fresh_host(service);
    let _now = test_seams::set_now(vector_now());
    // The vector key's ek, beside another seed: the envelope checks all
    // pass, and the mismatch is found once the seed is unwrapped.
    let file = DeliveryKeyFile {
        created_at: 1,
        ek: vector_ek(),
        wrapped_seed: wrap_seed(service, &[0x33; 64]),
    };
    host.write_private(&format!("{service}.dk"), &file.to_bytes());
    let e = refused(service, &Sealed::new(service, 1).bytes());
    assert_eq!(e.status, status::FILE_MALFORMED, "{}", e.message);
    assert!(e.message.contains("nothing was decapsulated"), "{}", e.message);
    assert!(host.state(service).is_none());
}

#[test]
#[serial]
fn rotation_keeps_the_previous_key_until_it_is_retired() {
    let service = "com.company.dkrotate";
    let host = fresh_host(service);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let mut next_id = 0u8;
    let mut to = |key: &DeliveryKey| {
        next_id += 1;
        Sealed { ek: key.encapsulation_key.clone(), created_at: now - 100 + u64::from(next_id), ..Sealed::new(service, next_id) }.bytes()
    };

    // Nothing to rotate yet.
    assert_eq!(rotate_delivery_key(service).err().unwrap().status, status::DELIVERY_KEY_NOT_FOUND);
    let old = create_delivery_key(service).unwrap();
    let (new, previous) = rotate_delivery_key(service).unwrap();
    assert_eq!(previous, old.id);
    assert_ne!(new.id, old.id);
    assert_eq!(create_delivery_key(service).unwrap().id, new.id, "create returns the current key");

    // Envelopes to the current and to the previous key are both accepted.
    accept(service, &to(&old));
    accept(service, &to(&new));
    // A second rotation before the retire is refused, saying what to do.
    let e = rotate_delivery_key(service).err().unwrap();
    assert!(e.message.contains("delivery-key retire") && e.message.contains(&hexs(&old.id)), "{}", e.message);
    assert_eq!(create_delivery_key(service).unwrap().id, new.id);
    // Retire refuses the current key, and any fingerprint that is not the previous key's.
    let e = retire_delivery_key(service, &new.id).err().unwrap();
    assert!(e.message.contains("current delivery key"), "{}", e.message);
    assert_eq!(retire_delivery_key(service, &[0xee; 32]).err().unwrap().status, status::DELIVERY_KEY_NOT_FOUND);
    assert!(host.path(&format!("{service}.dk-prev")).exists());

    retire_delivery_key(service, &old.id).unwrap();
    assert!(!host.path(&format!("{service}.dk-prev")).exists());
    assert_eq!(reason(service, &to(&old)), "ENVELOPE_WRONG_DELIVERY_KEY");
    accept(service, &to(&new));
    assert_eq!(retire_delivery_key(service, &old.id).err().unwrap().status, status::DELIVERY_KEY_NOT_FOUND);
    // Now it can be rotated again.
    let (third, previous) = rotate_delivery_key(service).unwrap();
    assert_eq!(previous, new.id);
    assert_ne!(third.id, new.id);

    // 1014, for the rotation and the retirement.
    let rotated = audit::captured_containing(&format!("previous_delivery_key_id={}", hexs(&old.id))).pop().unwrap();
    assert!(rotated.contains("event=1014 ") && rotated.contains("action=rotated ") && rotated.starts_with("<84>"), "{rotated}");
    assert!(rotated.contains(&format!("delivery_key_id={} ", hexs(&new.id))), "{rotated}");
    let retired = audit::captured_containing("action=retired").into_iter().rfind(|r| r.contains(&hexs(&old.id))).unwrap();
    assert!(retired.contains("event=1014 ") && retired.contains("op=delivery_key_retire "), "{retired}");
}

#[test]
#[serial]
fn show_reveals_the_public_key_without_a_provider_and_changes_nothing() {
    let service = "com.company.dkshow";
    let host = fresh_host(service);
    // No delivery key yet; no lock file either.
    assert_eq!(show_delivery_key(service, false).err().unwrap().status, status::DELIVERY_KEY_NOT_FOUND);
    assert!(!host.path(".lock").exists(), "show creates nothing");
    let created = create_delivery_key(service).unwrap();

    let listing = || {
        let mut names: Vec<_> = std::fs::read_dir(host.dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let (files, records) = (listing(), audit::captured_containing(service).len());
    let before = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
    let shown = show_delivery_key("Com.Company.DkShow", false).unwrap();
    assert_eq!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed), before, "show reaches no provider");
    assert_eq!((shown.encapsulation_key.clone(), shown.id, shown.created), (created.encapsulation_key.clone(), created.id, false));
    assert_eq!(listing(), files, "nothing is created or removed");
    assert_eq!(audit::captured_containing(service).len(), records, "reading a public key is not audited");
    // The previous key: none until a rotation, then the old one; none again once retired.
    let e = show_delivery_key(service, true).err().unwrap();
    assert!(e.status == status::DELIVERY_KEY_NOT_FOUND && e.message.contains("no previous delivery key"), "{}", e.message);
    let (new, _) = rotate_delivery_key(service).unwrap();
    assert_eq!(show_delivery_key(service, false).unwrap().id, new.id);
    assert_eq!(show_delivery_key(service, true).unwrap().encapsulation_key, created.encapsulation_key);
    retire_delivery_key(service, &created.id).unwrap();
    assert_eq!(show_delivery_key(service, true).err().unwrap().status, status::DELIVERY_KEY_NOT_FOUND);

    // It needs no KEK and no root: under the production model, as an
    // ordinary user, where create is refused.
    (!crate::secure_file::skip_as_root()).then(|| {
        let _production = TestPolicy::write(&format!("security_model = \"production\"\n{}", Host::policy_text(host.dir.path(), "", &[])));
        assert_eq!(create_delivery_key(service).err().unwrap().status, status::KEK_ACCESS_DENIED);
        assert_eq!(show_delivery_key(service, false).unwrap().id, new.id);
    });
    // An untrusted or malformed key file is refused, never shown.
    chmod(&host.path(&format!("{service}.dk")), 0o444);
    assert_eq!(show_delivery_key(service, false).err().unwrap().status, status::FILE_UNTRUSTED);
    host.write_private(&format!("{service}.dk"), b"HKDK not a key file");
    assert_eq!(show_delivery_key(service, false).err().unwrap().status, status::FILE_MALFORMED);
}

#[test]
#[serial]
fn an_interrupted_rotation_is_completed_by_rotate_or_put_right_by_create() {
    let service = "com.company.dkcrash";
    let host = fresh_host(service);
    let (dk, prev) = (host.path(&format!("{service}.dk")), host.path(&format!("{service}.dk-prev")));
    let original = create_delivery_key(service).unwrap();

    // A crash after the first step: the current key under both names.
    std::fs::hard_link(&dk, &prev).unwrap();
    // `create` puts it right: one key, and it is still the current one.
    assert_eq!(create_delivery_key(service).unwrap().id, original.id);
    assert!(!prev.exists());

    // The same crash again; `rotate` does the second step.
    std::fs::hard_link(&dk, &prev).unwrap();
    let (new, previous) = rotate_delivery_key(service).unwrap();
    assert_eq!(previous, original.id);
    assert_ne!(new.id, original.id);
    // Both keys are accepted, as after any rotation.
    let _now = test_seams::set_now(vector_now());
    accept(service, &Sealed { ek: original.encapsulation_key.clone(), ..Sealed::new(service, 1) }.bytes());
    accept(service, &Sealed { ek: new.encapsulation_key.clone(), ..Sealed::new(service, 2) }.bytes());
}

#[test]
#[serial]
fn an_untrusted_or_malformed_delivery_key_file_is_never_not_found() {
    let service = "com.company.dkuntrusted";
    let host = fresh_host(service);
    let _now = test_seams::set_now(vector_now());
    let key = create_delivery_key(service).unwrap();
    let envelope = |id: u8| Sealed { ek: key.encapsulation_key.clone(), ..Sealed::new(service, id) }.bytes();
    let dk = host.path(&format!("{service}.dk"));

    // Readable by others; then writable by its group.
    for mode in [0o404, 0o440 | 0o020] {
        chmod(&dk, mode);
        assert_eq!(refused(service, &envelope(1)).status, status::FILE_UNTRUSTED, "mode {mode:o}");
        assert_eq!(create_delivery_key(service).err().unwrap().status, status::FILE_UNTRUSTED, "mode {mode:o}");
    }
    chmod(&dk, 0o400);
    // A symlink to a perfectly good key file.
    let moved = host.path("moved");
    std::fs::rename(&dk, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dk).unwrap();
    assert_eq!(refused(service, &envelope(2)).status, status::FILE_UNTRUSTED);
    std::fs::remove_file(&dk).unwrap();
    std::fs::rename(&moved, &dk).unwrap();
    // Truncated; one byte longer.
    let good = std::fs::read(&dk).unwrap();
    for bad in [good[..good.len() - 1].to_vec(), [good.clone(), vec![0]].concat(), good[..100].to_vec()] {
        host.write_private(&format!("{service}.dk"), &bad);
        assert_eq!(refused(service, &envelope(3)).status, status::FILE_MALFORMED);
    }
    // A previous key file that is malformed is not "no previous key".
    host.write_private(&format!("{service}.dk"), &good);
    host.write_private(&format!("{service}.dk-prev"), &good[..500]);
    assert_eq!(refused(service, &envelope(4)).status, status::FILE_MALFORMED);
    assert_eq!(rotate_delivery_key(service).err().unwrap().status, status::FILE_MALFORMED);
    std::fs::remove_file(host.path(&format!("{service}.dk-prev"))).unwrap();
    accept(service, &envelope(5));

    // The delivery directory itself, writable by its group.
    chmod(host.dir.path(), 0o770);
    assert_eq!(refused(service, &envelope(6)).status, status::FILE_UNTRUSTED);
    assert_eq!(create_delivery_key(service).err().unwrap().status, status::FILE_UNTRUSTED);
    chmod(host.dir.path(), 0o700);
}

#[test]
#[serial]
fn a_missing_delivery_directory_says_how_to_create_it() {
    let service = "com.company.dknodir";
    let host = fresh_host(service);
    let missing = host.path("not-here");
    let _policy = TestPolicy::write(&Host::policy_text(&missing, "", &[]));
    let e = create_delivery_key(service).err().unwrap();
    assert_eq!(e.status, status::PROVIDER_ERROR);
    assert!(e.message.contains("does not exist") && e.message.contains("install -d -m 0750"), "{}", e.message);
}

// F12 of the December 2026 review, for the delivery directory.
#[test]
#[serial]
fn a_delivery_directory_reached_through_a_link_others_could_retarget_is_refused() {
    let service = "com.company.dklinked";
    let host = fresh_host(service);
    let shared = crate::secure_file::private_tempdir();
    let link = shared.path().join("delivery");
    std::os::unix::fs::symlink(host.dir.path(), &link).unwrap();
    let _policy = TestPolicy::write(&Host::policy_text(&link, "", &[]));
    chmod(shared.path(), 0o777);
    let e = create_delivery_key(service).map(|_| ());
    chmod(shared.path(), 0o700);
    let e = e.expect_err("a link in a directory others can write must be refused");
    assert_eq!(e.status, status::FILE_UNTRUSTED, "{}", e.message);
    assert!(e.message.starts_with("delivery directory") && e.message.contains("can't be trusted"), "{}", e.message);
    assert!(!host.path(&format!("{service}.dk")).exists(), "nothing created");
    // Nor does retiring the KEK remove anything through it.
    let _real = TestPolicy::write(&Host::policy_text(host.dir.path(), "", &[]));
    create_delivery_key(service).unwrap();
    drop(_real);
    chmod(shared.path(), 0o777);
    let problems = host::remove_service_files(service);
    chmod(shared.path(), 0o700);
    assert!(problems.len() == 1 && problems[0].contains("can't be trusted"), "{problems:?}");
    assert!(host.path(&format!("{service}.dk")).exists(), "untouched");
}

#[test]
#[serial]
fn retiring_the_kek_removes_the_service_s_delivery_files_and_no_other_service_s() {
    let (service, other) = ("com.company.dkretire", "com.company.dkretire.other");
    let fingerprint = [vector_signer_fingerprint()];
    let host = Host::new("", &[(service, &fingerprint[..]), (other, &fingerprint[..])]);
    let _now = test_seams::set_now(vector_now());
    for s in [service, other] {
        provider::create_kek(s).unwrap();
        let key = create_delivery_key(s).unwrap();
        rotate_delivery_key(s).unwrap();
        accept(s, &Sealed { ek: key.encapsulation_key, ..Sealed::new(s, 1) }.bytes());
    }
    let files = |s: &str| [format!("{s}.dk"), format!("{s}.dk-prev"), format!("state/{s}.state"), format!("state/{s}.lock")];
    assert!(files(service).iter().all(|f| host.path(f).exists()));

    assert_eq!(host::remove_service_files(service), Vec::<String>::new());
    let all = files(service);
    let (removed, lock) = all.split_at(3);
    assert!(removed.iter().all(|f| !host.path(f).exists()));
    assert!(host.path(&lock[0]).exists(), "the delivery lock is never removed (N8)");
    assert!(files(other).iter().all(|f| host.path(f).exists()), "another service's files are left alone");
    // Again, with nothing left: nothing to report.
    assert_eq!(host::remove_service_files(service), Vec::<String>::new());
}

// ---------------------------------------------------------------------
// The policy at delivery time (§6, §7.3).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn with_no_pinned_signer_every_envelope_is_refused_and_a_removed_pin_takes_effect_at_once() {
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    accept(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    {
        // The pin is removed between two deliveries.
        let _unpinned = TestPolicy::write(&Host::policy_text(host.dir.path(), "", &[]));
        let e = refused(ORDERS, &Sealed::new(ORDERS, 2).bytes());
        assert_eq!(e.status, status::ENVELOPE_SIGNER_UNTRUSTED);
        assert!(e.message.contains("pins no signer"), "{}", e.message);
        // Pinned for another service only.
        let fingerprint = [vector_signer_fingerprint()];
        let _elsewhere = TestPolicy::write(&Host::policy_text(host.dir.path(), "", &[("com.company.billing", &fingerprint[..])]));
        assert_eq!(reason(ORDERS, &Sealed::new(ORDERS, 3).bytes()), "ENVELOPE_SIGNER_UNTRUSTED");
    }
    // Back in the policy, it is accepted again.
    accept(ORDERS, &Sealed::new(ORDERS, 4).bytes());
}

#[test]
#[serial]
fn an_invalid_policy_refuses_every_envelope_as_policy_invalid() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let _broken = TestPolicy::exact("[selection]\nmode = \"prefer\"\n[delivery]\nclock_skew_seconds = 99999\n");
    let e = refused(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    assert_eq!(e.status, status::POLICY_INVALID, "{}", e.message);
    let record = audit::captured_containing("op=wrap_envelope result=POLICY_INVALID").pop().unwrap();
    assert!(record.contains("event=2004 "), "{record}");
}

#[test]
#[serial]
fn require_signed_delivery_refuses_plaintext_for_the_services_it_names_only() {
    let fingerprint = [vector_signer_fingerprint()];
    let billing = "com.company.billing";
    let host = Host::new(&format!("require_signed_delivery = [\"{ORDERS}\"]"), &[(ORDERS, &fingerprint[..])]);
    provider::create_kek(ORDERS).unwrap();
    provider::create_kek(billing).unwrap();

    let before = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
    let refusal = refuse_plaintext_delivery("Com.Company.Orders").expect("orders requires an envelope");
    assert_eq!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed), before, "the refusal reads the policy and nothing else");
    assert_eq!(refusal.status, status::SIGNED_DELIVERY_REQUIRED);
    for needle in [ORDERS, "require_signed_delivery", "--dek-envelope-stdin", "--dek-envelope-file"] {
        assert!(refusal.message.contains(needle), "{needle}: {}", refusal.message);
    }
    let record = audit::captured_containing("op=wrap_plaintext_refused").pop().unwrap();
    assert!(record.contains("event=2013 ") && record.contains(&format!("service=\"{ORDERS}\"")) && record.starts_with("<84>"), "{record}");
    assert!(record.contains("result=SIGNED_DELIVERY_REQUIRED(-138)"), "{record}");

    // A service it does not name: nothing, and no record.
    let records = audit::captured_containing("event=2013").len();
    assert!(refuse_plaintext_delivery(billing).is_none());
    assert_eq!(audit::captured_containing("event=2013").len(), records);
    // A name that is not a service name is left to wrap's own check.
    assert!(refuse_plaintext_delivery("not a service").is_none());

    // The C ABI never consults the setting.
    let service = std::ffi::CString::new(ORDERS).unwrap();
    let mut out = [0u8; 512];
    let mut len = out.len() as std::os::raw::c_int;
    assert_eq!(crate::hkdfguard_wrap_dek(service.as_ptr(), [1u8; 32].as_ptr(), 32, out.as_mut_ptr(), &mut len), status::OK);
    let mut len = out.len() as std::os::raw::c_int;
    assert_eq!(crate::hkdfguard_generate_and_wrap_dek(service.as_ptr(), out.as_mut_ptr(), &mut len), status::OK);

    // `true`: every service, pinned or not.
    let _all = TestPolicy::write(&Host::policy_text(host.dir.path(), "require_signed_delivery = true", &[(ORDERS, &fingerprint[..])]));
    assert!(refuse_plaintext_delivery(ORDERS).is_some());
    assert_eq!(refuse_plaintext_delivery(billing).unwrap().status, status::SIGNED_DELIVERY_REQUIRED);
    // `false`, and an unusable policy: plaintext goes on as it always has.
    let _none = TestPolicy::write(&Host::policy_text(host.dir.path(), "require_signed_delivery = false", &[(ORDERS, &fingerprint[..])]));
    assert!(refuse_plaintext_delivery(ORDERS).is_none());
    let _broken = TestPolicy::exact("not toml at all [");
    assert!(refuse_plaintext_delivery(ORDERS).is_none());
}

// ---------------------------------------------------------------------
// Memory and hygiene (§7.2).
// ---------------------------------------------------------------------

#[test]
#[serial]
fn step_8_keeps_every_secret_inside_one_protected_mapping() {
    use crate::secure_pages::{MEMPROT_GUARD_PAGES, MEMPROT_LOCKED, MEMPROT_NO_DUMP, MEMPROT_NO_FORK};
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    let envelope = Sealed::new(ORDERS, 0x91).bytes();

    crate::reveal_probe::start();
    let delivered = deliver(ORDERS, &envelope);
    let records = crate::reveal_probe::stop();
    let (wrapped, _pending) = delivered.unwrap();
    assert_eq!(opens_to(ORDERS, &wrapped), vector_dek());

    let mapping = test_seams::last_mapping().expect("step 8 made a mapping");
    let all = MEMPROT_LOCKED | MEMPROT_NO_DUMP | MEMPROT_NO_FORK | MEMPROT_GUARD_PAGES;
    assert_eq!(mapping.bits & all, all, "locked, no-dump, wipe-on-fork, guard pages");
    // The kernel's own view: locked (lo), excluded from dumps (dd), wiped on fork (wf).
    let flags: Vec<&str> = mapping.vm_flags.split_whitespace().collect();
    for flag in ["lo", "dd", "wf"] {
        assert!(flags.contains(&flag), "VmFlags {:?} lacks {flag}", mapping.vm_flags);
    }

    // What the envelope's own steps wrote: the seed, the shared secret, K
    // and the DEK, each inside the mapping. (Step 9's wrap of the DEK is
    // the existing wrap code, with its own buffers, as for any wrap.)
    let inside = |what: &str| {
        let hits: Vec<_> = records.iter().filter(|r| r.what == what).collect();
        assert!(!hits.is_empty(), "{what} was not recorded");
        for r in hits {
            assert!(r.addr >= mapping.base && r.addr + r.len <= mapping.base + mapping.len, "{what} is outside the mapping");
        }
    };
    for what in ["delivery key seed", "ML-KEM shared secret", "K (delivery key-derivation output)", "DEK (envelope output)"] {
        inside(what);
    }
    // The seed's unwrap -- its wrapping key and the seed -- also landed there.
    let unwraps: Vec<_> = records.iter().filter(|r| r.what == "DEK (unwrap output)" && r.len == 64).collect();
    assert_eq!(unwraps.len(), 1);
    assert!(unwraps[0].addr >= mapping.base && unwraps[0].addr + 64 <= mapping.base + mapping.len);
}

// N3 of the December 2026 review: a new delivery key's seed was copied
// onto the caller's stack to be sealed under the KEK.
#[test]
#[serial]
fn a_new_delivery_key_s_seed_is_sealed_inside_its_protected_mapping() {
    let service = "com.company.dkseal";
    let _host = fresh_host(service);
    crate::reveal_probe::start();
    let created = create_delivery_key(service);
    let records = crate::reveal_probe::stop();
    assert!(created.unwrap().created);
    let mapping = test_seams::last_mapping().expect("the seed's mapping");
    let sealed: Vec<_> = records.iter().filter(|r| r.what == "DEK (wrap input)" && r.len == crypto::DELIVERY_SEED_LEN).collect();
    assert_eq!(sealed.len(), 1, "{records:?}");
    assert!(
        sealed[0].addr >= mapping.base && sealed[0].addr + sealed[0].len <= mapping.base + mapping.len,
        "the seed was sealed outside its mapping, at {:#x} (mapping {:#x}..{:#x})",
        sealed[0].addr,
        mapping.base,
        mapping.base + mapping.len
    );
}

#[test]
#[serial]
fn memory_that_cannot_be_locked_fails_the_call() {
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    crate::secure_pages::test_seams::set_mlock_fails(true);
    let e = deliver(ORDERS, &Sealed::new(ORDERS, 0x92).bytes()).map(|_| ()).err();
    crate::secure_pages::test_seams::set_mlock_fails(false);
    assert_eq!(e.unwrap().status, status::MEMORY_PROTECTION_FAILED);
}

// ---------------------------------------------------------------------
// The pipeline operations (§8.5 to §8.7): no policy, no provider.
// ---------------------------------------------------------------------

fn seal_request<'a>(ek: &'a [u8], fingerprint: &'a [u8; 32], dek: &'a [u8; 32], signer: SealSigner<'a>) -> SealRequest<'a> {
    SealRequest { service: "Com.Company.Orders", encapsulation_key: ek, encapsulation_key_fingerprint: fingerprint, lifetime_seconds: 900, dek, signer }
}

#[test]
#[serial]
fn the_pipeline_operations_need_no_policy_and_no_provider() {
    let _no_policy = TestPolicy::absent();
    let before = provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed);
    let mut seed = [0u8; 32];
    let public = generate_signer_key(&mut seed).unwrap();
    assert_ne!(seed, [0u8; 32]);
    assert_eq!(public[..], seal::signer_public_from_seed(&seed)[..]);
    let fingerprint = signer_fingerprint(&public[..]).unwrap();

    let (ek, id, dek) = (vector_ek(), arr::<32>(&vectors()["delivery_key"]["id"]), vector_dek());
    let sealed = seal_dek(&seal_request(&ek[..], &id, &dek, SealSigner::Key(&seed))).unwrap();
    assert!(sealed.signing_input.is_none());
    assert_eq!(sealed.expires_at - sealed.created_at, 900);
    let envelope = format::parse(&sealed.envelope).unwrap();
    assert_eq!(envelope.service(), ORDERS, "the service name is normalized");
    assert_eq!(seal::fingerprint(envelope.signer_pubkey()), fingerprint);
    assert_eq!(*envelope.envelope_id(), sealed.envelope_id);
    assert!(seal::verify(envelope.signer_pubkey(), &format::message(envelope.unsigned()), envelope.signature().unwrap()));
    // Hedged signing and fresh randomness: no two envelopes alike.
    let again = seal_dek(&seal_request(&ek[..], &id, &dek, SealSigner::Key(&seed))).unwrap();
    assert_ne!(again.envelope_id, sealed.envelope_id);
    assert_ne!(again.envelope[again.envelope.len() - 4627..], sealed.envelope[sealed.envelope.len() - 4627..]);
    assert_eq!(provider::PROVIDERS_CONSTRUCTED.load(Ordering::Relaxed), before);
}

#[test]
fn seal_dek_refuses_a_wrong_fingerprint_an_invalid_key_and_a_bad_lifetime() {
    let (ek, id, dek, seed) = (vector_ek(), arr::<32>(&vectors()["delivery_key"]["id"]), vector_dek(), vector_signer_seed());
    let wrong = [0x11u8; 32];
    let e = seal_dek(&seal_request(&ek[..], &wrong, &dek, SealSigner::Key(&seed))).err().unwrap();
    assert!(e.message.contains("fingerprint") && e.message.contains(&hexs(&id)), "{}", e.message);
    // Not 1568 bytes; 1568 bytes that fail the FIPS 203 check.
    assert!(seal_dek(&seal_request(&ek[..1567], &id, &dek, SealSigner::Key(&seed))).is_err());
    let invalid = [0xffu8; EK_LEN];
    let e = seal_dek(&seal_request(&invalid, &seal::fingerprint(&invalid), &dek, SealSigner::Key(&seed))).err().unwrap();
    assert!(e.message.contains("not a valid ML-KEM-1024 key"), "{}", e.message);
    for lifetime in [0, 59, 86_401] {
        let request = SealRequest { lifetime_seconds: lifetime, ..seal_request(&ek[..], &id, &dek, SealSigner::Key(&seed)) };
        assert!(seal_dek(&request).is_err(), "{lifetime}");
    }
    for lifetime in [60, 86_400] {
        let request = SealRequest { lifetime_seconds: lifetime, ..seal_request(&ek[..], &id, &dek, SealSigner::Key(&seed)) };
        assert!(seal_dek(&request).is_ok(), "{lifetime}");
    }
    let request = SealRequest { service: "not_a_service", ..seal_request(&ek[..], &id, &dek, SealSigner::Key(&seed)) };
    assert_eq!(seal_dek(&request).err().unwrap().status, status::INVALID_SERVICE_NAME);
}

#[test]
#[serial]
fn an_envelope_signed_outside_the_tool_from_m_or_from_mu_is_accepted_by_the_host() {
    use ml_dsa::MlDsa87;
    let _host = Host::with_vector_key(&[ORDERS]);
    let (ek, id, dek) = (vector_ek(), arr::<32>(&vectors()["delivery_key"]["id"]), vector_dek());
    // The external signer: an independent holder of the vector signing
    // key, who is given a public key file (DER, as a KMS returns it), and
    // then M or mu, and nothing else.
    let signer = ml_dsa::SigningKey::<MlDsa87>::from_seed(&vector_signer_seed().into());
    let public_der = unhex(vectors()["signer"]["public_key_der"].as_str());

    for from_mu in [false, true] {
        let sealed = seal_dek(&seal_request(&ek[..], &id, &dek, SealSigner::External(&public_der))).unwrap();
        let (message, mu) = sealed.signing_input.clone().expect("an unsigned envelope comes with what to sign");
        assert_eq!(sealed.envelope.len(), 4292 + ORDERS.len());
        assert_eq!(message, format::message(&sealed.envelope));
        let signature = if from_mu {
            signer.expanded_key().sign_mu_deterministic(&mu.into())
        } else {
            signer.expanded_key().sign_deterministic(&message, b"").unwrap()
        };
        let signed = attach_signature(&sealed.envelope, &signature.encode()).unwrap();
        assert_eq!(signed.len(), 8919 + ORDERS.len());
        let wrapped = accept(ORDERS, &signed);
        assert_eq!(opens_to(ORDERS, &wrapped), dek, "signed from {}", if from_mu { "mu" } else { "M" });

        // What attach-signature catches in the pipeline: a non-empty
        // context, a signature over something else, another key's
        // signature, a signature of the wrong length.
        let with_context = signer.expanded_key().sign_deterministic(&message, b"hkdfguard").unwrap();
        let e = attach_signature(&sealed.envelope, &with_context.encode()).err().unwrap();
        assert_eq!(e.status, status::ENVELOPE_SIGNATURE_INVALID);
        assert!(e.message.contains("non-empty context"), "{}", e.message);
        let over_the_envelope = signer.expanded_key().sign_deterministic(&sealed.envelope, b"").unwrap();
        assert!(attach_signature(&sealed.envelope, &over_the_envelope.encode()).is_err());
        let other = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x77u8; 32].into());
        assert!(attach_signature(&sealed.envelope, &other.expanded_key().sign_deterministic(&message, b"").unwrap().encode()).is_err());
        assert_eq!(attach_signature(&sealed.envelope, &signature.encode()[..4626]).err().unwrap().status, status::INVALID_ARGUMENT);
        assert_eq!(attach_signature(&signed, &signature.encode()).err().unwrap().status, status::ENVELOPE_MALFORMED);
    }
}

// ---------------------------------------------------------------------
// The parser (§4.4), beyond the vectors.
// ---------------------------------------------------------------------

#[test]
fn the_parser_accepts_exactly_the_lengths_the_spec_names() {
    let base = unhex(vectors()["valid"].as_array()[2]["envelope"].as_str());
    for len in [0, 1, 8, 8919, 8920, base.len() - 1, base.len() + 1, 9047, 9048, 20_000] {
        let mut bytes = base.clone();
        bytes.resize(len, 0);
        assert!(format::parse(&bytes).is_err(), "{len}");
    }
    let envelope = format::parse(&base).unwrap();
    assert_eq!(envelope.unsigned().len() + 4627, base.len());
    assert_eq!(envelope.header().len() + 12 + 48 + 4627, base.len());
    assert!(format::parse_unsigned(envelope.unsigned()).unwrap().signature().is_none());
    assert!(format::parse_unsigned(&base).is_err());
    // An unknown version or suite is named in the message.
    let mut v2 = base.clone();
    v2[4] = 2;
    assert!(format::parse(&v2).unwrap_err().contains("version is 2"));
    let mut s7 = base.clone();
    s7[5] = 7;
    assert!(format::parse(&s7).unwrap_err().contains("suite is 7"));
}

#[test]
#[serial]
fn a_delivery_key_file_round_trips_and_every_other_shape_is_malformed() {
    let _policy = crate::policy::allow_ephemeral_policy_for_tests();
    provider::create_kek("com.company.dkfile").unwrap();
    let file = DeliveryKeyFile {
        created_at: 42,
        ek: vector_ek(),
        wrapped_seed: wrap_seed("com.company.dkfile", &vector_delivery_seed()),
    };
    let bytes = file.to_bytes();
    assert_eq!(bytes.len(), 1584 + file.wrapped_seed.len());
    assert_eq!(&bytes[..6], b"HKDK\x01\x01");
    assert_eq!(DeliveryKeyFile::from_bytes(&bytes).unwrap(), file);
    assert_eq!(hexs(&file.id()), vectors()["delivery_key"]["id"].as_str());
    for len in [0, 5, 1583, 1584, bytes.len() - 1] {
        assert!(DeliveryKeyFile::from_bytes(&bytes[..len]).is_err(), "{len}");
    }
    assert!(DeliveryKeyFile::from_bytes(&[bytes.clone(), vec![0]].concat()).is_err());
    for (offset, what) in [(0, "magic"), (4, "version"), (5, "suite"), (1582, "wrapped_len"), (1584, "the payload's version")] {
        let mut bad = bytes.clone();
        bad[offset] ^= 0x40;
        assert!(DeliveryKeyFile::from_bytes(&bad).is_err(), "{what}");
    }
    // A wrapped DEK where the wrapped seed belongs.
    let mut with_dek = bytes[..1582].to_vec();
    let dek = crypto::wrap("com.company.dkfile", &[1; 32]).unwrap();
    with_dek.extend_from_slice(&(dek.len() as u16).to_le_bytes());
    with_dek.extend_from_slice(&dek);
    assert!(DeliveryKeyFile::from_bytes(&with_dek).is_err());
}

// The `envelope` fuzz target's fixed host is the vectors' host: its
// constants are spelled out in `fuzz_support`, and held to the file here.
#[test]
#[serial]
#[cfg(hkdfguard_test_paths)]
fn the_fuzz_target_s_fixed_host_is_the_vectors_host() {
    use crate::fuzz_support::{envelope_check, envelope_host, envelope_parse};
    let v = vectors();
    assert_eq!(hexs(&envelope_host::DELIVERY_KEY_ID), v["delivery_key"]["id"].as_str());
    assert_eq!(hexs(&envelope_host::PINNED_SIGNER), vector_signer_fingerprint());
    assert_eq!(envelope_host::NOW, vector_now());
    assert_eq!(envelope_host::MAX_LIFETIME_SECONDS as i64, v["host"]["max_envelope_lifetime_seconds"].as_i64());
    assert_eq!(envelope_host::CLOCK_SKEW_SECONDS as i64, v["host"]["clock_skew_seconds"].as_i64());
    // It accepts the vector sealed for its service, and gives every
    // invalid vector that needs no decryption its reason.
    let base = unhex(v["valid"].as_array()[2]["envelope"].as_str());
    assert_eq!(envelope_check(&base, None), Ok(()));
    // The two file parsers and the replay rule, as the fuzz targets reach them.
    use crate::fuzz_support::{delivery_key_file_parse, delivery_replay_step, delivery_state_file_parse};
    let state = delivery_replay_step(None, 100, &[7; 16], 500).unwrap();
    assert_eq!(delivery_state_file_parse(&state), Some((100, vec![(100, [7; 16])], state.clone())));
    assert_eq!(delivery_replay_step(Some(&state), 100, &[7; 16], 500), None);
    assert_eq!(delivery_state_file_parse(b"HKDS"), None);
    assert_eq!(delivery_key_file_parse(b"HKDK"), None);
    let _policy = crate::policy::allow_ephemeral_policy_for_tests();
    provider::create_kek("com.company.fuzzsupport").unwrap();
    let key_file = DeliveryKeyFile { created_at: 1, ek: vector_ek(), wrapped_seed: wrap_seed("com.company.fuzzsupport", &[1; 64]) };
    assert_eq!(delivery_key_file_parse(&key_file.to_bytes()), Some(key_file.to_bytes()));
    assert_eq!(envelope_parse(&base).unwrap().service, envelope_host::SERVICE);
    for case in v["invalid"].as_array() {
        let expected = case["reason"].as_str();
        let got = envelope_check(&unhex(case["envelope"].as_str()), None);
        if expected == "ENVELOPE_AUTH_FAILED" {
            assert_eq!(got, Ok(()), "{}: only decryption can tell", case["name"].as_str());
        } else {
            assert_eq!(got.map_err(audit::code_name), Err(expected), "{}", case["name"].as_str());
        }
    }
}

// ---------------------------------------------------------------------
// The failures a host can meet that are not the envelope's doing.
// ---------------------------------------------------------------------

#[test]
#[serial]
fn files_and_directories_this_account_cannot_use_are_refused_by_name() {
    let unprivileged = !crate::secure_file::skip_as_root();
    let service = "com.company.dkaccess";
    let host = fresh_host(service);
    let _now = test_seams::set_now(vector_now());
    let key = create_delivery_key(service).unwrap();
    let envelope = |id: u8| Sealed { ek: key.encapsulation_key.clone(), ..Sealed::new(service, id) }.bytes();
    accept(service, &envelope(1));
    let (dk, state, lock) = (host.path(&format!("{service}.dk")), host.path(&format!("state/{service}.state")), host.path(&format!("state/{service}.lock")));

    // What the OS refuses to open is FILE_ACCESS_DENIED, not "untrusted".
    unprivileged.then(|| {
        for (file, mode) in [(&dk, 0o400), (&state, 0o640), (&lock, 0o640)] {
            chmod(file, 0o000);
            let e = refused(service, &envelope(2));
            chmod(file, mode);
            assert_eq!(e.status, status::FILE_ACCESS_DENIED, "{}: {}", file.display(), e.message);
            assert!(e.message.contains("can't be read by this account"), "{}", e.message);
        }
        // A delivery directory that can't be searched.
        chmod(host.dir.path(), 0o600);
        let e = refused(service, &envelope(2));
        chmod(host.dir.path(), 0o700);
        assert_eq!(e.status, status::FILE_UNTRUSTED, "{}", e.message);
        // A state directory nothing can be created in, for a service's first delivery.
        std::fs::remove_file(&lock).unwrap();
        chmod(&host.path("state"), 0o500);
        let e = refused(service, &envelope(2));
        chmod(&host.path("state"), 0o700);
        assert_eq!(e.status, status::PROVIDER_ERROR);
        assert!(e.message.contains("delivery lock file") && e.message.contains("could not be created"), "{}", e.message);
    });

    // A symlink where the delivery lock belongs is not followed.
    let _ = std::fs::remove_file(&lock);
    std::os::unix::fs::symlink(&state, &lock).unwrap();
    let e = refused(service, &envelope(3));
    assert_eq!(e.status, status::FILE_UNTRUSTED, "{}", e.message);
    std::fs::remove_file(&lock).unwrap();
    // A file where the state directory belongs.
    let aside = host.path("state-aside");
    std::fs::rename(host.path("state"), &aside).unwrap();
    std::fs::write(host.path("state"), b"").unwrap();
    let e = refused(service, &envelope(4));
    assert!(e.status == status::FILE_UNTRUSTED && e.message.contains("is not a directory"), "{}", e.message);
    std::fs::remove_file(host.path("state")).unwrap();
    std::fs::rename(&aside, host.path("state")).unwrap();
    accept(service, &envelope(5));

    // A key file holding an encapsulation key that fails the FIPS 203 check.
    let mut bad = std::fs::read(&dk).unwrap();
    bad[14..14 + EK_LEN].fill(0xff);
    host.write_private(&format!("{service}.dk"), &bad);
    let e = show_delivery_key(service, false).err().unwrap();
    assert!(e.status == status::FILE_MALFORMED && e.message.contains("not a valid ML-KEM-1024 key"), "{}", e.message);

    // A delivery directory whose path can't be resolved at all.
    std::fs::write(host.path("plain-file"), b"").unwrap();
    let _policy = TestPolicy::write(&Host::policy_text(&host.path("plain-file/below"), "", &[]));
    let e = create_delivery_key(service).err().unwrap();
    assert!(e.status == status::PROVIDER_ERROR && e.message.starts_with("delivery directory") && !e.message.contains("does not exist"), "{}", e.message);
}

#[test]
#[serial]
fn a_delivery_waits_for_the_service_s_lock_and_then_gives_up() {
    use std::os::unix::io::AsRawFd;
    let _host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    accept(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    let held = std::fs::File::open(_host.path(&format!("state/{ORDERS}.lock"))).unwrap();
    // SAFETY (test only): a descriptor this test owns, and integer flags.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let _wait = test_seams::set_lock_wait(std::time::Duration::from_millis(150));
    let e = refused(ORDERS, &Sealed::new(ORDERS, 2).bytes());
    assert_eq!(e.status, status::PROVIDER_ERROR);
    assert!(e.message.contains(&format!("the delivery lock of service \"{ORDERS}\"")) && e.message.contains("still held"), "{}", e.message);
    drop(held);
    accept(ORDERS, &Sealed::new(ORDERS, 2).bytes());
}

// N8 of the December 2026 review: retiring a KEK unlinked the service's
// delivery lock file while a delivery held the lock. The next delivery
// then made a new file and took a lock of its own on it: two holders.
#[test]
#[serial]
fn retiring_a_kek_leaves_the_delivery_lock_a_delivery_holds_and_its_state() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    accept(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    let (lock_path, state_path) = (host.path(&format!("state/{ORDERS}.lock")), host.path(&format!("state/{ORDERS}.state")));
    let held = std::fs::File::open(&lock_path).unwrap();
    // SAFETY (test only): a descriptor this test owns, and integer flags.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);

    let started = std::time::Instant::now();
    let problems = host::remove_service_files(ORDERS);
    assert!(started.elapsed() < std::time::Duration::from_secs(1), "a held lock never stalls retirement: {:?}", started.elapsed());
    let lock_now = std::fs::metadata(&lock_path).map(|m| m.ino());
    assert_eq!(lock_now.ok(), Some(held.metadata().unwrap().ino()), "the held lock file is still the one at its name");
    assert!(state_path.exists(), "the state a delivery may be about to record is left while it holds the lock");
    assert!(problems.len() == 1 && problems[0].contains(".state") && problems[0].contains("delivery lock"), "{problems:?}");
    assert!(!host.path(&format!("{ORDERS}.dk")).exists(), "the delivery key goes all the same");

    // Released: the state goes, and the lock file stays.
    drop(held);
    assert_eq!(host::remove_service_files(ORDERS), Vec::<String>::new());
    assert!(!state_path.exists());
    assert!(lock_path.exists(), "the lock file is never removed");
}

#[test]
#[serial]
fn a_key_file_written_but_an_envelope_not_recorded_is_reported() {
    let host = Host::with_vector_key(&[ORDERS]);
    let _now = test_seams::set_now(vector_now());
    accept(ORDERS, &Sealed::new(ORDERS, 1).bytes());
    let (wrapped, pending) = deliver(ORDERS, &Sealed::new(ORDERS, 2).bytes()).unwrap();
    assert!(format!("{pending:?}").contains("PendingDelivery") && format!("{pending:?}").contains(ORDERS));
    (!crate::secure_file::skip_as_root()).then(|| {
        // The state directory stops taking writes after the wrap.
        chmod(&host.path("state"), 0o500);
        let e = pending.commit().unwrap_err();
        chmod(&host.path("state"), 0o700);
        assert_eq!(e.status, status::PROVIDER_ERROR);
        assert!(e.message.contains("could not be recorded"), "{}", e.message);
        let record = audit::captured_containing("op=wrap_envelope result=PROVIDER_ERROR").pop().unwrap();
        assert!(record.contains("event=2005 "), "{record}");
        // Not recorded: it may be delivered again, and no temporary file is left.
        assert_eq!(host.state(ORDERS).unwrap().entries.len(), 1);
        assert!(std::fs::read_dir(host.path("state")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with('.')));
        accept(ORDERS, &Sealed::new(ORDERS, 2).bytes());
    });
    assert_eq!(opens_to(ORDERS, &wrapped), vector_dek());
}

#[test]
#[serial]
fn a_protected_stack_that_cannot_be_made_fails_the_call_and_leaves_nothing() {
    use super::wiped_stack::test_seams::{fail_next, Fault};
    let service = "com.company.dkstack";
    let host = fresh_host(service);
    let _now = test_seams::set_now(vector_now());
    // Key generation.
    fail_next(Fault::ThreadNotStarted);
    let e = create_delivery_key(service).err().unwrap();
    assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED, "{}", e.message);
    assert!(!host.path(&format!("{service}.dk")).exists(), "no key file is written");
    let key = create_delivery_key(service).unwrap();
    // Step 8.
    let envelope = Sealed { ek: key.encapsulation_key, ..Sealed::new(service, 1) }.bytes();
    fail_next(Fault::ThreadNotStarted);
    let e = refused(service, &envelope);
    assert_eq!(e.status, status::MEMORY_PROTECTION_FAILED, "{}", e.message);
    assert!(host.state(service).is_none());
    let record = audit::captured_containing("op=wrap_envelope result=MEMORY_PROTECTION_FAILED").pop().unwrap();
    assert!(record.contains("event=2005 ") && record.contains(service), "{record}");
    accept(service, &envelope);
}

#[test]
#[serial]
fn a_service_remembers_at_most_255_envelopes_of_one_second() {
    let host = Host::with_vector_key(&[ORDERS]);
    let now = vector_now();
    let _now = test_seams::set_now(now);
    let created_at = now - 60;
    let full = ReplayState { floor: created_at, entries: (0..255u16).map(|n| (created_at, [n as u8; 16])).collect() };
    std::fs::write(host.path(&format!("state/{ORDERS}.state")), full.to_bytes()).unwrap();
    chmod(&host.path(&format!("state/{ORDERS}.state")), 0o640);
    let e = refused(ORDERS, &Sealed { envelope_id: *b"the-256th-of-it!", ..Sealed::new(ORDERS, 0) }.bytes());
    assert_eq!(e.status, status::ENVELOPE_REPLAYED);
    assert!(e.message.contains("255 envelopes") && e.message.contains("the most a host keeps"), "{}", e.message);
}

#[test]
#[serial]
fn retiring_a_kek_reports_each_delivery_file_it_could_not_remove() {
    let service = "com.company.dkleftover";
    let host = fresh_host(service);
    // No delivery directory at all: nothing to remove, nothing to report.
    {
        let _nowhere = TestPolicy::write(&Host::policy_text(&host.path("not-here"), "", &[]));
        assert_eq!(host::remove_service_files(service), Vec::<String>::new());
        // A path that can't be resolved, and a policy that can't be used.
        std::fs::write(host.path("plain-file"), b"").unwrap();
        let _unresolvable = TestPolicy::write(&Host::policy_text(&host.path("plain-file/below"), "", &[]));
        let problems = host::remove_service_files(service);
        assert!(problems.len() == 1 && problems[0].starts_with("delivery directory"), "{problems:?}");
        let _broken = TestPolicy::exact("not a policy [");
        let problems = host::remove_service_files(service);
        assert!(problems.len() == 1 && problems[0].contains("could not be determined"), "{problems:?}");
    }
    // A delivery directory that can't be trusted is not touched.
    create_delivery_key(service).unwrap();
    chmod(host.dir.path(), 0o770);
    let problems = host::remove_service_files(service);
    chmod(host.dir.path(), 0o700);
    assert!(problems.len() == 1 && problems[0].contains("can't be trusted"), "{problems:?}");
    assert!(host.path(&format!("{service}.dk")).exists());
    // Something at a file's name that is not a file.
    std::fs::create_dir(host.path(&format!("{service}.dk-prev"))).unwrap();
    let problems = host::remove_service_files(service);
    assert!(problems.len() == 1 && problems[0].contains(".dk-prev could not be removed") && problems[0].contains("Delete it by hand"), "{problems:?}");
    assert!(!host.path(&format!("{service}.dk")).exists(), "the rest is removed all the same");
}

#[test]
fn an_external_signer_s_public_key_must_be_one() {
    let (ek, id, dek) = (vector_ek(), arr::<32>(&vectors()["delivery_key"]["id"]), vector_dek());
    let e = seal_dek(&seal_request(&ek[..], &id, &dek, SealSigner::External(&[0u8; 100]))).err().unwrap();
    assert!(e.status == status::INVALID_ARGUMENT && e.message.contains("signer's public key can't be used"), "{}", e.message);
}

#[test]
fn an_envelope_s_debug_form_holds_none_of_its_bytes() {
    let bytes = unhex(vectors()["valid"].as_array()[2]["envelope"].as_str());
    let shown = format!("{:?}", format::parse(&bytes).unwrap());
    assert_eq!(shown, format!("Envelope {{ len: {}, signed: true }}", bytes.len()));
}

#[test]
fn delivery_audit_records_degrade_without_losing_the_record() {
    let fields = audit::EnvelopeFields {
        envelope_service: "com.company.auditshape",
        envelope_id: &[0x5e; 16],
        signer: &[1; 32],
        delivery_key_id: &[2; 32],
        created_at: 10,
        expires_at: 20,
    };
    // A payload that does not parse still gets its hash recorded.
    audit::envelope_wrapped("com.company.auditshape", &fields, b"not a payload");
    let record = audit::captured_containing(&hexs(&[0x5e; 16])).pop().unwrap();
    assert!(record.contains("provider=(unknown) kek_fingerprint=(unavailable) payload_sha256="), "{record}");
    // A reason this version has no sentence for is still a 2012 warning.
    audit::envelope_refused("com.company.auditshape", status::DELIVERY_UNSUPPORTED, None);
    let record = audit::captured_containing("reason=DELIVERY_UNSUPPORTED").pop().unwrap();
    assert!(record.starts_with("<84>") && record.contains("event=2012 ") && record.contains("it could not be accepted"), "{record}");
    assert_eq!(audit::code_name(status::DELIVERY_UNSUPPORTED), "DELIVERY_UNSUPPORTED");
}
