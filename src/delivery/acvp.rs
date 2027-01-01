//! NIST ACVP known-answer tests for the two algorithms an envelope rests
//! on, run against the exact `ml-kem` and `ml-dsa` versions `Cargo.toml`
//! pins (docs/specs/dek-delivery-v1.md §12.1): ML-KEM-1024 (FIPS 203) key
//! generation, encapsulation, decapsulation with its implicit-rejection
//! cases, and the two key checks; ML-DSA-87 (FIPS 204) key generation,
//! signature generation (deterministic, and hedged with NIST's `rnd`) and
//! verification, all pure, with empty and non-empty contexts, and the
//! external-mu cases.
//!
//! Both crates are pre-1.0. A version bump that changes any output fails
//! here, and so fails the build.
//!
//! The vectors are under `tests/data/acvp/`, cut down from NIST's files by
//! `filter.py` there; `SOURCE.txt` records the revision.

use crate::aead::format::vectors::serde_json_lite::{self, Value};
use crate::aead::format::vectors::unhex;
use ml_dsa::signature::Keypair;
use ml_dsa::MlDsa87;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};

fn load(name: &str) -> Value {
    // Compiled in, so the tests also run where the source tree isn't.
    serde_json_lite::parse(match name {
        "ML-DSA-keyGen-FIPS204" => include_str!("../../tests/data/acvp/ML-DSA-keyGen-FIPS204.json"),
        "ML-DSA-sigGen-FIPS204" => include_str!("../../tests/data/acvp/ML-DSA-sigGen-FIPS204.json"),
        "ML-DSA-sigVer-FIPS204" => include_str!("../../tests/data/acvp/ML-DSA-sigVer-FIPS204.json"),
        "ML-KEM-encapDecap-FIPS203" => include_str!("../../tests/data/acvp/ML-KEM-encapDecap-FIPS203.json"),
        "ML-KEM-keyGen-FIPS203" => include_str!("../../tests/data/acvp/ML-KEM-keyGen-FIPS203.json"),
        _ => panic!("no ACVP file {name}"),
    })
}

fn bytes(test: &Value, field: &str) -> Vec<u8> {
    unhex(test[field].as_str())
}

/// Every test of the groups `wanted` selects, with its group. Panics if
/// none matches: a filter that selects nothing would pass every test.
fn cases(doc: &Value, wanted: impl Fn(&Value) -> bool) -> Vec<(&Value, &Value)> {
    let found: Vec<_> = doc["testGroups"]
        .as_array()
        .iter()
        .filter(|group| wanted(group))
        .flat_map(|group| group["tests"].as_array().iter().map(move |test| (group, test)))
        .collect();
    assert!(!found.is_empty(), "no ACVP test group matched");
    found
}

fn is(group: &Value, field: &str, value: &str) -> bool {
    !group[field].is_null() && group[field].as_str() == value
}

fn flag(group: &Value, field: &str) -> bool {
    matches!(group[field], Value::Bool(true))
}

#[allow(deprecated)] // the expanded key forms: what ACVP states its answers in
mod ml_kem_1024 {
    use super::*;
    use ml_kem::ExpandedKeyEncoding;

    type Dk = ml_kem::DecapsulationKey<MlKem1024>;
    type Ek = ml_kem::EncapsulationKey<MlKem1024>;

    fn dk_from_expanded(bytes: &[u8]) -> Result<Dk, ml_kem::InvalidKey> {
        Dk::from_expanded_bytes(bytes.try_into().expect("an expanded ML-KEM-1024 decapsulation key is 3168 bytes"))
    }

    #[test]
    fn key_generation_from_d_and_z() {
        let doc = load("ML-KEM-keyGen-FIPS203");
        let all = cases(&doc, |g| is(g, "parameterSet", "ML-KEM-1024"));
        assert_eq!(all.len(), 25);
        for (_, test) in all {
            let tc = test["tcId"].as_i64();
            let seed: [u8; 64] = [bytes(test, "d"), bytes(test, "z")].concat().try_into().unwrap();
            let dk = Dk::from_seed(seed.into());
            assert_eq!(dk.encapsulation_key().to_bytes()[..], bytes(test, "ek")[..], "tcId {tc}: ek");
            assert_eq!(dk.to_expanded_bytes()[..], bytes(test, "dk")[..], "tcId {tc}: dk");
            // The library's own derivation, as `delivery-key create` uses it.
            assert_eq!(super::super::seal::delivery_ek_from_seed(&seed)[..], bytes(test, "ek")[..], "tcId {tc}");
        }
    }

    #[test]
    fn encapsulation_with_a_given_m() {
        let doc = load("ML-KEM-encapDecap-FIPS203");
        let all = cases(&doc, |g| is(g, "function", "encapsulation"));
        assert_eq!(all.len(), 25);
        for (_, test) in all {
            let tc = test["tcId"].as_i64();
            let ek = Ek::new(bytes(test, "ek")[..].try_into().unwrap()).expect("a valid encapsulation key");
            let m = bytes(test, "m");
            let (c, k) = ek.encapsulate_deterministic(m[..].try_into().unwrap());
            assert_eq!(c[..], bytes(test, "c")[..], "tcId {tc}: c");
            assert_eq!(k[..], bytes(test, "k")[..], "tcId {tc}: k");
        }
    }

    // `k` is what decapsulation returns for `c`, whether `c` is a genuine
    // ciphertext or a modified one: for a modified one, FIPS 203's
    // implicit-rejection value, never an error.
    #[test]
    fn decapsulation_including_implicit_rejection() {
        let doc = load("ML-KEM-encapDecap-FIPS203");
        let all = cases(&doc, |g| is(g, "function", "decapsulation"));
        assert_eq!(all.len(), 10);
        let mut rejected = 0;
        for (_, test) in all {
            let tc = test["tcId"].as_i64();
            let dk = dk_from_expanded(&bytes(test, "dk")).expect("a valid decapsulation key");
            let c = bytes(test, "c");
            let k = dk.decapsulate(c[..].try_into().unwrap());
            assert_eq!(k[..], bytes(test, "k")[..], "tcId {tc} ({})", test["reason"].as_str());
            if !flag(test, "testPassed") {
                rejected += 1;
            }
        }
        assert!(rejected > 0, "the implicit-rejection cases must be among them");
    }

    #[test]
    fn the_encapsulation_key_check() {
        let doc = load("ML-KEM-encapDecap-FIPS203");
        let all = cases(&doc, |g| is(g, "function", "encapsulationKeyCheck"));
        assert_eq!(all.len(), 10);
        for (_, test) in all {
            let ek: [u8; 1568] = bytes(test, "ek").try_into().unwrap();
            let what = format!("tcId {} ({})", test["tcId"].as_i64(), test["reason"].as_str());
            // The library's own check, as `seal-dek` applies it to --to.
            assert_eq!(super::super::seal::encapsulation_key_is_valid(&ek), flag(test, "testPassed"), "{what}");
        }
    }

    #[test]
    fn the_decapsulation_key_check() {
        let doc = load("ML-KEM-encapDecap-FIPS203");
        let all = cases(&doc, |g| is(g, "function", "decapsulationKeyCheck"));
        assert_eq!(all.len(), 10);
        for (_, test) in all {
            let what = format!("tcId {} ({})", test["tcId"].as_i64(), test["reason"].as_str());
            assert_eq!(dk_from_expanded(&bytes(test, "dk")).is_ok(), flag(test, "testPassed"), "{what}");
        }
    }
}

#[allow(deprecated)] // the expanded signing key: what ACVP gives its signing cases
mod ml_dsa_87 {
    use super::*;

    type Sk = ml_dsa::ExpandedSigningKey<MlDsa87>;
    type Vk = ml_dsa::VerifyingKey<MlDsa87>;

    fn pure_external(g: &Value) -> bool {
        is(g, "signatureInterface", "external") && is(g, "preHash", "pure")
    }

    fn sk(test: &Value) -> Sk {
        Sk::from_expanded(bytes(test, "sk")[..].try_into().expect("an expanded ML-DSA-87 signing key is 4896 bytes"))
    }

    fn vk(test: &Value) -> Vk {
        Vk::decode(bytes(test, "pk")[..].try_into().expect("an ML-DSA-87 public key is 2592 bytes"))
    }

    #[test]
    fn key_generation_from_a_seed() {
        let doc = load("ML-DSA-keyGen-FIPS204");
        let all = cases(&doc, |g| is(g, "parameterSet", "ML-DSA-87"));
        assert_eq!(all.len(), 25);
        for (_, test) in all {
            let tc = test["tcId"].as_i64();
            let seed: [u8; 32] = bytes(test, "seed").try_into().unwrap();
            let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed.into());
            assert_eq!(key.verifying_key().encode()[..], bytes(test, "pk")[..], "tcId {tc}: pk");
            assert_eq!(key.expanded_key().to_expanded()[..], bytes(test, "sk")[..], "tcId {tc}: sk");
            // The library's own derivation, as `signer-key create` uses it.
            assert_eq!(super::super::seal::signer_public_from_seed(&seed)[..], bytes(test, "pk")[..], "tcId {tc}");
        }
    }

    #[test]
    fn deterministic_signatures_with_empty_and_non_empty_contexts() {
        let doc = load("ML-DSA-sigGen-FIPS204");
        let all = cases(&doc, |g| pure_external(g) && flag(g, "deterministic"));
        assert_eq!(all.len(), 15);
        let mut empty_contexts = 0;
        for (_, test) in all {
            let context = bytes(test, "context");
            empty_contexts += usize::from(context.is_empty());
            let signature = sk(test).sign_deterministic(&bytes(test, "message"), &context).expect("a context of at most 255 bytes");
            assert_eq!(signature.encode()[..], bytes(test, "signature")[..], "tcId {}", test["tcId"].as_i64());
        }
        assert!(empty_contexts > 0, "an empty context, as an envelope's signature uses, must be among them");
    }

    // The hedged variant, with the per-signature randomness NIST fixed:
    // through `sign_internal`, exactly as `seal::sign` calls it.
    #[test]
    fn hedged_signatures_with_a_given_rnd() {
        let doc = load("ML-DSA-sigGen-FIPS204");
        let all = cases(&doc, |g| pure_external(g) && !flag(g, "deterministic"));
        assert_eq!(all.len(), 15);
        for (_, test) in all {
            let context = bytes(test, "context");
            let rnd = bytes(test, "rnd");
            // M' = 0x00 || len(ctx) || ctx || M (FIPS 204 Algorithm 2).
            let signature =
                sk(test).sign_internal(&[&[0u8, context.len() as u8], &context, &bytes(test, "message")], rnd[..].try_into().unwrap());
            assert_eq!(signature.encode()[..], bytes(test, "signature")[..], "tcId {}", test["tcId"].as_i64());
        }
    }

    #[test]
    fn deterministic_signatures_from_an_external_mu() {
        let doc = load("ML-DSA-sigGen-FIPS204");
        let all = cases(&doc, |g| flag(g, "externalMu") && flag(g, "deterministic"));
        assert_eq!(all.len(), 15);
        for (_, test) in all {
            let mu = bytes(test, "mu");
            let signature = sk(test).sign_mu_deterministic(mu[..].try_into().unwrap());
            assert_eq!(signature.encode()[..], bytes(test, "signature")[..], "tcId {}", test["tcId"].as_i64());
        }
    }

    #[test]
    fn verification_with_contexts() {
        let doc = load("ML-DSA-sigVer-FIPS204");
        let all = cases(&doc, pure_external);
        assert_eq!(all.len(), 15);
        let (mut accepted, mut refused) = (0, 0);
        for (_, test) in all {
            let expected = flag(test, "testPassed");
            let verified = ml_dsa::Signature::<MlDsa87>::try_from(&bytes(test, "signature")[..])
                .is_ok_and(|signature| vk(test).verify_with_context(&bytes(test, "message"), &bytes(test, "context"), &signature));
            assert_eq!(verified, expected, "tcId {} ({})", test["tcId"].as_i64(), test["reason"].as_str());
            if expected {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(accepted > 0 && refused > 0);
    }

    #[test]
    fn verification_from_an_external_mu() {
        let doc = load("ML-DSA-sigVer-FIPS204");
        let all = cases(&doc, |g| flag(g, "externalMu"));
        assert_eq!(all.len(), 15);
        for (_, test) in all {
            let mu = bytes(test, "mu");
            let verified = ml_dsa::Signature::<MlDsa87>::try_from(&bytes(test, "signature")[..])
                .is_ok_and(|signature| vk(test).verify_mu(mu[..].try_into().unwrap(), &signature));
            assert_eq!(verified, flag(test, "testPassed"), "tcId {} ({})", test["tcId"].as_i64(), test["reason"].as_str());
        }
    }
}
