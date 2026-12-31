//! `hkdfguard_rewrap_dek` (docs/specs/aead-sessions-v1.md §17.5, §17.8
//! "Re-wrap"), through the C entry point, in the session tests' world.

use super::wrapped::sha_hex;
use super::*;
use crate::payload::Payload;
use crate::wall_clock;

const MAX: usize = crate::crypto::MAX_WRAPPED_LEN;
const CREATED: u64 = wall_clock::CLOCK_FLOOR + 20_000_000;

/// Calls `hkdfguard_rewrap_dek` with `capacity` bytes of `out` prefilled
/// with 0xA5. Returns the code, the whole buffer and `*out_len`.
fn rewrap_with(service: &CString, payload: &[u8], capacity: usize) -> (c_int, Vec<u8>, c_int) {
    let mut out = vec![0xA5u8; capacity];
    let mut len = capacity as c_int;
    let rc = crate::hkdfguard_rewrap_dek(service.as_ptr(), payload.as_ptr(), payload.len() as c_int, out.as_mut_ptr(), &mut len);
    (rc, out, len)
}

/// A re-wrap that must succeed: the new payload.
fn rewrap(service: &CString, payload: &[u8]) -> Vec<u8> {
    let (rc, out, len) = rewrap_with(service, payload, MAX);
    assert_eq!(rc, status::OK);
    out[..len as usize].to_vec()
}

/// A re-wrap that must fail with `code` after the capacity check: `out`
/// zeroed across its capacity.
fn rewrap_fails(service: &CString, payload: &[u8], code: c_int) {
    let (rc, out, _) = rewrap_with(service, payload, MAX + 7);
    assert_eq!(rc, code);
    assert!(out.iter().all(|&b| b == 0), "out zeroed on failure (rc {rc})");
}

fn unwrap_dek(service: &CString, payload: &[u8]) -> Result<[u8; 32], c_int> {
    let mut out = [0u8; 32];
    let mut len = 32;
    match crate::hkdfguard_unwrap_dek(service.as_ptr(), payload.as_ptr(), payload.len() as c_int, out.as_mut_ptr(), &mut len) {
        status::OK => Ok(out),
        rc => Err(rc),
    }
}

#[test]
#[serial]
fn a_rewrap_keeps_the_dek_and_its_age_and_changes_everything_else() {
    let e = env("");
    let service = e.service("aead.rewrap.keeps");
    let old = {
        let _clock = wall_clock::seam::freeze(CREATED);
        e.wrapped(&service, &[21; 32])
    };
    let new = rewrap(&service, &old);
    assert_eq!(new.len(), old.len());
    let (o, n) = (Payload::from_bytes(&old).unwrap(), Payload::from_bytes(&new).unwrap());
    assert_eq!(n.dek_created_at, CREATED, "copied from the original, not now");
    assert_ne!(n.salt, o.salt);
    assert_ne!(n.nonce, o.nonce);
    assert_ne!(n.ciphertext, o.ciphertext);
    assert_eq!((n.provider_type, &n.key_id, n.fingerprint), (o.provider_type, &o.key_id, o.fingerprint), "the same KEK");
    assert_eq!(unwrap_dek(&service, &new), Ok([21; 32]));
    assert_eq!(unwrap_dek(&service, &old), Ok([21; 32]), "the old payload still opens until the KEK changes");
    // A second re-wrap of the new one: as good.
    assert_eq!(unwrap_dek(&service, &rewrap(&service, &new)), Ok([21; 32]));

    let records = events("aead.rewrap.keeps", 1016);
    assert_eq!(records.len(), 2, "{records:?}");
    let r = &records[0];
    for field in [
        "op=hkdfguard_rewrap_dek result=OK service=\"aead.rewrap.keeps\"".to_string(),
        format!("old_payload_sha256={}", sha_hex(&old)),
        format!(" payload_sha256={}", sha_hex(&new)),
        format!("old_kek_fingerprint={}", hex(&o.fingerprint)),
        format!(" kek_fingerprint={}", hex(&n.fingerprint)),
        "old_provider=EXTERNAL_SECRET".to_string(),
        " provider=EXTERNAL_SECRET".to_string(),
        format!("dek_created_at={CREATED}"),
    ] {
        assert!(r.contains(&field), "{field} missing: {r}");
    }
    assert!(r.starts_with("<86>"), "the same provider: Info (F7): {r}");
    assert!(!r.contains("key_file="), "{r}");
    assert!(!r.contains("212121") && !r.contains(&hex(&[21; 32])), "never the DEK");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[serial]
fn the_checks_run_in_order() {
    let mut e = env("");
    let service = e.service("aead.rewrap.order");
    let payload = e.wrapped(&service, &[22; 32]);
    let no_kek = CString::new("aead.rewrap.nokek").unwrap();

    // 1. Arguments: nothing written.
    let mut out = vec![0xA5u8; MAX];
    let mut len = MAX as c_int;
    let call = |p: *const u8, pl: c_int, o: *mut u8, ol: *mut c_int| crate::hkdfguard_rewrap_dek(service.as_ptr(), p, pl, o, ol);
    assert_eq!(call(std::ptr::null(), payload.len() as c_int, out.as_mut_ptr(), &mut len), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), 0, out.as_mut_ptr(), &mut len), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), -1, out.as_mut_ptr(), &mut len), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), payload.len() as c_int, out.as_mut_ptr(), std::ptr::null_mut()), status::INVALID_ARGUMENT);
    let mut negative = -1;
    assert_eq!(call(payload.as_ptr(), payload.len() as c_int, out.as_mut_ptr(), &mut negative), status::INVALID_ARGUMENT);
    assert_eq!(call(payload.as_ptr(), payload.len() as c_int, std::ptr::null_mut(), &mut len), status::INVALID_ARGUMENT);
    assert!(out.iter().all(|&b| b == 0xA5), "argument errors write nothing");
    // Overlap, in place or partly: refused, the payload untouched.
    let mut buf = vec![0u8; MAX * 2];
    buf[..payload.len()].copy_from_slice(&payload);
    for offset in [0usize, 1, payload.len() - 1] {
        let mut cap = MAX as c_int;
        let p = buf.as_ptr();
        let o = buf[offset..].as_mut_ptr();
        assert_eq!(call(p, payload.len() as c_int, o, &mut cap), status::INVALID_ARGUMENT, "offset {offset}");
        assert_eq!(&buf[..payload.len()], &payload[..]);
    }
    // 2. Service, before capacity: nothing written.
    let bad = CString::new("bad/service").unwrap();
    let (rc, out, _) = rewrap_with(&bad, &payload, 1);
    assert_eq!((rc, out), (status::INVALID_SERVICE_NAME, vec![0xA5]));
    // 3. Capacity, before parsing or any provider: a malformed payload, and
    // a service with no KEK, are both only too small.
    for (s, p) in [(&service, &payload[..]), (&service, &b"junk"[..]), (&no_kek, &payload[..])] {
        let (rc, out, len) = rewrap_with(s, p, MAX - 1);
        assert_eq!((rc, len), (status::BUFFER_TOO_SMALL, MAX as c_int));
        assert!(out.iter().all(|&b| b == 0xA5));
    }
    let (rc, _, len) = rewrap_with(&service, &payload, 0);
    assert_eq!((rc, len), (status::BUFFER_TOO_SMALL, MAX as c_int));
    // 4. Length and structure.
    let mut long = payload.clone();
    long.resize(MAX + 1, 0);
    rewrap_fails(&service, &long, status::PAYLOAD_MALFORMED);
    rewrap_fails(&service, &payload[..payload.len() - 1], status::PAYLOAD_MALFORMED);
    let mut version = payload.clone();
    version[0] = 2;
    rewrap_fails(&service, &version, status::PAYLOAD_UNSUPPORTED);
    // 6. The unwrap's own codes.
    let mut flipped = payload.clone();
    let at = flipped.len() - 40; // inside the ciphertext
    flipped[at] ^= 1;
    rewrap_fails(&service, &flipped, status::PAYLOAD_AUTH_FAILED);
    let other = e.service("aead.rewrap.other");
    rewrap_fails(&other, &payload, status::KEK_FINGERPRINT_MISMATCH);
    // A service with no KEK: whatever unwrap says (this provider: the
    // payload's KEK can't be loaded).
    let unwrap_says = unwrap_dek(&no_kek, &payload).unwrap_err();
    rewrap_fails(&no_kek, &payload, unwrap_says);
    // 5. The policy, before any provider.
    e.layers.push(TestPolicy::exact("[selection]\nmode = \"nonsense\"\n"));
    rewrap_fails(&service, &payload, status::POLICY_INVALID);
    e.layers.pop();
    // Memory that can't be locked: refused while the policy requires it.
    e.policy("[session]\nrequire_locked_memory = true\n");
    crate::secure_pages::test_seams::set_mlock_fails(true);
    rewrap_fails(&service, &payload, status::MEMORY_PROTECTION_FAILED);
    e.layers.pop();
    crate::audit::MEMORY_UNLOCKED_WRITTEN.store(false, Ordering::SeqCst);
    assert_eq!(unwrap_dek(&service, &rewrap(&service, &payload)), Ok([22; 32]), "allowed unlocked by the policy");
    rewrap(&service, &payload);
    let unlocked = captured_containing("event=1012 op=hkdfguard_rewrap_dek result=OK service=\"aead.rewrap.order\"");
    assert_eq!(unlocked.len(), 1, "once per process: {unlocked:?}");
    assert!(unlocked[0].contains(&format!("payload_sha256={}", sha_hex(&payload))), "{}", unlocked[0]);
    crate::secure_pages::test_seams::set_mlock_fails(false);

    // Failures are audited as the unwrap's are; caller mistakes are not.
    let failed = captured_containing("op=hkdfguard_rewrap_dek result=");
    assert!(failed.iter().any(|r| r.contains("event=2003 ") && r.contains("PAYLOAD_AUTH_FAILED")), "{failed:?}");
    assert!(failed.iter().any(|r| r.contains("event=2004 ") && r.contains("service=\"aead.rewrap.order\"")), "{failed:?}");
    assert!(!failed.iter().any(|r| r.contains("INVALID_ARGUMENT") || r.contains("BUFFER_TOO_SMALL")), "{failed:?}");
}

#[test]
#[serial]
fn past_max_age_is_expired_and_past_only_the_encrypt_limit_is_rewrapped() {
    let mut e = env("");
    let service = e.service("aead.rewrap.age");
    let payload = {
        let _clock = wall_clock::seam::freeze(CREATED);
        e.wrapped(&service, &[23; 32])
    };
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\nmax_age_seconds = 3600\n");
    let _clock = wall_clock::seam::freeze(CREATED + 3600);
    let new = rewrap(&service, &payload);
    assert_eq!(Payload::from_bytes(&new).unwrap().dek_created_at, CREATED, "age kept");
    wall_clock::seam::set(Some(CREATED + 3601));
    rewrap_fails(&service, &payload, status::PAYLOAD_EXPIRED);
    rewrap_fails(&service, &new, status::PAYLOAD_EXPIRED);
    let records = events("aead.rewrap.age", 2014);
    assert!(records.iter().any(|r| r.contains("op=hkdfguard_rewrap_dek result=PAYLOAD_EXPIRED(-120)") && r.contains("limit=max")), "{records:?}");
}

#[test]
#[serial]
fn the_dek_is_only_ever_in_protected_memory_during_a_rewrap() {
    let e = env("");
    let service = e.service("aead.rewrap.probe");
    let payload = e.wrapped(&service, &[24; 32]);
    crate::reveal_probe::start();
    let new = rewrap(&service, &payload);
    let records = crate::reveal_probe::stop();
    let (base, len) = crate::rewrap::seam::last_mapping().unwrap();
    assert!(records.iter().any(|r| r.what.starts_with("DEK (unwrap")), "{records:?}");
    assert!(records.iter().any(|r| r.what.starts_with("DEK (wrap")), "{records:?}");
    assert!(records.iter().filter(|r| r.what.starts_with("K_wrap")).count() >= 2, "both wrapping keys: {records:?}");
    for r in &records {
        assert!(r.addr >= base && r.addr + r.len <= base + len, "{} outside the protected mapping: {r:?}", r.what);
    }
    assert_eq!(unwrap_dek(&service, &new), Ok([24; 32]));
}

#[test]
#[serial]
#[cfg(feature = "ephemeral")]
fn a_rewrap_moves_a_dek_to_the_services_current_kek() {
    const ORDER: &str = "preferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n";
    let mut e = env("");
    e.layers.push(TestPolicy::write(ORDER));
    let service = CString::new("aead.rewrap.moves").unwrap();
    // No external secret yet: the KEK, and the payload, are Ephemeral's.
    assert_eq!(crate::hkdfguard_create_kek(service.as_ptr()), status::OK);
    let old = e.wrapped(&service, &[25; 32]);
    assert_eq!(Payload::from_bytes(&old).unwrap().provider_type, crate::provider::ProviderType::Ephemeral);
    // The service moves to an external secret: the old payload is refused,
    // and re-wrapped while the policy allows the lower provider.
    let secret = e.mount.path().join("aead.rewrap.moves");
    std::fs::write(&secret, provider::random_kek_for_tests()).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(unwrap_dek(&service, &old), Err(status::KEK_FINGERPRINT_MISMATCH));
    rewrap_fails(&service, &old, status::KEK_FINGERPRINT_MISMATCH);
    e.layers.push(TestPolicy::write(&format!("{ORDER}allow_unwrap_from_lower_provider = true\n")));
    let new = rewrap(&service, &old);
    e.layers.pop();
    let (o, n) = (Payload::from_bytes(&old).unwrap(), Payload::from_bytes(&new).unwrap());
    assert_eq!(n.provider_type, crate::provider::ProviderType::ExternalSecret);
    assert_ne!(n.fingerprint, o.fingerprint, "the current KEK");
    assert_eq!(n.dek_created_at, o.dek_created_at);
    // With the allowance gone, only the new payload opens.
    assert_eq!(unwrap_dek(&service, &new), Ok([25; 32]));
    assert_eq!(unwrap_dek(&service, &old), Err(status::KEK_FINGERPRINT_MISMATCH));
    let r = &events("aead.rewrap.moves", 1016)[0];
    assert!(r.contains(&format!("old_kek_fingerprint={} ", hex(&o.fingerprint))) && r.contains(" provider=EXTERNAL_SECRET"), "{r}");
    // F7: where the DEK came from, and a Warning: a payload from a lower
    // provider, accepted under the migration flag, is now under the
    // stronger KEK for good.
    assert!(r.contains("old_provider=EPHEMERAL"), "{r}");
    assert!(r.starts_with("<84>"), "another provider: Warning: {r}");
}

#[test]
#[serial]
fn a_session_on_a_rewrapped_key_file_reopens_at_its_refresh_and_its_budget_carries_on() {
    let e = env("refresh_seconds = 10\nidle_seconds = 3600\n");
    keys::seam::set(Some((100, 5)));
    keys::seam::set_keep_at(Some(1)); // any count outlives the session, as one past 2^16 does
    let service = e.service("aead.rewrap.session");
    let path = e.key_file(&service, &[26; 32], "session.key");
    let values: Vec<String> = (0..3).map(|i| encrypt(&service, &path, AES, b"", &[i]).unwrap()).collect();
    let before = session_of(&service, &path);

    // Re-wrapped and replaced as the CLI does: a new file at the path.
    let file = std::path::PathBuf::from(path.to_str().unwrap());
    let new = rewrap(&service, &std::fs::read(&file).unwrap());
    write_owner_only(&file, &new);
    // Calls go on with the cached keys until the refresh sees the new file.
    assert!(encrypt(&service, &path, AES, b"", b"3").is_ok());
    refresh_after(10);
    assert_eq!(before.keys.read().unwrap().status, Status::Ended, "the changed file ended the session");
    // The next call reopens it from the new payload: the same DEK.
    for (i, v) in values.iter().enumerate() {
        assert_eq!(decrypt(&service, &path, AES, b"", v.as_bytes()), Ok(vec![i as u8]));
    }
    assert!(!std::sync::Arc::ptr_eq(&before, &session_of(&service, &path)), "a new session");
    // The count went on: 4 before, the 5th now, then the limit.
    assert!(encrypt(&service, &path, AES, b"", b"4").is_ok());
    assert_eq!(encrypt(&service, &path, AES, b"", b"5"), Err(status::ENCRYPTION_LIMIT_REACHED));
}
