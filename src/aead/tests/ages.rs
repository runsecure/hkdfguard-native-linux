//! DEK age limits (docs/specs/aead-sessions-v1.md §17.3-17.4, §17.8 "Age
//! limits"), through the C entry points, with the wall clock frozen.

use super::wrapped::{dec, enc, peek, release, sha_hex, wsession};
use super::*;
use crate::wall_clock;

/// When the tests' DEKs are wrapped.
const CREATED: u64 = wall_clock::CLOCK_FLOOR + 10_000_000;

fn unwrap_dek(service: &CString, payload: &[u8]) -> Result<[u8; 32], c_int> {
    let mut out = [0xA5u8; 32];
    let mut len = 32;
    let rc = crate::hkdfguard_unwrap_dek(service.as_ptr(), payload.as_ptr(), payload.len() as c_int, out.as_mut_ptr(), &mut len);
    if rc != status::OK {
        assert!(out.iter().all(|&b| b == 0), "a failed unwrap zeroes out (rc {rc})");
        return Err(rc);
    }
    Ok(out)
}

/// The session's active keys read as zeroes.
fn keys_wiped(s: &cache::Session) -> bool {
    let active = s.keys.read().unwrap().active;
    s.slot.bytes_for_tests()[active * 64..active * 64 + 64].iter().all(|&b| b == 0)
}

fn age_events(service: &str) -> Vec<String> {
    events(service, 2014)
}

#[test]
#[serial]
fn encrypt_stops_one_second_past_the_encrypt_limit_and_decrypt_goes_on() {
    let mut e = env("idle_seconds = 86400\nrefresh_seconds = 300\nmax_refresh_failures = 100\n");
    e.policy("[payloads]\nencrypt_max_age_seconds = 3600\n");
    let clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.encrypt");
    let payload = e.wrapped(&service, &[1; 32]);
    let path = e.key_file(&service, &[2; 32], "encrypt.key");
    let (wv, fv) = (enc(&service, &payload, AES, b"", b"w").unwrap(), encrypt(&service, &path, AES, b"", b"f").unwrap());
    drop(clock);

    let _clock = wall_clock::seam::freeze(CREATED + 3600);
    assert!(enc(&service, &payload, CHACHA, b"", b"at").is_ok(), "at the limit");
    assert!(encrypt(&service, &path, CHACHA, b"", b"at").is_ok(), "at the limit");

    wall_clock::seam::set(Some(CREATED + 3601));
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(dec(&service, &payload, AES, b"", wv.as_bytes()).unwrap(), b"w", "decrypt still works");
    assert_eq!(decrypt(&service, &path, AES, b"", fv.as_bytes()).unwrap(), b"f");
    assert_eq!(unwrap_dek(&service, &payload).unwrap(), [1; 32], "unwrap can't apply the encrypt limit");
    // The session is kept: only encrypt is refused.
    let s = wsession(&service, &payload);
    assert_eq!(s.keys.read().unwrap().status, Status::Active);
    assert!(!keys_wiped(&s));

    let records = age_events("aead.age.encrypt");
    assert_eq!(records.len(), 2, "one per payload and limit: {records:?}");
    let wrapped = records.iter().find(|r| r.contains("key_source=payload")).unwrap();
    assert!(wrapped.contains("op=hkdfguard_encrypt_wrapped result=KEY_ROTATION_REQUIRED(-119)"), "{wrapped}");
    assert!(wrapped.contains(&format!("dek_created_at={CREATED} limit=encrypt")), "{wrapped}");
    assert!(wrapped.contains(&format!("payload_sha256={}", sha_hex(&payload))) && !wrapped.contains("future="), "{wrapped}");
    let file = records.iter().find(|r| r.contains("key_file=")).unwrap();
    assert!(file.contains("op=hkdfguard_encrypt result=KEY_ROTATION_REQUIRED(-119)") && file.contains("limit=encrypt"), "{file}");
    // Refused again: no new record.
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(age_events("aead.age.encrypt").len(), 2);
}

#[test]
#[serial]
fn past_max_age_every_use_is_expired_and_an_open_session_ends_at_the_first_call() {
    let mut e = env("idle_seconds = 86400\nrefresh_seconds = 300\nmax_refresh_failures = 100\n");
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\nmax_age_seconds = 7200\n");
    let clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.max");
    let payload = e.wrapped(&service, &[3; 32]);
    let path = e.key_file(&service, &[4; 32], "max.key");
    let other = e.wrapped(&service, &[5; 32]);
    let wv = enc(&service, &payload, AES, b"", b"w").unwrap();
    let fv = encrypt(&service, &path, AES, b"", b"f").unwrap();
    drop(clock);

    let _clock = wall_clock::seam::freeze(CREATED + 7200);
    assert_eq!(dec(&service, &payload, AES, b"", wv.as_bytes()).unwrap(), b"w", "at the limit");
    assert_eq!(unwrap_dek(&service, &payload).unwrap(), [3; 32]);
    let (ws, fs) = (wsession(&service, &payload), session_of(&service, &path));

    // One second past, with no refresh in between: the first call ends
    // each session and wipes its keys.
    wall_clock::seam::set(Some(CREATED + 7201));
    let revealed = reveals();
    assert_eq!(dec(&service, &payload, AES, b"", wv.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(ws.keys.read().unwrap().status, Status::Ended);
    assert!(keys_wiped(&ws), "the slot probe reads zeroes");
    assert!(peek(&service, &payload).is_none());
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(fs.keys.read().unwrap().status, Status::Ended);
    assert!(keys_wiped(&fs));
    assert_eq!(reveals(), revealed, "ending reveals nothing");

    // Every later use: the reopen reveals, is refused, and caches nothing.
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(decrypt(&service, &path, AES, b"", fv.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(dec(&service, &other, AES, b"", wv.as_bytes()), Err(status::PAYLOAD_EXPIRED), "a first open too");
    assert!(peek(&service, &payload).is_none() && peek(&service, &other).is_none());
    assert!(cache::cache().peek_for_tests("aead.age.max", path.as_bytes()).is_none());
    assert_eq!(unwrap_dek(&service, &payload), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(reveals(), revealed + 3, "each open revealed once, then wiped");

    // One record per payload and limit: max wins over encrypt.
    let records = age_events("aead.age.max");
    assert_eq!(records.len(), 3, "{records:?}");
    assert!(records.iter().all(|r| r.contains("result=PAYLOAD_EXPIRED(-120)") && r.contains("limit=max")), "{records:?}");
    let ended = records.iter().find(|r| r.contains(&format!("payload_sha256={}", sha_hex(&payload)))).unwrap();
    assert!(ended.contains("op=hkdfguard_decrypt_wrapped") && ended.contains(&format!("dek_created_at={CREATED} ")), "{ended}");
    assert!(ended.contains("its session was ended") && ended.contains("max_age_seconds = 7200"), "{ended}");
    assert!(records.iter().any(|r| r.contains("key_file=") && r.contains("op=hkdfguard_encrypt ")), "{records:?}");
    let opened = records.iter().find(|r| r.contains(&sha_hex(&other))).unwrap();
    assert!(!opened.contains("its session was ended"), "{opened}");
}

#[test]
#[serial]
fn a_payload_dated_more_than_300_seconds_ahead_is_refused_only_with_a_limit() {
    let mut e = env("");
    let service = e.service("aead.age.future");
    let clock = wall_clock::seam::freeze(CREATED);
    let (ahead, near) = (e.wrapped(&service, &[6; 32]), e.wrapped(&service, &[7; 32]));
    drop(clock);
    let _clock = wall_clock::seam::freeze(CREATED - 301);

    // No limit: recorded, never checked.
    assert_eq!(unwrap_dek(&service, &ahead).unwrap(), [6; 32]);
    assert!(enc(&service, &ahead, AES, b"", b"x").is_ok());
    assert_eq!(release(&service, &ahead), status::OK);

    e.policy("[payloads]\nmax_age_seconds = 315360000\n");
    assert_eq!(unwrap_dek(&service, &ahead), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(enc(&service, &ahead, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
    assert!(peek(&service, &ahead).is_none());
    // 300 seconds ahead is within the skew.
    wall_clock::seam::set(Some(CREATED - 300));
    assert_eq!(unwrap_dek(&service, &near).unwrap(), [7; 32]);
    let value = enc(&service, &near, AES, b"", b"x").unwrap();
    // A second further back, the open session is ended at its next call.
    wall_clock::seam::set(Some(CREATED - 301));
    assert_eq!(dec(&service, &near, AES, b"", value.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert!(peek(&service, &near).is_none(), "the open session was ended");

    // An encrypt limit alone applies the rule too, to unwrap and decrypt.
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\n");
    assert_eq!(unwrap_dek(&service, &near), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(dec(&service, &near, AES, b"", value.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert!(peek(&service, &near).is_none());

    let records = age_events("aead.age.future");
    assert!(!records.is_empty() && records.iter().all(|r| r.contains("limit=max future=true")), "{records:?}");
    let unwrap = records.iter().find(|r| r.contains("op=hkdfguard_unwrap_dek")).unwrap();
    assert!(unwrap.contains(&format!("payload_sha256={}", sha_hex(&ahead))) && !unwrap.contains("key_source="), "{unwrap}");
}

#[test]
#[serial]
fn a_refresh_applies_the_policy_it_reads() {
    let mut e = env("refresh_seconds = 10\nmax_refresh_failures = 3\nidle_seconds = 3600\n");
    let _clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.refresh");
    let payload = e.wrapped(&service, &[8; 32]);
    let path = e.key_file(&service, &[9; 32], "refresh.key");
    assert!(enc(&service, &payload, AES, b"", b"x").is_ok());
    assert!(encrypt(&service, &path, AES, b"", b"x").is_ok());
    let (ws, fs) = (wsession(&service, &payload), session_of(&service, &path));
    wall_clock::seam::set(Some(CREATED + 120));

    // A new encrypt limit reaches the sessions at their next refresh, not before.
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\n");
    assert!(enc(&service, &payload, AES, b"", b"x").is_ok(), "the open session still has the old policy");
    refresh_after(10);
    assert_eq!(ws.keys.read().unwrap().status, Status::Active, "a successful refresh");
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));

    // A max limit the DEK is already past ends both at the refresh,
    // without a call, and counts no failure.
    e.policy("[payloads]\nmax_age_seconds = 60\n");
    refresh_after(10);
    for s in [&ws, &fs] {
        assert_eq!(s.keys.read().unwrap().status, Status::Ended);
        assert!(keys_wiped(s));
        assert_eq!(s.failures.load(Ordering::SeqCst), 0);
    }
    assert!(peek(&service, &payload).is_none());
    assert!(events("aead.age.refresh", 2009).is_empty(), "ended, not suspended");
    let ended: Vec<_> = age_events("aead.age.refresh").into_iter().filter(|r| r.contains("op=session_refresh")).collect();
    assert_eq!(ended.len(), 2, "{ended:?}");
    assert!(ended.iter().all(|r| r.contains("limit=max") && r.contains("its session was ended")), "{ended:?}");
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
}

#[test]
#[serial]
fn secret_payloads_are_never_limited() {
    let mut e = env("");
    let service = e.service("aead.age.secret");
    let name = CString::new("aead.age.secret-name").unwrap();
    let clock = wall_clock::seam::freeze(CREATED);
    let mut wrapped = [0u8; crate::crypto::MAX_SECRET_WRAPPED_LEN];
    let mut len = wrapped.len() as c_int;
    let secret = b"hunter2";
    assert_eq!(
        crate::hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, wrapped.as_mut_ptr(), &mut len),
        status::OK
    );
    drop(clock);
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\nmax_age_seconds = 60\n");
    for now in [CREATED + 315_360_000, CREATED - 100_000] {
        let _clock = wall_clock::seam::freeze(now);
        let mut out = [0u8; 256];
        let mut out_len = out.len() as c_int;
        assert_eq!(
            crate::hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped.as_ptr(), len, out.as_mut_ptr(), &mut out_len),
            status::OK,
            "at {now}"
        );
        assert_eq!(&out[..out_len as usize], secret);
    }
    assert!(age_events("aead.age.secret").is_empty());
}

#[test]
#[serial]
fn session_records_carry_dek_created_at() {
    let e = env("");
    let _clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.record");
    let payload = e.wrapped(&service, &[10; 32]);
    let path = e.key_file(&service, &[11; 32], "record.key");
    assert!(enc(&service, &payload, AES, b"", b"x").is_ok());
    assert!(encrypt(&service, &path, AES, b"", b"x").is_ok());
    let opened = events("aead.age.record", 1008);
    assert_eq!(opened.len(), 2);
    assert!(opened.iter().all(|r| r.contains(&format!(" dek_created_at={CREATED} "))), "{opened:?}");
}

// F6 of the December 2026 review: a refresh that read the policy but
// then failed still applies its age limits. A fail-open session whose
// provider is down would otherwise keep its old limits for ever.

#[test]
#[serial]
fn a_failing_refresh_still_applies_a_lowered_max_age() {
    let mut e = env("max_refresh_failures = 0\nallow_fail_open = true\nrefresh_seconds = 10\nidle_seconds = 86400\n");
    let _clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.failing.max");
    let payload = e.wrapped(&service, &[12; 32]);
    let path = e.key_file(&service, &[13; 32], "failing-max.key");
    let wv = enc(&service, &payload, AES, b"", b"w").unwrap();
    let fv = encrypt(&service, &path, AES, b"", b"f").unwrap();
    let (ws, fs) = (wsession(&service, &payload), session_of(&service, &path));
    wall_clock::seam::set(Some(CREATED + 120));

    refresh::seam::fail_with(status::PROVIDER_ERROR);
    e.policy("[payloads]\nmax_age_seconds = 60\n");
    refresh_after(10);
    // The attempt failed, but it read the policy: the DEK is past the
    // limit it read, so the session ends there, without a call.
    for s in [&ws, &fs] {
        assert_eq!(s.keys.read().unwrap().status, Status::Ended, "ended at the refresh");
        assert!(keys_wiped(s));
    }
    let ended: Vec<_> = age_events("aead.age.failing.max").into_iter().filter(|r| r.contains("op=session_refresh")).collect();
    assert_eq!(ended.len(), 2, "{ended:?}");
    assert!(ended.iter().all(|r| r.contains("limit=max") && r.contains("its session was ended")), "{ended:?}");
    assert_eq!(dec(&service, &payload, AES, b"", wv.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(decrypt(&service, &path, AES, b"", fv.as_bytes()), Err(status::PAYLOAD_EXPIRED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::PAYLOAD_EXPIRED));
}

#[test]
#[serial]
fn a_failing_refresh_still_applies_a_lowered_encrypt_age() {
    let mut e = env("max_refresh_failures = 0\nallow_fail_open = true\nrefresh_seconds = 10\nidle_seconds = 86400\n");
    let _clock = wall_clock::seam::freeze(CREATED);
    let service = e.service("aead.age.failing.encrypt");
    let payload = e.wrapped(&service, &[14; 32]);
    let path = e.key_file(&service, &[15; 32], "failing-encrypt.key");
    let wv = enc(&service, &payload, AES, b"", b"w").unwrap();
    let fv = encrypt(&service, &path, AES, b"", b"f").unwrap();
    let (ws, fs) = (wsession(&service, &payload), session_of(&service, &path));
    wall_clock::seam::set(Some(CREATED + 120));

    refresh::seam::fail_with(status::PROVIDER_ERROR);
    e.policy("[payloads]\nencrypt_max_age_seconds = 60\n");
    refresh_after(10);
    for s in [&ws, &fs] {
        assert_eq!(s.keys.read().unwrap().status, Status::Active, "fail-open: kept");
    }
    assert_eq!(enc(&service, &payload, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(encrypt(&service, &path, AES, b"", b"x"), Err(status::KEY_ROTATION_REQUIRED));
    assert_eq!(dec(&service, &payload, AES, b"", wv.as_bytes()).unwrap(), b"w", "decrypt still works");
    assert_eq!(decrypt(&service, &path, AES, b"", fv.as_bytes()).unwrap(), b"f");
}
