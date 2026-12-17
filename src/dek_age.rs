//! DEK age limits (docs/specs/aead-sessions-v1.md §17.3-17.4, ADR-0005
//! decision 11).
//!
//! A DEK's age is the wall clock ([`crate::wall_clock`]) minus its
//! payload's `dek_created_at`, read only from a payload that has
//! authenticated. The `[payloads]` policy table sets two limits, both
//! absent by default: past `encrypt_max_age_seconds` a DEK can't encrypt
//! (`KEY_ROTATION_REQUIRED`), past `max_age_seconds` it can't be used at
//! all (`PAYLOAD_EXPIRED`). While either is set, a payload dated more than
//! [`FUTURE_SKEW_SECS`] ahead is refused as expired too, so a payload
//! dated ahead can't escape the limits. Secret payloads are never limited.

use crate::audit::{self, KeySource, Op};
use crate::error::status;
use crate::policy::AgeLimits;

/// How far ahead of the wall clock a `dek_created_at` may be, while an age
/// limit is set, before the payload is refused: clocks on two hosts, or
/// one host's before and after an NTP step, may disagree by this much.
pub(crate) const FUTURE_SKEW_SECS: u64 = 300;

/// Why an age limit refused a DEK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Older than `max_age_seconds`.
    MaxAge,
    /// Dated more than [`FUTURE_SKEW_SECS`] ahead while a limit is set.
    Future,
    /// Older than `encrypt_max_age_seconds` (encrypt only).
    EncryptAge,
}

impl Refusal {
    /// The status code the refusal returns.
    pub(crate) fn status(self) -> i32 {
        match self {
            Refusal::EncryptAge => status::KEY_ROTATION_REQUIRED,
            Refusal::MaxAge | Refusal::Future => status::PAYLOAD_EXPIRED,
        }
    }

    /// The limit event 2014 names: `max` (with `future=true` for a
    /// future-dated payload) or `encrypt`.
    pub(crate) fn limit(self) -> &'static str {
        match self {
            Refusal::EncryptAge => "encrypt",
            Refusal::MaxAge | Refusal::Future => "max",
        }
    }

    /// What the refusal means, for the log and the audit record: which
    /// limit, or that the payload is future-dated, and its
    /// `dek_created_at`.
    pub(crate) fn describe(self, limits: &AgeLimits, dek_created_at: u64) -> String {
        match self {
            Refusal::MaxAge => format!(
                "the DEK was created at {dek_created_at} (dek_created_at, seconds since the epoch), more than the policy's \
                 payloads.max_age_seconds = {} ago, and can't be used; wrap a new DEK",
                limits.max_age.unwrap_or(0)
            ),
            Refusal::Future => format!(
                "the DEK's dek_created_at ({dek_created_at}) is more than {FUTURE_SKEW_SECS} seconds ahead of this host's clock \
                 while a payloads age limit is set, so its age can't be trusted and it can't be used; check the clock"
            ),
            Refusal::EncryptAge => format!(
                "the DEK was created at {dek_created_at} (dek_created_at, seconds since the epoch), more than the policy's \
                 payloads.encrypt_max_age_seconds = {} ago, and encrypts no more; encrypt with a new DEK (decryption still works)",
                limits.encrypt_max_age.unwrap_or(0)
            ),
        }
    }
}

/// The checks of §17.4 for a DEK created at `dek_created_at`, used `now`:
/// the future-date rule and `max_age_seconds`, and with `encrypt`
/// `encrypt_max_age_seconds` as well. A DEK exactly at a limit passes; one
/// second past it doesn't. With no limit set nothing is checked.
pub(crate) fn check(limits: &AgeLimits, dek_created_at: u64, now: u64, encrypt: bool) -> Result<(), Refusal> {
    if !limits.any() {
        return Ok(());
    }
    if dek_created_at > now.saturating_add(FUTURE_SKEW_SECS) {
        return Err(Refusal::Future);
    }
    let age = now.saturating_sub(dek_created_at);
    if limits.max_age.is_some_and(|max| age > max) {
        return Err(Refusal::MaxAge);
    }
    if encrypt && limits.encrypt_max_age.is_some_and(|max| age > max) {
        return Err(Refusal::EncryptAge);
    }
    Ok(())
}

/// What a refusal is about, for its log line and event 2014.
pub(crate) struct Refused<'a> {
    pub op: Op,
    pub service: &'a str,
    /// The session's key file or payload; `None` for `hkdfguard_unwrap_dek`.
    pub source: Option<KeySource<'a>>,
    /// The payload the DEK came from (public bytes).
    pub payload: &'a [u8],
    pub dek_created_at: u64,
    /// Whether an open session was ended by it.
    pub session_ended: bool,
}

/// Logs `refusal` and writes event 2014 (once per payload and limit per
/// process). Returns its status code.
pub(crate) fn refuse(r: &Refused<'_>, limits: &AgeLimits, refusal: Refusal) -> i32 {
    let meaning = refusal.describe(limits, r.dek_created_at);
    log::error!("hkdfguard: {} for service \"{}\": {meaning}", r.op.name(), r.service);
    audit::dek_age_refused(r, refusal, &meaning);
    refusal.status()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = crate::wall_clock::CLOCK_FLOOR + 1_000_000;

    fn limits(encrypt: Option<u64>, max: Option<u64>) -> AgeLimits {
        AgeLimits { encrypt_max_age: encrypt, max_age: max }
    }

    #[test]
    fn no_limit_checks_nothing() {
        let none = AgeLimits::default();
        for created in [0, T - 315_360_000, T + 1_000_000, u64::MAX] {
            assert_eq!(check(&none, created, T, true), Ok(()), "{created}");
        }
    }

    #[test]
    fn each_limit_passes_at_its_value_and_refuses_one_second_after() {
        let l = limits(Some(3600), Some(7200));
        assert_eq!(check(&l, T - 3600, T, true), Ok(()));
        assert_eq!(check(&l, T - 3601, T, true), Err(Refusal::EncryptAge));
        assert_eq!(check(&l, T - 3601, T, false), Ok(()), "decrypt ignores the encrypt limit");
        assert_eq!(check(&l, T - 7200, T, false), Ok(()));
        assert_eq!(check(&l, T - 7201, T, false), Err(Refusal::MaxAge));
        assert_eq!(check(&l, T - 7201, T, true), Err(Refusal::MaxAge), "max wins over encrypt");
        assert_eq!(check(&limits(None, Some(60)), T - 61, T, true), Err(Refusal::MaxAge));
        assert_eq!(check(&limits(Some(60), None), T - 1_000_000, T, false), Ok(()));
    }

    #[test]
    fn a_future_date_is_refused_only_while_a_limit_is_set() {
        for l in [limits(Some(60), None), limits(None, Some(60)), limits(Some(60), Some(60))] {
            assert_eq!(check(&l, T + 300, T, false), Ok(()), "{l:?}: within the skew");
            assert_eq!(check(&l, T + 301, T, false), Err(Refusal::Future), "{l:?}");
            assert_eq!(check(&l, T + 301, T, true), Err(Refusal::Future), "{l:?}");
            assert_eq!(check(&l, u64::MAX, T, false), Err(Refusal::Future), "{l:?}");
        }
        assert_eq!(check(&AgeLimits::default(), T + 301, T, true), Ok(()));
    }

    #[test]
    fn refusals_map_to_their_codes_and_limits() {
        assert_eq!(Refusal::MaxAge.status(), status::PAYLOAD_EXPIRED);
        assert_eq!(Refusal::Future.status(), status::PAYLOAD_EXPIRED);
        assert_eq!(Refusal::EncryptAge.status(), status::KEY_ROTATION_REQUIRED);
        assert_eq!((Refusal::MaxAge.limit(), Refusal::Future.limit(), Refusal::EncryptAge.limit()), ("max", "max", "encrypt"));
        let l = limits(Some(3600), Some(7200));
        assert!(Refusal::MaxAge.describe(&l, 42).contains("max_age_seconds = 7200") && Refusal::MaxAge.describe(&l, 42).contains("42"));
        assert!(Refusal::EncryptAge.describe(&l, 42).contains("encrypt_max_age_seconds = 3600"));
        assert!(Refusal::Future.describe(&l, 42).contains("ahead"));
    }
}
