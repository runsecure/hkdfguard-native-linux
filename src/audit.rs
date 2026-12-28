//! The audit trail: one syslog record per security-relevant event, written
//! whatever the host does about logging.
//!
//! The `log` facade the rest of this crate uses is diagnostics, and it is
//! silent unless the host installs a logger -- which a C, Python or .NET
//! host never does. These records are the Linux counterpart of the Windows
//! build's Application Event Log events: the same event IDs, meanings and
//! severities, and the same content, so one set of alerts reads both.
//!
//! - **Where.** Facility `authpriv`, tag `hkdfguard`, sent as a datagram to
//!   `/dev/log` (or over a stream connection, where it is a stream socket) --
//!   journald on systemd hosts, rsyslog/syslog-ng elsewhere
//!   (`/var/log/secure` or `/var/log/auth.log`). The socket is written
//!   directly, not through `openlog(3)`/`syslog(3)`: those set process-wide
//!   state (the tag, the facility) that belongs to the host.
//! - **Best effort.** Non-blocking, and every failure ignored: no
//!   `/dev/log` (a minimal container), a full queue, or anything else never
//!   changes, delays or fails the call being audited.
//! - **What.** `key=value` fields, then a sentence: the event, the C
//!   function, the normalized service name, the result, and who called --
//!   `uid`, `euid`, `pid` and `exe`. Wrap and unwrap records also carry the
//!   KEK's fingerprint and a SHA-256 of the wrapped payload, both public;
//!   the same payload has the same hash in its wrap record and in every
//!   unwrap record, which ties each unwrap back to the wrap that made it.
//! - **Never.** DEKs, KEKs, shared secrets, derived keys or plaintext.
//!   Caller mistakes (`INVALID_ARGUMENT`, `BUFFER_TOO_SMALL`,
//!   `INVALID_SERVICE_NAME`) and `KEK_NOT_FOUND` aren't audited either,
//!   as on Windows.
//!
//! Anyone on the host can write to `/dev/log` under any tag, so these
//! records are an audit aid, not tamper-proof evidence -- as with the
//! Windows Event Log.

use crate::error::status;
use crate::payload::Payload;
use crate::provider::ProviderType;
use sha2::{Digest, Sha256};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// The C function an event belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    CreateKek,
    KekExists,
    Wrap,
    GenerateAndWrap,
    Unwrap,
    RewrapDek,
    WrapSecret,
    UnwrapSecret,
    OpenFile,
    OpenSecretFile,
    KekFingerprint,
    SecurityModel,
    KeyFilePrincipalTrusted,
    RetireKek,
    Encrypt,
    Decrypt,
    EncryptWrapped,
    DecryptWrapped,
    SessionRefresh,
    // Envelope delivery. The first four are written only by a build with
    // the `delivery` feature.
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    WrapEnvelope,
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    DeliveryKeyCreate,
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    DeliveryKeyRotate,
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    DeliveryKeyRetire,
    WrapPlaintextRefused,
    /// `protect` from a sealed secret.
    #[cfg_attr(not(feature = "delivery"), allow(dead_code))]
    ProtectEnvelope,
    ProtectPlaintextRefused,
}

impl Op {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Op::CreateKek => "hkdfguard_create_kek",
            Op::KekExists => "hkdfguard_kek_exists",
            Op::Wrap => "hkdfguard_wrap_dek",
            Op::GenerateAndWrap => "hkdfguard_generate_and_wrap_dek",
            Op::Unwrap => "hkdfguard_unwrap_dek",
            Op::RewrapDek => "hkdfguard_rewrap_dek",
            Op::WrapSecret => "hkdfguard_wrap_secret",
            Op::UnwrapSecret => "hkdfguard_unwrap_secret",
            Op::OpenFile => "hkdfguard_open_file",
            Op::OpenSecretFile => "hkdfguard_open_secret_file",
            Op::KekFingerprint => "hkdfguard_kek_fingerprint",
            Op::SecurityModel => "hkdfguard_security_model",
            Op::KeyFilePrincipalTrusted => "hkdfguard_key_file_principal_trusted",
            // Not a C function: the CLI's `retire`, through the library's
            // Rust-only `admin::retire_kek`.
            Op::RetireKek => "retire_kek",
            Op::Encrypt => "hkdfguard_encrypt",
            Op::Decrypt => "hkdfguard_decrypt",
            Op::EncryptWrapped => "hkdfguard_encrypt_wrapped",
            Op::DecryptWrapped => "hkdfguard_decrypt_wrapped",
            // Not a C function: a session's refresher re-reading its key
            // file and revealing its DEK again, on a thread of its own.
            Op::SessionRefresh => "session_refresh",
            // Not C functions either: the CLI's envelope delivery, through
            // the library's Rust-only `admin` module
            // (docs/specs/dek-delivery-v1.md §11).
            Op::WrapEnvelope => "wrap_envelope",
            Op::DeliveryKeyCreate => "delivery_key_create",
            Op::DeliveryKeyRotate => "delivery_key_rotate",
            Op::DeliveryKeyRetire => "delivery_key_retire",
            Op::WrapPlaintextRefused => "wrap_plaintext_refused",
            // docs/specs/secret-delivery-v1.md §11.
            Op::ProtectEnvelope => "protect_envelope",
            Op::ProtectPlaintextRefused => "protect_plaintext_refused",
        }
    }
}

// Event IDs: the Windows build's, number for number (see its
// src/event_messages.mc). 2001 is unused there too.
pub(crate) const KEK_CREATED: u32 = 1000;
pub(crate) const KEK_CREATED_FALLBACK: u32 = 1001;
pub(crate) const DEK_WRAPPED: u32 = 1002;
pub(crate) const DEK_UNWRAPPED: u32 = 1003;
// Not in the Windows table: Linux's own, for `retire`, which permanently
// deletes a KEK. A Warning, as every DEK wrapped under it is now
// unrecoverable.
pub(crate) const KEK_RETIRED: u32 = 1004;
pub(crate) const DEVELOPER_MODEL_KEY_FILE: u32 = 1005;
// Linux's own: a provider later in the policy order is serving a service.
pub(crate) const PROVIDER_FALLBACK: u32 = 1006;
// Linux's own: a TPM key was provisioned with no storage root key Name
// pinned, as `tpm.allow_unpinned_provisioning` allows.
#[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
pub(crate) const TPM_KEY_PROVISIONED_UNPINNED: u32 = 1007;
// Encrypt and decrypt sessions (docs/specs/aead-sessions-v1.md §10): the
// same numbers on all three platforms.
pub(crate) const SESSION_OPENED: u32 = 1008;
pub(crate) const SESSION_RESUMED: u32 = 1009;
pub(crate) const SESSION_FAIL_OPEN: u32 = 1010;
pub(crate) const ENCRYPTION_WARNING: u32 = 1011;
pub(crate) const SESSION_MEMORY_UNLOCKED: u32 = 1012;
// Envelope delivery (docs/specs/dek-delivery-v1.md §11).
#[cfg_attr(not(feature = "delivery"), allow(dead_code))]
pub(crate) const DELIVERY_KEY_CREATED: u32 = 1013;
#[cfg_attr(not(feature = "delivery"), allow(dead_code))]
pub(crate) const DELIVERY_KEY_CHANGED: u32 = 1014;
#[cfg_attr(not(feature = "delivery"), allow(dead_code))]
pub(crate) const DEK_WRAPPED_FROM_ENVELOPE: u32 = 1015;
// Re-wrapping (docs/specs/aead-sessions-v1.md §17.7).
pub(crate) const DEK_REWRAPPED: u32 = 1016;
// A sealed secret (docs/specs/secret-delivery-v1.md §11).
#[cfg_attr(not(feature = "delivery"), allow(dead_code))]
pub(crate) const SECRET_WRAPPED_FROM_ENVELOPE: u32 = 1017;
pub(crate) const ACCESS_DENIED: u32 = 2000;
pub(crate) const KEK_INVALID: u32 = 2002;
pub(crate) const INTEGRITY_FAILURE: u32 = 2003;
pub(crate) const POLICY_INVALID: u32 = 2004;
pub(crate) const OPERATION_FAILED: u32 = 2005;
pub(crate) const PLAINTEXT_KEY_FILE: u32 = 2006;
pub(crate) const SETUP_CALLS_EXCEEDED: u32 = 2007;
pub(crate) const SESSION_SUSPENDED: u32 = 2009;
pub(crate) const ENCRYPTION_LIMIT: u32 = 2010;
pub(crate) const DECRYPT_AUTH_FAILURES: u32 = 2011;
#[cfg_attr(not(feature = "delivery"), allow(dead_code))]
pub(crate) const ENVELOPE_REFUSED: u32 = 2012;
pub(crate) const PLAINTEXT_DELIVERY_REFUSED: u32 = 2013;
// DEK age limits (docs/specs/aead-sessions-v1.md §17.7).
pub(crate) const DEK_AGE_LIMIT: u32 = 2014;

/// syslog severities (RFC 5424), mirroring the Windows events' levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Severity {
    Error = 3,
    Warning = 4,
    Info = 6,
}

/// LOG_AUTHPRIV: security/authorization messages, kept out of the
/// world-readable logs on most distributions.
const FACILITY_AUTHPRIV: u8 = 10 << 3;

#[cfg(not(test))]
const SYSLOG_SOCKET: &str = "/dev/log";

/// Whether `hkdfguard_create_kek` knows it created the KEK it returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Creation {
    /// None existed beforehand: this call created it.
    Created,
    /// Whether one existed beforehand couldn't be determined (the check
    /// itself failed), so the call may have found an existing KEK.
    Unconfirmed,
}

/// Most entries a "once per process" list keeps -- here and for
/// `provider::log_once`. Entries can carry a caller's service name, so a
/// list without a limit grows for as long as a caller invents names. At
/// the limit the list is emptied rather than closed: nothing is ever left
/// unlogged, and a message repeats at most once per this many others.
pub(crate) const ONCE_LIST_LIMIT: usize = 256;

/// A KEK was created (not merely found) -- or, `Unconfirmed`, may have
/// been. `preferred` is the policy's first choice of provider: created
/// anywhere else, the event is 1001 (Warning), the counterpart of the
/// Windows build's "created in software because the TPM attempt failed".
pub(crate) fn kek_created(service: &str, provider: ProviderType, preferred: Option<ProviderType>, creation: Creation) {
    let fields = format!("op={} service={} provider={}", Op::CreateKek.name(), quote(service.as_bytes()), provider.as_str());
    let (fields, created) = match creation {
        Creation::Created => (fields, "KEK created"),
        Creation::Unconfirmed => (
            format!("{fields} existed_before=unknown"),
            "KEK created, or an existing one found (whether one existed beforehand could not be checked)",
        ),
    };
    match preferred {
        Some(first) if first != provider => emit(
            Severity::Warning,
            KEK_CREATED_FALLBACK,
            &format!("{fields} preferred={}", first.as_str()),
            &format!(
                "{created} on {}, not on the policy's first choice {}, which was unavailable or declined",
                provider.as_str(),
                first.as_str()
            ),
        ),
        _ => emit(Severity::Info, KEK_CREATED, &fields, &format!("{created} on {}", provider.as_str())),
    }
}

/// `provider` served a call for `service` although providers earlier in the
/// policy order were tried first; `passed_over` names each and why (not
/// present, or no key for the service). Written once per process for each
/// distinct combination: it marks a state, not a call. The list of
/// combinations already written is bounded (see [`ONCE_LIST_LIMIT`]): a
/// caller can make up service names without end, and each must cost neither
/// memory for good nor a dropped event, so a full list starts over and a
/// combination can then be written again. Expected where the
/// policy lists providers this host doesn't have; anywhere else it is the
/// one sign that keys are landing under a weaker provider than intended.
pub(crate) fn provider_fallback(service: &str, provider: ProviderType, passed_over: &str) {
    static WRITTEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let fields = format!("service={} provider={} passed_over={}", quote(service.as_bytes()), provider.as_str(), quote(passed_over.as_bytes()));
    {
        let mut written = WRITTEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if written.contains(&fields) {
            return;
        }
        if written.len() >= ONCE_LIST_LIMIT {
            written.clear();
        }
        written.push(fields.clone());
    }
    emit(
        Severity::Warning,
        PROVIDER_FALLBACK,
        &fields,
        &format!(
            "{} is serving this service in place of a provider earlier in the policy order; if that isn't intended, \
             make the earlier provider available, or take it out of preferred_order (logged once per process for \
             each service)",
            provider.as_str()
        ),
    );
}

/// A TPM key was created for `service` with no storage root key Name
/// pinned in policy, which `tpm.allow_unpinned_provisioning` allowed. The
/// new key's authValue went to the TPM encrypted to whatever storage root
/// key answered: safe on a TPM with no bus, and on one with a bus only if
/// nobody was rewriting its traffic at that moment.
#[cfg_attr(not(feature = "tpm2"), allow(dead_code))]
pub(crate) fn tpm_key_provisioned_unpinned(service: &str) {
    emit(
        Severity::Warning,
        TPM_KEY_PROVISIONED_UNPINNED,
        &format!("op={} service={} provider={}", Op::CreateKek.name(), quote(service.as_bytes()), ProviderType::Tpm2.as_str()),
        "a TPM key was provisioned with no storage root key Name pinned (tpm.allow_unpinned_provisioning = true): on \
         a discrete TPM, someone able to rewrite bus traffic at that moment could have learned the key's authValue. \
         Pin tpm.pinned_session_salt_key_name before provisioning on any TPM reached over a bus",
    );
}

/// A KEK was retired: deleted from `provider` for good, after its
/// fingerprint was confirmed. Records the fingerprint (public), so the
/// record names exactly which key was destroyed.
pub(crate) fn kek_retired(service: &str, provider: ProviderType, fingerprint: &[u8]) {
    emit(
        Severity::Warning,
        KEK_RETIRED,
        &format!(
            "op={} result=OK service={} provider={} kek_fingerprint={}",
            Op::RetireKek.name(),
            quote(service.as_bytes()),
            provider.as_str(),
            hex(fingerprint)
        ),
        &format!(
            "KEK retired: deleted from {}; every DEK wrapped under it can no longer be unwrapped",
            provider.as_str()
        ),
    );
}

/// A payload's public fields for its audit record: the provider, the KEK
/// fingerprint, and ` dek_created_at=<seconds>` (empty if it doesn't parse).
fn payload_fields(payload: &[u8]) -> (&'static str, String, String) {
    match Payload::from_bytes(payload) {
        Ok(p) => (p.provider_type.as_str(), hex(&p.fingerprint), format!(" dek_created_at={}", p.dek_created_at)),
        Err(_) => ("(unknown)", "(unavailable)".to_string(), String::new()),
    }
}

/// A DEK was wrapped (`op` is Wrap or GenerateAndWrap) or unwrapped
/// (`Unwrap`). `payload` is the wrapped payload produced or consumed:
/// public bytes, from which the provider and KEK fingerprint are read.
pub(crate) fn dek_operation(op: Op, service: &str, payload: &[u8]) {
    let (provider, fingerprint, created) = payload_fields(payload);
    let unwrap = op == Op::Unwrap;
    // A wrap records when the key it made was created (ADR-0005 decision
    // 11): the payload is this library's own output, so the value is the
    // one it wrote.
    let created = if unwrap { String::new() } else { created };
    // A DEK the caller supplied, through hkdfguard_wrap_dek, arrived in
    // plaintext -- whoever the caller is: `exe=` tells the CLI from an
    // application. A DEK from an envelope is event 1015 instead, and a
    // generated one was never delivered (docs/specs/dek-delivery-v1.md §11).
    let delivery = if op == Op::Wrap { " delivery=plaintext" } else { "" };
    emit(
        Severity::Info,
        if unwrap { DEK_UNWRAPPED } else { DEK_WRAPPED },
        &format!(
            "op={} result=OK service={} provider={provider} kek_fingerprint={fingerprint} payload_sha256={}{created}{delivery}",
            op.name(),
            quote(service.as_bytes()),
            hex(&Sha256::digest(payload))
        ),
        if unwrap { "DEK unwrapped" } else { "DEK wrapped" },
    );
}

/// A DEK was re-wrapped under `service`'s current KEK (§17.5): event 1016.
/// `old` and `new` are the payloads before and after (public bytes);
/// `key_file` is the file the CLI's `rewrap` replaced, if it was one.
pub(crate) fn dek_rewrapped(service: &str, old: &[u8], new: &[u8], key_file: Option<&Path>) {
    let old_fingerprint = Payload::from_bytes(old).map(|p| hex(&p.fingerprint)).unwrap_or_else(|_| "(unavailable)".to_string());
    let (old_provider, _, _) = payload_fields(old);
    let (provider, fingerprint, created) = payload_fields(new);
    // From another provider: under `allow_unwrap_from_lower_provider`, a
    // payload made with only the lower provider's key is accepted, and
    // re-wrapping it makes it genuine under the stronger KEK for good. A
    // Warning, so each one is checked against the files meant to move.
    let (severity, meaning) = if old_provider == provider {
        (Severity::Info, "DEK re-wrapped under the service's current KEK: the same DEK, with the same creation time, in a new payload")
    } else {
        (
            Severity::Warning,
            "DEK re-wrapped from a payload under another provider to the service's current KEK: the same DEK, with the \
             same creation time. Check that this payload was one meant to move",
        )
    };
    emit_labelled(
        severity,
        DEK_REWRAPPED,
        &format!(
            "op={} result=OK service={} old_payload_sha256={} payload_sha256={} old_kek_fingerprint={old_fingerprint} \
             kek_fingerprint={fingerprint} old_provider={old_provider} provider={provider}{created}",
            Op::RewrapDek.name(),
            quote(service.as_bytes()),
            hex(&Sha256::digest(old)),
            hex(&Sha256::digest(new)),
        ),
        key_file.map(|p| ("key_file", p)),
        meaning,
    );
}

/// The CLI's `rewrap` re-wrapped `key_file`'s DEK but did not write the new
/// payload to it: the file could not be staged or published, or the CLI
/// refused the result. Event 2005, naming the file, in place of the 1016 a
/// replaced file gets.
pub(crate) fn rewrap_not_written(service: &str, key_file: &Path) {
    emit_labelled(
        Severity::Error,
        OPERATION_FAILED,
        &format!(
            "op={} result={}({}) service={}",
            Op::RewrapDek.name(),
            code_name(status::FILE_IO),
            status::FILE_IO,
            quote(service.as_bytes())
        ),
        Some(("key_file", key_file)),
        &format!(
            "{} failed: the DEK was re-wrapped, but the new payload was not written to the key file, which is unchanged",
            Op::RewrapDek.name()
        ),
    );
}

/// A delivery key was created for `service`: its ID (the SHA-256 of its
/// encapsulation key, public), and the KEK its seed was sealed under.
#[cfg(feature = "delivery")]
pub(crate) fn delivery_key_created(service: &str, delivery_key_id: &[u8], provider: ProviderType, kek_fingerprint: &[u8]) {
    emit(
        Severity::Info,
        DELIVERY_KEY_CREATED,
        &format!(
            "op={} result=OK service={} delivery_key_id={} provider={} kek_fingerprint={}",
            Op::DeliveryKeyCreate.name(),
            quote(service.as_bytes()),
            hex(delivery_key_id),
            provider.as_str(),
            hex(kek_fingerprint)
        ),
        "delivery key created",
    );
}

/// A delivery key was rotated (`previous` is the key that is now the
/// previous one, `delivery_key_id` the new current key) or a previous one
/// retired (`delivery_key_id` is the key removed).
#[cfg(feature = "delivery")]
pub(crate) fn delivery_key_changed(op: Op, service: &str, delivery_key_id: &[u8], previous: Option<&[u8]>) {
    let rotated = op == Op::DeliveryKeyRotate;
    let previous = previous.map(|id| format!(" previous_delivery_key_id={}", hex(id))).unwrap_or_default();
    emit(
        Severity::Warning,
        DELIVERY_KEY_CHANGED,
        &format!(
            "op={} result=OK service={} action={} delivery_key_id={}{previous}",
            op.name(),
            quote(service.as_bytes()),
            if rotated { "rotated" } else { "retired" },
            hex(delivery_key_id)
        ),
        if rotated {
            "delivery key rotated: envelopes sealed to the previous key are accepted until it is retired"
        } else {
            "previous delivery key retired: envelopes sealed to it are no longer accepted"
        },
    );
}

/// The public fields of an envelope, for its audit records. Until the
/// envelope's signature has verified they are whatever its sender wrote:
/// written as hex or as numbers, and the service name quoted and escaped.
#[cfg(feature = "delivery")]
pub(crate) struct EnvelopeFields<'a> {
    pub envelope_service: &'a str,
    pub envelope_id: &'a [u8],
    /// SHA-256 of the signer's public key, pinned or not.
    pub signer: &'a [u8],
    pub delivery_key_id: &'a [u8],
    pub created_at: u64,
    pub expires_at: u64,
}

#[cfg(feature = "delivery")]
impl EnvelopeFields<'_> {
    fn render(&self) -> String {
        format!(
            "envelope_id={} signer={} delivery_key_id={} created_at={} expires_at={}",
            hex(self.envelope_id),
            hex(self.signer),
            hex(self.delivery_key_id),
            self.created_at,
            self.expires_at
        )
    }
}

/// A DEK was wrapped from an envelope, and the envelope recorded: the
/// envelope's public fields, and the payload's as event 1002 has them.
#[cfg(feature = "delivery")]
pub(crate) fn envelope_wrapped(service: &str, envelope: &EnvelopeFields<'_>, payload: &[u8]) {
    let (provider, fingerprint, created) = payload_fields(payload);
    emit(
        Severity::Info,
        DEK_WRAPPED_FROM_ENVELOPE,
        &format!(
            "op={} result=OK service={} delivery=envelope {} provider={provider} kek_fingerprint={fingerprint} payload_sha256={}{created}",
            Op::WrapEnvelope.name(),
            quote(service.as_bytes()),
            envelope.render(),
            hex(&Sha256::digest(payload))
        ),
        "DEK wrapped from an envelope",
    );
}

/// The secret `secret` was wrapped from a sealed one, and that recorded.
#[cfg(feature = "delivery")]
pub(crate) fn sealed_secret_wrapped(service: &str, secret: &str, envelope: &EnvelopeFields<'_>, payload: &[u8]) {
    let (provider, fingerprint, created) = payload_fields(payload);
    emit(
        Severity::Info,
        SECRET_WRAPPED_FROM_ENVELOPE,
        &format!(
            "op={} result=OK service={} secret={} delivery=envelope {} provider={provider} kek_fingerprint={fingerprint} payload_sha256={}{created}",
            Op::ProtectEnvelope.name(),
            quote(service.as_bytes()),
            quote(secret.as_bytes()),
            envelope.render(),
            hex(&Sha256::digest(payload))
        ),
        "secret wrapped from a sealed secret",
    );
}

/// An envelope for `service` was refused for `reason`, one of the envelope
/// reason codes. `envelope` holds its public fields when it parsed --
/// the signer's fingerprint even when that signer is not pinned, so an
/// attempt by an unknown signer is visible.
#[cfg(feature = "delivery")]
pub(crate) fn envelope_refused(service: &str, reason: i32, envelope: Option<&EnvelopeFields<'_>>) {
    let fields = envelope
        .map(|e| format!(" envelope_service={} {}", quote(e.envelope_service.as_bytes()), e.render()))
        .unwrap_or_default();
    delivery_refused(Op::WrapEnvelope, &format!("service={}", quote(service.as_bytes())), reason, &fields, "envelope", "DEK");
}

/// A sealed secret for `service` and the name `secret` was refused:
/// [`envelope_refused`], with the name asked for and, once it parsed, the
/// name it was sealed under.
#[cfg(feature = "delivery")]
pub(crate) fn sealed_secret_refused(service: &str, secret: &str, reason: i32, sealed: Option<(&str, &EnvelopeFields<'_>)>) {
    let fields = sealed
        .map(|(name, e)| {
            format!(
                " envelope_service={} envelope_secret={} {}",
                quote(e.envelope_service.as_bytes()),
                quote(name.as_bytes()),
                e.render()
            )
        })
        .unwrap_or_default();
    let subject = format!("service={} secret={}", quote(service.as_bytes()), quote(secret.as_bytes()));
    delivery_refused(Op::ProtectEnvelope, &subject, reason, &fields, "sealed secret", "secret");
}

/// Event 2012. `noun` is what was refused, `content` what it carries.
#[cfg(feature = "delivery")]
fn delivery_refused(op: Op, subject: &str, reason: i32, fields: &str, noun: &str, content: &str) {
    let authentication = format!("its {content} failed authentication after decapsulation");
    let (severity, meaning) = match reason {
        status::ENVELOPE_SIGNER_UNTRUSTED => (Severity::Error, "its signer is not pinned for this service in the policy"),
        status::ENVELOPE_SIGNATURE_INVALID => (Severity::Error, "its signature does not verify"),
        status::ENVELOPE_REPLAYED => (Severity::Error, "it was accepted before, or is older than one that was"),
        status::ENVELOPE_AUTH_FAILED => (Severity::Error, authentication.as_str()),
        status::ENVELOPE_MALFORMED => (Severity::Warning, "it is not one this version understands"),
        status::ENVELOPE_WRONG_SERVICE => (Severity::Warning, "it was sealed for another service"),
        status::ENVELOPE_WRONG_SECRET => (Severity::Warning, "it was sealed under another secret name"),
        status::ENVELOPE_WRONG_DELIVERY_KEY => {
            (Severity::Warning, "it was sealed to a key that is not this service's current or previous delivery key")
        }
        status::ENVELOPE_EXPIRED => (Severity::Warning, "it has expired, is not yet valid, or is older than the policy allows"),
        status::DELIVERY_KEY_NOT_FOUND => (Severity::Warning, "the service has no delivery key on this host"),
        _ => (Severity::Warning, "it could not be accepted"),
    };
    emit(
        severity,
        ENVELOPE_REFUSED,
        &format!("op={} result={}({reason}) {subject} reason={}{fields}", op.name(), code_name(reason), code_name(reason)),
        &format!("{noun} refused: {meaning}; nothing was unwrapped or written"),
    );
}

/// `wrap` was given a plaintext DEK for a service the policy's
/// `require_signed_delivery` covers, and refused it before reading it.
pub(crate) fn plaintext_delivery_refused(service: &str) {
    emit(
        Severity::Warning,
        PLAINTEXT_DELIVERY_REFUSED,
        &format!(
            "op={} result={}({}) service={}",
            Op::WrapPlaintextRefused.name(),
            code_name(status::SIGNED_DELIVERY_REQUIRED),
            status::SIGNED_DELIVERY_REQUIRED,
            quote(service.as_bytes())
        ),
        "plaintext DEK delivery refused: the policy's require_signed_delivery covers this service; the DEK was not read",
    );
}

/// `protect` was given a plaintext secret for a service the policy's
/// `require_signed_secrets` covers, and refused it before reading it.
pub(crate) fn plaintext_secret_refused(service: &str, secret: &str) {
    emit(
        Severity::Warning,
        PLAINTEXT_DELIVERY_REFUSED,
        &format!(
            "op={} result={}({}) service={} secret={}",
            Op::ProtectPlaintextRefused.name(),
            code_name(status::SIGNED_DELIVERY_REQUIRED),
            status::SIGNED_DELIVERY_REQUIRED,
            quote(service.as_bytes()),
            quote(secret.as_bytes())
        ),
        "plaintext secret refused: the policy's require_signed_secrets covers this service; the secret was not read",
    );
}

/// A secret was wrapped (`WrapSecret`) or unwrapped (`UnwrapSecret`): the
/// DEK events' IDs and fields, plus the secret's name, which is public.
/// Never the secret.
pub(crate) fn secret_operation(op: Op, service: &str, name: &str, payload: &[u8]) {
    let (provider, fingerprint, created) = payload_fields(payload);
    let unwrap = op == Op::UnwrapSecret;
    let created = if unwrap { String::new() } else { created };
    emit(
        Severity::Info,
        if unwrap { DEK_UNWRAPPED } else { DEK_WRAPPED },
        &format!(
            "op={} result=OK service={} secret={} provider={provider} kek_fingerprint={fingerprint} payload_sha256={}{created}",
            op.name(),
            quote(service.as_bytes()),
            quote(name.as_bytes()),
            hex(&Sha256::digest(payload))
        ),
        if unwrap { "secret unwrapped" } else { "secret wrapped" },
    );
}

/// `op` failed with `code`, for `service`. Only the failures worth an
/// administrator's attention are written -- the Windows build's list --
/// plus PROVIDER_UNAVAILABLE, which on Linux means no allowed provider
/// could be reached at all.
pub(crate) fn operation_failed(op: Op, service: &str, code: i32) {
    let (event, severity, meaning) = match code {
        status::KEK_ACCESS_DENIED => (
            ACCESS_DENIED,
            Severity::Warning,
            "the caller is not authorized to do this to the KEK (under the production security model, only root \
             creates or retires one)",
        ),
        status::KEK_INVALID => (
            KEK_INVALID,
            Severity::Error,
            "a KEK exists under this service name but is corrupt or not one this library would create; it was left untouched",
        ),
        // A retire names the KEK it means by fingerprint. One refused
        // because the fingerprint is not that KEK's is a failed attempt at
        // the one call that destroys a key, and is recorded as one.
        status::KEK_FINGERPRINT_MISMATCH if op == Op::RetireKek => (
            ACCESS_DENIED,
            Severity::Warning,
            "the fingerprint given is not the fingerprint of this service's KEK; nothing was deleted",
        ),
        status::PAYLOAD_AUTH_FAILED | status::KEK_FINGERPRINT_MISMATCH | status::PAYLOAD_MALFORMED | status::PAYLOAD_UNSUPPORTED => {
            // The calls that unwrap: a session's open and refresh unwrap
            // its key file's payload as hkdfguard_unwrap_dek would.
            // ...and an envelope delivery, which unwraps the delivery
            // key's seed the same way.
            if !matches!(op, Op::Unwrap
                    | Op::RewrapDek
                    | Op::UnwrapSecret
                    | Op::Encrypt
                    | Op::Decrypt
                    | Op::EncryptWrapped
                    | Op::DecryptWrapped
                    | Op::SessionRefresh
                    | Op::WrapEnvelope
                    | Op::ProtectEnvelope) {
                return;
            }
            let meaning = match code {
                status::PAYLOAD_AUTH_FAILED => "the payload failed authentication: tampered with, or presented for the wrong service",
                status::KEK_FINGERPRINT_MISMATCH => "the payload was not wrapped under this service's current KEK",
                status::PAYLOAD_UNSUPPORTED => {
                    "the payload's format version is not one this build understands (corrupted, tampered with, or from a newer version)"
                }
                _ => "the payload is not a valid wrapped DEK (truncated, corrupted, or tampered with)",
            };
            (INTEGRITY_FAILURE, Severity::Warning, meaning)
        }
        status::POLICY_INVALID | status::LINUX_GROUP_INVALID => (
            POLICY_INVALID,
            Severity::Error,
            "the policy file can't be trusted or used; every call fails closed until it is fixed",
        ),
        status::PROVIDER_UNAVAILABLE | status::PROVIDER_ERROR | status::CRYPTO_ERROR | status::INTERNAL_ERROR => (
            OPERATION_FAILED,
            Severity::Error,
            "the key provider or a cryptographic operation failed",
        ),
        status::MEMORY_PROTECTION_FAILED => (
            OPERATION_FAILED,
            Severity::Error,
            "the session's key memory could not be locked into RAM, or put in secretmem, and the policy requires it",
        ),
        // A delivery key or replay-state file that is there but can't be
        // trusted, or is not one this library wrote: someone may have
        // replaced it.
        status::FILE_UNTRUSTED | status::FILE_MALFORMED
            if matches!(op, Op::WrapEnvelope | Op::ProtectEnvelope | Op::DeliveryKeyCreate | Op::DeliveryKeyRotate | Op::DeliveryKeyRetire) =>
        {
            (
                INTEGRITY_FAILURE,
                Severity::Warning,
                "a delivery key or replay state file, or its directory, can't be trusted or is not one this library wrote",
            )
        }
        // Caller mistakes, "not provisioned yet", and everything else.
        _ => return,
    };
    emit(
        severity,
        event,
        &format!("op={} result={}({code}) service={}", op.name(), code_name(code), quote(service.as_bytes())),
        &format!("{} failed: {meaning}", op.name()),
    );
}

/// `op` -- one of the calls that take no service name: the two that open a
/// key file, hkdfguard_security_model, hkdfguard_key_file_principal_trusted
/// -- failed with `code` because the policy, or a deployer group it names,
/// can't be used. Event 2004, as [`operation_failed`] writes for the calls
/// that do take a service; any other code writes nothing. `path` is the
/// key file the call was for, where it was for one.
pub(crate) fn policy_refused(op: Op, code: i32, path: Option<&Path>) {
    if !matches!(code, status::POLICY_INVALID | status::LINUX_GROUP_INVALID) {
        return;
    }
    emit_record(
        Severity::Error,
        POLICY_INVALID,
        &format!("op={} result={}({code})", op.name(), code_name(code)),
        path,
        &format!("{} failed: the policy file can't be trusted or used; every call fails closed until it is fixed", op.name()),
    );
}

/// hkdfguard_open_file refused `path` as FILE_PLAINTEXT_KEY: it looks like
/// an unwrapped DEK, so possibly a plaintext key on disk. Names the file;
/// none of its contents are logged.
pub(crate) fn plaintext_key_file(op: Op, path: &Path) {
    emit_for_path(
        Severity::Error,
        PLAINTEXT_KEY_FILE,
        &format!("op={} result={}({})", op.name(), code_name(status::FILE_PLAINTEXT_KEY), status::FILE_PLAINTEXT_KEY),
        path,
        "the file looks like an unwrapped DEK (32 raw bytes, optionally followed by one line ending (LF or CRLF), \
         or its base64 or hex), so it may be a plaintext key \
         written to disk by mistake; none of its contents were returned. Treat that key as exposed: find out how \
         the file was written, remove it, and re-mint the DEK",
    );
}

/// `op` -- hkdfguard_open_file or hkdfguard_open_secret_file -- refused
/// `path` for a reason that points at tampering
/// rather than a setup mistake: `FILE_UNTRUSTED` (someone else could have
/// replaced it -- an untrusted owner, a writable file or directory, a
/// symlink in a directory others control, or a swap mid-open) or a file
/// that isn't a well-formed payload (`FILE_MALFORMED`, `FILE_TOO_SHORT`,
/// `FILE_TOO_LONG`), or a path outside every folder the policy allows key
/// files in (`FILE_OUTSIDE_ROOTS`: a caller steered at a file it shouldn't
/// read, or a key file put somewhere the deployment never meant). Event
/// 2003, as for a payload that fails at unwrap.
/// Anything else -- missing, unreadable, not a regular file -- isn't
/// audited, and `FILE_PLAINTEXT_KEY` has its own event
/// ([`plaintext_key_file`]). Names the file; none of its contents are logged.
pub(crate) fn key_file_refused(op: Op, path: &Path, code: i32) {
    let meaning = match code {
        status::FILE_UNTRUSTED => {
            "the key file, or a directory deciding what its path names, could have been replaced by someone the \
             security model doesn't trust; it was not read"
        }
        status::FILE_MALFORMED | status::FILE_TOO_SHORT | status::FILE_TOO_LONG => {
            "the key file is not a well-formed wrapped payload (truncated, corrupted, or tampered with)"
        }
        status::FILE_OUTSIDE_ROOTS => {
            "the key file is not under a folder the policy allows key files in (key_files.roots); it was not opened"
        }
        _ => return,
    };
    emit_for_path(
        Severity::Warning,
        INTEGRITY_FAILURE,
        &format!("op={} result={}({code})", op.name(), code_name(code)),
        path,
        &format!("{} refused a key file: {meaning}", op.name()),
    );
}

/// `op` -- hkdfguard_open_file or hkdfguard_open_secret_file -- accepted
/// `path` under the developer security model,
/// which trusts key files the application's own account owns -- so the
/// application could have planted it. Written once per process (the first
/// such file named), as the Windows build's event 1005 is: a reminder that
/// this host is not running the production model, not a per-read record.
pub(crate) fn developer_model_key_file(op: Op, path: &Path) {
    static WRITTEN: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if WRITTEN.set(()).is_err() {
        return;
    }
    emit_for_path(
        Severity::Warning,
        DEVELOPER_MODEL_KEY_FILE,
        &format!("op={} security_model=developer", op.name()),
        path,
        "a key file was read under the developer security model, which trusts key files owned by the calling \
         account: an application could plant a DEK it knows. Set security_model = \"production\" (or remove it) \
         in /etc/hkdfguard/policy.toml on any host that is not a development machine (logged once per process)",
    );
}

// ---------------------------------------------------------------------
// Encrypt and decrypt sessions (docs/specs/aead-sessions-v1.md §10). Every
// record names the service and the key file; none carries a key, a
// plaintext, caller AAD or a value.
// ---------------------------------------------------------------------

/// Where a session's DEK comes from, as its records name it: a key file
/// (`key_file=`, after who called), or a payload the caller passes
/// (ADR-0005: `key_source=payload` and `payload_sha256=` among the event's
/// fields, and no `key_file`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum KeySource<'a> {
    KeyFile(&'a Path),
    /// A wrapped-key session: the SHA-256 of its payload.
    Payload(&'a [u8; 32]),
}

impl KeySource<'_> {
    /// What the record's sentence calls the key.
    fn noun(self) -> &'static str {
        match self {
            KeySource::KeyFile(_) => "key file",
            KeySource::Payload(_) => "wrapped key",
        }
    }

    fn encrypt_op(self) -> Op {
        match self {
            KeySource::KeyFile(_) => Op::Encrypt,
            KeySource::Payload(_) => Op::EncryptWrapped,
        }
    }

    fn decrypt_op(self) -> Op {
        match self {
            KeySource::KeyFile(_) => Op::Decrypt,
            KeySource::Payload(_) => Op::DecryptWrapped,
        }
    }
}

/// What a session runs under, for its opening record.
pub(crate) struct SessionOpened<'a> {
    pub op: Op,
    pub service: &'a str,
    pub source: KeySource<'a>,
    /// The session's payload: public bytes, from which the provider and
    /// KEK fingerprint are read, and whose hash ties the session to the
    /// wrap that made it.
    pub payload: &'a [u8],
    pub refresh_seconds: u32,
    pub max_refresh_failures: u32,
    pub idle_seconds: u32,
    /// `secure_pages::MEMPROT_*` bits.
    pub memory_protection: u32,
}

/// A session was opened: event 1008, and with fail-open (F = 0) event
/// 1010 as well.
pub(crate) fn session_opened(s: &SessionOpened<'_>) {
    let (provider, fingerprint, created) = payload_fields(s.payload);
    let fields = format!(
        "op={} result=OK service={} provider={provider} kek_fingerprint={fingerprint} payload_sha256={}{created} \
         refresh_seconds={} max_refresh_failures={} idle_seconds={} memory_protection=0x{:02x}",
        s.op.name(),
        quote(s.service.as_bytes()),
        hex(&Sha256::digest(s.payload)),
        s.refresh_seconds,
        s.max_refresh_failures,
        s.idle_seconds,
        s.memory_protection,
    );
    // 1008 and 1010 carry payload_sha256 for every session.
    let fields = match s.source {
        KeySource::KeyFile(_) => fields,
        KeySource::Payload(_) => format!("{fields} key_source=payload"),
    };
    let key_file = match s.source {
        KeySource::KeyFile(p) => Some(("key_file", p)),
        KeySource::Payload(_) => None,
    };
    emit_labelled(
        Severity::Info,
        SESSION_OPENED,
        &fields,
        key_file,
        &format!("session opened: the {}'s DEK is cached in protected memory", s.source.noun()),
    );
    if s.max_refresh_failures == 0 {
        emit_labelled(
            Severity::Warning,
            SESSION_FAIL_OPEN,
            &fields,
            key_file,
            "session opened fail-open (session.max_refresh_failures = 0): its keys are kept however many refreshes \
             fail, so revoking the KEK does not stop this process encrypting and decrypting with them",
        );
    }
}

/// A suspended session's refresh succeeded: event 1009. `failures` is how
/// many had failed in a row before it.
pub(crate) fn session_resumed(service: &str, key_file: KeySource<'_>, failures: u32) {
    emit_for_key_file(
        Severity::Info,
        SESSION_RESUMED,
        &format!("op={} result=OK service={} failures={failures}", Op::SessionRefresh.name(), quote(service.as_bytes())),
        key_file,
        "session resumed: a refresh revealed the same DEK again",
    );
}

/// A refresh read a policy that makes an open session fail-open
/// (`max_refresh_failures` went from `was` to 0): event 1010, as opening
/// it under that policy would have written.
pub(crate) fn session_became_fail_open(service: &str, key_file: KeySource<'_>, was: u32) {
    emit_for_key_file(
        Severity::Warning,
        SESSION_FAIL_OPEN,
        &format!(
            "op={} result=OK service={} max_refresh_failures=0 was={was}",
            Op::SessionRefresh.name(),
            quote(service.as_bytes())
        ),
        key_file,
        "session is now fail-open (the policy's session.max_refresh_failures became 0): its keys are kept however \
         many refreshes fail, so revoking the KEK does not stop this process encrypting and decrypting with them",
    );
}

/// Why a session was suspended (event 2009).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuspendReason {
    /// F refreshes in a row failed.
    RefreshFailures,
    /// A call found the last good reveal older than R × (F + 1).
    Expired,
}

/// A session's keys were wiped and its calls now fail with
/// SESSION_SUSPENDED: event 2009. `last_result` is the last failure's code
/// name, or `TIMEOUT`.
pub(crate) fn session_suspended(
    op: Op,
    service: &str,
    key_file: KeySource<'_>,
    reason: SuspendReason,
    failures: u32,
    last_result: &str,
) {
    let reason = match reason {
        SuspendReason::RefreshFailures => "refresh_failures",
        SuspendReason::Expired => "expired",
    };
    emit_for_key_file(
        Severity::Error,
        SESSION_SUSPENDED,
        &format!(
            "op={} result=SESSION_SUSPENDED({}) service={} reason={reason} failures={failures} last_result={last_result}",
            op.name(),
            status::SESSION_SUSPENDED,
            quote(service.as_bytes())
        ),
        key_file,
        &format!(
            "session suspended: its DEK could not be revealed again from the {noun} and KEK, so its keys were wiped; \
             encrypt and decrypt with this {noun} fail until a refresh succeeds",
            noun = key_file.noun()
        ),
    );
}

/// The name a failure has in event 2009's `last_result`.
pub(crate) fn result_name(code: i32) -> &'static str {
    code_name(code)
}

/// A key reached its encryption warning threshold: event 1011.
pub(crate) fn encryption_warning(service: &str, key_file: KeySource<'_>, algorithm: &str, count: u64, limit: u64) {
    emit_for_key_file(
        Severity::Warning,
        ENCRYPTION_WARNING,
        &format!(
            "op={} result=OK service={} algorithm={algorithm} count={count} limit={limit}",
            key_file.encrypt_op().name(),
            quote(service.as_bytes())
        ),
        key_file,
        "this key is nearing its encryption limit in this process (random nonces); rotate the DEK",
    );
}

/// A key reached its encryption limit: event 2010, once per key per process.
pub(crate) fn encryption_limit(service: &str, key_file: KeySource<'_>, algorithm: &str, limit: u64) {
    emit_for_key_file(
        Severity::Error,
        ENCRYPTION_LIMIT,
        &format!(
            "op={} result=ENCRYPTION_LIMIT_REACHED({}) service={} algorithm={algorithm} limit={limit}",
            key_file.encrypt_op().name(),
            status::ENCRYPTION_LIMIT_REACHED,
            quote(service.as_bytes())
        ),
        key_file,
        "this key has reached its encryption limit in this process and encrypts no more; decryption still works. \
         Rotate the DEK",
    );
}

/// Decrypt authentication failures on one session: event 2011, written by
/// the caller at a limited rate. `failures` counts them since the last.
pub(crate) fn decrypt_auth_failures(service: &str, key_file: KeySource<'_>, algorithm: &str, failures: u64) {
    emit_for_key_file(
        Severity::Warning,
        DECRYPT_AUTH_FAILURES,
        &format!(
            "op={} result=CIPHERTEXT_AUTH_FAILED({}) service={} algorithm={algorithm} failures={failures}",
            key_file.decrypt_op().name(),
            status::CIPHERTEXT_AUTH_FAILED,
            quote(service.as_bytes())
        ),
        key_file,
        &format!(
            "values failed authentication: tampered with, truncated, or decrypted with the wrong AAD, algorithm or {}",
            key_file.noun()
        ),
    );
}

/// Whether event 1012 has been written; tests clear it.
pub(crate) static MEMORY_UNLOCKED_WRITTEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Key memory -- a session's, or a re-wrap's -- could not be locked into
/// RAM and the policy allowed that: event 1012, once per process. `reason`
/// is the errno's name.
pub(crate) fn session_memory_unlocked(op: Op, service: &str, key_file: KeySource<'_>, reason: &str) {
    if MEMORY_UNLOCKED_WRITTEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    emit_for_key_file(
        Severity::Warning,
        SESSION_MEMORY_UNLOCKED,
        &format!("op={} result=OK service={} reason={reason}", op.name(), quote(service.as_bytes())),
        key_file,
        "keys could not be locked into RAM (session.require_locked_memory = false allowed it), so they could \
         be written to swap. Raise RLIMIT_MEMLOCK (e.g. LimitMEMLOCK= in the systemd unit) (logged once per process)",
    );
}

/// A refresh revealed a different DEK from an unchanged key file: event
/// 2003. The KEK, or the provider answering for it, is not the one that
/// wrapped the file.
pub(crate) fn session_dek_mismatch(service: &str, key_file: KeySource<'_>) {
    emit_for_key_file(
        Severity::Warning,
        INTEGRITY_FAILURE,
        &format!("op={} result=DEK_MISMATCH service={}", Op::SessionRefresh.name(), quote(service.as_bytes())),
        key_file,
        &format!(
            "a refresh of an unchanged {} revealed a different DEK: the KEK or the provider answering for it is not \
             the one that wrapped it; the new keys were discarded",
            key_file.noun()
        ),
    );
}

/// A DEK refused, or an open session ended, by a `[payloads]` age limit:
/// event 2014, once per payload and limit per process (the list of those
/// written is bounded as [`provider_fallback`]'s is). `meaning` is the
/// refusal's own description.
pub(crate) fn dek_age_refused(r: &crate::dek_age::Refused<'_>, refusal: crate::dek_age::Refusal, meaning: &str) {
    static WRITTEN: std::sync::Mutex<Vec<([u8; 32], crate::dek_age::Refusal)>> = std::sync::Mutex::new(Vec::new());
    let sha256: [u8; 32] = Sha256::digest(r.payload).into();
    {
        let mut written = WRITTEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if written.contains(&(sha256, refusal)) {
            return;
        }
        if written.len() >= ONCE_LIST_LIMIT {
            written.clear();
        }
        written.push((sha256, refusal));
    }
    let code = refusal.status();
    let future = if refusal == crate::dek_age::Refusal::Future { " future=true" } else { "" };
    let fields = format!(
        "op={} result={}({code}) service={} dek_created_at={} limit={}{future}",
        r.op.name(),
        code_name(code),
        quote(r.service.as_bytes()),
        r.dek_created_at,
        refusal.limit()
    );
    let message = if r.session_ended {
        format!("DEK age limit: {meaning}; its session was ended and its keys wiped (logged once per payload and limit)")
    } else {
        format!("DEK age limit: {meaning} (logged once per payload and limit)")
    };
    match r.source {
        Some(source) => emit_for_key_file(Severity::Warning, DEK_AGE_LIMIT, &fields, source, &message),
        None => emit(Severity::Warning, DEK_AGE_LIMIT, &format!("{fields} payload_sha256={}", hex(&sha256)), &message),
    }
}

/// This process has made more than `calls` setup calls, each held to at
/// least `floor_ms`: the signature of a caller looping on them.
pub(crate) fn setup_calls_exceeded(calls: u32, floor_ms: u128) {
    emit(
        Severity::Warning,
        SETUP_CALLS_EXCEEDED,
        &format!("calls={calls} setup_min_delay_ms={floor_ms}"),
        &format!(
            "more than {calls} hkdfguard_create_kek / hkdfguard_kek_exists / hkdfguard_kek_fingerprint calls in this process; these are meant \
             to run once per application startup, and each costs a fresh provider connection plus at least \
             {floor_ms} ms -- call them once at startup, then use hkdfguard_wrap_dek / hkdfguard_unwrap_dek"
        ),
    );
}

// One record: the event's own fields, who called, then the sentence.
fn emit(severity: Severity, event: u32, fields: &str, message: &str) {
    emit_record(severity, event, fields, None, message);
}

// A session record: `key_file=` is placed as `path=` is, after who called.
// A wrapped-key session's has `key_source=payload payload_sha256=` at the
// end of its fields instead.
fn emit_for_key_file(severity: Severity, event: u32, fields: &str, key_file: KeySource<'_>, message: &str) {
    match key_file {
        KeySource::KeyFile(path) => emit_labelled(severity, event, fields, Some(("key_file", path)), message),
        KeySource::Payload(sha256) => emit_labelled(
            severity,
            event,
            &format!("{fields} key_source=payload payload_sha256={}", hex(sha256)),
            None,
            message,
        ),
    }
}

// A record that names a file: `path=` comes after who called, not among the
// event's own fields. The path is the caller's, up to PATH_MAX bytes, and
// every byte of it can take four here (`quote`); a syslog receiver cuts a
// record at its own limit (8 KiB by default in rsyslog), and a path placed
// first could push `uid`, `pid` and `exe` -- who made the call -- off the
// end of the record it sent. A relative path is followed by `cwd=`, the
// directory it was resolved against: without it the record names no file.
fn emit_for_path(severity: Severity, event: u32, fields: &str, path: &Path, message: &str) {
    emit_record(severity, event, fields, Some(path), message);
}

fn emit_record(severity: Severity, event: u32, fields: &str, path: Option<&Path>, message: &str) {
    emit_labelled(severity, event, fields, path.map(|p| ("path", p)), message);
}

thread_local! {
    /// The identity of the encrypt/decrypt session this thread is writing
    /// records for, if any: see [`with_session_identity`].
    static SESSION_IDENTITY: std::cell::Cell<Option<(u32, u32)>> = const { std::cell::Cell::new(None) };
}

/// Runs `f`, adding `session_euid` and `session_egid` to every record it
/// writes on this thread (docs/specs/aead-sessions-v1.md §10). For records
/// a session's refresher writes: it runs with the process's credentials,
/// which `uid`/`euid` show, and those need not be the identity the session
/// belongs to.
pub(crate) fn with_session_identity<R>(euid: u32, egid: u32, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<(u32, u32)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SESSION_IDENTITY.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(SESSION_IDENTITY.with(|c| c.replace(Some((euid, egid)))));
    f()
}

fn emit_labelled(severity: Severity, event: u32, fields: &str, path: Option<(&str, &Path)>, message: &str) {
    // SAFETY: getuid/geteuid take no arguments and cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    let session = SESSION_IDENTITY
        .with(std::cell::Cell::get)
        .map(|(e, g)| format!(" session_euid={e} session_egid={g}"))
        .unwrap_or_default();
    let exe = std::fs::read_link("/proc/self/exe")
        .map(|p| quote(p.as_os_str().as_bytes()))
        .unwrap_or_else(|_| "\"(unknown)\"".to_string());
    let path = path
        .map(|(label, p)| {
            let cwd = if p.is_relative() {
                match std::env::current_dir() {
                    Ok(dir) => format!(" cwd={}", quote(dir.as_os_str().as_bytes())),
                    Err(_) => " cwd=\"(unknown)\"".to_string(),
                }
            } else {
                String::new()
            };
            format!(" {label}={}{cwd}", quote(p.as_os_str().as_bytes()))
        })
        .unwrap_or_default();
    let line = format!(
        "event={event} {fields} uid={uid} euid={euid}{session} pid={} exe={exe}{path} msg={}",
        std::process::id(),
        quote(message.as_bytes())
    );
    send(severity, &line);
}

// RFC 3164 framing as the local syslog socket accepts it:
// `<PRI>TAG[PID]: MESSAGE`, the receiver adding the timestamp and host.
fn frame(severity: Severity, line: &str) -> String {
    format!("<{}>hkdfguard[{}]: {line}", FACILITY_AUTHPRIV | severity as u8, std::process::id())
}

#[cfg(not(test))]
fn send(severity: Severity, line: &str) {
    // The integration tests' out-of-process builds: records go to a socket
    // the test bound, so a test can read what a CLI run audited. Never in
    // a build that ships (packaging/check-shipped-binary.sh).
    #[cfg(hkdfguard_test_paths)]
    if let Some(socket) = std::env::var_os("HKDFGUARD_TEST_AUDIT_SOCKET") {
        deliver(Path::new(&socket), severity, line);
        return;
    }
    deliver(Path::new(SYSLOG_SOCKET), severity, line);
}

/// Records that could not be handed to the syslog socket since the last
/// one that was.
static UNDELIVERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

// Sends one record, never blocking and never failing the call being
// audited. A record that can't be sent (no socket, a full queue, no
// descriptor to send with) is counted rather than lost without trace: the
// next record that does get through ends with `audit_dropped=<count>`, and
// the first failure is said once through `log`, for a host that has a
// logger.
fn deliver(socket: &Path, severity: Severity, line: &str) {
    use std::sync::atomic::Ordering;
    let dropped = UNDELIVERED.load(Ordering::Acquire);
    let sent = if dropped == 0 {
        send_to(socket, &frame(severity, line))
    } else {
        send_to(socket, &frame(severity, &format!("{line} audit_dropped={dropped}")))
    };
    if sent {
        if dropped != 0 {
            UNDELIVERED.fetch_sub(dropped, Ordering::AcqRel); // those just reported; any counted meanwhile stay
        }
    } else {
        UNDELIVERED.fetch_add(1, Ordering::AcqRel);
        crate::provider::log_once(
            log::Level::Warn,
            format!(
                "hkdfguard: an audit record could not be sent to {} and was dropped; the next record delivered \
                 gives the count as audit_dropped (logged once per process)",
                socket.display()
            ),
        );
    }
}

/// Set once the log socket has taken a record over a stream connection and
/// refused a datagram, so later records try a stream first. A socket of
/// the other type at the path is found again by the fallback either way.
static LOG_SOCKET_IS_STREAM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Whether the record was handed to the socket. `/dev/log` is a datagram
// socket under journald and most syslog daemons, and a stream socket under
// some configurations (syslog-ng's `unix-stream()` source, some
// container log relays), which refuse a datagram with EPROTOTYPE.
fn send_to(socket: &Path, record: &str) -> bool {
    use std::sync::atomic::Ordering;
    if LOG_SOCKET_IS_STREAM.load(Ordering::Relaxed) {
        match send_stream(socket, record) {
            Ok(()) => return true,
            Err(e) if e.raw_os_error() == Some(libc::EPROTOTYPE) => {}
            Err(_) => return false,
        }
        LOG_SOCKET_IS_STREAM.store(false, Ordering::Relaxed);
    }
    match send_datagram(socket, record) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(libc::EPROTOTYPE) => {
            let sent = send_stream(socket, record).is_ok();
            if sent {
                LOG_SOCKET_IS_STREAM.store(true, Ordering::Relaxed);
            }
            sent
        }
        Err(_) => false,
    }
}

fn send_datagram(socket: &Path, record: &str) -> std::io::Result<()> {
    let sock = UnixDatagram::unbound()?;
    sock.set_nonblocking(true)?; // never risk blocking the call being audited
    sock.send_to(record.as_bytes(), socket).map(drop)
}

// One record over a new stream connection: a non-blocking connect, one
// send of the record and a NUL (the record separator syslog daemons take
// on a stream), then close. Nothing is kept between records, so nothing is
// inherited across fork. A connect or send that would block -- a full
// backlog, a full buffer -- fails, and the record counts as dropped; a
// short send does too. MSG_NOSIGNAL: a peer that went away must not raise
// SIGPIPE in a host that never asked for it.
fn send_stream(socket: &Path, record: &str) -> std::io::Result<()> {
    use std::io::Error;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let path = socket.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is plain old data; all zeroes is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.is_empty() || path.len() >= addr.sun_path.len() || path.contains(&0) {
        return Err(Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(path) {
        *dst = *src as libc::c_char;
    }
    // SAFETY: plain syscall; the result is checked before use.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by socket(2) and is owned by nothing
    // else; the OwnedFd closes it on every path.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `addr` is a valid, initialized sockaddr_un and the length
    // passed is its size; connect(2) only reads it.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(Error::last_os_error()); // EAGAIN: the backlog is full
    }
    let mut message = Vec::with_capacity(record.len() + 1);
    message.extend_from_slice(record.as_bytes());
    message.push(0);
    // SAFETY: `message` is valid for reads of its length for the call.
    let sent = unsafe { libc::send(fd.as_raw_fd(), message.as_ptr().cast(), message.len(), libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(Error::last_os_error());
    }
    if sent as usize != message.len() {
        return Err(Error::from_raw_os_error(libc::EAGAIN)); // part of a record: as good as dropped
    }
    Ok(())
}

// Unit tests never write to the host's real syslog: records are captured
// in memory for the tests to inspect, filtered by their own service names
// or paths (tests run in parallel). `send_to` is tested on its own against
// a socket the test binds.
#[cfg(test)]
static CAPTURED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn send(severity: Severity, line: &str) {
    CAPTURED.lock().unwrap_or_else(|p| p.into_inner()).push(frame(severity, line));
}

/// Records captured so far whose text contains `needle` (a test's own
/// service name or path).
#[cfg(test)]
pub(crate) fn captured_containing(needle: &str) -> Vec<String> {
    CAPTURED.lock().unwrap_or_else(|p| p.into_inner()).iter().filter(|r| r.contains(needle)).cloned().collect()
}

pub(crate) fn code_name(code: i32) -> &'static str {
    match code {
        status::OK => "OK",
        status::INVALID_ARGUMENT => "INVALID_ARGUMENT",
        status::BUFFER_TOO_SMALL => "BUFFER_TOO_SMALL",
        status::PROVIDER_UNAVAILABLE => "PROVIDER_UNAVAILABLE",
        status::PROVIDER_ERROR => "PROVIDER_ERROR",
        status::CRYPTO_ERROR => "CRYPTO_ERROR",
        status::INTERNAL_ERROR => "INTERNAL_ERROR",
        status::INVALID_SERVICE_NAME => "INVALID_SERVICE_NAME",
        status::POLICY_INVALID => "POLICY_INVALID",
        status::PAYLOAD_MALFORMED => "PAYLOAD_MALFORMED",
        status::PAYLOAD_AUTH_FAILED => "PAYLOAD_AUTH_FAILED",
        status::PAYLOAD_UNSUPPORTED => "PAYLOAD_UNSUPPORTED",
        status::KEK_FINGERPRINT_MISMATCH => "KEK_FINGERPRINT_MISMATCH",
        status::KEK_NOT_FOUND => "KEK_NOT_FOUND",
        status::KEK_ACCESS_DENIED => "KEK_ACCESS_DENIED",
        status::KEK_INVALID => "KEK_INVALID",
        status::PROCESS_HARDENING_FAILED => "PROCESS_HARDENING_FAILED",
        status::FILE_NOT_FOUND => "FILE_NOT_FOUND",
        status::FILE_ACCESS_DENIED => "FILE_ACCESS_DENIED",
        status::FILE_IO => "FILE_IO",
        status::FILE_PLAINTEXT_KEY => "FILE_PLAINTEXT_KEY",
        status::FILE_UNTRUSTED => "FILE_UNTRUSTED",
        status::FILE_OUTSIDE_ROOTS => "FILE_OUTSIDE_ROOTS",
        status::FILE_MALFORMED => "FILE_MALFORMED",
        status::FILE_TOO_SHORT => "FILE_TOO_SHORT",
        status::FILE_TOO_LONG => "FILE_TOO_LONG",
        status::LINUX_GROUP_INVALID => "LINUX_GROUP_INVALID",
        status::SESSION_SUSPENDED => "SESSION_SUSPENDED",
        status::SESSION_LIMIT_REACHED => "SESSION_LIMIT_REACHED",
        status::ENCRYPTION_LIMIT_REACHED => "ENCRYPTION_LIMIT_REACHED",
        status::ALGORITHM_UNSUPPORTED => "ALGORITHM_UNSUPPORTED",
        status::CIPHERTEXT_MALFORMED => "CIPHERTEXT_MALFORMED",
        status::CIPHERTEXT_AUTH_FAILED => "CIPHERTEXT_AUTH_FAILED",
        status::MEMORY_PROTECTION_FAILED => "MEMORY_PROTECTION_FAILED",
        status::KEY_ROTATION_REQUIRED => "KEY_ROTATION_REQUIRED",
        status::PAYLOAD_EXPIRED => "PAYLOAD_EXPIRED",
        status::DELIVERY_UNSUPPORTED => "DELIVERY_UNSUPPORTED",
        status::DELIVERY_KEY_NOT_FOUND => "DELIVERY_KEY_NOT_FOUND",
        status::ENVELOPE_MALFORMED => "ENVELOPE_MALFORMED",
        status::ENVELOPE_WRONG_SERVICE => "ENVELOPE_WRONG_SERVICE",
        status::ENVELOPE_WRONG_DELIVERY_KEY => "ENVELOPE_WRONG_DELIVERY_KEY",
        status::ENVELOPE_SIGNER_UNTRUSTED => "ENVELOPE_SIGNER_UNTRUSTED",
        status::ENVELOPE_SIGNATURE_INVALID => "ENVELOPE_SIGNATURE_INVALID",
        status::ENVELOPE_EXPIRED => "ENVELOPE_EXPIRED",
        status::ENVELOPE_REPLAYED => "ENVELOPE_REPLAYED",
        status::ENVELOPE_AUTH_FAILED => "ENVELOPE_AUTH_FAILED",
        status::SIGNED_DELIVERY_REQUIRED => "SIGNED_DELIVERY_REQUIRED",
        status::ENVELOPE_WRONG_SECRET => "ENVELOPE_WRONG_SECRET",
        _ => "UNKNOWN",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// A double-quoted field value. Printable ASCII other than `"` and `\` is
// kept; everything else -- quotes, backslashes, control characters
// (newlines included, so no value can forge a second record), and any
// non-ASCII or non-UTF-8 byte of a path -- is written as \xNN.
pub(crate) fn quote(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_with(needle: &str) -> String {
        captured_containing(needle).pop().unwrap_or_else(|| panic!("no audit record containing {needle}"))
    }

    #[test]
    fn records_are_authpriv_with_the_windows_severity_and_tag() {
        operation_failed(Op::Unwrap, "audit.test.framing", status::PAYLOAD_AUTH_FAILED);
        let record = last_with("\"audit.test.framing\"");
        assert!(record.starts_with(&format!("<84>hkdfguard[{}]: event=2003 ", std::process::id())), "{record}");
        operation_failed(Op::Wrap, "audit.test.framing.err", status::PROVIDER_ERROR);
        assert!(last_with("audit.test.framing.err").starts_with("<83>"), "error severity");
        kek_created("audit.test.framing.info", ProviderType::Tpm2, Some(ProviderType::Tpm2), Creation::Created);
        assert!(last_with("audit.test.framing.info").starts_with("<86>"), "info severity");
    }

    #[test]
    fn records_name_the_service_and_the_caller() {
        operation_failed(Op::CreateKek, "audit.test.caller", status::POLICY_INVALID);
        let record = last_with("audit.test.caller");
        assert!(
            record.contains("event=2004 op=hkdfguard_create_kek result=POLICY_INVALID(-9) service=\"audit.test.caller\""),
            "{record}"
        );
        // SAFETY: no arguments, cannot fail.
        let uid = unsafe { libc::getuid() };
        assert!(record.contains(&format!(" uid={uid} ")), "{record}");
        assert!(record.contains(&format!(" pid={} ", std::process::id())), "{record}");
        assert!(record.contains(" exe=\"/"), "{record}");
    }

    #[test]
    fn secret_records_use_the_dek_events_and_name_the_secret_never_its_value() {
        // A payload the parser can't read still yields a record: the
        // provider and fingerprint are marked unavailable, nothing fails.
        let payload = b"not a payload";
        secret_operation(Op::WrapSecret, "audit.test.secret", "vault.password", payload);
        let record = last_with("op=hkdfguard_wrap_secret result=OK service=\"audit.test.secret\"");
        assert!(record.contains("event=1002 "), "{record}");
        assert!(
            record.contains(" secret=\"vault.password\" provider=(unknown) kek_fingerprint=(unavailable) payload_sha256="),
            "{record}"
        );
        assert!(record.contains(&hex(&Sha256::digest(payload))), "{record}");
        assert!(record.ends_with("msg=\"secret wrapped\""), "{record}");

        secret_operation(Op::UnwrapSecret, "audit.test.secret", "ssl.certificate", payload);
        let record = last_with("op=hkdfguard_unwrap_secret result=OK service=\"audit.test.secret\"");
        assert!(record.contains("event=1003 ") && record.contains(" secret=\"ssl.certificate\" "), "{record}");
        assert!(record.ends_with("msg=\"secret unwrapped\""), "{record}");

        // An integrity failure on a secret unwrap is audited as on a DEK
        // unwrap; the same code on a secret wrap is not.
        operation_failed(Op::UnwrapSecret, "audit.test.secret.integrity", status::PAYLOAD_AUTH_FAILED);
        assert_eq!(captured_containing("audit.test.secret.integrity").len(), 1);
        operation_failed(Op::WrapSecret, "audit.test.secret.wraponly", status::PAYLOAD_AUTH_FAILED);
        assert!(captured_containing("audit.test.secret.wraponly").is_empty());
    }

    #[test]
    fn caller_mistakes_and_not_found_are_not_audited() {
        for code in [status::INVALID_ARGUMENT, status::BUFFER_TOO_SMALL, status::INVALID_SERVICE_NAME, status::KEK_NOT_FOUND] {
            operation_failed(Op::Wrap, "audit.test.quiet", code);
        }
        assert!(captured_containing("audit.test.quiet").is_empty());
    }

    #[test]
    fn payload_codes_are_audited_on_unwrap_only() {
        operation_failed(Op::Wrap, "audit.test.wraponly", status::PAYLOAD_MALFORMED);
        assert!(captured_containing("audit.test.wraponly").is_empty());
        for code in [status::PAYLOAD_AUTH_FAILED, status::KEK_FINGERPRINT_MISMATCH, status::PAYLOAD_MALFORMED, status::PAYLOAD_UNSUPPORTED] {
            operation_failed(Op::Unwrap, "audit.test.integrity", code);
        }
        let records = captured_containing("audit.test.integrity");
        assert_eq!(records.len(), 4);
        assert!(records.iter().all(|r| r.contains("event=2003 ")));
    }

    #[test]
    fn a_policy_refusal_is_audited_for_the_calls_that_take_no_service() {
        let file = Path::new("/srv/audit-test/policy-refused.key");
        policy_refused(Op::OpenFile, status::POLICY_INVALID, Some(file));
        policy_refused(Op::OpenSecretFile, status::LINUX_GROUP_INVALID, Some(file));
        policy_refused(Op::OpenFile, status::FILE_NOT_FOUND, Some(file)); // not a policy refusal: nothing
        let records = captured_containing("policy-refused.key");
        assert_eq!(records.len(), 2, "{records:?}");
        assert!(records[0].contains("event=2004 op=hkdfguard_open_file result=POLICY_INVALID(-9) "), "{}", records[0]);
        assert!(records[1].contains("op=hkdfguard_open_secret_file result=LINUX_GROUP_INVALID(-80) "), "{}", records[1]);

        policy_refused(Op::SecurityModel, status::POLICY_INVALID, None);
        policy_refused(Op::KeyFilePrincipalTrusted, status::LINUX_GROUP_INVALID, None);
        assert!(!captured_containing("event=2004 op=hkdfguard_security_model result=POLICY_INVALID(-9) uid=").is_empty());
        assert!(!captured_containing("op=hkdfguard_key_file_principal_trusted result=LINUX_GROUP_INVALID(-80) uid=").is_empty());
    }

    #[test]
    fn a_relative_path_is_recorded_with_the_directory_it_was_resolved_in() {
        key_file_refused(Op::OpenFile, Path::new("keys/audit-relative.key"), status::FILE_UNTRUSTED);
        let records = captured_containing("audit-relative.key");
        let cwd = quote(std::env::current_dir().unwrap().as_os_str().as_bytes());
        assert!(records[0].contains(&format!(" path=\"keys/audit-relative.key\" cwd={cwd} msg=")), "{}", records[0]);

        key_file_refused(Op::OpenFile, Path::new("/srv/audit-test/audit-absolute.key"), status::FILE_UNTRUSTED);
        let records = captured_containing("audit-absolute.key");
        assert!(!records[0].contains(" cwd="), "an absolute path needs none: {}", records[0]);
    }

    #[test]
    fn each_code_gets_the_windows_event_id() {
        let cases = [
            (status::KEK_ACCESS_DENIED, 2000),
            (status::KEK_INVALID, 2002),
            (status::POLICY_INVALID, 2004),
            (status::PROVIDER_UNAVAILABLE, 2005),
            (status::PROVIDER_ERROR, 2005),
            (status::CRYPTO_ERROR, 2005),
            (status::INTERNAL_ERROR, 2005),
        ];
        for (code, event) in cases {
            let service = format!("audit.test.ids{}", -code);
            operation_failed(Op::KekExists, &service, code);
            assert!(last_with(&format!("\"{service}\"")).contains(&format!("event={event} ")), "code {code}");
        }
        // The session ops: payload codes as for unwrap, memory protection
        // as an operation failure, caller mistakes not at all.
        for op in [Op::Encrypt, Op::Decrypt, Op::EncryptWrapped, Op::DecryptWrapped, Op::SessionRefresh] {
            for (code, event) in [
                (status::PAYLOAD_AUTH_FAILED, 2003),
                (status::KEK_FINGERPRINT_MISMATCH, 2003),
                (status::MEMORY_PROTECTION_FAILED, 2005),
                (status::POLICY_INVALID, 2004),
            ] {
                let service = format!("audit.test.sessionids.{}.{}", op.name().replace('_', ""), -code);
                operation_failed(op, &service, code);
                assert!(last_with(&format!("\"{service}\"")).contains(&format!("event={event} op={} ", op.name())), "{op:?} {code}");
            }
            for code in [status::ALGORITHM_UNSUPPORTED, status::CIPHERTEXT_MALFORMED, status::SESSION_LIMIT_REACHED] {
                let service = format!("audit.test.sessionquiet.{}.{}", op.name().replace('_', ""), -code);
                operation_failed(op, &service, code);
                assert!(captured_containing(&service).is_empty());
            }
        }
    }

    #[test]
    fn a_kek_off_the_first_choice_is_a_fallback_warning() {
        kek_created("audit.test.fallback", ProviderType::ExternalSecret, Some(ProviderType::Tpm2), Creation::Created);
        let record = last_with("audit.test.fallback");
        assert!(record.starts_with("<84>"), "{record}");
        assert!(
            record.contains("event=1001 op=hkdfguard_create_kek service=\"audit.test.fallback\" provider=EXTERNAL_SECRET preferred=TPM2"),
            "{record}"
        );
    }

    #[test]
    fn quoting_keeps_every_value_on_one_line() {
        assert_eq!(quote(b"plain/path.key"), "\"plain/path.key\"");
        assert_eq!(quote(b"a\"b\\c"), "\"a\\x22b\\x5cc\"");
        assert_eq!(quote(b"line\nbreak"), "\"line\\x0abreak\"", "no forged second record");
        assert_eq!(quote(b"caf\xc3\xa9\xff"), "\"caf\\xc3\\xa9\\xff\"");
    }

    #[test]
    fn plaintext_key_file_names_the_path() {
        plaintext_key_file(Op::OpenFile, Path::new("/srv/audit-test/plain\n.key"));
        let record = last_with("audit-test/plain");
        assert!(record.starts_with("<83>"), "{record}");
        assert!(record.contains("event=2006 op=hkdfguard_open_file result=FILE_PLAINTEXT_KEY(-37) uid="), "{record}");
        assert!(record.contains(" path=\"/srv/audit-test/plain\\x0a.key\" msg="), "{record}");
        assert!(!record.contains('\n'));
    }

    #[test]
    fn key_file_refusals_that_point_at_tampering_are_audited_and_setup_mistakes_are_not() {
        for (code, name, says) in [
            (status::FILE_UNTRUSTED, "FILE_UNTRUSTED", "could have been replaced"),
            (status::FILE_MALFORMED, "FILE_MALFORMED", "not a well-formed wrapped payload"),
            (status::FILE_TOO_SHORT, "FILE_TOO_SHORT", "not a well-formed wrapped payload"),
            (status::FILE_TOO_LONG, "FILE_TOO_LONG", "not a well-formed wrapped payload"),
            (status::FILE_OUTSIDE_ROOTS, "FILE_OUTSIDE_ROOTS", "not under a folder the policy allows"),
        ] {
            let path = format!("/srv/audit-test/refused-{name}.key");
            key_file_refused(Op::OpenFile, Path::new(&path), code);
            let record = last_with(&path);
            assert!(record.starts_with("<84>"), "a Warning: {record}");
            assert!(record.contains(&format!("event=2003 op=hkdfguard_open_file result={name}({code})")), "{record}");
            assert!(record.contains(says), "{record}");
        }
        for code in [status::FILE_NOT_FOUND, status::FILE_ACCESS_DENIED, status::FILE_IO, status::FILE_PLAINTEXT_KEY] {
            let path = format!("/srv/audit-test/quiet-{code}.key");
            key_file_refused(Op::OpenFile, Path::new(&path), code);
            assert!(captured_containing(&path).is_empty(), "code {code} is not audited here");
        }
        // A wrapped-secret file's refusal names the function that refused it.
        key_file_refused(Op::OpenSecretFile, Path::new("/srv/audit-test/refused-secret.key"), status::FILE_UNTRUSTED);
        assert!(last_with("refused-secret.key").contains("event=2003 op=hkdfguard_open_secret_file result=FILE_UNTRUSTED("));
    }

    #[test]
    fn a_long_path_cannot_push_the_caller_out_of_its_own_record() {
        // PATH_MAX bytes that each take four in the record: 16 KiB of path,
        // past where a syslog receiver cuts a record. Who called is ahead
        // of it.
        let path = format!("/srv/audit-test/long-{}", "\n".repeat(4000));
        key_file_refused(Op::OpenFile, Path::new(&path), status::FILE_UNTRUSTED);
        let record = last_with("audit-test/long-");
        let (before, _) = record.split_once(" path=").expect("the record names the file");
        assert!(before.len() < 512, "{before}");
        for field in [" uid=", " euid=", " pid=", " exe="] {
            assert!(before.contains(field), "{field} must come before the path: {before}");
        }
    }

    #[test]
    fn an_unconfirmed_creation_says_so() {
        kek_created("audit.test.unconfirmed", ProviderType::Tpm2, Some(ProviderType::Tpm2), Creation::Unconfirmed);
        let record = last_with("audit.test.unconfirmed");
        assert!(record.contains("event=1000") && record.contains("existed_before=unknown"), "{record}");
        assert!(record.contains("could not be checked"), "{record}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens a Unix datagram socket, which Miri can't")]
    fn send_to_delivers_one_datagram_and_never_blocks_or_fails() {
        // Not `private_tempdir`: nothing here goes through the library's
        // trust checks, and a socket path must fit in sun_path (108 bytes),
        // which the test root under a deep build directory (rpmbuild's
        // BUILD/<name>-build/<name>/target/tmp/...) can exceed. The system
        // temp dir is short; `tempdir` makes a 0700 directory in it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        let record = frame(Severity::Info, "event=1002 op=hkdfguard_wrap_dek msg=\"x\"");
        send_to(&path, &record);
        let mut buf = [0u8; 1024];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], record.as_bytes());
        // No receiver at all: nothing, at once -- and it says so.
        assert!(!send_to(&dir.path().join("absent.sock"), &record));
    }

    // F10 of the December 2026 review: a log socket that is a stream
    // socket (syslog-ng's `unix-stream()` source, some containers'
    // log relays) refuses a datagram with EPROTOTYPE, and every record was
    // lost.
    #[test]
    #[cfg_attr(miri, ignore = "opens a Unix stream socket, which Miri can't")]
    #[serial_test::serial(audit_socket_type)]
    fn send_to_reaches_a_stream_socket_one_nul_terminated_record_per_connection() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        for text in ["first", "second"] {
            let record = frame(Severity::Info, &format!("event=1002 msg=\"{text}\""));
            assert!(send_to(&path, &record), "{text}: sent");
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).unwrap();
            assert_eq!(got, [record.as_bytes(), b"\0"].concat(), "{text}: one record, NUL-terminated, then closed");
        }
        // A datagram socket at the path again: found again.
        std::fs::remove_file(&path).unwrap();
        let receiver = UnixDatagram::bind(&path).unwrap();
        let record = frame(Severity::Info, "event=1002 msg=\"third\"");
        assert!(send_to(&path, &record));
        let mut buf = [0u8; 1024];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], record.as_bytes());
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens a Unix stream socket, which Miri can't")]
    #[serial_test::serial(audit_socket_type)]
    fn a_stream_socket_with_a_full_backlog_drops_the_record_at_once() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // SAFETY: a listening socket the test owns; listen(2) again only
        // changes its backlog, here to the smallest the kernel allows.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        // Fill it with connections nobody accepts: a stream send that
        // connects succeeds until the backlog is full.
        let record = frame(Severity::Info, "event=1002 msg=\"x\"");
        let mut queued = 0;
        while send_stream(&path, &record).is_ok() {
            queued += 1;
            assert!(queued < 1000, "the backlog never filled");
        }
        let started = std::time::Instant::now();
        assert!(!send_to(&path, &record), "dropped");
        assert!(started.elapsed() < std::time::Duration::from_millis(100), "at once: {:?}", started.elapsed());
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens a Unix datagram socket, which Miri can't")]
    fn records_that_cannot_be_sent_are_counted_in_the_next_one_that_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sock");
        // Nothing is listening yet: two records are dropped.
        deliver(&path, Severity::Warning, "event=2003 msg=\"first\"");
        deliver(&path, Severity::Warning, "event=2003 msg=\"second\"");
        let receiver = UnixDatagram::bind(&path).unwrap();
        let mut buf = [0u8; 1024];
        deliver(&path, Severity::Info, "event=1002 msg=\"third\"");
        let n = receiver.recv(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"event=1002 msg=\"third\" audit_dropped=2"), "{}", String::from_utf8_lossy(&buf[..n]));
        // Reported once.
        deliver(&path, Severity::Info, "event=1002 msg=\"fourth\"");
        let n = receiver.recv(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"msg=\"fourth\""), "{}", String::from_utf8_lossy(&buf[..n]));
    }

    #[test]
    fn a_retire_refused_for_its_fingerprint_is_audited() {
        operation_failed(Op::RetireKek, "audit.test.retire.mismatch", status::KEK_FINGERPRINT_MISMATCH);
        let record = last_with("audit.test.retire.mismatch");
        assert!(record.contains("event=2000 op=") && record.contains("KEK_FINGERPRINT_MISMATCH(-16)"), "{record}");
        assert!(record.contains("nothing was deleted"), "{record}");
        // Still not for a wrap, where the code can't arise.
        operation_failed(Op::Wrap, "audit.test.retire.wrap", status::KEK_FINGERPRINT_MISMATCH);
        assert!(captured_containing("audit.test.retire.wrap").is_empty());
    }
}
