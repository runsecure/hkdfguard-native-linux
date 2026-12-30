//! hkdfguard-native-linux: `HMAC-SHA-256 KDF (SP 800-108) -> AES-256-GCM`
//! DEK wrapping backed by a priority-ordered chain of KEK providers (TPM2,
//! PKCS#11, external secret, ephemeral).
//!
//! This crate's only public interface is the stable C ABI below. No
//! Rust-specific type crosses that boundary, no provider handle (TPM,
//! OpenSSL, PKCS#11 object) is ever exposed, and no panic is allowed to
//! unwind across it -- see [`hkdfguard_wrap_dek`], [`hkdfguard_unwrap_dek`],
//! and [`hkdfguard_generate_and_wrap_dek`].

mod aead; // hkdfguard_encrypt / hkdfguard_decrypt: implicit key-file sessions (ADR-0003)
mod audit; // the audit trail: syslog (authpriv) records, the Windows build's Event Log events
mod crypto; // KEK PRF -> AES-GCM protocol
mod delivery; // signed, ML-KEM-encrypted DEK delivery for the CLI (ADR-0004); never in the C ABI
mod error; // internal error type + public status codes
#[cfg(any(feature = "tpm2", feature = "delivery"))]
mod key_dir; // a directory of key files only the KEK administrator may change: checks, lock, writer
mod key_file; // reading and checking a wrapped-DEK key file (hkdfguard_open_file)
mod payload; // wrapped-payload wire format
mod policy; // administrative key-selection policy (/etc/hkdfguard/policy.toml)
mod provider; // provider trait + selection chain
mod reveal_probe; // test builds: where a reveal put each key (docs/specs/aead-sessions-v1.md §11.3)
mod secure_file; // hardened, check-then-read-safe file access + self-wiping SecretBuffer
mod secure_pages; // locked, dump- and fork-excluded pages for keys that outlive a call
mod security_model; // production/developer: who may create and retire KEKs, and whose key files are trusted
#[cfg(test)]
mod test_tmp; // where tests make temp dirs: a private root, not the sticky /tmp nothing this crate reads may live under
mod stack_scrub; // zeroes the dead stack frames a key derivation leaves key material in
mod version_note; // the library's version as an ELF note, which the language bindings read before loading it
mod wall_clock; // the wall clock a payload's dek_created_at comes from (ADR-0005 decision 11)
mod dek_age; // the [payloads] age limits on a DEK, from its dek_created_at (spec §17.3-17.4)
#[cfg(feature = "pipeline")]
mod pipeline; // the pipeline package's DEK in protected memory (ADR-0006); Rust only, never in the C ABI
mod rewrap; // hkdfguard_rewrap_dek: a DEK moved to its service's current KEK, in protected memory (spec §17.5)

pub use error::status; // re-export the status-code constants as part of this crate's public (Rust-side) surface

/// Administration for the `hkdfguard` CLI: operations deliberately kept
/// out of the C ABI, so no C, Python or .NET application linking the
/// shared library can call them. Rust-only and not a stable interface.
///
/// Not a security boundary for Rust code: a Rust program that depends on
/// this crate can call these as the CLI does. What protects them is what
/// they check themselves -- `retire_kek` refuses anyone but root under the
/// production security model, and deletes nothing without the KEK's exact
/// fingerprint -- not who can reach them.
#[doc(hidden)]
pub mod admin {
    use super::*;

    pub use crate::rewrap::PendingRewrap;
    pub use secure_file::{acl_grants_of_file, acl_problem, strip_acl, AclGrant, AclWho, DirProblem, Owner, PrincipalTrust};
    pub use security_model::{DEPLOYERS_GROUP, OVER_BROAD_GROUPS};

    /// The pipeline package (ADR-0006 decision 3): a DEK generated in
    /// protected memory, the hardened reader for the files it reads, and
    /// the process hardening its agent applies. Only with the `pipeline`
    /// feature, which nothing that ships to a host enables.
    #[cfg(feature = "pipeline")]
    pub use crate::pipeline::{
        block_termination_signals, check_encapsulation_key, check_secret_name, effective_uid, memlock_limit, wait_for_termination_signal, normalize_service_name, peer_uid, private_file_requirements,
        PipelineSealRequest, PipelineSecretSealRequest, PipelineSigner, ProtectedDek, ProtectedSecret, ProtectedSigningKey,
        ValueAlgorithm, DEK_LEN, EXPORTED_DEK_LEN, MAX_ENCRYPTIONS, MAX_SECRET_LEN, MAX_VALUE_PLAINTEXT_LEN,
    };
    #[cfg(feature = "pipeline")]
    pub use secure_file::{open_checked, FileRequirements, SecretBuffer};
    #[cfg(feature = "pipeline")]
    pub use delivery::FINGERPRINT_LEN;

    /// Envelope delivery (ADR-0004; docs/specs/dek-delivery-v1.md §9.1):
    /// delivery keys, `wrap` from an envelope, the plaintext refusal, and
    /// the pipeline's sealing operations. Like everything in this module,
    /// reachable from Rust only: the C ABI has none of it.
    pub use delivery::{
        attach_signature, create_delivery_key, generate_signer_key, refuse_plaintext_delivery, refuse_plaintext_secret, retire_delivery_key,
        rotate_delivery_key, seal_dek, show_delivery_key, signer_fingerprint, wrap_from_envelope, wrap_from_sealed_secret, DeliveryKey, PendingDelivery, SealRequest,
        SealSigner, SealedDek, ENCAPSULATION_KEY_LEN, ENVELOPE_ID_LEN, MAX_ENVELOPE_LEN, MAX_LIFETIME_SECONDS,
        MAX_SEALED_SECRET_LEN, MAX_UNSIGNED_ENVELOPE_LEN, MAX_UNSIGNED_SEALED_SECRET_LEN, MIN_LIFETIME_SECONDS, MU_LEN, SIGNATURE_LEN, SIGNER_PUBLIC_KEY_DER_LEN,
        SIGNER_PUBLIC_KEY_LEN, SIGNER_SEED_LEN,
    };

    /// The first of `dir` and its ancestors, up to `/`, that `trust`
    /// refuses, and why: the library's own per-directory rule (owner, write
    /// bits and POSIX ACL entries, sticky directories never trusted,
    /// sticky directories on read-only mounts exempt), so
    /// the CLI judges folders exactly as the library will. `dir` must be
    /// canonical.
    pub fn first_untrusted_dir(dir: &std::path::Path, trust: &dyn PrincipalTrust) -> Option<(std::path::PathBuf, DirProblem)> {
        secure_file::first_untrusted_dir(dir, trust)
    }

    /// Whose folders a key file the CLI writes may sit under. Production:
    /// exactly whom the library trusts with key files (root and deployers,
    /// and group write only through a deployer group), since that doesn't
    /// depend on who reads the file. Developer: any owner, no group write --
    /// the library's owner rule there is "root or the reading process's own
    /// user", which the CLI, often running as root for an application's
    /// account, can't know, so only modes are judged.
    pub fn key_file_writer_trust() -> Result<Box<dyn PrincipalTrust>, AdminError> {
        let _policy = policy::snapshot_for_call();
        let trust = security_model::Trust::current()?;
        Ok(match trust.model() {
            security_model::SecurityModel::Production => Box::new(trust),
            security_model::SecurityModel::Developer => Box::new(ModeOnly),
        })
    }

    /// Whether a key file at `real` -- a path whose folder is a real folder,
    /// with no symlink anywhere in it -- would be beneath a folder the
    /// policy allows key files in (`key_files.roots`, or the built-in
    /// defaults): `Ok(None)` if so; otherwise `Ok(Some(roots))`, the
    /// allowed folders spelled for a message. The library refuses to read
    /// a key file anywhere else (`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`), so
    /// the CLI refuses to write one there.
    pub fn key_file_roots_refusal(real: &std::path::Path) -> Result<Option<String>, AdminError> {
        let _policy = policy::snapshot_for_call();
        let roots = policy::key_file_roots()?;
        Ok((!roots.contains(real)).then(|| roots.describe()))
    }

    /// Any owner; group write never. See [`key_file_writer_trust`].
    struct ModeOnly;

    impl PrincipalTrust for ModeOnly {
        fn trusts_owner(&self, _uid: u32) -> bool {
            true
        }
        fn trusts_group_writer(&self, _gid: u32) -> bool {
            false
        }
    }

    /// Confirms `file` is the file `spelled` names now: by its path in
    /// `/proc/self/fd` where `/proc` is mounted, and always by device and
    /// inode -- the check the library makes after every open of a file it
    /// reads. `spelled` must be canonical.
    pub fn verify_opened(file: &std::fs::File, spelled: &std::path::Path) -> std::io::Result<()> {
        secure_file::verify_opened(file, spelled, spelled, std::path::Path::new("/proc"))
    }

    /// Why an administrative operation failed: the status code it maps to
    /// (as the C functions would return it), and a sentence for the
    /// operator. Never contains key material.
    #[derive(Debug)]
    pub struct AdminError {
        pub status: i32,
        pub message: String,
    }

    impl From<error::Error> for AdminError {
        fn from(e: error::Error) -> Self {
            AdminError { status: e.status_code(), message: e.to_string() }
        }
    }

    /// The KEK fingerprint a wrapped payload carries -- the KEK it was
    /// sealed to -- parsed with the library's own payload parser (version,
    /// field lengths, no trailing bytes), so the CLI never hard-codes this
    /// library's private layout. `None` if `payload` isn't a well-formed one.
    pub fn payload_fingerprint(payload: &[u8]) -> Option<[u8; payload::FINGERPRINT_LEN]> {
        payload::Payload::from_bytes(payload).ok().map(|p| p.fingerprint)
    }

    /// When a payload says its DEK was first wrapped (`dek_created_at`,
    /// seconds since the epoch), parsed but NOT authenticated: for display
    /// only, of a payload the library has just produced or opened.
    pub fn payload_dek_created_at(payload: &[u8]) -> Option<u64> {
        payload::Payload::from_bytes(payload).ok().map(|p| p.dek_created_at)
    }

    /// `hkdfguard_rewrap_dek` for the CLI's `rewrap` (spec §17.6): the
    /// same checks and steps after the arguments. `key_file` is the file
    /// the payload was read from, and that the CLI replaces. Event 1016,
    /// naming it, is written only when the CLI commits the result after
    /// replacing the file; a result dropped uncommitted writes an
    /// operation-failed record naming the file instead.
    pub fn rewrap_key_file_payload(service: &str, payload: &[u8], key_file: &std::path::Path) -> Result<PendingRewrap, AdminError> {
        let service = match service_name_problem(service) {
            None => normalize_service(service),
            Some(problem) => {
                return Err(AdminError { status: status::INVALID_SERVICE_NAME, message: format!("invalid service name: {problem}") })
            }
        };
        if payload.len() > crypto::MAX_WRAPPED_LEN {
            return Err(AdminError {
                status: status::PAYLOAD_MALFORMED,
                message: "the payload is longer than any wrap produces".to_string(),
            });
        }
        match rewrap::rewrap(&service, payload) {
            Ok(new) => Ok(PendingRewrap::new(service, payload, new, key_file)),
            Err(code) => Err(AdminError { status: code, message: format!("hkdfguard_rewrap_dek failed ({})", audit::code_name(code)) }),
        }
    }

    /// Permanently deletes the KEK `service` currently resolves to -- the
    /// one every wrap uses -- if its fingerprint is `expected_fingerprint`.
    /// Only a provider that stores one key per service can do this
    /// (TPM2, PKCS#11); any other refuses, saying why. The fingerprint is checked
    /// twice: against the KEK the service resolves to, and by the provider
    /// on the very objects it deletes. A setup call (serialized, held to
    /// the latency floor), and audited (1004) on success. Under the
    /// production security model, root only: anyone else gets
    /// `KEK_ACCESS_DENIED` and nothing is deleted.
    ///
    /// Every DEK wrapped under the KEK becomes unrecoverable. Returns the
    /// provider it was deleted from.
    pub fn retire_kek(service: &str, expected_fingerprint: &[u8; payload::FINGERPRINT_LEN]) -> Result<provider::ProviderType, AdminError> {
        let c_service = std::ffi::CString::new(service).map_err(|_| AdminError {
            status: status::INVALID_SERVICE_NAME,
            message: "the service name contains a NUL byte".to_string(),
        })?;
        let service = cstr_to_service(c_service.as_ptr()).map_err(|code| AdminError {
            status: code,
            message: "invalid service name: 1..=128 ASCII letters, digits and '.', not starting with '.' or containing \"..\""
                .to_string(),
        })?;

        let result = gated_setup(|| -> Result<provider::ProviderType, error::Error> {
            if !security_model::may_administer_keks(security_model::current()?) {
                return Err(error::Error::AccessDenied("under the production security model only root retires a KEK"));
            }
            let (provider, handle) = provider::select_existing(&service)?;
            if crypto::kek_fingerprint(&*handle)? != *expected_fingerprint {
                return Err(error::Error::KekFingerprintMismatch);
            }
            drop(handle);
            provider.retire_kek(&service, expected_fingerprint)?;
            // The service's delivery keys were sealed under the KEK that
            // is now gone, and its replay state belongs to them: removed
            // with it (docs/specs/dek-delivery-v1.md §5.5). A file that
            // can't be removed is reported, and undoes nothing.
            #[cfg(feature = "delivery")]
            for problem in delivery::host::remove_service_files(&service) {
                log::warn!("hkdfguard: retired the KEK for service \"{service}\", but a delivery file is left: {problem}");
            }
            Ok(provider.provider_type())
        });
        match result {
            Ok(provider_type) => {
                audit::kek_retired(&service, provider_type, expected_fingerprint);
                Ok(provider_type)
            }
            Err(e) => {
                log::error!("hkdfguard: retire_kek failed for service \"{service}\": {e}");
                audit::operation_failed(audit::Op::RetireKek, &service, e.status_code());
                Err(e.into())
            }
        }
    }
}

use std::os::raw::{c_char, c_int, c_uint}; // C-ABI-compatible integer/char types
use std::ptr; // raw-pointer helpers (`copy_nonoverlapping`, `write_bytes`)
use std::sync::atomic::{AtomicU32, Ordering}; // per-process count of setup calls, for the misuse warning
use std::sync::Mutex; // serializes setup calls (see `gated_setup`)
use std::time::{Duration, Instant}; // the setup-call latency floor
use zeroize::Zeroize; // scrub sensitive stack buffers before returning

pub(crate) const MAX_SERVICE_LEN: usize = 128; // spec-mandated maximum service-name length in bytes

/// Serializes every setup call (`hkdfguard_create_kek`,
/// `hkdfguard_kek_exists`, `hkdfguard_kek_fingerprint`, and the CLI's
/// `admin::retire_kek`) so that, combined with the latency floor in
/// `gated_setup`, their aggregate rate is capped at one per
/// `policy::setup_min_delay()` regardless of how many threads call in.
static SETUP_GATE: Mutex<()> = Mutex::new(());

/// How many setup calls this process has made. They're meant to happen
/// once per application startup, so a count well beyond that is the
/// signature of a caller looping on them -- see `SETUP_CALLS_WARN_AT`.
static SETUP_CALLS: AtomicU32 = AtomicU32::new(0);

/// Setup-call count past which a warning is logged (once). Generous enough
/// for a multi-service application's genuine startup, small enough that a
/// hot loop trips it within seconds.
const SETUP_CALLS_WARN_AT: u32 = 10;

/// Test-only override of the setup latency floor. `Some(d)` uses `d`
/// instead of consulting the policy; `None` uses the policy exactly as
/// production does. Defaults to `Some(Duration::ZERO)` so the test suite's
/// dozens of setup calls don't each cost a second; the tests that exercise
/// the floor itself set it explicitly and are `#[serial]`.
#[cfg(test)]
static SETUP_DELAY_OVERRIDE_FOR_TESTS: Mutex<Option<Duration>> = Mutex::new(Some(Duration::ZERO));

#[cfg(test)]
fn set_setup_delay_for_tests(override_delay: Option<Duration>) {
    *SETUP_DELAY_OVERRIDE_FOR_TESTS.lock().unwrap_or_else(|p| p.into_inner()) = override_delay;
}

fn effective_setup_min_delay() -> Duration {
    #[cfg(test)]
    {
        if let Some(d) = *SETUP_DELAY_OVERRIDE_FOR_TESTS.lock().unwrap_or_else(|p| p.into_inner()) {
            return d;
        }
    }
    policy::setup_min_delay()
}

/// Runs `f` (the provider-touching part of a setup call) under the setup
/// gate: serialized against every other setup call, and not returning
/// until at least `policy::setup_min_delay()` has elapsed since entry --
/// whatever `f` returned, and however quickly. Argument validation happens
/// *before* callers reach this, so an invalid pointer or service string
/// still fails immediately; only calls that would actually reach a
/// provider pay the floor. See `policy::setup_min_delay` for the rationale.
fn gated_setup<T>(f: impl FnOnce() -> T) -> T {
    // A panic inside an earlier setup call (caught at the FFI boundary)
    // poisons the mutex; that's not a reason to stop gating, so recover
    // the guard rather than propagating the poison.
    let _serialized = SETUP_GATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // One read of the policy file serves the whole call -- taken here, once
    // the gate is held, not by the caller before it waited: a call queued
    // behind others (each held to the floor) would otherwise decide who may
    // create or retire a KEK from the policy as it was when it arrived,
    // seconds after an administrator replaced it.
    let _policy = policy::snapshot_for_call();
    let entered = Instant::now();
    let floor = effective_setup_min_delay();

    let result = f();

    let count = SETUP_CALLS.fetch_add(1, Ordering::Relaxed) + 1;
    if count == SETUP_CALLS_WARN_AT + 1 {
        log::warn!(
            "hkdfguard: more than {SETUP_CALLS_WARN_AT} create_kek/kek_exists/kek_fingerprint calls in this process; \
             these are meant to run once per application startup, and each costs a fresh provider \
             connection plus at least {} ms",
            floor.as_millis()
        );
        audit::setup_calls_exceeded(SETUP_CALLS_WARN_AT, floor.as_millis());
    }

    if let Some(remaining) = floor.checked_sub(entered.elapsed()) {
        if !remaining.is_zero() {
            std::thread::sleep(remaining);
        }
    }
    result
}

/// This call's own copy of the caller's wrapped payload, read once.
///
/// An unwrap reads the payload to open it and again, after the provider
/// has answered, for its audit record (the payload's hash, provider and KEK
/// fingerprint). Read from the caller's buffer both times, another thread
/// of the caller could change the bytes in between -- a TPM or HSM round
/// trip is a wide window -- and the record would then describe a payload
/// that was never unwrapped, and tie back to no wrap record. Public bytes:
/// an ordinary heap copy.
///
/// At most `longest + 1` bytes are copied, `longest` being the longest
/// payload of this kind a wrap produces: anything longer is refused by its
/// length alone, as one byte over is, so a caller passing a huge buffer
/// doesn't have it copied first.
fn copy_of_payload(wrapped: &[u8], longest: usize) -> Vec<u8> {
    wrapped[..wrapped.len().min(longest + 1)].to_vec()
}

/// Wraps a 32-byte Data Encryption Key (DEK) under the persistent
/// Key Encryption Key (KEK) identified by `service`, using the currently
/// strongest available provider.
///
/// # Parameters
/// - `service`: NUL-terminated UTF-8 string, 1..=128 bytes, identifying
///   the KEK; only ASCII alphanumeric characters and `.` are allowed, and
///   it may not start with `.` or contain two consecutive dots (`..`). A
///   null pointer, an empty string, a string over 128 bytes, non-UTF-8
///   bytes, a disallowed character, or a dot rule violation all yield
///   [`status::INVALID_SERVICE_NAME`]. Case-insensitive: normalized
///   to lowercase internally, so e.g. `"Com.Example.Orders"` and
///   `"com.example.orders"` always resolve to the same KEK. The caller
///   retains ownership; it is only read during the call.
/// - `dek` / `dek_len`: the 32-byte DEK to wrap. `dek_len` must be exactly
///   32.
/// - `out` / `out_len`: on input, `*out_len` is the capacity of `out` in
///   bytes. On success, the wrapped payload is written to `out` and
///   `*out_len` is set to its length. On [`status::BUFFER_TOO_SMALL`],
///   nothing is written to `out` and `*out_len` is set to the required
///   length; the caller should retry with a larger buffer (the wrapped
///   payload for a 32-byte DEK is at most a few hundred bytes; callers
///   that want a safe fixed size can allocate 512 bytes).
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// `service` must be a valid, NUL-terminated, readable C string pointer.
/// `dek` must be readable for `dek_len` bytes. `out_len` must be a valid,
/// readable and writable pointer to an `int`. `out` must be writable for
/// at least `*out_len` bytes, unless null (in which case `*out_len` must
/// be 0).
#[no_mangle] // keeps the exported symbol name exactly `hkdfguard_wrap_dek`, not a mangled Rust name
pub extern "C" fn hkdfguard_wrap_dek(
    service: *const c_char,
    dek: *const u8,
    dek_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    // `catch_unwind` is what makes the "no panic ever crosses the ABI"
    // guarantee real: if anything inside `wrap_impl` panics, it's caught
    // here and converted into a normal error code instead of unwinding
    // into the C caller (which would be undefined behavior).
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wrap_impl(audit::Op::Wrap, service, dek, dek_len, out, out_len)
    })) {
        Ok(code) => code, // normal path: whatever status code `wrap_impl` returned
        Err(_) => {
            report_caught_panic("hkdfguard_wrap_dek", Some((audit::Op::Wrap, service)));
            status::INTERNAL_ERROR // a panic means a bug in this crate, not a normal failure
        }
    }
}

/// Unwraps a payload previously produced by [`hkdfguard_wrap_dek`] for the
/// same `service`, recovering the original 32-byte DEK.
///
/// # Parameters
/// - `service`: must match the value passed to `hkdfguard_wrap_dek` when
///   this payload was produced (case-insensitively -- see that function's
///   doc comment); any other mismatch is indistinguishable from tampering
///   and yields [`status::PAYLOAD_AUTH_FAILED`] (or, when the other
///   service's KEK differs, [`status::KEK_FINGERPRINT_MISMATCH`] first).
///   An invalid service string (see
///   `hkdfguard_wrap_dek`'s doc comment) yields
///   [`status::INVALID_SERVICE_NAME`].
/// - `wrapped` / `wrapped_len`: the wrapped payload bytes.
/// - `out` / `out_len`: on input, `*out_len` is the capacity of `out`. On
///   success, the 32-byte DEK is written to `out` and `*out_len` is set to
///   32. On any failure, including a caught panic, every byte of the
///   caller's original buffer capacity is zeroed and no key material is
///   left in `out` -- unless `out_len` is NULL, in which case there is no
///   declared capacity and `out` is left untouched.
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// Same pointer/length obligations as [`hkdfguard_wrap_dek`], applied to
/// `wrapped`/`wrapped_len` in place of `dek`/`dek_len`.
#[no_mangle]
pub extern "C" fn hkdfguard_unwrap_dek(
    service: *const c_char,
    wrapped: *const u8,
    wrapped_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    // Captured before any work, so even a caught panic can honor the
    // "zeroed on every failure" contract. Reading through a raw pointer
    // can't panic; a NULL `out_len` just means there's no known capacity.
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unwrap_impl(service, wrapped, wrapped_len, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_unwrap_dek", Some((audit::Op::Unwrap, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Re-wraps a DEK payload under `service`'s current KEK, without the DEK
/// leaving the library and with its `dek_created_at` unchanged
/// (docs/specs/aead-sessions-v1.md §17.5). See `include/hkdfguard.h` for
/// the full contract.
///
/// # Parameters
/// - `service`: as for [`hkdfguard_unwrap_dek`].
/// - `payload` / `payload_len`: the payload to re-wrap, 1 ..=
///   `HKDFGUARD_WRAPPED_MAX_LEN` bytes.
/// - `out` / `out_len`: at least `HKDFGUARD_WRAPPED_MAX_LEN` bytes of
///   capacity, not overlapping `payload`. On success the new payload and
///   its exact length. On any failure after the capacity check, `out` is
///   zeroed across its whole capacity.
///
/// # Safety
/// `payload` readable for `payload_len` bytes; `out` writable for
/// `*out_len` bytes; `service` a NUL-terminated C string.
#[no_mangle]
pub extern "C" fn hkdfguard_rewrap_dek(
    service: *const c_char,
    payload: *const u8,
    payload_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rewrap_impl(service, payload, payload_len, out, out_len, capacity))) {
        Ok(code) => code,
        Err(_) => {
            // Never over the caller's payload: an overlapping `out` was
            // refused before anything could panic, and is left alone.
            let overlapping = aead::overlaps(out, usize::try_from(capacity).unwrap_or(0), payload, usize::try_from(payload_len).unwrap_or(0));
            if !overlapping {
                zero_caller_buffer(out, capacity);
            }
            report_caught_panic("hkdfguard_rewrap_dek", Some((audit::Op::RewrapDek, service)));
            status::INTERNAL_ERROR
        }
    }
}

// The logic behind `hkdfguard_rewrap_dek`: the argument checks of §17.5
// steps 1-4, in order, then `rewrap::rewrap`.
fn rewrap_impl(service: *const c_char, payload: *const u8, payload_len: c_int, out: *mut u8, out_len: *mut c_int, capacity: c_int) -> c_int {
    // 1. Arguments. Nothing is written: `out` may be the caller's payload.
    if payload.is_null() || payload_len < 1 || out_len.is_null() || capacity < 0 || (out.is_null() && capacity > 0) {
        return status::INVALID_ARGUMENT;
    }
    let cap = capacity as usize;
    if aead::overlaps(out, cap, payload, payload_len as usize) {
        return status::INVALID_ARGUMENT;
    }
    // 2. Service.
    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code,
    };
    // 3. Capacity: enough for any payload, known before anything is parsed
    // or any provider reached.
    if cap < crypto::MAX_WRAPPED_LEN {
        // SAFETY: out_len is non-NULL (checked above).
        unsafe { *out_len = crypto::MAX_WRAPPED_LEN as c_int };
        return status::BUFFER_TOO_SMALL;
    }
    // From here on every failure zeroes `out` (non-NULL: cap > 0).
    let fail = |code: c_int| {
        zero_caller_buffer(out, capacity);
        code
    };
    // 4. Length, before any of it is read; the structural checks follow
    // in `rewrap` on this call's own copy.
    if payload_len as usize > crypto::MAX_WRAPPED_LEN {
        audit::operation_failed(audit::Op::RewrapDek, &service_str, status::PAYLOAD_MALFORMED);
        return fail(status::PAYLOAD_MALFORMED);
    }
    // SAFETY: payload is non-NULL and readable for payload_len bytes
    // (caller contract); copied once, so what is checked is what is used.
    let old = unsafe { std::slice::from_raw_parts(payload, payload_len as usize) }.to_vec();
    match rewrap::rewrap(&service_str, &old) {
        Ok(new) => {
            // The library can't know what the caller does with the payload:
            // event 1016 as it returns.
            audit::dek_rewrapped(&service_str, &old, &new, None);
            // SAFETY: out is writable for cap >= MAX_WRAPPED_LEN >= new.len()
            // bytes, and does not overlap `old` (this call's own copy).
            unsafe {
                ptr::copy_nonoverlapping(new.as_ptr(), out, new.len());
                *out_len = new.len() as c_int;
            }
            status::OK
        }
        Err(code) => fail(code),
    }
}

/// Wraps a secret -- a password, such as a certificate's or a vault's --
/// of 1..=256 bytes under the persistent KEK identified by `service`,
/// bound to the secret name `secret_name`. See `include/hkdfguard.h` for
/// the full contract.
///
/// The wrapping key is derived under the SP 800-108 label
/// `"hkdfguard-secret-v1/" || secret_name` (see [`crypto::wrap_secret`]),
/// so the payload opens only through [`hkdfguard_unwrap_secret`] with the
/// same `service` and `secret_name`: never as a DEK, and never as a secret
/// of another name.
///
/// # Parameters
/// - `service`: as for [`hkdfguard_wrap_dek`].
/// - `secret_name`: NUL-terminated, 1..=64 bytes of lowercase ASCII
///   letters, digits, `.`, `_` and `-` (e.g. `"vault.password"`). Not
///   normalized: anything else, including uppercase, is
///   [`status::INVALID_ARGUMENT`].
/// - `secret` / `secret_len`: the secret, 1..=256 bytes.
/// - `out` / `out_len`: as for [`hkdfguard_wrap_dek`], with
///   `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` as the size that always fits.
///
/// # Safety
/// As for [`hkdfguard_wrap_dek`]; `secret_name` must be a valid,
/// NUL-terminated, readable C string pointer, and `secret` readable for
/// `secret_len` bytes.
#[no_mangle]
pub extern "C" fn hkdfguard_wrap_secret(
    service: *const c_char,
    secret_name: *const c_char,
    secret: *const u8,
    secret_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wrap_secret_impl(service, secret_name, secret, secret_len, out, out_len)
    })) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_wrap_secret", Some((audit::Op::WrapSecret, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Unwraps a payload produced by [`hkdfguard_wrap_secret`] for the same
/// `service` and `secret_name`. See `include/hkdfguard.h` for the full
/// contract.
///
/// # Parameters
/// - `service`, `secret_name`: as for [`hkdfguard_wrap_secret`]; either
///   one differing from the wrap's yields [`status::PAYLOAD_AUTH_FAILED`]
///   (or [`status::KEK_FINGERPRINT_MISMATCH`] for a service with another
///   KEK). A DEK payload is [`status::PAYLOAD_MALFORMED`].
/// - `wrapped` / `wrapped_len`: the wrapped payload bytes.
/// - `out` / `out_len`: `*out_len` must be at least 256
///   (`HKDFGUARD_SECRET_MAX_LEN`), checked before any provider is
///   reached; below that, [`status::BUFFER_TOO_SMALL`] with `*out_len`
///   set to 256. On success the secret is written to `out` -- not
///   NUL-terminated -- and `*out_len` set to its length. On any failure,
///   the caller's whole declared buffer is zeroed, as for
///   [`hkdfguard_unwrap_dek`].
///
/// # Safety
/// As for [`hkdfguard_unwrap_dek`], plus `secret_name` as for
/// [`hkdfguard_wrap_secret`].
#[no_mangle]
pub extern "C" fn hkdfguard_unwrap_secret(
    service: *const c_char,
    secret_name: *const c_char,
    wrapped: *const u8,
    wrapped_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unwrap_secret_impl(service, secret_name, wrapped, wrapped_len, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_unwrap_secret", Some((audit::Op::UnwrapSecret, service)));
            status::INTERNAL_ERROR
        }
    }
}

// Audits a panic caught at an ABI boundary as INTERNAL_ERROR (event
// 2005), as the Windows build audits anything that escapes. Only when the
// service name is valid: an invalid one is a caller mistake, never audited.
// Logs, and where `audit_as` names an operation audits, a panic caught at
// an ABI boundary. Called after the boundary's own cleanup (zeroing the
// caller's buffer), and inside a catch_unwind of its own: the logger is the
// host application's, and a panic out of it here would unwind across
// `extern "C"` and abort the process.
fn report_caught_panic(boundary: &str, audit_as: Option<(audit::Op, *const c_char)>) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        log::error!("hkdfguard: internal panic caught at {boundary} boundary");
        if let Some((op, service)) = audit_as {
            audit_internal_error(op, service);
        }
    }));
}

fn audit_internal_error(op: audit::Op, service: *const c_char) {
    if let Ok(service) = cstr_to_service(service) {
        audit::operation_failed(op, &service, status::INTERNAL_ERROR);
    }
}

// `*out_len` as the caller declared it, or 0 when `out_len` is NULL.
fn declared_capacity(out_len: *const c_int) -> c_int {
    if out_len.is_null() {
        return 0;
    }
    // SAFETY: non-null; caller contract guarantees a valid, initialized `int`.
    unsafe { *out_len }
}

// Zeroes the caller's whole declared `out` buffer, for every unwrap
// failure path. A no-op when there is no buffer or no positive capacity
// (a NULL `out_len` gives 0), since then nothing can be safely written.
pub(crate) fn zero_caller_buffer(out: *mut u8, capacity: c_int) {
    if !out.is_null() && capacity > 0 {
        // SAFETY: out is non-null and, per caller contract, writable for
        // the `capacity` bytes the caller declared on entry.
        unsafe { ptr::write_bytes(out, 0u8, capacity as usize) };
    }
}

/// Ensures a persistent KEK exists for `service`, creating one (on the
/// strongest available, policy-allowed provider) if it does not already.
/// Idempotent: safe to call again for a `service` that already has one --
/// this just confirms it's still there, doesn't rotate or recreate it.
/// That holds wherever the KEK is: a service whose KEK is on a provider
/// later in the policy order keeps it, and no second KEK is made on an
/// earlier provider that holds none for it.
///
/// This is the *only* way a KEK ever gets created; [`hkdfguard_wrap_dek`]
/// and [`hkdfguard_generate_and_wrap_dek`] both fail with
/// [`status::KEK_NOT_FOUND`] if called before this for a given `service`.
///
/// # Parameters
/// - `service`: see [`hkdfguard_wrap_dek`].
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// `service` must be a valid, NUL-terminated, readable C string pointer.
#[no_mangle]
pub extern "C" fn hkdfguard_create_kek(service: *const c_char) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| create_kek_impl(service))) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_create_kek", Some((audit::Op::CreateKek, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Reports whether a persistent KEK already exists for `service`, without
/// creating one. `Ok`/[`status::OK`] with `*exists` set to `0` means the
/// chain was fully walked and nothing has one yet -- call
/// [`hkdfguard_create_kek`] to provision one.
///
/// # Parameters
/// - `service`: see [`hkdfguard_wrap_dek`].
/// - `exists`: out-parameter; on [`status::OK`], set to `1` if a KEK
///   exists for `service`, `0` otherwise. Untouched on any other status.
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// `service` must be a valid, NUL-terminated, readable C string pointer.
/// `exists` must be a valid, writable pointer to an `int`.
#[no_mangle]
pub extern "C" fn hkdfguard_kek_exists(service: *const c_char, exists: *mut c_int) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kek_exists_impl(service, exists))) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_kek_exists", Some((audit::Op::KekExists, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Writes the 32-byte fingerprint of the KEK `service` currently resolves to:
/// a fixed HMAC output under the KEK (see `docs/why-hmac-prf.md`) -- the
/// same value every payload wrapped under it carries, and that
/// [`hkdfguard_unwrap_dek`] checks. Public, not a secret: it reveals
/// nothing about the KEK. Lets
/// an operator record which KEK a service uses after provisioning, and
/// confirm it before retiring it. Never creates a KEK.
///
/// A setup call, like [`hkdfguard_kek_exists`]: whether it finds a KEK
/// answers the same question, so it is held to the same latency floor and
/// serialized with the other setup calls. Argument errors and the size
/// probe return immediately.
///
/// # Parameters
/// - `service`: see [`hkdfguard_wrap_dek`].
/// - `out` / `out_len`: on input, `*out_len` is the capacity of `out`. On
///   success, the 32 bytes are written and `*out_len` is set to 32. With a
///   capacity under 32 (a size probe: `out` NULL and `*out_len` 0), nothing
///   is written, `*out_len` is set to 32, and the result is
///   [`status::BUFFER_TOO_SMALL`]. Every other failure leaves `out` and
///   `*out_len` as they were.
///
/// # Returns
/// One of the status codes in [`status`]: [`status::KEK_NOT_FOUND`] if no
/// provider holds a KEK for `service`. Never throws/unwinds.
///
/// # Safety
/// `service` must be a valid, NUL-terminated, readable C string pointer.
/// `out_len` must be a valid, writable pointer to an `int`, and `out`
/// writable for `*out_len` bytes when non-NULL.
#[no_mangle]
pub extern "C" fn hkdfguard_kek_fingerprint(service: *const c_char, out: *mut u8, out_len: *mut c_int) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kek_fingerprint_impl(service, out, out_len))) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_kek_fingerprint", Some((audit::Op::KekFingerprint, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Generates a fresh, cryptographically random 32-byte DEK and immediately
/// wraps it under the persistent KEK identified by `service`, in one call --
/// for callers that want a brand new Ephemeral Data Protection Key without
/// having to source their own randomness.
///
/// The newly generated plaintext DEK never crosses this ABI boundary: it is
/// zeroed internally the instant it has been wrapped, before this function
/// returns. To recover it later, unwrap the resulting payload via
/// [`hkdfguard_unwrap_dek`], passing the same `service`.
///
/// # Parameters
/// Same as [`hkdfguard_wrap_dek`], minus `dek`/`dek_len`.
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// Same pointer/length obligations as [`hkdfguard_wrap_dek`]'s `service`,
/// `out`, and `out_len` parameters.
#[no_mangle]
pub extern "C" fn hkdfguard_generate_and_wrap_dek(
    service: *const c_char,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generate_and_wrap_impl(service, out, out_len)
    })) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_generate_and_wrap_dek", Some((audit::Op::GenerateAndWrap, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Hardens the *calling process* against memory disclosure: disables core
/// dumps and, on Linux, marks the process non-dumpable, which also stops
/// other non-root processes running as the same user from attaching with
/// `ptrace` or reading `/proc/<pid>/mem`. Keys and DEKs that pass through
/// this library's memory then can't be recovered from a crash dump or a
/// same-user debugger.
///
/// Opt-in, because it changes process-wide state the host application
/// owns: debuggers and crash reporters stop working for the process. The
/// one exception is the ephemeral provider, whose key's only protection is
/// this process's memory: it applies this itself before creating a key.
/// Call it once, early in startup, and *after* any privilege change --
/// the kernel resets the dumpable flag when a process's credentials
/// change. Root, and a process with `CAP_SYS_PTRACE`, can still inspect
/// the process; that is host configuration (see README).
///
/// Linux: sets `RLIMIT_CORE` to 0 (soft and hard, so it can't be raised
/// again) and `prctl(PR_SET_DUMPABLE, 0)`. Other platforms: only the core
/// limit. Idempotent.
///
/// Same as [`hkdfguard_harden_process_with_flags`] with no flags.
///
/// # Returns
/// [`status::OK`], or [`status::PROCESS_HARDENING_FAILED`] if either step
/// failed (logged with the OS error). Never throws/unwinds.
#[no_mangle]
pub extern "C" fn hkdfguard_harden_process() -> c_int {
    hkdfguard_harden_process_with_flags(0)
}

/// Flags for [`hkdfguard_harden_process_with_flags`]. Shared by every
/// platform's C ABI: a flag has the same bit everywhere, and every platform
/// accepts every flag defined here.
pub mod harden_flags {
    /// Fail with `PROCESS_HARDENING_FAILED` unless no other process of the
    /// same user can attach a debugger to, or inject code into, this
    /// process. On macOS that depends on the host executable's code
    /// signature (Hardened Runtime, no `get-task-allow`), which the library
    /// can only check, not change, so without this flag a weak signature
    /// is only logged. On Linux `PR_SET_DUMPABLE` already guarantees it
    /// whatever the binary; the flag adds one check, that no debugger is
    /// attached already.
    pub const REQUIRE_PROTECTED_SIGNATURE: u32 = 0x1;

    /// Every flag this build knows. Any other bit is refused, so a flag
    /// added later is never silently ignored by an older library.
    pub const ALL: u32 = REQUIRE_PROTECTED_SIGNATURE;
}

/// [`hkdfguard_harden_process`], with `flags` (a bitwise OR of
/// [`harden_flags`] constants, or 0) choosing how strict it is. See
/// [`harden_flags::REQUIRE_PROTECTED_SIGNATURE`].
///
/// # Returns
/// [`status::OK`]; [`status::INVALID_ARGUMENT`] if `flags` has a bit not
/// in [`harden_flags::ALL`], before anything is changed; or
/// [`status::PROCESS_HARDENING_FAILED`] if a step failed (logged with the
/// OS error). Never throws/unwinds.
#[no_mangle]
pub extern "C" fn hkdfguard_harden_process_with_flags(flags: c_uint) -> c_int {
    match std::panic::catch_unwind(|| harden_process_impl(flags)) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_harden_process", None);
            status::INTERNAL_ERROR
        }
    }
}

/// For the CLI: makes the ephemeral provider refuse to create or load a
/// key in this process. An ephemeral key lives only in the process that
/// creates it, so one created by a short-lived tool could never unwrap
/// anything for the application it is preparing. Not part of the C ABI.
#[doc(hidden)]
pub fn refuse_ephemeral_keys_in_this_process() {
    #[cfg(feature = "ephemeral")]
    provider::ephemeral::refuse_in_this_process();
}

pub(crate) fn harden_process_impl(flags: c_uint) -> c_int {
    if flags & !harden_flags::ALL != 0 {
        log::error!("hkdfguard: hkdfguard_harden_process_with_flags: unknown flag bits {:#x}", flags & !harden_flags::ALL);
        return status::INVALID_ARGUMENT;
    }
    // REQUIRE_PROTECTED_SIGNATURE: on Linux the non-dumpable flag below is
    // what stops a same-user debugger attaching, and it is applied (or
    // this fails) either way. It does nothing about one attached already,
    // so with the flag that is looked for first, before anything is
    // changed: a tracer reads whatever this process does.
    if flags & harden_flags::REQUIRE_PROTECTED_SIGNATURE != 0 && !cfg!(miri) {
        if let Err(why) = require_untraced(std::fs::read_to_string("/proc/self/status")) {
            log::error!("hkdfguard: hkdfguard_harden_process_with_flags: {why}");
            return status::PROCESS_HARDENING_FAILED;
        }
    }

    // Under Miri, which can't make these system calls, the same steps run
    // with nothing to change.
    if cfg!(miri) {
        return harden_steps(None, &|| 0);
    }

    #[cfg(target_os = "linux")]
    let dumpable = (
        // SAFETY: PR_GET_DUMPABLE takes no further arguments and returns the flag.
        || unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) },
        // SAFETY: PR_SET_DUMPABLE takes one integer argument; the rest are ignored.
        |value: libc::c_ulong| unsafe { libc::prctl(libc::PR_SET_DUMPABLE, value, 0, 0, 0) },
    );
    let no_core = || {
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: setrlimit reads a valid, fully initialized rlimit.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }
    };
    #[cfg(target_os = "linux")]
    let dumpable_calls: Option<DumpableCalls> = Some((&dumpable.0, &dumpable.1));
    #[cfg(not(target_os = "linux"))]
    let dumpable_calls: Option<DumpableCalls> = None;
    harden_steps(dumpable_calls, &no_core)
}

/// Whether no process is tracing this one, by `TracerPid` in
/// /proc/self/status, read by the caller. Not being able to tell (no
/// /proc, or no such line) is an error too: the strict flag asks for a
/// process known not to be traced.
fn require_untraced(proc_status: std::io::Result<String>) -> std::result::Result<(), String> {
    let cannot_tell = |why: &str| {
        format!("whether a debugger is already tracing this process can't be determined ({why}); mount /proc, or call without the flag")
    };
    let text = proc_status.map_err(|e| cannot_tell(&format!("/proc/self/status can't be read: {e}")))?;
    let tracer = text
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|pid| pid.trim().parse::<u32>().ok())
        .ok_or_else(|| cannot_tell("/proc/self/status has no TracerPid"))?;
    if tracer != 0 {
        return Err(format!(
            "process {tracer} is already tracing this one (a debugger or strace), and can read its memory whatever is done now"
        ));
    }
    Ok(())
}

/// The dumpable flag's getter and setter (Linux's `prctl`), for
/// [`harden_steps`].
type DumpableCalls<'a> = (&'a dyn Fn() -> c_int, &'a dyn Fn(libc::c_ulong) -> c_int);

/// `harden_process_impl`'s steps, with the system calls passed in so the
/// order, and the undo, can be tested.
///
/// The reversible step first. Lowering RLIMIT_CORE's hard limit can never
/// be undone by an unprivileged process, so it comes last: if it fails, the
/// dumpable flag is put back, and a failed call leaves the process exactly
/// as it found it.
fn harden_steps(dumpable: Option<DumpableCalls>, no_core: &dyn Fn() -> c_int) -> c_int {
    let mut was_dumpable = 0;
    if let Some((get, set)) = dumpable {
        was_dumpable = get();
        if set(0) != 0 {
            log::error!(
                "hkdfguard: could not mark the process non-dumpable (prctl PR_SET_DUMPABLE): {}",
                std::io::Error::last_os_error()
            );
            return status::PROCESS_HARDENING_FAILED;
        }
    }
    if no_core() != 0 {
        log::error!(
            "hkdfguard: could not disable core dumps (setrlimit RLIMIT_CORE): {}",
            std::io::Error::last_os_error()
        );
        if let Some((_, set)) = dumpable {
            if was_dumpable > 0 {
                set(was_dumpable as libc::c_ulong); // restores the flag this call cleared
            }
        }
        return status::PROCESS_HARDENING_FAILED;
    }
    status::OK
}

// The actual logic behind `hkdfguard_generate_and_wrap_dek`, running inside
// the `catch_unwind` wrapper above. Generates the DEK, then delegates to
// `wrap_impl` (the exact same validation/wrap/copy-out logic
// `hkdfguard_wrap_dek` uses) so that crypto sequence exists in exactly one
// place rather than being duplicated between the two ABI entry points.
fn generate_and_wrap_impl(
    service: *const c_char,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    // Cryptographically random 32-byte DEK, from the OS CSPRNG
    // (getrandom(2)) -- the Linux analog of Windows' `BCryptGenRandom` /
    // macOS's `SecRandomCopyBytes` used for the equivalent purpose
    // elsewhere in this project.
    let mut dek = zeroize::Zeroizing::new([0u8; crypto::DEK_LEN]); // scrubbed on drop, panic included
    if getrandom::fill(&mut dek[..]).is_err() {
        log::error!("hkdfguard: the OS random number generator failed; no DEK generated");
        if let Ok(service) = cstr_to_service(service) {
            audit::operation_failed(audit::Op::GenerateAndWrap, &service, status::CRYPTO_ERROR);
        }
        return status::CRYPTO_ERROR; // an RNG failure, like wrap's own (see crypto::wrap)
    }

    let code = wrap_impl(audit::Op::GenerateAndWrap, service, dek.as_ptr(), crypto::DEK_LEN as c_int, out, out_len);
    dek.zeroize(); // our local copy of the freshly generated DEK is no longer needed; scrub it now
    code
}

// Validates the caller's `service` C string and normalizes it to the
// crate's canonical form, or returns the appropriate status code if it's
// null, not UTF-8, empty, too long, or contains a disallowed character.
// Shared by both `wrap_impl` and `unwrap_impl` (and so, transitively, by
// `hkdfguard_generate_and_wrap_dek` too, via `wrap_impl`).
//
// Normalization is lowercasing: two service strings that differ only in
// case (e.g. "Com.Example.Orders" and "com.example.orders") always
// resolve to the exact same KEK, on both the wrap and unwrap side, since
// both go through this same function.
fn cstr_to_service(ptr: *const c_char) -> Result<String, c_int> {
    let name = cstr_service_bytes(ptr)?;
    // Valid UTF-8 (pure ASCII, in fact): `cstr_service_bytes` checked it.
    Ok(normalize_service(std::str::from_utf8(name.as_bytes()).map_err(|_| status::INVALID_SERVICE_NAME)?))
}

/// A short C string of the caller's, copied out of the caller's memory:
/// up to `N` bytes on the stack, each read exactly once. What is
/// validated is then what is used. Checking the caller's buffer in place
/// and reading it again to make the copy would let a caller whose buffer
/// another thread (or another process, through shared memory) can write
/// change the string between the two: a service name that passed the
/// check as `com.example.orders` could reach a provider, where it becomes
/// a file name, as `../../../tmp/x`.
pub(crate) struct CallerName<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> CallerName<N> {
    /// Copies the NUL-terminated string at `ptr`, reading at most `N + 1`
    /// bytes and nothing past the terminator. `None` when no NUL is found
    /// within them: longer than `N` bytes, or unterminated.
    ///
    /// # Safety
    /// `ptr` is non-NULL and points to a readable, NUL-terminated string.
    unsafe fn read(ptr: *const c_char) -> Option<Self> {
        let mut name = CallerName { buf: [0u8; N], len: 0 };
        loop {
            // SAFETY: per the contract; each read is at offset `len` <= N,
            // and the loop stops at the first NUL, so no byte beyond the
            // terminator -- and never more than N + 1 in total -- is read.
            // Bounded and byte by byte, rather than `CStr::from_ptr`, which
            // would read until it found a NUL, however far away, before
            // any length rule could apply. Volatile: one read per byte, of
            // memory something else may be writing.
            let byte = unsafe { ptr.add(name.len).cast::<u8>().read_volatile() };
            if byte == 0 {
                return Some(name);
            }
            if name.len == N {
                return None;
            }
            name.buf[name.len] = byte;
            name.len += 1;
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The caller's service string, validated as [`cstr_to_service`] validates
/// it and copied onto the stack (see [`CallerName`]), but not normalized
/// and not on the heap: what the encrypt and decrypt hot path reads, so
/// that finding an open session allocates nothing.
pub(crate) fn cstr_service_bytes(ptr: *const c_char) -> Result<CallerName<MAX_SERVICE_LEN>, c_int> {
    if ptr.is_null() {
        return Err(status::INVALID_SERVICE_NAME); // no service string supplied at all
    }
    // SAFETY: caller contract (see function-level Safety docs): a
    // readable, NUL-terminated string.
    let name = unsafe { CallerName::<MAX_SERVICE_LEN>::read(ptr) }.ok_or(status::INVALID_SERVICE_NAME)?; // over the limit, or unterminated
    let s = std::str::from_utf8(name.as_bytes()).map_err(|_| status::INVALID_SERVICE_NAME)?; // reject non-UTF-8 byte sequences
    if service_name_problem(s).is_some() {
        return Err(status::INVALID_SERVICE_NAME); // empty, or a character or shape the rule refuses
    }
    Ok(name)
}

// What is wrong with `s` as a service name, if anything: the one rule, for
// the names callers pass and the names a policy's tables are keyed by -- a
// policy entry under a name no caller could pass would never apply to
// anything.
pub(crate) fn service_name_problem(s: &str) -> Option<&'static str> {
    if s.is_empty() {
        return Some("it is empty");
    }
    if s.len() > MAX_SERVICE_LEN {
        return Some("it is longer than 128 bytes");
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
        return Some("it may hold only ASCII letters, digits and '.'");
    }
    if s.starts_with('.') || s.contains("..") {
        // A service name is used directly as a file name by the
        // external-secret provider (`<mount>/<service>`), so it must
        // never be able to name "." (the mount itself), ".." (its
        // parent), or a hidden dot-file, and never contain an empty
        // label between dots.
        return Some("it may not start with '.' or contain \"..\"");
    }
    None
}

// The canonical form a validated service string is reduced to: lowercase,
// so case never affects KEK identity. Exposed at `pub(crate)` (rather than
// inlined into `cstr_to_service` alone) so other code that needs to match
// this exact normalization -- e.g. the TPM2 provider's conformance tests,
// which check that varying a service string's case doesn't change the key
// the same way production's own normalization guarantees -- shares this
// one definition instead of risking drift from a second copy of it.
pub(crate) fn normalize_service(s: &str) -> String {
    s.to_ascii_lowercase()
}

// The actual logic behind `hkdfguard_create_kek`, running inside the
// `catch_unwind` wrapper above.
fn create_kek_impl(service: *const c_char) -> c_int {
    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code,
    };

    gated_setup(|| {
        // Asked first, so the audit trail records a KEK being *created*
        // (1000/1001), not every idempotent re-run. If the question itself
        // fails, the create below reports the real error -- and if the
        // create succeeds anyway, the record says it may have found one.
        let existed = provider::kek_exists(&service_str).ok();
        // Under the production model only root creates a persistent KEK;
        // anyone else gets the existing one, or KEK_ACCESS_DENIED.
        let created = security_model::current().and_then(|model| {
            if security_model::may_administer_keks(model) {
                provider::create_kek(&service_str)
            } else {
                provider::create_kek_unprivileged(&service_str)
            }
        });
        match created {
            Ok((provider, _handle)) => {
                let creation = match existed {
                    Some(true) => None,
                    Some(false) => Some(audit::Creation::Created),
                    None => Some(audit::Creation::Unconfirmed),
                };
                if let Some(creation) = creation {
                    audit::kek_created(&service_str, provider.provider_type(), provider::preferred_type(), creation);
                }
                status::OK
            }
            Err(e) => {
                log::error!("hkdfguard: create_kek failed for service \"{service_str}\": {e}"); // never key material
                let code = e.status_code();
                audit::operation_failed(audit::Op::CreateKek, &service_str, code);
                code
            }
        }
    })
}

// The actual logic behind `hkdfguard_kek_exists`, running inside the
// `catch_unwind` wrapper above.
fn kek_exists_impl(service: *const c_char, exists: *mut c_int) -> c_int {
    if exists.is_null() {
        return status::INVALID_ARGUMENT;
    }

    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code,
    };

    gated_setup(|| match provider::kek_exists(&service_str) {
        Ok(found) => {
            // SAFETY: exists is non-null per check above; caller contract
            // guarantees it's a valid, writable pointer to an `int`.
            unsafe { *exists = if found { 1 } else { 0 } };
            status::OK
        }
        Err(e) => {
            log::error!("hkdfguard: kek_exists failed for service \"{service_str}\": {e}");
            let code = e.status_code();
            audit::operation_failed(audit::Op::KekExists, &service_str, code);
            code
        }
    })
}

// The actual logic behind `hkdfguard_kek_fingerprint`, running inside the
// `catch_unwind` wrapper above. Buffer rules as `wrap_impl`'s.
fn kek_fingerprint_impl(service: *const c_char, out: *mut u8, out_len: *mut c_int) -> c_int {
    if out_len.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: out_len is non-null per check above; caller contract
    // guarantees it points at a valid, initialized `int`.
    let capacity = unsafe { *out_len };
    if capacity < 0 {
        return status::INVALID_ARGUMENT;
    }
    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if out.is_null() && capacity > 0 {
        return status::INVALID_ARGUMENT; // a declared capacity with nowhere to write
    }
    if (capacity as usize) < payload::FINGERPRINT_LEN {
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = payload::FINGERPRINT_LEN as c_int };
        return status::BUFFER_TOO_SMALL;
    }

    let fingerprint = gated_setup(|| {
        let (_provider, handle) = provider::select_existing(&service_str)?;
        crypto::kek_fingerprint(&*handle)
    });
    match fingerprint {
        Ok(fingerprint) => {
            // SAFETY: out is non-null and writable for `capacity` >= 32
            // bytes; out_len is non-null.
            unsafe {
                ptr::copy_nonoverlapping(fingerprint.as_ptr(), out, payload::FINGERPRINT_LEN);
                *out_len = payload::FINGERPRINT_LEN as c_int;
            }
            status::OK
        }
        Err(e) => {
            let e: error::Error = e;
            log::error!("hkdfguard: kek_fingerprint failed for service \"{service_str}\": {e}");
            let code = e.status_code();
            audit::operation_failed(audit::Op::KekFingerprint, &service_str, code);
            code
        }
    }
}

// The actual logic behind `hkdfguard_wrap_dek`, running inside the
// `catch_unwind` wrapper above. Returns a plain status code; never panics
// intentionally (validates everything before touching unsafe pointers).
fn wrap_impl(
    op: audit::Op, // Wrap or GenerateAndWrap, for the audit trail
    service: *const c_char,
    dek: *const u8,
    dek_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    if dek.is_null() || out_len.is_null() {
        return status::INVALID_ARGUMENT;
    }
    if dek_len != crypto::DEK_LEN as c_int {
        return status::INVALID_ARGUMENT; // DEK must be exactly 32 bytes, per spec
    }

    // SAFETY: out_len is non-null per check above; caller contract
    // guarantees it points at a valid, initialized `int`.
    let capacity = unsafe { *out_len }; // how many bytes the caller says `out` can hold
    if capacity < 0 {
        return status::INVALID_ARGUMENT; // a negative capacity makes no sense
    }

    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code, // bad service string: bail out with the specific reason
    };

    // Buffer checks that need no provider, made before any provider work:
    // a size probe, or a call that could never write its result, costs no
    // TPM/HSM round trip.
    if out.is_null() && capacity > 0 {
        return status::INVALID_ARGUMENT; // a declared capacity with nowhere to write
    }
    if (capacity as usize) < crypto::MIN_WRAPPED_LEN {
        // No payload fits, whatever the provider. Report a capacity that
        // always suffices; the successful retry reports the exact length.
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = crypto::MAX_WRAPPED_LEN as c_int };
        return status::BUFFER_TOO_SMALL;
    }

    // SAFETY: dek is non-null and dek_len == DEK_LEN; caller contract
    // guarantees dek is readable for that many bytes.
    let dek_slice = unsafe { std::slice::from_raw_parts(dek, crypto::DEK_LEN) }; // borrow the caller's DEK bytes as a Rust slice
    let mut dek_array = zeroize::Zeroizing::new([0u8; crypto::DEK_LEN]); // owned copy, scrubbed on drop (panic included)
    dek_array.copy_from_slice(dek_slice);

    let _policy = policy::snapshot_for_call(); // one read of the policy file serves the whole call
    let result = crypto::wrap(&service_str, &dek_array); // do the actual KEK PRF -> AES-GCM work
    dek_array.zeroize(); // our local copy of the plaintext DEK is no longer needed; scrub it now

    let wrapped = match result {
        Ok(w) => w,
        Err(e) => {
            log::error!("hkdfguard: wrap failed for service \"{service_str}\": {e}"); // logs only the error description, never key material
            let code = e.status_code();
            audit::operation_failed(op, &service_str, code);
            return code;
        }
    };

    if (capacity as usize) < wrapped.len() {
        // Holds a payload of some size, just not this one (only possible
        // for a capacity between MIN_WRAPPED_LEN and the actual length):
        // report the exact size and write nothing.
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = wrapped.len() as c_int };
        return status::BUFFER_TOO_SMALL;
    }

    // SAFETY: out is non-null and, per caller contract, writable for at
    // least `capacity` >= wrapped.len() bytes.
    unsafe {
        ptr::copy_nonoverlapping(wrapped.as_ptr(), out, wrapped.len()); // copy the wrapped payload into the caller's buffer
        *out_len = wrapped.len() as c_int; // tell the caller exactly how many bytes were written
    }
    // Who wrapped, for which service, under which KEK, and a hash of the
    // exact payload handed back (public bytes only -- see `audit`).
    audit::dek_operation(op, &service_str, &wrapped);
    status::OK
}

// The actual logic behind `hkdfguard_unwrap_dek`, running inside the
// `catch_unwind` wrapper above.
fn unwrap_impl(
    service: *const c_char,
    wrapped: *const u8,
    wrapped_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
    capacity: c_int, // *out_len as declared on entry (0 if out_len is NULL), read by the caller
) -> c_int {
    // Every failure path below zeroes the caller's buffer using the
    // capacity declared on entry, before *out_len is ever overwritten.
    let zero_out_buffer = || zero_caller_buffer(out, capacity);

    if out_len.is_null() {
        return status::INVALID_ARGUMENT; // no declared capacity, so nothing can be safely zeroed
    }
    if wrapped.is_null() {
        zero_out_buffer();
        return status::INVALID_ARGUMENT;
    }

    if wrapped_len < 0 || capacity < 0 {
        zero_out_buffer();
        return status::INVALID_ARGUMENT;
    }

    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => {
            zero_out_buffer(); // even an invalid-argument failure must leave `out` zeroed, per spec
            return code;
        }
    };

    // Buffer checks, before any provider work: the DEK is always exactly
    // DEK_LEN bytes, so whether it fits is known without unwrapping.
    if (capacity as usize) < crypto::DEK_LEN {
        zero_out_buffer();
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = crypto::DEK_LEN as c_int }; // tell the caller exactly how big a buffer they need (always 32)
        return status::BUFFER_TOO_SMALL;
    }
    if out.is_null() {
        return status::INVALID_ARGUMENT; // a declared capacity with nowhere to write
    }

    // SAFETY: wrapped is non-null and wrapped_len >= 0; caller contract
    // guarantees it is readable for that many bytes.
    let wrapped_slice =
        unsafe { std::slice::from_raw_parts(wrapped, wrapped_len as usize) }; // borrow the caller's wrapped-payload bytes
    let wrapped_copy = copy_of_payload(wrapped_slice, crypto::MAX_WRAPPED_LEN);
    let wrapped_slice = wrapped_copy.as_slice(); // the caller's buffer is not read again

    let _policy = policy::snapshot_for_call(); // one read of the policy file serves the whole call
    // Decrypted in place in this frame's own self-wiping buffers, which
    // the provider and the cipher write through references: a DEK returned
    // by value would be copied on the way back, and the bytes it was
    // copied from left in a dead stack frame that nothing wipes.
    let mut prf_out = zeroize::Zeroizing::new([[0u8; 32]; 2]); // the KEK fingerprint and the wrapping key
    let mut dek = zeroize::Zeroizing::new([0u8; crypto::DEK_LEN]);
    let dek_created_at = match crypto::unwrap_into(&service_str, wrapped_slice, &mut prf_out, &mut dek) {
        Ok(t) => t,
        Err(e) => {
            log::error!("hkdfguard: unwrap failed for service \"{service_str}\": {e}"); // log the reason, never the key material
            zero_out_buffer();
            let code = e.status_code();
            audit::operation_failed(audit::Op::Unwrap, &service_str, code);
            return code;
        }
    };

    // The age limits (spec §17.4), from the payload's authenticated
    // creation time, before anything is written to `out`. Only
    // max_age_seconds and the future-date rule: what the caller does with
    // the DEK is unknown here, so the encrypt limit can't apply.
    let limits = match policy::age_limits() {
        Ok(l) => l,
        Err(e) => {
            log::error!("hkdfguard: unwrap for service \"{service_str}\" can't use the policy: {e}");
            zero_out_buffer();
            audit::operation_failed(audit::Op::Unwrap, &service_str, status::POLICY_INVALID);
            return status::POLICY_INVALID;
        }
    };
    if let Err(refusal) = dek_age::check(&limits, dek_created_at, wall_clock::now_secs(), false) {
        zero_out_buffer();
        return dek_age::refuse(
            &dek_age::Refused {
                op: audit::Op::Unwrap,
                service: &service_str,
                source: None,
                payload: wrapped_slice,
                dek_created_at,
                session_ended: false,
            },
            &limits,
            refusal,
        );
    }

    // Unless policy turns it off (audit.unwrap_success = false): who
    // unwrapped, and the same payload hash its wrap record carries. Before
    // the DEK is written: `out` may be the caller's `wrapped` buffer, and
    // the record must hash the payload, never the DEK written over it --
    // and the payload that was unwrapped: `wrapped_slice` is this call's
    // own copy (see `copy_of_payload`).
    if policy::audit_unwrap_success() {
        audit::dek_operation(audit::Op::Unwrap, &service_str, wrapped_slice);
    }

    // SAFETY: out is non-null and, per caller contract, writable for at
    // least `capacity` >= DEK_LEN bytes. `dek` is our own copy, so the two
    // never overlap even when `out` is the caller's `wrapped` buffer.
    unsafe {
        ptr::copy_nonoverlapping(dek.as_ptr(), out, crypto::DEK_LEN); // hand the recovered DEK to the caller
        *out_len = crypto::DEK_LEN as c_int; // always exactly 32 on success
    }
    dek.zeroize(); // our local copy has served its purpose; scrub it now rather than waiting for scope exit
    status::OK
}

// Validates the caller's `secret_name` C string: 1..=SECRET_NAME_MAX_LEN
// bytes that `crypto::is_valid_secret_name` accepts. Read with the same
// bounded scan as `cstr_to_service`, so an unterminated buffer is never
// over-read. Not normalized: a name is used exactly as given.
fn cstr_to_secret_name(ptr: *const c_char) -> Result<String, c_int> {
    if ptr.is_null() {
        return Err(status::INVALID_ARGUMENT);
    }
    // Copied before it is checked, as a service name is (see `CallerName`).
    // SAFETY: caller contract guarantees a readable, NUL-terminated string.
    let name = unsafe { CallerName::<{ crypto::SECRET_NAME_MAX_LEN }>::read(ptr) }.ok_or(status::INVALID_ARGUMENT)?; // too long, or unterminated
    match std::str::from_utf8(name.as_bytes()) {
        Ok(name) if crypto::is_valid_secret_name(name) => Ok(name.to_owned()),
        _ => Err(status::INVALID_ARGUMENT),
    }
}

// The actual logic behind `hkdfguard_wrap_secret`; the same shape as
// `wrap_impl`.
fn wrap_secret_impl(
    service: *const c_char,
    secret_name: *const c_char,
    secret: *const u8,
    secret_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    if secret.is_null() || out_len.is_null() {
        return status::INVALID_ARGUMENT;
    }
    if secret_len < 1 || secret_len as usize > crypto::SECRET_MAX_LEN {
        return status::INVALID_ARGUMENT; // a secret is 1..=256 bytes
    }
    // SAFETY: out_len is non-null (checked above), and per caller contract
    // points at a valid, initialized `int`.
    let capacity = unsafe { *out_len };
    if capacity < 0 {
        return status::INVALID_ARGUMENT;
    }
    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let name = match cstr_to_secret_name(secret_name) {
        Ok(n) => n,
        Err(code) => return code,
    };

    // Buffer checks that need no provider, as in `wrap_impl`.
    if out.is_null() && capacity > 0 {
        return status::INVALID_ARGUMENT;
    }
    if (capacity as usize) < crypto::MIN_SECRET_WRAPPED_LEN {
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = crypto::MAX_SECRET_WRAPPED_LEN as c_int };
        return status::BUFFER_TOO_SMALL;
    }

    // SAFETY: secret is non-null and 1 <= secret_len <= SECRET_MAX_LEN;
    // caller contract guarantees it is readable for that many bytes.
    // `crypto::wrap_secret` copies it into its own stack block; no other
    // copy is made here.
    let secret_slice = unsafe { std::slice::from_raw_parts(secret, secret_len as usize) };

    let _policy = policy::snapshot_for_call(); // one read of the policy file serves the whole call
    let wrapped = match crypto::wrap_secret(&service_str, &name, secret_slice) {
        Ok(w) => w,
        Err(e) => {
            log::error!("hkdfguard: wrap_secret failed for service \"{service_str}\", secret \"{name}\": {e}"); // the name is public; the secret is never logged
            let code = e.status_code();
            audit::operation_failed(audit::Op::WrapSecret, &service_str, code);
            return code;
        }
    };

    if (capacity as usize) < wrapped.len() {
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = wrapped.len() as c_int };
        return status::BUFFER_TOO_SMALL;
    }
    // SAFETY: out is non-null and writable for capacity >= wrapped.len() bytes.
    unsafe {
        ptr::copy_nonoverlapping(wrapped.as_ptr(), out, wrapped.len());
        *out_len = wrapped.len() as c_int;
    }
    audit::secret_operation(audit::Op::WrapSecret, &service_str, &name, &wrapped);
    status::OK
}

// The actual logic behind `hkdfguard_unwrap_secret`; the same shape as
// `unwrap_impl`, zeroing the caller's buffer on every failure.
fn unwrap_secret_impl(
    service: *const c_char,
    secret_name: *const c_char,
    wrapped: *const u8,
    wrapped_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
    capacity: c_int, // *out_len as declared on entry (0 if out_len is NULL)
) -> c_int {
    let zero_out_buffer = || zero_caller_buffer(out, capacity);

    if out_len.is_null() {
        return status::INVALID_ARGUMENT; // no declared capacity, so nothing can be safely zeroed
    }
    if wrapped.is_null() || wrapped_len < 0 || capacity < 0 {
        zero_out_buffer();
        return status::INVALID_ARGUMENT;
    }
    let service_str = match cstr_to_service(service) {
        Ok(s) => s,
        Err(code) => {
            zero_out_buffer();
            return code;
        }
    };
    let name = match cstr_to_secret_name(secret_name) {
        Ok(n) => n,
        Err(code) => {
            zero_out_buffer();
            return code;
        }
    };

    // Before any provider work: the secret's length isn't known until it
    // is decrypted, so `out` must be able to hold the longest one.
    if (capacity as usize) < crypto::SECRET_MAX_LEN {
        zero_out_buffer();
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = crypto::SECRET_MAX_LEN as c_int };
        return status::BUFFER_TOO_SMALL;
    }
    if out.is_null() {
        return status::INVALID_ARGUMENT; // a declared capacity with nowhere to write
    }

    // SAFETY: wrapped is non-null and wrapped_len >= 0; caller contract
    // guarantees it is readable for that many bytes.
    let wrapped_slice = unsafe { std::slice::from_raw_parts(wrapped, wrapped_len as usize) };
    let wrapped_copy = copy_of_payload(wrapped_slice, crypto::MAX_SECRET_WRAPPED_LEN);
    let wrapped_slice = wrapped_copy.as_slice(); // the caller's buffer is not read again

    let _policy = policy::snapshot_for_call();
    // In place in this frame's own self-wiping buffers, as in `unwrap_impl`.
    let mut prf_out = zeroize::Zeroizing::new([[0u8; 32]; 2]);
    let mut block = zeroize::Zeroizing::new([0u8; crypto::SECRET_BLOCK_LEN]);
    let secret_len = match crypto::unwrap_secret_into(&service_str, &name, wrapped_slice, &mut prf_out, &mut block) {
        Ok(len) => len,
        Err(e) => {
            log::error!("hkdfguard: unwrap_secret failed for service \"{service_str}\", secret \"{name}\": {e}");
            zero_out_buffer();
            let code = e.status_code();
            audit::operation_failed(audit::Op::UnwrapSecret, &service_str, code);
            return code;
        }
    };

    // Before the secret is written, as in `unwrap_impl`: `out` may be the
    // caller's `wrapped` buffer. `wrapped_slice` is this call's own copy.
    if policy::audit_unwrap_success() {
        audit::secret_operation(audit::Op::UnwrapSecret, &service_str, &name, wrapped_slice);
    }

    let bytes = &block[2..2 + secret_len]; // length checked by `unwrap_secret_into`
    // SAFETY: out is non-null and writable for capacity >= SECRET_MAX_LEN
    // >= bytes.len(). `block` is our own copy, so it never overlaps `out`.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        *out_len = bytes.len() as c_int;
    }
    block.zeroize(); // scrubbed now rather than at scope exit
    status::OK
}

/// Reports the security model in force and whether a key file this
/// process writes would be trusted under it -- the Windows build's
/// function, value for value. See [`security_model`].
///
/// # Parameters
/// - `out_model`: receives `HKDFGUARD_SECURITY_MODEL_PRODUCTION` (0) or
///   `HKDFGUARD_SECURITY_MODEL_DEVELOPER` (1).
/// - `out_may_write_key_files`: receives 1 if a key file this process
///   writes (owned by its effective uid) would be trusted by
///   [`hkdfguard_open_file`], else 0.
///
/// # Returns
/// [`status::OK`]; [`status::INVALID_ARGUMENT`] for a null pointer;
/// [`status::POLICY_INVALID`] if the policy can't be used; or
/// [`status::LINUX_GROUP_INVALID`] for a deployer group that can't be.
/// Both outputs are left unchanged on failure. Never throws/unwinds.
///
/// # Safety
/// Each pointer must be null or valid for writing an `int`.
#[no_mangle]
pub extern "C" fn hkdfguard_security_model(out_model: *mut c_int, out_may_write_key_files: *mut c_int) -> c_int {
    match std::panic::catch_unwind(|| security_model_impl(out_model, out_may_write_key_files)) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_security_model", None);
            status::INTERNAL_ERROR
        }
    }
}

fn security_model_impl(out_model: *mut c_int, out_may_write_key_files: *mut c_int) -> c_int {
    if out_model.is_null() || out_may_write_key_files.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let _policy = policy::snapshot_for_call();
    match security_model::Trust::current() {
        Ok(trust) => {
            // SAFETY: both are non-null (checked above) and, per the caller
            // contract, valid for writing an `int`.
            unsafe {
                *out_model = trust.model().c_value();
                *out_may_write_key_files = trust.may_write_key_files() as c_int;
            }
            status::OK
        }
        Err(e) => {
            log::error!("hkdfguard: hkdfguard_security_model: {e}");
            audit::policy_refused(audit::Op::SecurityModel, e.status_code(), None);
            e.status_code()
        }
    }
}

/// Whether [`hkdfguard_open_file`], under the security model in force,
/// trusts `principal` to own a key file or a directory above one
/// (`"uid:<n>"`), or to hold write access to one through its group
/// (`"gid:<n>"`), `<n>` in decimal. Lets a tool that prepares or writes key
/// files check a folder against the exact rule the library reads by. The
/// Windows build's function, which takes a SID string instead.
///
/// # Returns
/// [`status::OK`] with `*out_trusted` set to 1 or 0;
/// [`status::INVALID_ARGUMENT`] for a null pointer or a `principal` that
/// isn't one of those two forms; or [`status::POLICY_INVALID`] /
/// [`status::LINUX_GROUP_INVALID`] as [`hkdfguard_security_model`].
/// `*out_trusted` is left unchanged on failure. Never throws/unwinds.
///
/// # Safety
/// `principal` must be null or a readable C string; `out_trusted` null or
/// valid for writing an `int`.
#[no_mangle]
pub extern "C" fn hkdfguard_key_file_principal_trusted(principal: *const c_char, out_trusted: *mut c_int) -> c_int {
    match std::panic::catch_unwind(|| key_file_principal_trusted_impl(principal, out_trusted)) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_key_file_principal_trusted", None);
            status::INTERNAL_ERROR
        }
    }
}

// Longest `principal` accepted, terminator included: "gid:" and a u32.
const MAX_PRINCIPAL_BYTES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
enum Principal {
    Uid(u32),
    Gid(u32),
}

// Parses "uid:<n>" or "gid:<n>", scanning at most MAX_PRINCIPAL_BYTES bytes
// for the terminator, as cstr_to_service does.
fn cstr_to_principal(ptr: *const c_char) -> Result<Principal, c_int> {
    if ptr.is_null() {
        return Err(status::INVALID_ARGUMENT);
    }
    let mut len = 0usize;
    loop {
        if len >= MAX_PRINCIPAL_BYTES {
            return Err(status::INVALID_ARGUMENT);
        }
        // SAFETY: caller contract guarantees a readable, NUL-terminated
        // string; the loop stops at the first NUL and never reads past
        // MAX_PRINCIPAL_BYTES bytes.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: the loop above established that `len` bytes at `ptr` are readable.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    let text = std::str::from_utf8(bytes).map_err(|_| status::INVALID_ARGUMENT)?;
    let (kind, number) = text.split_once(':').ok_or(status::INVALID_ARGUMENT)?;
    // Digits only: `u32::from_str` would also take a leading '+'.
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(status::INVALID_ARGUMENT);
    }
    let id: u32 = number.parse().map_err(|_| status::INVALID_ARGUMENT)?;
    match kind {
        "uid" => Ok(Principal::Uid(id)),
        "gid" => Ok(Principal::Gid(id)),
        _ => Err(status::INVALID_ARGUMENT),
    }
}

fn key_file_principal_trusted_impl(principal: *const c_char, out_trusted: *mut c_int) -> c_int {
    use secure_file::PrincipalTrust;
    if out_trusted.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let principal = match cstr_to_principal(principal) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let _policy = policy::snapshot_for_call();
    let trust = match security_model::Trust::current() {
        Ok(trust) => trust,
        Err(e) => {
            log::error!("hkdfguard: hkdfguard_key_file_principal_trusted: {e}");
            audit::policy_refused(audit::Op::KeyFilePrincipalTrusted, e.status_code(), None);
            return e.status_code();
        }
    };
    let trusted = match principal {
        Principal::Uid(uid) => trust.trusts_owner(uid),
        Principal::Gid(gid) => trust.trusts_group_writer(gid),
    };
    // SAFETY: out_trusted is non-null (checked above) and, per the caller
    // contract, valid for writing an `int`.
    unsafe { *out_trusted = trusted as c_int };
    status::OK
}

/// Reads a wrapped-key file into `out`, exactly as stored, after checking
/// it is a complete, well-formed wrapped DEK -- see [`key_file`] for the
/// checks. Never unwraps and never reaches a provider.
///
/// # Parameters
/// - `path`: NUL-terminated path, at most `PATH_MAX` bytes including the
///   terminator. Need not be UTF-8 (Linux paths are bytes).
/// - `out` / `out_len`: on input, `*out_len` is the capacity of `out`. On
///   success, the file's bytes are in `out` and `*out_len` is their count.
///   On [`status::BUFFER_TOO_SMALL`], `*out_len` is a capacity to retry
///   with. On every other failure `*out_len` is left unchanged, as with
///   [`hkdfguard_wrap_dek`] and [`hkdfguard_unwrap_dek`]. On any failure,
///   every byte of the declared capacity is zeroed -- unless `out_len` is
///   NULL.
///
/// # Returns
/// One of the status codes in [`status`]. Never throws/unwinds.
///
/// # Safety
/// `path` must be a readable C string pointer. `out_len` must be a valid,
/// readable and writable pointer to an `int`. `out` must be writable for
/// at least `*out_len` bytes, unless null (in which case `*out_len` must be
/// 0).
#[no_mangle]
pub extern "C" fn hkdfguard_open_file(path: *const c_char, out: *mut u8, out_len: *mut c_int) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        open_file_impl(key_file::Kind::Dek, path, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_open_file", None);
            status::INTERNAL_ERROR
        }
    }
}

/// [`hkdfguard_open_file`], for a file holding a payload from
/// [`hkdfguard_wrap_secret`] (as `hkdfguard protect --key-file-path`
/// writes): the same ownership, permission and directory checks, against
/// the secret payload's sizes, with `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` as
/// the capacity that always fits. No plaintext-key detection: a secret
/// saved unwrapped is shorter than any secret payload, so it is
/// [`status::FILE_TOO_SHORT`]. See `include/hkdfguard.h`.
///
/// # Safety
/// As for [`hkdfguard_open_file`].
#[no_mangle]
pub extern "C" fn hkdfguard_open_secret_file(path: *const c_char, out: *mut u8, out_len: *mut c_int) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        open_file_impl(key_file::Kind::Secret, path, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_open_secret_file", None);
            status::INTERNAL_ERROR
        }
    }
}

/// Encrypts `plaintext` with the DEK in the key file at `key_file_path`,
/// writing the value -- standard padded base64 of `nonce || ciphertext ||
/// tag` -- and a NUL into `out`. The first call for a (service, key file)
/// pair reads the file and reveals its DEK into protected memory, as that
/// pair's session; later calls reuse it. See `include/hkdfguard.h` and
/// docs/specs/aead-sessions-v1.md for the full contract.
///
/// # Safety
/// `service` and `key_file_path` must be readable C strings; `aad` and
/// `plaintext` readable for their lengths unless NULL with length 0;
/// `out_len` a valid, readable and writable `int`; `out` writable for
/// `*out_len` bytes unless NULL with `*out_len == 0`.
#[no_mangle]
pub extern "C" fn hkdfguard_encrypt(
    service: *const c_char,
    key_file_path: *const c_char,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    plaintext: *const u8,
    plaintext_len: c_int,
    out: *mut c_char,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        aead::encrypt_impl(service, aead::KeyArg::File(key_file_path), algorithm, aad, aad_len, plaintext, plaintext_len, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out.cast(), capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_encrypt", Some((audit::Op::Encrypt, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Decrypts a value `hkdfguard_encrypt` (or a .NET/Go/Java/Node/Python
/// port, without its `enc::v<n>::` prefix) wrote, with the DEK in the key
/// file at `key_file_path`. `value` is `value_len` characters of strict,
/// padded, standard base64; no NUL is needed. See `include/hkdfguard.h`.
///
/// # Safety
/// As for [`hkdfguard_encrypt`], with `value` readable for `value_len`
/// bytes and `out` writable for `*out_len` bytes.
#[no_mangle]
pub extern "C" fn hkdfguard_decrypt(
    service: *const c_char,
    key_file_path: *const c_char,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    value: *const c_char,
    value_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        aead::decrypt_impl(service, aead::KeyArg::File(key_file_path), algorithm, aad, aad_len, value, value_len, out, out_len, capacity)
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_decrypt", Some((audit::Op::Decrypt, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Encrypts `plaintext` as `hkdfguard_encrypt` does, with the DEK in
/// `payload` -- a wrapped DEK the caller holds, as
/// `hkdfguard_generate_and_wrap_dek` returned it -- in place of a key file
/// (ADR-0005). The first call for a payload reveals its DEK into protected
/// memory as that payload's session; later calls reuse it. See
/// `include/hkdfguard.h` and docs/specs/aead-sessions-v1.md §16.
///
/// # Safety
/// As for [`hkdfguard_encrypt`], with `payload` readable for `payload_len`
/// bytes in place of `key_file_path`.
#[no_mangle]
pub extern "C" fn hkdfguard_encrypt_wrapped(
    service: *const c_char,
    payload: *const u8,
    payload_len: c_int,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    plaintext: *const u8,
    plaintext_len: c_int,
    out: *mut c_char,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        aead::encrypt_impl(
            service,
            aead::KeyArg::Payload(payload, payload_len),
            algorithm,
            aad,
            aad_len,
            plaintext,
            plaintext_len,
            out,
            out_len,
            capacity,
        )
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out.cast(), capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_encrypt_wrapped", Some((audit::Op::EncryptWrapped, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Decrypts a value as `hkdfguard_decrypt` does, with the DEK in `payload`
/// in place of a key file (ADR-0005). See `include/hkdfguard.h`.
///
/// # Safety
/// As for [`hkdfguard_decrypt`], with `payload` readable for `payload_len`
/// bytes in place of `key_file_path`.
#[no_mangle]
pub extern "C" fn hkdfguard_decrypt_wrapped(
    service: *const c_char,
    payload: *const u8,
    payload_len: c_int,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    value: *const c_char,
    value_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
) -> c_int {
    let capacity = declared_capacity(out_len);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        aead::decrypt_impl(
            service,
            aead::KeyArg::Payload(payload, payload_len),
            algorithm,
            aad,
            aad_len,
            value,
            value_len,
            out,
            out_len,
            capacity,
        )
    })) {
        Ok(code) => code,
        Err(_) => {
            zero_caller_buffer(out, capacity); // first: the reporting below runs host code
            report_caught_panic("hkdfguard_decrypt_wrapped", Some((audit::Op::DecryptWrapped, service)));
            status::INTERNAL_ERROR
        }
    }
}

/// Ends the calling identity's session for `payload`, if it has one: its
/// keys are wiped now rather than at its idle timeout. Idempotent; never
/// destroys the key, which opens again from the payload. See
/// `include/hkdfguard.h`.
///
/// # Safety
/// `service` must be a readable C string, `payload` readable for
/// `payload_len` bytes.
#[no_mangle]
pub extern "C" fn hkdfguard_wrapped_key_release(service: *const c_char, payload: *const u8, payload_len: c_int) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| aead::wrapped_key_release_impl(service, payload, payload_len))) {
        Ok(code) => code,
        Err(_) => {
            report_caught_panic("hkdfguard_wrapped_key_release", None);
            status::INTERNAL_ERROR
        }
    }
}

// Longest `path` hkdfguard_open_file accepts, terminator included: Linux's
// PATH_MAX, which no path the kernel would open can exceed.
pub(crate) const MAX_PATH_BYTES: usize = libc::PATH_MAX as usize;

// Reads a NUL-terminated path from `ptr`, scanning at most MAX_PATH_BYTES
// bytes for the terminator -- the same bounded scan as `cstr_to_service`,
// so an unterminated buffer is refused instead of over-read.
fn cstr_to_path(ptr: *const c_char) -> Result<std::path::PathBuf, c_int> {
    use std::os::unix::ffi::OsStrExt;
    Ok(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(cstr_path_bytes(ptr)?)))
}

/// The caller's path, bounded as [`cstr_to_path`] bounds it, without a copy.
pub(crate) fn cstr_path_bytes<'a>(ptr: *const c_char) -> Result<&'a [u8], c_int> {
    if ptr.is_null() {
        return Err(status::INVALID_ARGUMENT);
    }
    let mut len = 0usize;
    loop {
        if len >= MAX_PATH_BYTES {
            return Err(status::INVALID_ARGUMENT); // no NUL within PATH_MAX bytes
        }
        // SAFETY: caller contract guarantees a readable, NUL-terminated
        // string; the loop stops at the first NUL and never reads past
        // MAX_PATH_BYTES bytes.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return Err(status::INVALID_ARGUMENT);
    }
    // SAFETY: the loop above established that `len` bytes at `ptr` are
    // readable; the caller's string outlives the call.
    Ok(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

// The actual logic behind `hkdfguard_open_file`, running inside the
// `catch_unwind` wrapper above.
fn open_file_impl(kind: key_file::Kind, path: *const c_char, out: *mut u8, out_len: *mut c_int, capacity: c_int) -> c_int {
    let (function, op) = match kind {
        key_file::Kind::Dek => ("hkdfguard_open_file", audit::Op::OpenFile),
        key_file::Kind::Secret => ("hkdfguard_open_secret_file", audit::Op::OpenSecretFile),
    };
    if out_len.is_null() {
        return status::INVALID_ARGUMENT; // no declared capacity, so nothing can be safely zeroed
    }
    // Every failure zeroes the declared buffer and leaves *out_len as the
    // caller set it, as wrap and unwrap do; only BUFFER_TOO_SMALL (`too_small`)
    // reports a size through it.
    let fail = |code: c_int| {
        zero_caller_buffer(out, capacity);
        code
    };
    let too_small = |needed: c_int| {
        zero_caller_buffer(out, capacity);
        // SAFETY: out_len is non-null (checked above).
        unsafe { *out_len = needed };
        status::BUFFER_TOO_SMALL
    };

    if capacity < 0 {
        return fail(status::INVALID_ARGUMENT);
    }
    let path = match cstr_to_path(path) {
        Ok(p) => p,
        Err(code) => return fail(code),
    };
    // Too small for any payload (including the 0 of a size probe):
    // answered without opening the file, as hkdfguard_wrap_dek does.
    if (capacity as usize) < kind.min_len() {
        return too_small(kind.max_len() as c_int);
    }
    if out.is_null() {
        return fail(status::INVALID_ARGUMENT); // a declared capacity with nowhere to write
    }

    // Whose key files are trusted: the security model, and under the
    // production one its deployer groups, as the policy says right now.
    let _policy = policy::snapshot_for_call();
    let trust = match security_model::Trust::current() {
        Ok(trust) => trust,
        Err(e) => {
            log::error!("hkdfguard: {function} can't decide whose key files to trust: {e}");
            audit::policy_refused(op, e.status_code(), Some(&path));
            return fail(e.status_code());
        }
    };
    // And where key files may be (`key_files.roots`), from the same snapshot.
    let roots = match policy::key_file_roots() {
        Ok(roots) => roots,
        Err(e) => {
            log::error!("hkdfguard: {function} can't decide where key files may be: {e}");
            audit::policy_refused(op, e.status_code(), Some(&path));
            return fail(e.status_code());
        }
    };
    let read = match kind {
        key_file::Kind::Dek => key_file::read(&path, &trust, &roots),
        key_file::Kind::Secret => key_file::read_secret(&path, &trust, &roots),
    };
    let wrapped = match read {
        Ok(contents) => {
            if trust.model() == security_model::SecurityModel::Developer {
                audit::developer_model_key_file(op, &path); // once per process
            }
            contents // wiped when it drops at the end of this function
        }
        Err(e) => {
            let hint = match (kind, e) {
                // Nothing recognises a secret saved unwrapped; its size is the one clue.
                (key_file::Kind::Secret, key_file::KeyFileError::TooShort) => {
                    " (if it holds the secret itself rather than its wrapped form, treat the secret as exposed)"
                }
                _ => "",
            };
            // The path is the caller's, so it is escaped as the audit
            // record's is: a newline in it must not start a second line.
            log::error!(
                "hkdfguard: {function} refused key file {}: {}{hint}",
                audit::quote(path.as_os_str().as_encoded_bytes()),
                e.describe()
            );
            let code = e.status_code();
            // Audited: a possible key exposure (event 2006), and a file
            // that could have been replaced or isn't a payload (2003).
            if code == status::FILE_PLAINTEXT_KEY {
                audit::plaintext_key_file(op, &path);
            } else {
                audit::key_file_refused(op, &path, code);
            }
            return fail(code);
        }
    };
    let len = wrapped.as_slice().len(); // at most kind.max_len(), so it fits a c_int
    if len > capacity as usize {
        return too_small(len as c_int);
    }
    // SAFETY: out is non-null and, per caller contract, writable for
    // `capacity` >= len bytes.
    unsafe {
        ptr::copy_nonoverlapping(wrapped.as_slice().as_ptr(), out, len);
        *out_len = len as c_int;
    }
    status::OK
}

#[cfg(test)]
mod ffi_tests {
    #[test]
    fn strict_hardening_needs_to_know_that_nothing_traces_the_process() {
        let check = |text: &str| super::require_untraced(Ok(text.to_string()));
        assert_eq!(check("Name:\tx\nTracerPid:\t0\nUid:\t1\n"), Ok(()));
        assert!(check("TracerPid:\t42\n").unwrap_err().contains("process 42 is already tracing"));
        for unknown in ["", "Name:\tx\n", "TracerPid:\n", "TracerPid:\tnone\n"] {
            assert!(check(unknown).unwrap_err().contains("can't be determined"), "{unknown:?}");
        }
        let no_proc = super::require_untraced(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert!(no_proc.unwrap_err().contains("can't be determined"));
    }

    #[test]
    fn hardening_clears_the_dumpable_flag_first_and_restores_it_if_core_dumps_cant_be_disabled() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        let get = || {
            calls.borrow_mut().push("get".to_string());
            1
        };
        let set = |v: libc::c_ulong| {
            calls.borrow_mut().push(format!("set {v}"));
            0
        };
        let fail_core = || {
            calls.borrow_mut().push("no_core".to_string());
            -1
        };
        assert_eq!(super::harden_steps(Some((&get, &set)), &fail_core), super::status::PROCESS_HARDENING_FAILED);
        assert_eq!(*calls.borrow(), ["get", "set 0", "no_core", "set 1"], "reversible first, and undone on failure");

        calls.borrow_mut().clear();
        let ok_core = || {
            calls.borrow_mut().push("no_core".to_string());
            0
        };
        assert_eq!(super::harden_steps(Some((&get, &set)), &ok_core), super::status::OK);
        assert_eq!(*calls.borrow(), ["get", "set 0", "no_core"]);

        // Already non-dumpable: nothing to restore.
        calls.borrow_mut().clear();
        let get0 = || {
            calls.borrow_mut().push("get".to_string());
            0
        };
        assert_eq!(super::harden_steps(Some((&get0, &set)), &fail_core), super::status::PROCESS_HARDENING_FAILED);
        assert_eq!(*calls.borrow(), ["get", "set 0", "no_core"]);

        // The flag can't be cleared: core dumps are never touched.
        calls.borrow_mut().clear();
        let set_fails = |v: libc::c_ulong| {
            calls.borrow_mut().push(format!("set {v}"));
            -1
        };
        assert_eq!(super::harden_steps(Some((&get, &set_fails)), &ok_core), super::status::PROCESS_HARDENING_FAILED);
        assert_eq!(*calls.borrow(), ["get", "set 0"], "the irreversible step is not taken");
    }

    use super::*; // bring the exported functions + `status` into scope
    use serial_test::serial; // these tests mutate shared env vars, so they must run one at a time
    use std::ffi::CString; // to build NUL-terminated strings to pass across the "FFI boundary" in tests
    // Disables the external-secret provider so tests deterministically
    // land on Ephemeral -- the only provider left reachable once
    // external-secret is unavailable.
    fn with_isolated_ephemeral_provider<F: FnOnce()>(f: F) {
        // Ephemeral is only reachable through an explicit policy opt-in
        // (see provider::allowed_chain), so write one.
        let _policy = policy::allow_ephemeral_policy_for_tests();
        f();
    }

    // Calls the real hkdfguard_create_kek FFI entry point and asserts it
    // succeeded -- wrap/generate_and_wrap only ever load an existing
    // KEK, so every test below that wraps something must provision it
    // first, exactly as a real caller would.
    fn create_kek_for_test(service: &CString) {
        assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    }

    // ---- setup-call gate (create_kek / kek_exists latency floor) ----

    // Runs `f` with the setup latency floor overridden to `delay`, then
    // restores the suite-wide zero override whatever happens.
    fn with_setup_delay<F: FnOnce()>(delay: Option<Duration>, f: F) {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                set_setup_delay_for_tests(Some(Duration::ZERO));
            }
        }
        let _restore = Restore;
        set_setup_delay_for_tests(delay);
        f();
    }

    #[test]
    #[serial]
    fn setup_calls_take_at_least_the_configured_floor() {
        with_isolated_ephemeral_provider(|| {
            with_setup_delay(Some(Duration::from_millis(50)), || {
                let service = CString::new("com.company.orders.setupfloor").unwrap();

                let started = Instant::now();
                assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
                assert!(started.elapsed() >= Duration::from_millis(50), "create_kek returned early");

                let mut exists: c_int = -1;
                let started = Instant::now();
                assert_eq!(hkdfguard_kek_exists(service.as_ptr(), &mut exists), status::OK);
                assert_eq!(exists, 1);
                assert!(started.elapsed() >= Duration::from_millis(50), "kek_exists returned early");
            });
        });
    }

    #[test]
    #[serial]
    fn setup_floor_applies_equally_to_a_missing_kek() {
        // The floor is on latency, not on success: "doesn't exist" must
        // cost the same as "exists", or a failing kek_exists would be a
        // cheap way around the floor's limit on provider load.
        with_isolated_ephemeral_provider(|| {
            with_setup_delay(Some(Duration::from_millis(50)), || {
                let service = CString::new("com.company.nevercreated.setupfloor").unwrap();
                let mut exists: c_int = -1;
                let started = Instant::now();
                assert_eq!(hkdfguard_kek_exists(service.as_ptr(), &mut exists), status::OK);
                assert_eq!(exists, 0);
                assert!(started.elapsed() >= Duration::from_millis(50));
            });
        });
    }

    // ---- hkdfguard_kek_fingerprint ----

    fn fingerprint_of(service: &CString) -> (c_int, [u8; payload::FINGERPRINT_LEN], c_int) {
        let mut out = [0u8; payload::FINGERPRINT_LEN];
        let mut out_len = payload::FINGERPRINT_LEN as c_int;
        let rc = hkdfguard_kek_fingerprint(service.as_ptr(), out.as_mut_ptr(), &mut out_len);
        (rc, out, out_len)
    }

    #[test]
    #[serial]
    fn kek_fingerprint_is_the_one_every_payload_carries() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders.fingerprint").unwrap();
            assert_eq!(fingerprint_of(&service).0, status::KEK_NOT_FOUND, "never creates a KEK");
            create_kek_for_test(&service);

            let (rc, fingerprint, out_len) = fingerprint_of(&service);
            assert_eq!(rc, status::OK);
            assert_eq!(out_len, 32);
            assert_ne!(fingerprint, [0u8; 32]);
            assert_eq!(fingerprint_of(&service).1, fingerprint, "stable from call to call");

            let dek = [0x42u8; crypto::DEK_LEN];
            let mut wrapped = vec![0u8; crypto::MAX_WRAPPED_LEN];
            let mut wrapped_len = wrapped.len() as c_int;
            assert_eq!(
                hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), dek.len() as c_int, wrapped.as_mut_ptr(), &mut wrapped_len),
                status::OK
            );
            let payload = payload::Payload::from_bytes(&wrapped[..wrapped_len as usize]).unwrap();
            assert_eq!(payload.fingerprint, fingerprint, "the value unwrap checks, and retire confirms");
        });
    }

    #[test]
    #[serial]
    fn kek_fingerprint_buffer_rules_match_wrap() {
        let service = CString::new("com.company.orders.fingerprint.args").unwrap();
        let mut out = [0xA5u8; 64];

        let mut out_len: c_int = 0; // size probe
        assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), ptr::null_mut(), &mut out_len), status::BUFFER_TOO_SMALL);
        assert_eq!(out_len, 32);
        let mut out_len: c_int = 31;
        assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), out.as_mut_ptr(), &mut out_len), status::BUFFER_TOO_SMALL);
        assert_eq!(out_len, 32);
        assert!(out.iter().all(|&b| b == 0xA5), "nothing written");

        let mut out_len: c_int = -1;
        assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), out.as_mut_ptr(), &mut out_len), status::INVALID_ARGUMENT);
        assert_eq!(out_len, -1, "untouched");
        let mut out_len: c_int = 32;
        assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), ptr::null_mut(), &mut out_len), status::INVALID_ARGUMENT);
        assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), out.as_mut_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT);
        let bad = CString::new("bad_name").unwrap();
        assert_eq!(hkdfguard_kek_fingerprint(bad.as_ptr(), out.as_mut_ptr(), &mut out_len), status::INVALID_SERVICE_NAME);
        assert_eq!(hkdfguard_kek_fingerprint(ptr::null(), out.as_mut_ptr(), &mut out_len), status::INVALID_SERVICE_NAME);
        assert_eq!(out_len, 32, "untouched");
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "asserts wall-clock speed, which Miri's interpreter can't reproduce")]
    fn kek_fingerprint_pays_the_setup_floor_but_argument_errors_do_not() {
        with_isolated_ephemeral_provider(|| {
            with_setup_delay(Some(Duration::from_millis(50)), || {
                let service = CString::new("com.company.nevercreated.fingerprint").unwrap();
                let started = Instant::now();
                assert_eq!(fingerprint_of(&service).0, status::KEK_NOT_FOUND);
                assert!(started.elapsed() >= Duration::from_millis(50), "\"not found\" must cost the same as found");

                let mut out_len: c_int = 0;
                let started = Instant::now();
                assert_eq!(hkdfguard_kek_fingerprint(service.as_ptr(), ptr::null_mut(), &mut out_len), status::BUFFER_TOO_SMALL);
                assert!(started.elapsed() < Duration::from_millis(50), "the size probe is not gated");
            });
        });
    }

    // ---- admin::retire_kek (the CLI's retire) ----

    #[test]
    #[serial]
    fn retire_kek_never_deletes_without_the_right_fingerprint_or_a_provider_that_can() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders.retire").unwrap();
            let name = service.to_str().unwrap();

            let err = admin::retire_kek(name, &[0x11; 32]).unwrap_err();
            assert_eq!(err.status, status::KEK_NOT_FOUND, "{err:?}");

            create_kek_for_test(&service);
            let (_, fingerprint, _) = fingerprint_of(&service);

            let err = admin::retire_kek(name, &[0x11; 32]).unwrap_err();
            assert_eq!(err.status, status::KEK_FINGERPRINT_MISMATCH, "checked before the provider is asked: {err:?}");

            // The right fingerprint, but ephemeral keeps nothing to delete.
            let err = admin::retire_kek(name, &fingerprint).unwrap_err();
            assert_eq!(err.status, status::PROVIDER_ERROR, "{err:?}");
            assert!(err.message.contains("EPHEMERAL cannot retire a single service's KEK"), "{}", err.message);
            assert_eq!(fingerprint_of(&service).1, fingerprint, "still there, unchanged");

            let err = admin::retire_kek("bad_name", &fingerprint).unwrap_err();
            assert_eq!(err.status, status::INVALID_SERVICE_NAME);
            let err = admin::retire_kek("Com.Company.Orders.Retire", &[0x11; 32]).unwrap_err();
            assert_eq!(err.status, status::KEK_FINGERPRINT_MISMATCH, "normalized like every other call");
        });
    }

    #[test]
    #[serial]
    fn setup_floor_applies_to_failed_calls_too() {
        // create_kek must fail here, and must still take the full floor
        // rather than failing fast. Policy pins external-secret and its
        // mount doesn't exist, so the failure is deterministic: relying
        // instead on "no provider happens to be available" would make
        // this pass only on hosts without a reachable TPM or PKCS#11
        // token.
        let _policy = policy::require_provider_policy_for_tests("external-secret");
        with_setup_delay(Some(Duration::from_millis(50)), || {
            let service = CString::new("com.company.orders.setupfloorfail").unwrap();
            let started = Instant::now();
            assert_ne!(hkdfguard_create_kek(service.as_ptr()), status::OK);
            assert!(started.elapsed() >= Duration::from_millis(50));
        });
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "asserts wall-clock speed, which Miri's interpreter can't reproduce")]
    fn invalid_arguments_are_rejected_before_the_floor() {
        // Validation failures never reach a provider, so they shouldn't
        // pay for one: an obviously-bad call returns immediately.
        with_setup_delay(Some(Duration::from_millis(500)), || {
            let bad = CString::new("..evil").unwrap();
            let started = Instant::now();
            assert_eq!(hkdfguard_create_kek(bad.as_ptr()), status::INVALID_SERVICE_NAME);
            assert_eq!(hkdfguard_kek_exists(bad.as_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT);
            assert!(started.elapsed() < Duration::from_millis(500));
        });
    }

    #[test]
    #[serial]
    fn setup_calls_are_serialized_across_threads() {
        // Two concurrent calls must not overlap their floors: total wall
        // time is at least 2x the floor, i.e. the aggregate rate really is
        // capped at one call per floor regardless of thread count.
        with_isolated_ephemeral_provider(|| {
            with_setup_delay(Some(Duration::from_millis(60)), || {
                let started = Instant::now();
                let threads: Vec<_> = (0..2)
                    .map(|i| {
                        std::thread::spawn(move || {
                            let service = CString::new(format!("com.company.orders.serialized{i}")).unwrap();
                            assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
                        })
                    })
                    .collect();
                for t in threads {
                    t.join().unwrap();
                }
                assert!(
                    started.elapsed() >= Duration::from_millis(120),
                    "two gated calls overlapped: {:?}",
                    started.elapsed()
                );
            });
        });
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "asserts wall-clock speed, which Miri's interpreter can't reproduce")]
    fn setup_floor_is_taken_from_the_policy_file() {
        // With the test override cleared, the floor comes from the same
        // policy file that names the providers -- exactly as in production.
        let _policy = crate::policy::test_support::TestPolicy::write(
            "preferred_order = [\"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[startup_behavior]\nsetup_min_delay_ms = 80\n",
        );

        with_setup_delay(None, || {
            let service = CString::new("com.company.orders.policyfloor").unwrap();
            let started = Instant::now();
            assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
            let elapsed = started.elapsed();
            assert!(elapsed >= Duration::from_millis(80), "policy floor not honored: {elapsed:?}");
            // Sanity check that it's the policy's 80 ms and not the 1 s default.
            assert!(elapsed < Duration::from_millis(1000), "took {elapsed:?}; default floor used instead of policy");
        });

    }

    #[test]
    #[serial]
    fn unwrap_in_place_recovers_the_dek_and_audits_the_payload_not_the_dek() {
        // One buffer as both `wrapped` and `out`: the DEK lands in it, and
        // the audit record hashes the payload that was there before.
        use sha2::{Digest, Sha256};
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.unwrapinplace").unwrap();
            create_kek_for_test(&service);
            let dek = [0x6Bu8; 32];
            let mut buf = [0u8; crypto::MAX_WRAPPED_LEN];
            let mut len = buf.len() as c_int;
            assert_eq!(hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, buf.as_mut_ptr(), &mut len), status::OK);
            let wrapped_hash: String = Sha256::digest(&buf[..len as usize]).iter().map(|b| format!("{b:02x}")).collect();
            let dek_prefixed_hash: String = {
                let mut aliased = buf[..len as usize].to_vec();
                aliased[..32].copy_from_slice(&dek);
                Sha256::digest(&aliased).iter().map(|b| format!("{b:02x}")).collect()
            };

            let mut out_len = buf.len() as c_int;
            let ptr = buf.as_mut_ptr();
            let rc = hkdfguard_unwrap_dek(service.as_ptr(), ptr, len, ptr, &mut out_len);
            assert_eq!(rc, status::OK);
            assert_eq!(out_len, 32);
            assert_eq!(buf[..32], dek, "the DEK is written into the shared buffer");

            let records = audit::captured_containing("service=\"com.company.unwrapinplace\"");
            let unwrap_record = records.iter().find(|r| r.contains("op=hkdfguard_unwrap_dek")).expect("an unwrap record");
            assert!(unwrap_record.contains(&wrapped_hash), "the record hashes the payload: {unwrap_record}");
            assert!(!unwrap_record.contains(&dek_prefixed_hash), "never the DEK written over it");
        });
    }

    #[test]
    #[serial]
    fn ffi_round_trip() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap(); // NUL-terminated, as the C ABI requires
            create_kek_for_test(&service);
            let dek = [0xABu8; 32];
            let mut wrapped_buf = [0u8; 512]; // generously-sized output buffer
            let mut wrapped_len: c_int = wrapped_buf.len() as c_int; // declare its capacity

            let rc = hkdfguard_wrap_dek(
                service.as_ptr(),
                dek.as_ptr(),
                32,
                wrapped_buf.as_mut_ptr(),
                &mut wrapped_len,
            );
            assert_eq!(rc, status::OK);

            let mut out = [0u8; 32]; // exact-size buffer for the recovered DEK
            let mut out_len: c_int = out.len() as c_int;
            let rc = hkdfguard_unwrap_dek(
                service.as_ptr(),
                wrapped_buf.as_ptr(),
                wrapped_len, // the actual wrapped length reported by the wrap call above
                out.as_mut_ptr(),
                &mut out_len,
            );
            assert_eq!(rc, status::OK);
            assert_eq!(out_len, 32);
            assert_eq!(out, dek); // must recover exactly the original DEK
        });
    }

    #[test]
    #[serial]
    fn every_abi_wrap_stamps_the_wall_clock_and_an_unset_clock_wraps_nothing() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            let name = CString::new("db.password").unwrap();
            create_kek_for_test(&service);
            let dek = [0xABu8; 32];
            let secret = b"hunter2";
            // Each wrap through the C ABI, into a buffer of 0xEE.
            let wraps = |clock: u64| -> Vec<(&'static str, c_int, Vec<u8>)> {
                let _clock = crate::wall_clock::seam::freeze(clock);
                let mut results = Vec::new();
                let mut call = |what: &'static str, f: &dyn Fn(*mut u8, &mut c_int) -> c_int| {
                    let mut buf = vec![0xEEu8; 512];
                    let mut len = buf.len() as c_int;
                    let rc = f(buf.as_mut_ptr(), &mut len);
                    buf.truncate(if rc == status::OK { len as usize } else { buf.len() });
                    results.push((what, rc, buf));
                };
                call("wrap_dek", &|out, len| hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, out, len));
                call("generate_and_wrap_dek", &|out, len| hkdfguard_generate_and_wrap_dek(service.as_ptr(), out, len));
                call("wrap_secret", &|out, len| {
                    hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, out, len)
                });
                results
            };

            let t = crate::wall_clock::CLOCK_FLOOR + 31_536_000;
            for (what, rc, payload) in wraps(t) {
                assert_eq!(rc, status::OK, "{what}");
                assert_eq!(payload::Payload::from_bytes(&payload).unwrap().dek_created_at, t, "{what}");
            }
            for unset in [0, crate::wall_clock::CLOCK_FLOOR - 1] {
                for (what, rc, buf) in wraps(unset) {
                    assert_eq!(rc, status::INTERNAL_ERROR, "{what} with the clock at {unset}");
                    assert!(buf.iter().all(|&b| b == 0xEE), "{what} wrote into its buffer");
                }
            }
        });
    }

    #[test]
    #[serial]
    fn ffi_secret_round_trip_and_contract() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            let name = CString::new("ssl.certificate").unwrap();
            create_kek_for_test(&service);
            let secret = b"p@ss\0word"; // binary-safe: an embedded NUL is just a byte

            // Size probe: answered without a provider, with the max size.
            let mut probe: c_int = 0;
            let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, ptr::null_mut(), &mut probe);
            assert_eq!(rc, status::BUFFER_TOO_SMALL);
            assert_eq!(probe as usize, crypto::MAX_SECRET_WRAPPED_LEN);

            let mut wrapped = [0u8; crypto::MAX_SECRET_WRAPPED_LEN];
            let mut wrapped_len = wrapped.len() as c_int;
            let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, wrapped.as_mut_ptr(), &mut wrapped_len);
            assert_eq!(rc, status::OK);

            // Unwrap needs room for the longest secret, checked up front, zeroing.
            let mut small = [0xEEu8; crypto::SECRET_MAX_LEN - 1];
            let mut small_len = small.len() as c_int;
            let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped.as_ptr(), wrapped_len, small.as_mut_ptr(), &mut small_len);
            assert_eq!(rc, status::BUFFER_TOO_SMALL);
            assert_eq!(small_len as usize, crypto::SECRET_MAX_LEN);
            assert!(small.iter().all(|&b| b == 0));

            let mut out = [0xEEu8; crypto::SECRET_MAX_LEN];
            let mut out_len = out.len() as c_int;
            let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped.as_ptr(), wrapped_len, out.as_mut_ptr(), &mut out_len);
            assert_eq!(rc, status::OK);
            assert_eq!(&out[..out_len as usize], secret);

            // In place: `out` is the `wrapped` buffer itself.
            let mut inplace = wrapped;
            let mut inplace_len = inplace.len() as c_int;
            // One pointer for both, as a C caller passes one buffer: a
            // shared `as_ptr()` taken before `as_mut_ptr()` would be
            // invalidated by it, and reading through it would be undefined
            // behaviour on the test's side (Miri reports it).
            let ptr = inplace.as_mut_ptr();
            let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), ptr, wrapped_len, ptr, &mut inplace_len);
            assert_eq!(rc, status::OK);
            assert_eq!(&inplace[..inplace_len as usize], secret);

            // The wrong name: auth failure, and the caller's buffer zeroed.
            let other = CString::new("vault.password").unwrap();
            let mut out = [0xEEu8; crypto::SECRET_MAX_LEN];
            let mut out_len = out.len() as c_int;
            let rc = hkdfguard_unwrap_secret(service.as_ptr(), other.as_ptr(), wrapped.as_ptr(), wrapped_len, out.as_mut_ptr(), &mut out_len);
            assert_eq!(rc, status::PAYLOAD_AUTH_FAILED);
            assert!(out.iter().all(|&b| b == 0));

            // A secret payload is not a DEK, and a DEK payload not a secret.
            let mut dek_out = [0xEEu8; 32];
            let mut dek_out_len = 32;
            assert_eq!(hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), wrapped_len, dek_out.as_mut_ptr(), &mut dek_out_len), status::PAYLOAD_MALFORMED);
            let dek = [7u8; 32];
            let mut dek_wrapped = [0u8; 512];
            let mut dek_wrapped_len = dek_wrapped.len() as c_int;
            assert_eq!(hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, dek_wrapped.as_mut_ptr(), &mut dek_wrapped_len), status::OK);
            let mut out_len = out.len() as c_int;
            assert_eq!(
                hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), dek_wrapped.as_ptr(), dek_wrapped_len, out.as_mut_ptr(), &mut out_len),
                status::PAYLOAD_MALFORMED
            );
        });
    }

    #[test]
    fn ffi_secret_arguments_are_checked_before_any_provider() {
        // No KEK, no policy file: each of these is refused on its arguments alone.
        let service = CString::new("com.company.nokek").unwrap();
        let name = CString::new("vault.password").unwrap();
        let unterminated = [b'a'; crypto::SECRET_NAME_MAX_LEN + 8]; // no NUL anywhere: the bounded scan must stop
        let mut buf = [0u8; crypto::MAX_SECRET_WRAPPED_LEN];
        let secret = [1u8; crypto::SECRET_MAX_LEN + 1];
        let wrap = |svc: *const c_char, nm: *const c_char, len: c_int, buf: &mut [u8]| {
            let mut out_len = buf.len() as c_int;
            hkdfguard_wrap_secret(svc, nm, secret.as_ptr(), len, buf.as_mut_ptr(), &mut out_len)
        };
        for bad_name in ["", "Vault.password", "vault password"] {
            let bad = CString::new(bad_name).unwrap();
            assert_eq!(wrap(service.as_ptr(), bad.as_ptr(), 4, &mut buf), status::INVALID_ARGUMENT, "{bad_name:?}");
        }
        assert_eq!(wrap(service.as_ptr(), ptr::null(), 4, &mut buf), status::INVALID_ARGUMENT);
        assert_eq!(wrap(service.as_ptr(), unterminated.as_ptr().cast(), 4, &mut buf), status::INVALID_ARGUMENT);
        assert_eq!(wrap(service.as_ptr(), name.as_ptr(), 0, &mut buf), status::INVALID_ARGUMENT);
        assert_eq!(wrap(service.as_ptr(), name.as_ptr(), (crypto::SECRET_MAX_LEN + 1) as c_int, &mut buf), status::INVALID_ARGUMENT);
        assert_eq!(wrap(ptr::null(), name.as_ptr(), 4, &mut buf), status::INVALID_SERVICE_NAME);

        let mut out = [0xEEu8; crypto::SECRET_MAX_LEN];
        let mut out_len = out.len() as c_int;
        let rc = hkdfguard_unwrap_secret(service.as_ptr(), unterminated.as_ptr().cast(), buf.as_ptr(), 10, out.as_mut_ptr(), &mut out_len);
        assert_eq!(rc, status::INVALID_ARGUMENT);
        assert!(out.iter().all(|&b| b == 0), "a refused unwrap zeroes the buffer too");
    }

    #[test]
    fn ffi_secret_pointer_and_capacity_arguments_are_checked_before_any_provider() {
        let service = CString::new("com.company.nokek").unwrap();
        let name = CString::new("vault.password").unwrap();
        let secret = b"hunter2";
        let mut buf = [0xEEu8; crypto::MAX_SECRET_WRAPPED_LEN];
        let wrap = |sec: *const u8, out: *mut u8, out_len: *mut c_int| {
            hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), sec, secret.len() as c_int, out, out_len)
        };
        let mut cap = crypto::MAX_SECRET_WRAPPED_LEN as c_int;
        assert_eq!(wrap(ptr::null(), buf.as_mut_ptr(), &mut cap), status::INVALID_ARGUMENT, "NULL secret");
        assert_eq!(wrap(secret.as_ptr(), buf.as_mut_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT, "NULL out_len");
        let mut negative: c_int = -1;
        assert_eq!(wrap(secret.as_ptr(), buf.as_mut_ptr(), &mut negative), status::INVALID_ARGUMENT, "negative capacity");
        assert_eq!(negative, -1, "*out_len left alone");
        assert_eq!(wrap(secret.as_ptr(), ptr::null_mut(), &mut cap), status::INVALID_ARGUMENT, "NULL out, positive capacity");
        assert!(buf.iter().all(|&b| b == 0xEE), "a refused wrap writes nothing");

        let unwrap = |svc: *const c_char, wrapped: *const u8, wrapped_len: c_int, out: *mut u8, out_len: *mut c_int| {
            hkdfguard_unwrap_secret(svc, name.as_ptr(), wrapped, wrapped_len, out, out_len)
        };
        let mut out = [0xEEu8; crypto::SECRET_MAX_LEN];
        let reset = |out: &mut [u8; crypto::SECRET_MAX_LEN]| out.fill(0xEE);
        let cap = crypto::SECRET_MAX_LEN as c_int;

        assert_eq!(unwrap(service.as_ptr(), buf.as_ptr(), 10, out.as_mut_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT);
        assert!(out.iter().all(|&b| b == 0xEE), "no out_len: no declared capacity, so nothing is zeroed");

        for (svc, wrapped, wrapped_len, why, expected) in [
            (service.as_ptr(), ptr::null(), 10, "NULL wrapped", status::INVALID_ARGUMENT),
            (service.as_ptr(), buf.as_ptr(), -1, "negative wrapped_len", status::INVALID_ARGUMENT),
            (ptr::null(), buf.as_ptr(), 10, "NULL service", status::INVALID_SERVICE_NAME),
        ] {
            reset(&mut out);
            let mut out_len = cap;
            assert_eq!(unwrap(svc, wrapped, wrapped_len, out.as_mut_ptr(), &mut out_len), expected, "{why}");
            assert!(out.iter().all(|&b| b == 0), "{why}: the buffer is zeroed");
        }
        let mut negative: c_int = -1;
        assert_eq!(unwrap(service.as_ptr(), buf.as_ptr(), 10, out.as_mut_ptr(), &mut negative), status::INVALID_ARGUMENT, "negative capacity");
        let mut out_len = cap;
        assert_eq!(unwrap(service.as_ptr(), buf.as_ptr(), 10, ptr::null_mut(), &mut out_len), status::INVALID_ARGUMENT, "NULL out, room declared");
    }

    #[test]
    #[serial]
    fn ffi_secret_wrap_reports_the_exact_size_when_only_the_minimum_fits() {
        // Every payload is MIN_SECRET_WRAPPED_LEN plus its key id; a buffer
        // of just the minimum gets the exact length back, and is untouched.
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders.exactsize").unwrap();
            let name = CString::new("vault.password").unwrap();
            create_kek_for_test(&service);
            let secret = b"hunter2";
            let mut buf = [0xEEu8; crypto::MIN_SECRET_WRAPPED_LEN];
            let mut len = buf.len() as c_int;
            let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, buf.as_mut_ptr(), &mut len);
            assert_eq!(rc, status::BUFFER_TOO_SMALL);
            assert!(len as usize > crypto::MIN_SECRET_WRAPPED_LEN && len as usize <= crypto::MAX_SECRET_WRAPPED_LEN, "{len}");
            assert!(buf.iter().all(|&b| b == 0xEE), "BUFFER_TOO_SMALL writes nothing");

            let mut exact = vec![0u8; len as usize];
            let mut exact_len = len;
            let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, exact.as_mut_ptr(), &mut exact_len);
            assert_eq!((rc, exact_len), (status::OK, len), "the reported size is enough");
        });
    }

    #[test]
    #[serial]
    fn unwrap_reports_each_kind_of_bad_payload_with_its_own_code() {
        // Structurally broken, an unknown version, and well-formed but
        // tampered are three different problems for the caller, so each has
        // its own status code rather than all collapsing into CRYPTO_ERROR.
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);
            let dek = [0x5Au8; 32];
            let mut wrapped_buf = [0u8; 512];
            let mut wrapped_len: c_int = wrapped_buf.len() as c_int;
            let rc = hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, wrapped_buf.as_mut_ptr(), &mut wrapped_len);
            assert_eq!(rc, status::OK);
            let wrapped = wrapped_buf[..wrapped_len as usize].to_vec();

            let unwrap = |bytes: &[u8]| {
                let mut out = [0xAAu8; 32];
                let mut out_len: c_int = out.len() as c_int;
                let rc = hkdfguard_unwrap_dek(service.as_ptr(), bytes.as_ptr(), bytes.len() as c_int, out.as_mut_ptr(), &mut out_len);
                assert_eq!(out, [0u8; 32], "output buffer must be zeroed on failure");
                rc
            };

            assert_eq!(unwrap(&wrapped[..wrapped.len() - 1]), status::PAYLOAD_MALFORMED, "truncated");
            let mut trailing = wrapped.clone();
            trailing.push(0);
            assert_eq!(unwrap(&trailing), status::PAYLOAD_MALFORMED, "trailing bytes");
            let mut bad_provider = wrapped.clone();
            bad_provider[1] = 0xFF; // byte 1 is the provider tag
            assert_eq!(unwrap(&bad_provider), status::PAYLOAD_MALFORMED, "unknown provider type");

            let mut bad_version = wrapped.clone();
            bad_version[0] = payload::VERSION + 1; // byte 0 is the version
            assert_eq!(unwrap(&bad_version), status::PAYLOAD_UNSUPPORTED, "unknown version");

            let mut tampered = wrapped.clone();
            let last_ciphertext_byte = tampered.len() - payload::FINGERPRINT_LEN - 1; // inside the tag, before the fingerprint
            tampered[last_ciphertext_byte] ^= 0x01;
            assert_eq!(unwrap(&tampered), status::PAYLOAD_AUTH_FAILED, "tampered tag");
        });
    }

    #[test]
    #[serial]
    fn generate_and_wrap_round_trip() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);
            let mut wrapped_buf = [0u8; 512]; // generously-sized output buffer
            let mut wrapped_len: c_int = wrapped_buf.len() as c_int;

            let rc = hkdfguard_generate_and_wrap_dek(
                service.as_ptr(),
                wrapped_buf.as_mut_ptr(),
                &mut wrapped_len,
            );
            assert_eq!(rc, status::OK);

            // Unwrapping it recovers a real 32-byte DEK -- proving the
            // payload generate_and_wrap_dek produced is a genuine,
            // independently unwrappable wrapped payload, not just a
            // plausible-looking buffer.
            let mut out = [0u8; 32];
            let mut out_len: c_int = out.len() as c_int;
            let rc = hkdfguard_unwrap_dek(
                service.as_ptr(),
                wrapped_buf.as_ptr(),
                wrapped_len,
                out.as_mut_ptr(),
                &mut out_len,
            );
            assert_eq!(rc, status::OK);
            assert_eq!(out_len, 32);
        });
    }

    #[test]
    #[serial]
    fn generate_and_wrap_produces_independent_deks() {
        // Each call sources its own fresh CSPRNG randomness for the DEK
        // itself, not just a fresh salt/nonce -- this is the
        // check that actually distinguishes "generates a new DEK" from
        // "wraps a fixed/reused buffer."
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);

            let mut wrapped1 = [0u8; 512];
            let mut wrapped1_len: c_int = wrapped1.len() as c_int;
            assert_eq!(
                hkdfguard_generate_and_wrap_dek(service.as_ptr(), wrapped1.as_mut_ptr(), &mut wrapped1_len),
                status::OK
            );
            let mut dek1 = [0u8; 32];
            let mut dek1_len: c_int = dek1.len() as c_int;
            assert_eq!(
                hkdfguard_unwrap_dek(service.as_ptr(), wrapped1.as_ptr(), wrapped1_len, dek1.as_mut_ptr(), &mut dek1_len),
                status::OK
            );

            let mut wrapped2 = [0u8; 512];
            let mut wrapped2_len: c_int = wrapped2.len() as c_int;
            assert_eq!(
                hkdfguard_generate_and_wrap_dek(service.as_ptr(), wrapped2.as_mut_ptr(), &mut wrapped2_len),
                status::OK
            );
            let mut dek2 = [0u8; 32];
            let mut dek2_len: c_int = dek2.len() as c_int;
            assert_eq!(
                hkdfguard_unwrap_dek(service.as_ptr(), wrapped2.as_ptr(), wrapped2_len, dek2.as_mut_ptr(), &mut dek2_len),
                status::OK
            );

            assert_ne!(dek1, dek2, "two generate_and_wrap_dek calls must produce different DEKs");
        });
    }

    #[test]
    #[serial]
    fn generate_and_wrap_buffer_too_small_reports_required_size_without_writing() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);
            let mut tiny = [0xFFu8; 4]; // way too small to hold a wrapped payload
            let mut tiny_len: c_int = tiny.len() as c_int;

            let rc = hkdfguard_generate_and_wrap_dek(service.as_ptr(), tiny.as_mut_ptr(), &mut tiny_len);
            assert_eq!(rc, status::BUFFER_TOO_SMALL);
            assert!(tiny_len > 4); // *out_len was updated to the actually-required size
            assert_eq!(tiny, [0xFFu8; 4], "must not write on BUFFER_TOO_SMALL"); // buffer contents untouched
        });
    }

    #[test]
    fn generate_and_wrap_null_service_is_invalid_service_name() {
        let mut out = [0u8; 512];
        let mut out_len: c_int = out.len() as c_int;
        let rc = hkdfguard_generate_and_wrap_dek(std::ptr::null(), out.as_mut_ptr(), &mut out_len);
        assert_eq!(rc, status::INVALID_SERVICE_NAME);
    }

    #[test]
    fn generate_and_wrap_null_out_len_is_invalid_argument() {
        let service = CString::new("com.company.orders").unwrap();
        let mut out = [0u8; 512];
        let rc = hkdfguard_generate_and_wrap_dek(service.as_ptr(), out.as_mut_ptr(), std::ptr::null_mut());
        assert_eq!(rc, status::INVALID_ARGUMENT);
    }

    #[test]
    fn rejects_wrong_dek_length() {
        let service = CString::new("com.company.orders").unwrap();
        let dek = [0u8; 16]; // deliberately wrong size (should be 32)
        let mut wrapped_buf = [0u8; 512];
        let mut wrapped_len: c_int = wrapped_buf.len() as c_int;

        let rc = hkdfguard_wrap_dek(
            service.as_ptr(),
            dek.as_ptr(),
            16, // claims 16, which must be rejected regardless of the actual buffer contents
            wrapped_buf.as_mut_ptr(),
            &mut wrapped_len,
        );
        assert_eq!(rc, status::INVALID_ARGUMENT);
    }

    #[test]
    #[serial]
    fn buffer_too_small_reports_required_size_without_writing() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);
            let dek = [0x55u8; 32];
            let mut tiny = [0xFFu8; 4]; // way too small to hold a wrapped payload
            let mut tiny_len: c_int = tiny.len() as c_int;

            let rc = hkdfguard_wrap_dek(
                service.as_ptr(),
                dek.as_ptr(),
                32,
                tiny.as_mut_ptr(),
                &mut tiny_len,
            );
            assert_eq!(rc, status::BUFFER_TOO_SMALL);
            assert!(tiny_len > 4); // *out_len was updated to the actually-required size
            assert_eq!(tiny, [0xFFu8; 4], "must not write on BUFFER_TOO_SMALL"); // buffer contents untouched
        });
    }

    #[test]
    #[serial]
    fn unwrap_failure_zeroes_caller_buffer() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            let garbage = [0u8; 8]; // not a valid wrapped payload at all
            let mut out = [0xAAu8; 32]; // pre-filled with a recognizable non-zero pattern
            let mut out_len: c_int = out.len() as c_int;

            let rc = hkdfguard_unwrap_dek(
                service.as_ptr(),
                garbage.as_ptr(),
                garbage.len() as c_int,
                out.as_mut_ptr(),
                &mut out_len,
            );
            assert_eq!(rc, status::PAYLOAD_UNSUPPORTED); // must fail, since `garbage` isn't a valid payload (its version byte is 0)
            assert_eq!(out, [0u8; 32], "output buffer must be zeroed on failure"); // and the buffer must be scrubbed regardless
        });
    }

    #[test]
    fn null_service_is_invalid_service_name() {
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = out.len() as c_int;
        let rc = hkdfguard_wrap_dek(
            std::ptr::null(), // deliberately null service pointer
            dek.as_ptr(),
            32,
            out.as_mut_ptr(),
            &mut out_len,
        );
        assert_eq!(rc, status::INVALID_SERVICE_NAME);

        let rc = hkdfguard_unwrap_dek(
            std::ptr::null(),
            out.as_ptr(),
            32,
            out.as_mut_ptr(),
            &mut out_len,
        );
        assert_eq!(rc, status::INVALID_SERVICE_NAME);
    }

    #[test]
    fn wrap_null_pointers_and_negative_lengths() {
        let service = CString::new("com.company.orders").unwrap();
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = 512;

        // Null dek pointer
        assert_eq!(
            hkdfguard_wrap_dek(
                service.as_ptr(),
                std::ptr::null(),
                32,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_ARGUMENT
        );

        // Null out_len pointer
        assert_eq!(
            hkdfguard_wrap_dek(
                service.as_ptr(),
                dek.as_ptr(),
                32,
                out.as_mut_ptr(),
                std::ptr::null_mut()
            ),
            status::INVALID_ARGUMENT
        );

        // Negative dek length
        assert_eq!(
            hkdfguard_wrap_dek(
                service.as_ptr(),
                dek.as_ptr(),
                -1,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_ARGUMENT
        );

        // Negative out_len capacity
        let mut neg_len: c_int = -5;
        assert_eq!(
            hkdfguard_wrap_dek(
                service.as_ptr(),
                dek.as_ptr(),
                32,
                out.as_mut_ptr(),
                &mut neg_len
            ),
            status::INVALID_ARGUMENT
        );
    }

    #[test]
    fn unwrap_zeroes_the_buffer_on_every_failure_with_a_known_capacity() {
        let service = CString::new("com.company.orders").unwrap();
        let wrapped = [0u8; 64];

        // NULL `wrapped`: capacity is known, so the buffer must be zeroed.
        let mut out = [0xAAu8; 32];
        let mut out_len: c_int = 32;
        assert_eq!(
            hkdfguard_unwrap_dek(service.as_ptr(), std::ptr::null(), 64, out.as_mut_ptr(), &mut out_len),
            status::INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32], "a NULL wrapped pointer must still leave out zeroed");

        // Invalid service name, then a payload that fails to parse.
        for svc in [std::ptr::null(), service.as_ptr()] {
            let mut out = [0xAAu8; 32];
            let mut out_len: c_int = 32;
            assert_ne!(
                hkdfguard_unwrap_dek(svc, wrapped.as_ptr(), 64, out.as_mut_ptr(), &mut out_len),
                status::OK
            );
            assert_eq!(out, [0u8; 32]);
        }

        // NULL `out_len`: no declared capacity, so nothing may be written.
        let mut out = [0xAAu8; 32];
        assert_eq!(
            hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), 64, out.as_mut_ptr(), std::ptr::null_mut()),
            status::INVALID_ARGUMENT
        );
        assert_eq!(out, [0xAAu8; 32], "with no declared capacity the buffer must be left untouched");
    }

    #[test]
    fn unwrap_null_pointers_and_negative_lengths() {
        let service = CString::new("com.company.orders").unwrap();
        let wrapped = [0u8; 64];
        let mut out = [0x55u8; 32];
        let mut out_len: c_int = 32;

        // Null wrapped pointer
        assert_eq!(
            hkdfguard_unwrap_dek(
                service.as_ptr(),
                std::ptr::null(),
                64,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_ARGUMENT
        );

        // Null out_len pointer
        assert_eq!(
            hkdfguard_unwrap_dek(
                service.as_ptr(),
                wrapped.as_ptr(),
                64,
                out.as_mut_ptr(),
                std::ptr::null_mut()
            ),
            status::INVALID_ARGUMENT
        );

        // Negative wrapped_len
        assert_eq!(
            hkdfguard_unwrap_dek(
                service.as_ptr(),
                wrapped.as_ptr(),
                -1,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_ARGUMENT
        );
        assert_eq!(out, [0u8; 32]);

        // Negative out_len
        let mut neg_len: c_int = -1;
        assert_eq!(
            hkdfguard_unwrap_dek(
                service.as_ptr(),
                wrapped.as_ptr(),
                64,
                out.as_mut_ptr(),
                &mut neg_len
            ),
            status::INVALID_ARGUMENT
        );
    }

    #[test]
    fn service_validation_edge_cases() {
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = 512;

        // Empty service string
        let empty_svc = CString::new("").unwrap();
        assert_eq!(
            hkdfguard_wrap_dek(
                empty_svc.as_ptr(),
                dek.as_ptr(),
                32,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );
        assert_eq!(
            hkdfguard_unwrap_dek(
                empty_svc.as_ptr(),
                out.as_ptr(),
                64,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );

        // Oversized service string (> 128 bytes)
        let long_svc_str = "a".repeat(256);
        let long_svc = CString::new(long_svc_str).unwrap();
        assert_eq!(
            hkdfguard_wrap_dek(
                long_svc.as_ptr(),
                dek.as_ptr(),
                32,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );
        assert_eq!(
            hkdfguard_unwrap_dek(
                long_svc.as_ptr(),
                out.as_ptr(),
                64,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );

        // Invalid UTF-8 service string (e.g. 0xFF, 0xFE)
        let invalid_utf8 = [0xFFu8, 0xFEu8, 0x00u8];
        assert_eq!(
            hkdfguard_wrap_dek(
                invalid_utf8.as_ptr() as *const c_char,
                dek.as_ptr(),
                32,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );
        assert_eq!(
            hkdfguard_unwrap_dek(
                invalid_utf8.as_ptr() as *const c_char,
                out.as_ptr(),
                64,
                out.as_mut_ptr(),
                &mut out_len
            ),
            status::INVALID_SERVICE_NAME
        );
    }

    #[test]
    #[serial]
    fn unwrap_buffer_too_small_sets_required_length_and_zeroes() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders").unwrap();
            create_kek_for_test(&service);
            let dek = [0x77u8; 32];
            let mut wrapped = [0u8; 512];
            let mut wrapped_len: c_int = 512;

            assert_eq!(
                hkdfguard_wrap_dek(
                    service.as_ptr(),
                    dek.as_ptr(),
                    32,
                    wrapped.as_mut_ptr(),
                    &mut wrapped_len
                ),
                status::OK
            );

            let mut tiny_out = [0xAAu8; 16];
            let mut tiny_out_len: c_int = 16;
            assert_eq!(
                hkdfguard_unwrap_dek(
                    service.as_ptr(),
                    wrapped.as_ptr(),
                    wrapped_len,
                    tiny_out.as_mut_ptr(),
                    &mut tiny_out_len
                ),
                status::BUFFER_TOO_SMALL
            );
            assert_eq!(tiny_out_len, 32);
            assert_eq!(tiny_out, [0u8; 16]);
        });
    }

    #[test]
    #[serial]
    fn boundary_service_lengths_round_trip() {
        with_isolated_ephemeral_provider(|| {
            let dek = [0x12u8; 32];

            // 1-byte service name
            let svc1 = CString::new("x").unwrap();
            create_kek_for_test(&svc1);
            let mut wrapped = [0u8; 512];
            let mut wrapped_len: c_int = 512;
            assert_eq!(
                hkdfguard_wrap_dek(
                    svc1.as_ptr(),
                    dek.as_ptr(),
                    32,
                    wrapped.as_mut_ptr(),
                    &mut wrapped_len
                ),
                status::OK
            );
            let mut out = [0u8; 32];
            let mut out_len: c_int = 32;
            assert_eq!(
                hkdfguard_unwrap_dek(
                    svc1.as_ptr(),
                    wrapped.as_ptr(),
                    wrapped_len,
                    out.as_mut_ptr(),
                    &mut out_len
                ),
                status::OK
            );
            assert_eq!(out, dek);

            // 128-byte service name (the maximum)
            let svc128 = CString::new("s".repeat(128)).unwrap();
            create_kek_for_test(&svc128);
            let mut wrapped2 = [0u8; 512];
            let mut wrapped2_len: c_int = 512;
            assert_eq!(
                hkdfguard_wrap_dek(
                    svc128.as_ptr(),
                    dek.as_ptr(),
                    32,
                    wrapped2.as_mut_ptr(),
                    &mut wrapped2_len
                ),
                status::OK
            );
            let mut out2 = [0u8; 32];
            let mut out2_len: c_int = 32;
            assert_eq!(
                hkdfguard_unwrap_dek(
                    svc128.as_ptr(),
                    wrapped2.as_ptr(),
                    wrapped2_len,
                    out2.as_mut_ptr(),
                    &mut out2_len
                ),
                status::OK
            );
            assert_eq!(out2, dek);
        });
    }

    #[test]
    #[serial]
    fn service_name_over_128_bytes_is_invalid_service_name() {
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = 512;

        let svc129 = CString::new("s".repeat(129)).unwrap();
        assert_eq!(
            hkdfguard_wrap_dek(svc129.as_ptr(), dek.as_ptr(), 32, out.as_mut_ptr(), &mut out_len),
            status::INVALID_SERVICE_NAME
        );
    }

    #[test]
    #[serial]
    fn service_name_rejects_non_alphanumeric_dot_characters() {
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = 512;

        for bad in ["com_example.orders", "com example.orders", "com-example.orders", "com/example"] {
            let svc = CString::new(bad).unwrap();
            assert_eq!(
                hkdfguard_wrap_dek(svc.as_ptr(), dek.as_ptr(), 32, out.as_mut_ptr(), &mut out_len),
                status::INVALID_SERVICE_NAME,
                "should reject \"{bad}\""
            );
        }
    }

    #[test]
    fn service_name_rejects_leading_dot_and_consecutive_dots() {
        let dek = [0u8; 32];
        let mut out = [0u8; 512];
        let mut out_len: c_int = 512;
        let mut exists: c_int = 0;

        // Every entry point rejects these before any provider sees them.
        for bad in [".", "..", "...", ".hidden", ".com.example", "..parent", "com..example", "com.example..", "a...b"] {
            let svc = CString::new(bad).unwrap();
            assert_eq!(hkdfguard_create_kek(svc.as_ptr()), status::INVALID_SERVICE_NAME, "create_kek {bad:?}");
            assert_eq!(hkdfguard_kek_exists(svc.as_ptr(), &mut exists), status::INVALID_SERVICE_NAME, "kek_exists {bad:?}");
            assert_eq!(
                hkdfguard_wrap_dek(svc.as_ptr(), dek.as_ptr(), 32, out.as_mut_ptr(), &mut out_len),
                status::INVALID_SERVICE_NAME,
                "wrap {bad:?}"
            );
            let mut dek_out = [0u8; 32];
            let mut dek_out_len: c_int = 32;
            assert_eq!(
                hkdfguard_unwrap_dek(svc.as_ptr(), out.as_ptr(), 64, dek_out.as_mut_ptr(), &mut dek_out_len),
                status::INVALID_SERVICE_NAME,
                "unwrap {bad:?}"
            );
        }
    }

    #[test]
    #[serial]
    fn service_name_with_single_interior_and_trailing_dots_is_still_accepted() {
        // The dot rules only forbid a leading dot and consecutive dots;
        // ordinary dotted names (and a single trailing dot) are unaffected.
        with_isolated_ephemeral_provider(|| {
            for ok in ["com.example.dottest", "a.b.c.d", "x", "com.example.trailing."] {
                let svc = CString::new(ok).unwrap();
                assert_eq!(hkdfguard_create_kek(svc.as_ptr()), status::OK, "{ok:?}");
            }
        });
    }

    #[test]
    #[serial]
    fn service_name_is_normalized_to_lowercase() {
        with_isolated_ephemeral_provider(|| {
            let dek = [0x55u8; 32];
            let mixed_case = CString::new("Com.Example.Orders").unwrap();
            create_kek_for_test(&mixed_case); // normalizes to lowercase internally, same as wrap/unwrap
            let mut wrapped = [0u8; 512];
            let mut wrapped_len: c_int = 512;
            assert_eq!(
                hkdfguard_wrap_dek(
                    mixed_case.as_ptr(),
                    dek.as_ptr(),
                    32,
                    wrapped.as_mut_ptr(),
                    &mut wrapped_len
                ),
                status::OK
            );

            // A different-case (but otherwise identical) service string
            // must unwrap the same payload -- proving both sides normalize
            // to the same canonical (lowercase) form.
            let lowercase = CString::new("com.example.orders").unwrap();
            let mut out = [0u8; 32];
            let mut out_len: c_int = 32;
            assert_eq!(
                hkdfguard_unwrap_dek(
                    lowercase.as_ptr(),
                    wrapped.as_ptr(),
                    wrapped_len,
                    out.as_mut_ptr(),
                    &mut out_len
                ),
                status::OK
            );
            assert_eq!(out, dek);

            // And a third, differently-cased variant of the very same name
            // must also unwrap it.
            let shouty_case = CString::new("COM.EXAMPLE.ORDERS").unwrap();
            let mut out2 = [0u8; 32];
            let mut out2_len: c_int = 32;
            assert_eq!(
                hkdfguard_unwrap_dek(
                    shouty_case.as_ptr(),
                    wrapped.as_ptr(),
                    wrapped_len,
                    out2.as_mut_ptr(),
                    &mut out2_len
                ),
                status::OK
            );
            assert_eq!(out2, dek);
        });
    }

    #[test]
    #[serial]
    fn create_kek_then_kek_exists_then_wrap_succeeds() {
        with_isolated_ephemeral_provider(|| {
            // A service name unique to this test: Ephemeral's key map is
            // process-global and never cleared between tests, so a
            // generic name another test also resolves via Ephemeral
            // could already exist by the time this "starts nonexistent"
            // assertion runs.
            let service = CString::new("com.company.orders.kekexiststest").unwrap();

            let mut exists: c_int = -1; // recognizable sentinel, must be overwritten
            assert_eq!(hkdfguard_kek_exists(service.as_ptr(), &mut exists), status::OK);
            assert_eq!(exists, 0);

            assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);

            assert_eq!(hkdfguard_kek_exists(service.as_ptr(), &mut exists), status::OK);
            assert_eq!(exists, 1);

            // hkdfguard_create_kek is idempotent: calling it again for a
            // service that already has one just confirms it, no error.
            assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);

            let dek = [0x66u8; 32];
            let mut wrapped = [0u8; 512];
            let mut wrapped_len: c_int = 512;
            assert_eq!(
                hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, wrapped.as_mut_ptr(), &mut wrapped_len),
                status::OK
            );
        });
    }

    #[test]
    #[serial]
    fn wrap_before_create_kek_fails_with_kek_not_found() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.unprovisioned").unwrap();
            let dek = [0x11u8; 32];
            let mut wrapped = [0u8; 512];
            let mut wrapped_len: c_int = 512;

            let rc = hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, wrapped.as_mut_ptr(), &mut wrapped_len);
            assert_eq!(rc, status::KEK_NOT_FOUND);
        });
    }

    #[test]
    #[serial]
    fn unwrap_after_kek_rotation_fails_with_fingerprint_mismatch() {
        // external-secret, not Ephemeral, is what's rotated here: this
        // test needs key material something *outside* this process can
        // rewrite, and Ephemeral is in-memory only -- there's no file to
        // rotate out from under it. Pinned by policy, or a reachable
        // TPM/PKCS#11 device would win the chain and there would be
        // nothing for the rotation below to rotate.
        let _policy = policy::require_provider_policy_for_tests("external-secret");
        let ext_dir = crate::secure_file::private_tempdir();
        let _secret_mount = crate::policy::test_support::secret_mount(ext_dir.path());
        let service_str = "com.company.rotated";
        let secret_path = ext_dir.path().join(service_str);
        let service = CString::new(service_str).unwrap();

        std::fs::write(&secret_path, provider::random_kek_for_tests()).unwrap();
        // Owner-only, as the provider requires of a KEK file. The rotation
        // rewrite below preserves this mode, so it's set once.
        std::fs::set_permissions(&secret_path, <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600)).unwrap();
        create_kek_for_test(&service); // finds the pre-provisioned key; external-secret never creates one itself

        let dek = [0x33u8; 32];
        let mut wrapped = [0u8; 512];
        let mut wrapped_len: c_int = 512;
        assert_eq!(
            hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, wrapped.as_mut_ptr(), &mut wrapped_len),
            status::OK
        );

        // Simulate an out-of-band KEK rotation: the deployment platform
        // rewrites the mounted secret file with a brand new, unrelated
        // key under the exact same service name.
        std::fs::write(&secret_path, provider::random_kek_for_tests()).unwrap();

        let mut out = [0xAAu8; 32]; // recognizable non-zero pattern
        let mut out_len: c_int = out.len() as c_int;
        let rc = hkdfguard_unwrap_dek(
            service.as_ptr(),
            wrapped.as_ptr(),
            wrapped_len,
            out.as_mut_ptr(),
            &mut out_len,
        );
        assert_eq!(rc, status::KEK_FINGERPRINT_MISMATCH);
        assert_eq!(rc, -16, "pinned by the status table shared with Windows and macOS");
        assert_eq!(out, [0u8; 32], "output buffer must still be zeroed on failure");

    }

    #[test]
    fn unterminated_service_buffer_is_rejected_without_over_reading() {
        // A buffer of MAX_SERVICE_LEN + 1 non-NUL bytes and *no*
        // terminator at all. `CStr::from_ptr` would read past the end of
        // this array looking for a zero byte; the bounded scan reads
        // exactly the 129 bytes that exist, finds no NUL, and rejects.
        // An unbounded scan would make this test undefined behavior.
        let unterminated = [b'a'; MAX_SERVICE_LEN + 1];
        let rc = hkdfguard_create_kek(unterminated.as_ptr() as *const c_char);
        assert_eq!(rc, status::INVALID_SERVICE_NAME);

        // And the boundary still behaves: exactly MAX_SERVICE_LEN bytes
        // plus a terminator is accepted by the parser (it may then fail
        // for provider reasons, but never as an invalid service name).
        let mut at_limit = [b'a'; MAX_SERVICE_LEN + 1];
        at_limit[MAX_SERVICE_LEN] = 0;
        assert!(cstr_to_service(at_limit.as_ptr() as *const c_char).is_ok());

        // One byte over, terminated: rejected by the length rule.
        let mut over = [b'a'; MAX_SERVICE_LEN + 2];
        over[MAX_SERVICE_LEN + 1] = 0;
        assert_eq!(
            cstr_to_service(over.as_ptr() as *const c_char).unwrap_err(),
            status::INVALID_SERVICE_NAME
        );
    }

    #[test]
    fn create_kek_and_kek_exists_null_service_is_invalid_service_name() {
        assert_eq!(hkdfguard_create_kek(std::ptr::null()), status::INVALID_SERVICE_NAME);

        let mut exists: c_int = 0;
        assert_eq!(
            hkdfguard_kek_exists(std::ptr::null(), &mut exists),
            status::INVALID_SERVICE_NAME
        );
    }

    #[test]
    #[serial]
    fn kek_exists_null_out_pointer_is_invalid_argument() {
        let service = CString::new("com.company.orders").unwrap();
        assert_eq!(
            hkdfguard_kek_exists(service.as_ptr(), std::ptr::null_mut()),
            status::INVALID_ARGUMENT
        );
    }

    // ---- hkdfguard_open_file ----

    // hkdfguard_open_file reads the policy for its security model, so a test
    // of it holds a policy (and is #[serial]). These tests' key files are
    // this user's own, which the developer model trusts; the production
    // model's tests say so.
    fn developer_policy() -> policy::test_support::TestPolicy {
        policy::test_support::TestPolicy::write("security_model = \"developer\"\n")
    }

    // Writes `contents` owner-only into a fresh private directory, as the
    // CLI writes a key file; the directory is returned to keep it alive.
    fn key_file_with(contents: &[u8]) -> (tempfile::TempDir, CString) {
        use std::os::unix::fs::PermissionsExt;
        let dir = secure_file::private_tempdir();
        let path = dir.path().join("wrapped.key");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (dir, CString::new(path.into_os_string().into_encoded_bytes()).unwrap())
    }

    // A real payload, from the real wrap entry point.
    fn wrapped_for_test(service: &CString, dek: &[u8; 32]) -> Vec<u8> {
        create_kek_for_test(service);
        let mut buf = [0u8; crypto::MAX_WRAPPED_LEN];
        let mut len = buf.len() as c_int;
        assert_eq!(hkdfguard_wrap_dek(service.as_ptr(), dek.as_ptr(), 32, buf.as_mut_ptr(), &mut len), status::OK);
        buf[..len as usize].to_vec()
    }

    // Calls hkdfguard_open_file with a buffer of `capacity` bytes, prefilled
    // with 0xAA so a failure's zeroing is visible.
    fn open_file(path: &CString, capacity: usize) -> (c_int, Vec<u8>, c_int) {
        let mut out = vec![0xAAu8; capacity];
        let mut out_len = capacity as c_int;
        let rc = hkdfguard_open_file(path.as_ptr(), out.as_mut_ptr(), &mut out_len);
        (rc, out, out_len)
    }

    fn sample_wrapped_bytes() -> Vec<u8> {
        payload::Payload {
            provider_type: provider::ProviderType::Ephemeral,
            key_id: b"ephemeral:com.company.orders".to_vec(),
            salt: [1; payload::SALT_LEN],
            nonce: [2; payload::NONCE_LEN],
            dek_created_at: 1_767_225_600,
            ciphertext: vec![3; crypto::DEK_LEN + crypto::TAG_LEN],
            fingerprint: [4; payload::FINGERPRINT_LEN],
        }
        .to_bytes()
    }

    #[test]
    #[serial]
    fn open_file_then_unwrap_recovers_the_dek() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders.openfile").unwrap();
            let dek = [0x5Cu8; 32];
            let wrapped = wrapped_for_test(&service, &dek);
            let (_dir, path) = key_file_with(&wrapped);

            let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
            assert_eq!(rc, status::OK);
            assert_eq!(out_len as usize, wrapped.len(), "out_len is the number of bytes read");
            assert_eq!(&out[..wrapped.len()], &wrapped[..], "the file's bytes, exactly as stored");
            assert!(out[wrapped.len()..].iter().all(|&b| b == 0xAA), "nothing written past the payload");

            let mut recovered = [0u8; 32];
            let mut recovered_len: c_int = 32;
            let rc = hkdfguard_unwrap_dek(service.as_ptr(), out.as_ptr(), out_len, recovered.as_mut_ptr(), &mut recovered_len);
            assert_eq!(rc, status::OK);
            assert_eq!(recovered, dek);
        });
    }

    // ---- hkdfguard_open_secret_file ----

    fn open_secret_file(path: &CString, capacity: usize) -> (c_int, Vec<u8>, c_int) {
        let mut out = vec![0xAAu8; capacity];
        let mut out_len = capacity as c_int;
        let rc = hkdfguard_open_secret_file(path.as_ptr(), out.as_mut_ptr(), &mut out_len);
        (rc, out, out_len)
    }

    #[test]
    #[serial]
    fn open_secret_file_then_unwrap_secret_recovers_the_secret() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.orders.opensecret").unwrap();
            let name = CString::new("ssl.certificate").unwrap();
            create_kek_for_test(&service);
            let secret = b"pkcs12 passphrase";
            let mut buf = [0u8; crypto::MAX_SECRET_WRAPPED_LEN];
            let mut len = buf.len() as c_int;
            let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), secret.as_ptr(), secret.len() as c_int, buf.as_mut_ptr(), &mut len);
            assert_eq!(rc, status::OK);
            let wrapped = buf[..len as usize].to_vec();
            let (_dir, path) = key_file_with(&wrapped);

            // A size probe gets the secret maximum, without opening the file.
            let (rc, _, probe) = open_secret_file(&path, 0);
            assert_eq!((rc, probe as usize), (status::BUFFER_TOO_SMALL, crypto::MAX_SECRET_WRAPPED_LEN));

            let (rc, out, out_len) = open_secret_file(&path, crypto::MAX_SECRET_WRAPPED_LEN);
            assert_eq!(rc, status::OK);
            assert_eq!(&out[..out_len as usize], &wrapped[..]);

            let mut recovered = [0u8; crypto::SECRET_MAX_LEN];
            let mut recovered_len = recovered.len() as c_int;
            let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), out.as_ptr(), out_len, recovered.as_mut_ptr(), &mut recovered_len);
            assert_eq!(rc, status::OK);
            assert_eq!(&recovered[..recovered_len as usize], secret);

            // hkdfguard_open_file refuses the same file: a secret is not a DEK.
            assert_eq!(open_file(&path, crypto::MAX_SECRET_WRAPPED_LEN).0, status::FILE_TOO_LONG);
        });
    }

    #[test]
    #[serial]
    fn open_secret_file_refuses_what_is_not_a_wrapped_secret_and_zeroes_the_buffer() {
        let _policy = developer_policy();
        let secret_payload = payload::Payload {
            ciphertext: vec![3; crypto::SECRET_BLOCK_LEN + crypto::TAG_LEN],
            ..payload::Payload::from_bytes(&sample_wrapped_bytes()).unwrap()
        }
        .to_bytes();
        let mut wrong_ct_len = secret_payload.clone();
        let ct_len_at = 4 + b"ephemeral:com.company.orders".len() + payload::SALT_LEN + payload::NONCE_LEN + payload::DEK_CREATED_AT_LEN;
        wrong_ct_len[ct_len_at] ^= 1;
        let cases: [(&str, Vec<u8>, c_int); 6] = [
            ("a plaintext password", b"hunter2\n".to_vec(), status::FILE_TOO_SHORT),
            ("the longest plaintext secret", vec![b'p'; crypto::SECRET_MAX_LEN], status::FILE_TOO_SHORT),
            ("a wrapped DEK", sample_wrapped_bytes(), status::FILE_TOO_SHORT),
            ("truncated", secret_payload[..secret_payload.len() - 1].to_vec(), status::FILE_TOO_SHORT),
            ("oversized", vec![0u8; crypto::MAX_SECRET_WRAPPED_LEN + 1], status::FILE_TOO_LONG),
            ("a ciphertext length no wrap produces", wrong_ct_len, status::FILE_MALFORMED),
        ];
        for (name, contents, expected) in cases {
            let (_dir, path) = key_file_with(&contents);
            let (rc, out, out_len) = open_secret_file(&path, crypto::MAX_SECRET_WRAPPED_LEN);
            assert_eq!(rc, expected, "{name}");
            assert_eq!(out_len, crypto::MAX_SECRET_WRAPPED_LEN as c_int, "{name}: *out_len left as the caller set it");
            assert!(out.iter().all(|&b| b == 0), "{name}: the whole buffer is zeroed");
        }
        // The well-formed one passes the file checks (it unwraps nowhere: its KEK is made up).
        let (_dir, path) = key_file_with(&secret_payload);
        assert_eq!(open_secret_file(&path, crypto::MAX_SECRET_WRAPPED_LEN).0, status::OK);
    }

    // The hooks the fuzz harnesses check `hkdfguard_open_secret_file` and
    // the name rule against are the library's own.
    #[cfg(hkdfguard_test_paths)]
    #[test]
    fn fuzz_support_secret_hooks_are_the_library_rules() {
        use crate::fuzz_support as fs;
        assert_eq!(fs::key_file_check_secret(b"hunter2"), Err(status::FILE_TOO_SHORT));
        assert_eq!(fs::key_file_check_secret(&[0; crypto::MAX_SECRET_WRAPPED_LEN + 1]), Err(status::FILE_TOO_LONG));
        assert_eq!(fs::SECRET_CIPHERTEXT_LEN, crypto::SECRET_BLOCK_LEN + crypto::TAG_LEN);
        assert!(fs::is_valid_secret_name("vault.password") && !fs::is_valid_secret_name("Vault.password"));
    }

    #[test]
    #[serial]
    fn open_secret_file_fails_closed_on_a_policy_it_cannot_use() {
        // Whose key files to trust comes from the policy; a broken one is
        // POLICY_INVALID, with the buffer zeroed, never a guess.
        let (_dir, path) = key_file_with(&[0u8; crypto::MIN_SECRET_WRAPPED_LEN]);
        let _broken = policy::test_support::TestPolicy::exact("security_model = [not toml");
        let (rc, out, out_len) = open_secret_file(&path, crypto::MAX_SECRET_WRAPPED_LEN);
        assert_eq!(rc, status::POLICY_INVALID);
        assert_eq!(out_len, crypto::MAX_SECRET_WRAPPED_LEN as c_int);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    #[serial]
    fn open_file_accepts_an_exact_size_buffer() {
        let _policy = developer_policy();
        let bytes = sample_wrapped_bytes();
        let (_dir, path) = key_file_with(&bytes);
        let (rc, out, out_len) = open_file(&path, bytes.len());
        assert_eq!(rc, status::OK);
        assert_eq!(out_len as usize, bytes.len());
        assert_eq!(out, bytes);
    }

    #[test]
    #[serial]
    fn open_file_reports_each_refusal_and_zeroes_the_buffer() {
        let _policy = developer_policy();
        let valid = sample_wrapped_bytes();
        let mut long = valid.clone();
        long.push(0);
        let mut bad_version = valid.clone();
        bad_version[0] = 2; // a version this library does not know
        let b64_dek = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode([9u8; 32]) + "\n"
        };
        let cases: [(&str, Vec<u8>, c_int); 10] = [
            ("empty", vec![], status::FILE_TOO_SHORT),
            ("truncated", valid[..valid.len() - 1].to_vec(), status::FILE_TOO_SHORT),
            ("appended", long, status::FILE_TOO_LONG),
            ("oversized", vec![0u8; crypto::MAX_WRAPPED_LEN + 1], status::FILE_TOO_LONG),
            ("bad version", bad_version, status::FILE_MALFORMED),
            ("raw DEK", vec![9u8; 32], status::FILE_PLAINTEXT_KEY),
            ("raw DEK + LF", [&[9u8; 32][..], b"\n"].concat(), status::FILE_PLAINTEXT_KEY),
            ("raw DEK + CRLF", [&[9u8; 32][..], b"\r\n"].concat(), status::FILE_PLAINTEXT_KEY),
            ("base64 DEK", b64_dek.into_bytes(), status::FILE_PLAINTEXT_KEY),
            ("garbage", vec![0xEEu8; 200], status::FILE_MALFORMED),
        ];
        for (name, contents, expected) in cases {
            let (_dir, path) = key_file_with(&contents);
            let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
            assert_eq!(rc, expected, "{name}");
            assert_eq!(out_len, crypto::MAX_WRAPPED_LEN as c_int, "{name}: *out_len left as the caller set it");
            assert!(out.iter().all(|&b| b == 0), "{name}: the whole buffer is zeroed");
        }
    }

    #[test]
    #[serial]
    fn open_file_reports_why_a_file_could_not_be_opened() {
        let _policy = developer_policy();
        let dir = secure_file::private_tempdir();
        let missing = CString::new(dir.path().join("absent.key").into_os_string().into_encoded_bytes()).unwrap();
        let (rc, out, out_len) = open_file(&missing, crypto::MAX_WRAPPED_LEN);
        assert_eq!((rc, out_len), (status::FILE_NOT_FOUND, crypto::MAX_WRAPPED_LEN as c_int));
        assert!(out.iter().all(|&b| b == 0));

        let directory = CString::new(dir.path().as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(open_file(&directory, crypto::MAX_WRAPPED_LEN).0, status::FILE_IO);

        if !secure_file::skip_as_root() {
            use std::os::unix::fs::PermissionsExt;
            let (dir, path) = key_file_with(&sample_wrapped_bytes());
            std::fs::set_permissions(dir.path().join("wrapped.key"), std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::FILE_ACCESS_DENIED);
        }
    }

    // key_files.roots: a key file outside every root is refused, its
    // buffer zeroed, and the refusal audited; the built-in roots apply
    // when the policy names none, and both open functions obey them.
    #[test]
    #[serial]
    fn open_file_refuses_a_key_file_outside_the_policys_roots() {
        let bytes = sample_wrapped_bytes();
        let (dir, path) = key_file_with(&bytes);
        let file = dir.path().join("wrapped.key");
        let elsewhere = secure_file::private_tempdir();
        let elsewhere = std::fs::canonicalize(elsewhere.path()).unwrap();
        {
            let _policy = policy::test_support::TestPolicy::write(&format!("[key_files]\nroots = [\"{}\"]\n", elsewhere.display()));
            let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
            assert_eq!((rc, out_len), (status::FILE_OUTSIDE_ROOTS, crypto::MAX_WRAPPED_LEN as c_int));
            assert!(out.iter().all(|&b| b == 0), "nothing of the file is handed over");
            assert_eq!(open_secret_file(&path, crypto::MAX_SECRET_WRAPPED_LEN).0, status::FILE_OUTSIDE_ROOTS);
            let records = audit::captured_containing(&format!("path={}", audit_quote_for_tests(&file)));
            assert!(
                records.iter().any(|r| r.contains("event=2003") && r.contains("result=FILE_OUTSIDE_ROOTS(-40)")),
                "{records:#?}"
            );
        }
        {
            // No [key_files]: /etc/hkdfguard/keys and /var/lib/hkdfguard/keys.
            let _policy = policy::test_support::TestPolicy::exact("security_model = \"developer\"\n[selection]\nmode = \"prefer\"\n");
            assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::FILE_OUTSIDE_ROOTS, "the built-in roots");
        }
        {
            let parent = std::fs::canonicalize(dir.path()).unwrap();
            let _policy = policy::test_support::TestPolicy::write(&format!(
                "[key_files]\nroots = [\"{}\", \"{}\"]\n",
                elsewhere.display(),
                parent.display()
            ));
            let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
            assert_eq!(rc, status::OK, "under the second root");
            assert_eq!(&out[..out_len as usize], &bytes[..]);
        }
    }

    #[test]
    #[serial]
    fn open_file_refuses_a_key_file_someone_else_could_have_replaced() {
        let _policy = developer_policy();
        use std::os::unix::fs::PermissionsExt;
        let bytes = sample_wrapped_bytes();
        let (dir, path) = key_file_with(&bytes);
        let file = dir.path().join("wrapped.key");
        for mode in [0o660, 0o606] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
            assert_eq!((rc, out_len), (status::FILE_UNTRUSTED, crypto::MAX_WRAPPED_LEN as c_int), "mode {mode:o}");
            assert!(out.iter().all(|&b| b == 0), "mode {mode:o}: nothing of the file is handed over");
        }
        // Read-only for others is fine: the contents are ciphertext.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
        assert_eq!(rc, status::OK);
        assert_eq!(&out[..out_len as usize], &bytes[..]);

        // A 0600 file in a directory others can write: they could rename
        // their own file over it.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
        assert_eq!((rc, out_len), (status::FILE_UNTRUSTED, crypto::MAX_WRAPPED_LEN as c_int), "writable directory");
        assert!(out.iter().all(|&b| b == 0));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        // Each refusal left an integrity record (2003) naming the file.
        let records = audit::captured_containing(&format!("path={}", audit_quote_for_tests(&file)));
        assert!(
            records.iter().filter(|r| r.contains("event=2003") && r.contains("result=FILE_UNTRUSTED(-39)")).count() >= 3,
            "{records:#?}"
        );
    }

    #[test]
    #[serial]
    fn open_file_audits_a_malformed_key_file_but_not_a_missing_one() {
        let _policy = developer_policy();
        let mut bytes = sample_wrapped_bytes();
        bytes[0] = 0x7f; // not a version any wrap writes
        let (dir, path) = key_file_with(&bytes);
        assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::FILE_MALFORMED);
        let file = dir.path().join("wrapped.key");
        let records = audit::captured_containing(&format!("path={}", audit_quote_for_tests(&file)));
        assert!(records.iter().any(|r| r.contains("event=2003") && r.contains("result=FILE_MALFORMED(-38)")), "{records:#?}");

        let missing = dir.path().join("missing.key");
        let c_missing = CString::new(missing.to_str().unwrap()).unwrap();
        assert_eq!(open_file(&c_missing, crypto::MAX_WRAPPED_LEN).0, status::FILE_NOT_FOUND);
        assert!(audit::captured_containing(&format!("path={}", audit_quote_for_tests(&missing))).is_empty());
    }

    // A path as the audit trail quotes it (plain ASCII paths only).
    fn audit_quote_for_tests(path: &std::path::Path) -> String {
        format!("\"{}\"", path.display())
    }

    #[test]
    fn open_file_too_small_for_any_payload_answers_without_opening_the_file() {
        // A nonexistent path, so reaching the file would be FILE_NOT_FOUND.
        let missing = CString::new("/nonexistent-hkdfguard-open-file-test/wrapped.key").unwrap();
        for capacity in [0usize, 1, crypto::MIN_WRAPPED_LEN - 1] {
            let (rc, out, out_len) = open_file(&missing, capacity);
            assert_eq!(rc, status::BUFFER_TOO_SMALL, "capacity {capacity}");
            assert_eq!(out_len as usize, crypto::MAX_WRAPPED_LEN, "a size that always fits");
            assert!(out.iter().all(|&b| b == 0));
        }
        // The size probe: NULL out with a capacity of 0.
        let mut out_len: c_int = 0;
        assert_eq!(hkdfguard_open_file(missing.as_ptr(), ptr::null_mut(), &mut out_len), status::BUFFER_TOO_SMALL);
        assert_eq!(out_len as usize, crypto::MAX_WRAPPED_LEN);
    }

    #[test]
    #[serial]
    fn open_file_buffer_shorter_than_the_file_reports_its_exact_length() {
        let _policy = developer_policy();
        let bytes = sample_wrapped_bytes();
        let (_dir, path) = key_file_with(&bytes);
        let (rc, out, out_len) = open_file(&path, bytes.len() - 1);
        assert_eq!(rc, status::BUFFER_TOO_SMALL);
        assert_eq!(out_len as usize, bytes.len());
        assert!(out.iter().all(|&b| b == 0), "nothing of the file is left in a too-small buffer");
    }

    #[test]
    #[serial]
    fn open_file_invalid_arguments() {
        let _policy = developer_policy();
        let bytes = sample_wrapped_bytes();
        let (_dir, path) = key_file_with(&bytes);
        let mut out = [0xAAu8; crypto::MAX_WRAPPED_LEN];

        // NULL out_len: nothing to report through, nothing written.
        assert_eq!(hkdfguard_open_file(path.as_ptr(), out.as_mut_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT);
        assert!(out.iter().all(|&b| b == 0xAA), "no declared capacity, so `out` is untouched");

        // NULL path, empty path.
        let empty = CString::new("").unwrap();
        for p in [ptr::null(), empty.as_ptr()] {
            let mut out_len = out.len() as c_int;
            assert_eq!(hkdfguard_open_file(p, out.as_mut_ptr(), &mut out_len), status::INVALID_ARGUMENT);
            assert_eq!(out_len, out.len() as c_int, "*out_len left unchanged");
        }

        // Negative capacity.
        let mut out_len: c_int = -1;
        assert_eq!(hkdfguard_open_file(path.as_ptr(), out.as_mut_ptr(), &mut out_len), status::INVALID_ARGUMENT);
        assert_eq!(out_len, -1, "*out_len left unchanged");

        // NULL out with a positive capacity.
        let mut out_len = out.len() as c_int;
        assert_eq!(hkdfguard_open_file(path.as_ptr(), ptr::null_mut(), &mut out_len), status::INVALID_ARGUMENT);
        assert_eq!(out_len, out.len() as c_int, "*out_len left unchanged");
    }

    #[test]
    fn open_file_unterminated_path_is_rejected_without_over_reading() {
        // Exactly MAX_PATH_BYTES non-NUL bytes and no terminator: the scan
        // must stop at the end of this buffer rather than run past it.
        let unterminated = vec![b'a'; MAX_PATH_BYTES];
        let mut out = [0u8; crypto::MAX_WRAPPED_LEN];
        let mut out_len = out.len() as c_int;
        let rc = hkdfguard_open_file(unterminated.as_ptr() as *const c_char, out.as_mut_ptr(), &mut out_len);
        assert_eq!(rc, status::INVALID_ARGUMENT);

        // One byte shorter, terminated, is a path (here, a missing one).
        let mut at_limit = vec![b'a'; MAX_PATH_BYTES];
        at_limit[MAX_PATH_BYTES - 1] = 0;
        assert!(cstr_to_path(at_limit.as_ptr() as *const c_char).is_ok());
    }

    #[test]
    #[serial]
    fn open_file_accepts_a_non_utf8_path() {
        let _policy = developer_policy();
        use std::os::unix::ffi::OsStrExt;
        let bytes = sample_wrapped_bytes();
        let dir = secure_file::private_tempdir();
        let name = std::ffi::OsStr::from_bytes(b"wrapped-\xFF.key");
        let file = dir.path().join(name);
        std::fs::write(&file, &bytes).unwrap();
        // Owner-only, as key_file_with sets it: under a umask of 002 the file
        // would be group-writable and refused as FILE_UNTRUSTED.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let path = CString::new(file.into_os_string().into_encoded_bytes()).unwrap();
        let (rc, out, out_len) = open_file(&path, crypto::MAX_WRAPPED_LEN);
        assert_eq!(rc, status::OK);
        assert_eq!(&out[..out_len as usize], &bytes[..]);
    }

    // ---- the audit trail (see `audit`; records are captured in memory in test builds) ----

    #[test]
    #[serial]
    fn create_wrap_and_unwrap_are_audited_with_the_service_and_one_payload_hash() {
        with_isolated_ephemeral_provider(|| {
            let service = CString::new("com.company.audit.trail").unwrap();
            create_kek_for_test(&service);
            let created = audit::captured_containing("service=\"com.company.audit.trail\"");
            // The test policy prefers external-secret, which isn't set up
            // here, so the KEK lands on Ephemeral: a fallback (1001).
            assert!(
                created.iter().any(|r| r.starts_with("<84>")
                    && r.contains("event=1001 op=hkdfguard_create_kek")
                    && r.contains("provider=EPHEMERAL preferred=EXTERNAL_SECRET")),
                "creating the KEK off the first choice is audited as a fallback: {created:?}"
            );
            // A second create finds it: no second creation record.
            create_kek_for_test(&service);
            let again = audit::captured_containing("service=\"com.company.audit.trail\"");
            assert_eq!(
                again.iter().filter(|r| r.contains("event=1000 ") || r.contains("event=1001 ")).count(),
                1,
                "only a real creation is audited"
            );

            let wrapped = wrapped_for_test(&service, &[7u8; 32]);
            let mut out = [0u8; 32];
            let mut out_len = out.len() as c_int;
            assert_eq!(
                hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), wrapped.len() as c_int, out.as_mut_ptr(), &mut out_len),
                status::OK
            );

            use sha2::{Digest, Sha256};
            let hash: String = Sha256::digest(&wrapped).iter().map(|b| format!("{b:02x}")).collect();
            let records = audit::captured_containing(&hash);
            assert!(records.iter().any(|r| r.contains("event=1002 op=hkdfguard_wrap_dek result=OK service=\"com.company.audit.trail\"")), "{records:?}");
            assert!(records.iter().any(|r| r.contains("event=1003 op=hkdfguard_unwrap_dek result=OK service=\"com.company.audit.trail\"")), "{records:?}");
            assert!(records.iter().all(|r| r.contains("kek_fingerprint=") && r.contains(" uid=")), "{records:?}");

            // A tampered payload: the failed unwrap is audited (2003).
            let mut tampered = wrapped.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            let mut out_len = out.len() as c_int;
            assert_ne!(
                hkdfguard_unwrap_dek(service.as_ptr(), tampered.as_ptr(), tampered.len() as c_int, out.as_mut_ptr(), &mut out_len),
                status::OK
            );
            let failures = audit::captured_containing("op=hkdfguard_unwrap_dek result=");
            assert!(failures.iter().any(|r| r.contains("event=2003 ") && r.contains("service=\"com.company.audit.trail\"")), "{failures:?}");

            // A caller mistake is not.
            let before = audit::captured_containing("com.company.audit.trail").len();
            let mut tiny = [0u8; 1];
            let mut tiny_len = 1;
            assert_eq!(
                hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), wrapped.len() as c_int, tiny.as_mut_ptr(), &mut tiny_len),
                status::BUFFER_TOO_SMALL
            );
            assert_eq!(audit::captured_containing("com.company.audit.trail").len(), before);
        });
    }

    #[test]
    #[serial]
    fn audit_unwrap_success_false_silences_only_the_unwrap_success_record() {
        let _policy = crate::policy::test_support::TestPolicy::write(
            "preferred_order = [\"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[audit]\nunwrap_success = false\n",
        );
        let service = CString::new("com.company.audit.quiet").unwrap();
        create_kek_for_test(&service);
        let wrapped = wrapped_for_test(&service, &[9u8; 32]);
        let mut out = [0u8; 32];
        let mut out_len = out.len() as c_int;
        assert_eq!(
            hkdfguard_unwrap_dek(service.as_ptr(), wrapped.as_ptr(), wrapped.len() as c_int, out.as_mut_ptr(), &mut out_len),
            status::OK
        );
        let records = audit::captured_containing("service=\"com.company.audit.quiet\"");
        assert!(records.iter().any(|r| r.contains("event=1002 ")), "wrap is still audited: {records:?}");
        assert!(!records.iter().any(|r| r.contains("event=1003 ")), "unwrap success is not: {records:?}");

        // The same for a secret: its wrap is audited by name, its unwrap is not.
        let name = CString::new("vault.password").unwrap();
        let mut wrapped = [0u8; crypto::MAX_SECRET_WRAPPED_LEN];
        let mut wrapped_len = wrapped.len() as c_int;
        let rc = hkdfguard_wrap_secret(service.as_ptr(), name.as_ptr(), b"hunter2".as_ptr(), 7, wrapped.as_mut_ptr(), &mut wrapped_len);
        assert_eq!(rc, status::OK);
        let mut out = [0u8; crypto::SECRET_MAX_LEN];
        let mut out_len = out.len() as c_int;
        let rc = hkdfguard_unwrap_secret(service.as_ptr(), name.as_ptr(), wrapped.as_ptr(), wrapped_len, out.as_mut_ptr(), &mut out_len);
        assert_eq!((rc, &out[..out_len as usize]), (status::OK, &b"hunter2"[..]));
        let records = audit::captured_containing("secret=\"vault.password\"");
        assert!(
            records.iter().any(|r| r.contains("op=hkdfguard_wrap_secret result=OK service=\"com.company.audit.quiet\" secret=\"vault.password\" provider=EPHEMERAL")),
            "the secret's wrap is audited, with its provider: {records:?}"
        );
        assert!(!records.iter().any(|r| r.contains("op=hkdfguard_unwrap_secret")), "its unwrap is not: {records:?}");
        assert!(!records.iter().any(|r| r.contains("hunter2")), "never the secret");
    }

    #[test]
    #[serial]
    fn an_audit_section_with_a_non_boolean_is_an_invalid_policy() {
        let _policy = crate::policy::test_support::TestPolicy::write(
            "preferred_order = [\"ephemeral\"]\n[selection]\nmode = \"prefer\"\n[audit]\nunwrap_success = 0\n",
        );
        assert!(crate::policy::load().is_err());
        assert!(crate::policy::audit_unwrap_success(), "a broken policy keeps unwrap auditing on");
    }

    #[test]
    #[serial]
    fn a_plaintext_key_file_is_audited_with_its_path() {
        let _policy = developer_policy();
        let (_dir, path) = key_file_with(&[9u8; 32]);
        let (rc, _, _) = open_file(&path, crypto::MAX_WRAPPED_LEN);
        assert_eq!(rc, status::FILE_PLAINTEXT_KEY);
        let shown = path.to_str().unwrap();
        let records = audit::captured_containing(shown);
        assert!(records.iter().any(|r| r.contains("event=2006 op=hkdfguard_open_file")), "{records:?}");
    }

    // ---- the security model ----

    fn security_model_now() -> (c_int, c_int, c_int) {
        let (mut model, mut may_write) = (-7, -7);
        let rc = hkdfguard_security_model(&mut model, &mut may_write);
        (rc, model, may_write)
    }

    fn principal_trusted(principal: &str) -> (c_int, c_int) {
        let principal = CString::new(principal).unwrap();
        let mut trusted = -7;
        let rc = hkdfguard_key_file_principal_trusted(principal.as_ptr(), &mut trusted);
        (rc, trusted)
    }

    fn euid() -> u32 {
        // SAFETY: geteuid takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    #[test]
    #[serial]
    #[cfg_attr(miri, ignore = "needs the passwd database, which Miri can't reach")]
    fn security_model_reports_production_by_default_and_developer_when_set() {
        let _none = policy::test_support::TestPolicy::minimal();
        // Production trusts root and deployers, and with no deployer_groups
        // the only deployers are hkdfguard-deployers' members -- which the
        // account running this may be (docker/Dockerfile's `ci` is).
        let production_trusted =
            (euid() == 0 || security_model::Trust::this_user_is_packaged_deployer_for_tests()) as c_int;
        assert_eq!(security_model_now(), (status::OK, 0, production_trusted), "nothing set: production");
        drop(_none);
        let _dev = developer_policy();
        assert_eq!(security_model_now(), (status::OK, 1, 1), "developer: this account's files are trusted");
        let _prod = policy::test_support::TestPolicy::write("security_model = \"production\"\n");
        assert_eq!(security_model_now(), (status::OK, 0, production_trusted));
    }

    #[test]
    #[serial]
    fn security_model_fails_closed_and_leaves_its_outputs_alone() {
        let _bad = policy::test_support::TestPolicy::exact("security_model = \"lenient\"\n[selection]\nmode = \"prefer\"\n");
        assert_eq!(security_model_now(), (status::POLICY_INVALID, -7, -7));
        assert_eq!(principal_trusted("uid:0"), (status::POLICY_INVALID, -7));
        // Both are in the audit trail, as a wrap refused the same way is.
        assert!(!audit::captured_containing("event=2004 op=hkdfguard_security_model result=POLICY_INVALID(-9)").is_empty());
        assert!(!audit::captured_containing("event=2004 op=hkdfguard_key_file_principal_trusted result=POLICY_INVALID(-9)").is_empty());
        drop(_bad);
        let _missing = policy::test_support::TestPolicy::write("deployer_groups = [\"hkdfguard-no-such-group-xyz\"]\nsecurity_model = \"production\"\n");
        assert_eq!(security_model_now(), (status::LINUX_GROUP_INVALID, -7, -7));
        let mut model = 0;
        assert_eq!(hkdfguard_security_model(&mut model, ptr::null_mut()), status::INVALID_ARGUMENT);
        assert_eq!(hkdfguard_security_model(ptr::null_mut(), &mut model), status::INVALID_ARGUMENT);
    }

    #[test]
    #[serial]
    fn key_file_principal_trusted_answers_by_the_model_in_force() {
        let me = format!("uid:{}", euid());
        let _dev = developer_policy();
        assert_eq!(principal_trusted("uid:0"), (status::OK, 1), "root, always");
        assert_eq!(principal_trusted(&me), (status::OK, 1), "developer: this account");
        assert_eq!(principal_trusted("gid:0"), (status::OK, 0), "developer: no group may write");
        let _prod = policy::test_support::TestPolicy::write("security_model = \"production\"\n");
        assert_eq!(principal_trusted("uid:0"), (status::OK, 1));
        if euid() != 0 && crate::security_model::Trust::current().is_ok_and(|t| !t.may_write_key_files()) {
            assert_eq!(principal_trusted(&me), (status::OK, 0), "production: not for being the caller");
        }
    }

    #[test]
    fn key_file_principal_trusted_takes_only_uid_or_gid_and_a_decimal_number() {
        for bad in ["", "uid", "uid:", "uid:-1", "uid:+1", "uid: 1", "uid:0x10", "user:0", "UID:0", "uid:4294967296", "gid:99999999999"] {
            assert_eq!(principal_trusted(bad), (status::INVALID_ARGUMENT, -7), "{bad:?}");
        }
        assert_eq!(cstr_to_principal(CString::new("uid:4294967295").unwrap().as_ptr()), Ok(Principal::Uid(u32::MAX)));
        assert_eq!(cstr_to_principal(CString::new("gid:0").unwrap().as_ptr()), Ok(Principal::Gid(0)));
        assert_eq!(cstr_to_principal(ptr::null()), Err(status::INVALID_ARGUMENT));
        // No terminator within the limit: refused without reading past it.
        let unterminated = [b'1'; MAX_PRINCIPAL_BYTES];
        assert_eq!(cstr_to_principal(unterminated.as_ptr() as *const c_char), Err(status::INVALID_ARGUMENT));
        let mut trusted = 0;
        assert_eq!(hkdfguard_key_file_principal_trusted(ptr::null(), &mut trusted), status::INVALID_ARGUMENT);
        let root = CString::new("uid:0").unwrap();
        assert_eq!(hkdfguard_key_file_principal_trusted(root.as_ptr(), ptr::null_mut()), status::INVALID_ARGUMENT);
    }

    #[test]
    #[serial]
    fn production_open_file_refuses_this_account_s_own_key_file() {
        if euid() != 0 {
            let bytes = sample_wrapped_bytes();
            let (_dir, path) = key_file_with(&bytes);
            let _none = policy::test_support::TestPolicy::minimal();
            if crate::security_model::Trust::current().is_ok_and(|t| !t.may_write_key_files()) {
                let (rc, out, _) = open_file(&path, crypto::MAX_WRAPPED_LEN);
                assert_eq!(rc, status::FILE_UNTRUSTED, "nothing set: production, and this account is no deployer");
                assert!(out.iter().all(|&b| b == 0));
            }
            drop(_none);
            let _dev = developer_policy();
            assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::OK);
        }
    }

    #[test]
    #[serial]
    fn a_key_file_read_under_the_developer_model_is_audited_once() {
        let _dev = developer_policy();
        let (_dir, path) = key_file_with(&sample_wrapped_bytes());
        assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::OK);
        assert_eq!(open_file(&path, crypto::MAX_WRAPPED_LEN).0, status::OK);
        let records = audit::captured_containing("event=1005");
        assert_eq!(records.len(), 1, "once per process: {records:?}");
        assert!(records[0].contains("security_model=developer"), "{records:?}");
    }

    #[test]
    #[serial]
    fn production_lets_only_root_create_a_kek_but_anyone_load_one() {
        if euid() == 0 {
            return; // root may create under every model: nothing to refuse
        }
        // External-secret never creates a KEK, and its mount is empty: the
        // walk finds none, so the result says who may create one.
        let mount = secure_file::private_tempdir();
        let _mount = policy::test_support::secret_mount(mount.path());
        let _external = policy::require_provider_policy_for_tests("external-secret");
        let service = CString::new("com.company.orders.productioncreate").unwrap();
        assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::PROVIDER_UNAVAILABLE, "developer: nobody could create one");
        {
            let _prod = policy::test_support::TestPolicy::write("security_model = \"production\"\n");
            assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::KEK_ACCESS_DENIED, "production: only root may");
            let records = audit::captured_containing("service=\"com.company.orders.productioncreate\"");
            assert!(records.iter().any(|r| r.contains("event=2000") && r.contains("KEK_ACCESS_DENIED")), "{records:?}");
            let err = admin::retire_kek("com.company.orders.productioncreate", &[0x11; 32]).unwrap_err();
            assert_eq!(err.status, status::KEK_ACCESS_DENIED, "production: only root retires: {err:?}");
        }

        // An ephemeral KEK lives in this process, so only this process can
        // make one: production doesn't stop it. Once it exists, create_kek
        // is the idempotent startup call it always was.
        let _ephemeral = policy::allow_ephemeral_policy_for_tests();
        let _prod = policy::test_support::TestPolicy::write("security_model = \"production\"\n");
        let service = CString::new("com.company.orders.productionephemeral").unwrap();
        assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
        assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    }
}

/// Fuzzing support: the parsers behind the C ABI, reachable in-process by
/// the harnesses under `fuzz/`. Compiled only with `--cfg
/// hkdfguard_test_paths`, which no build that ships has (see
/// `policy::policy_file_path`), so nothing here is ever exported.
#[cfg(hkdfguard_test_paths)]
#[doc(hidden)]
pub mod fuzz_support {
    pub use crate::crypto::{
        MAX_KEY_ID_LEN, MAX_SECRET_WRAPPED_LEN, MAX_WRAPPED_LEN, MIN_SECRET_WRAPPED_LEN, MIN_WRAPPED_LEN, SECRET_MAX_LEN,
        SECRET_NAME_MAX_LEN,
    };

    /// The one ciphertext length (tag included) a secret wrap produces.
    pub const SECRET_CIPHERTEXT_LEN: usize = crate::crypto::SECRET_BLOCK_LEN + crate::crypto::TAG_LEN;

    /// `key_file::check_kind(.., Kind::Secret)`: what `hkdfguard_open_secret_file`
    /// requires of a file's bytes; the status code it would return on `Err`.
    pub fn key_file_check_secret(bytes: &[u8]) -> Result<(), i32> {
        crate::key_file::check_kind(bytes, crate::key_file::Kind::Secret).map_err(|e| e.status_code())
    }

    /// `crypto::is_valid_secret_name`: the library's secret-name rule.
    pub fn is_valid_secret_name(name: &str) -> bool {
        crate::crypto::is_valid_secret_name(name)
    }

    /// `Policy::from_toml_str`: the parse and validation
    /// `/etc/hkdfguard/policy.toml` goes through; the refusal on `Err`.
    pub fn parse_policy(doc: &str) -> Result<(), String> {
        crate::policy::Policy::from_toml_str(doc).map(|_| ()).map_err(|e| e.to_string())
    }

    /// `key_file::check`: the status code it would return on `Err`.
    pub fn key_file_check(bytes: &[u8]) -> Result<(), i32> {
        crate::key_file::check(bytes).map_err(|e| e.status_code())
    }

    /// `Payload::from_bytes`: the parsed key-id and ciphertext lengths.
    pub fn payload_from_bytes(bytes: &[u8]) -> Option<(usize, usize)> {
        crate::payload::Payload::from_bytes(bytes).ok().map(|p| (p.key_id.len(), p.ciphertext.len()))
    }

    /// The TPM key file decoder (`tpm_key_file::decode`): the public and
    /// private areas it carries, or why it was refused.
    pub fn tpm_key_file_decode(text: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        crate::provider::tpm_key_file::decode(text).map(|blob| (blob.public, blob.private))
    }

    /// The TPM key file encoder (`tpm_key_file::encode`).
    pub fn tpm_key_file_encode(public: &[u8], private: &[u8]) -> Result<String, String> {
        crate::provider::tpm_key_file::encode(&crate::provider::tpm_key_file::KeyBlob {
            public: public.to_vec(),
            private: private.to_vec(),
        })
    }

    /// The `.tpmauth` content rule (`tpm_key_file::check_auth_value`).
    pub fn tpm_auth_value_check(bytes: &[u8]) -> Result<(), String> {
        crate::provider::tpm_key_file::check_auth_value(bytes)
    }

    pub const TPM_AUTH_VALUE_LEN: usize = crate::provider::tpm_key_file::AUTH_VALUE_LEN;

    /// The fixed host the `envelope` target checks every input against
    /// (docs/specs/dek-delivery-v1.md §12.5): the service, delivery key,
    /// pinned signer, clock and limits of the spec's envelope vectors
    /// (docs/specs/dek-delivery-v1-vectors.json), whose valid envelopes it
    /// therefore accepts.
    #[cfg(feature = "delivery")]
    pub mod envelope_host {
        pub const SERVICE: &str = "com.company.orders";
        /// What most of the sealed secrets' vectors are sealed under
        /// (docs/specs/secret-delivery-v1-vectors.json; the rest is theirs too).
        pub const SECRET_NAME: &str = "ssl.certificate";
        /// `delivery_key.id` of the vectors.
        pub const DELIVERY_KEY_ID: [u8; 32] = [
            0xb8, 0x8c, 0xea, 0x32, 0xbb, 0x54, 0xed, 0x0f, 0x42, 0x24, 0xe9, 0xa3, 0xd9, 0x25, 0x6a, 0x63, 0x65, 0x05, 0xc2, 0x2e,
            0x33, 0x9d, 0x1e, 0x1d, 0xbb, 0xa7, 0x30, 0x7a, 0x82, 0x82, 0x3b, 0xc0,
        ];
        /// `signer.fingerprint` of the vectors.
        pub const PINNED_SIGNER: [u8; 32] = [
            0x5c, 0x7f, 0x78, 0xc4, 0xe8, 0x1b, 0x02, 0x50, 0x18, 0x28, 0x89, 0x5f, 0xf6, 0x1f, 0x0b, 0xc5, 0xd8, 0xeb, 0xcd, 0x10,
            0x4a, 0x13, 0xe1, 0x09, 0x66, 0xa5, 0x67, 0x9a, 0x41, 0xae, 0xe1, 0x9e,
        ];
        /// `host.now`, `host.max_envelope_lifetime_seconds` and
        /// `host.clock_skew_seconds` of the vectors.
        pub const NOW: u64 = 1_797_000_060;
        pub const MAX_LIFETIME_SECONDS: u64 = 3_600;
        pub const CLOCK_SKEW_SECONDS: u64 = 300;
    }

    /// What the envelope parser made of some bytes.
    #[cfg(feature = "delivery")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ParsedEnvelope {
        pub service: String,
        /// The secret's name, of a sealed secret.
        pub secret_name: Option<String>,
        pub created_at: u64,
        pub expires_at: u64,
        pub envelope_id: [u8; 16],
        /// Its fields, concatenated in wire order after the 8-byte prefix
        /// and the names: what the input must be, byte for byte.
        pub fields: Vec<u8>,
    }

    /// The envelope parser (`delivery::format::parse`): `None` when the
    /// bytes are refused as `ENVELOPE_MALFORMED`.
    #[cfg(feature = "delivery")]
    pub fn envelope_parse(bytes: &[u8]) -> Option<ParsedEnvelope> {
        parsed_envelope(&crate::delivery::format::parse(bytes).ok()?)
    }

    /// The sealed secret parser (`delivery::sealed_secret::parse`,
    /// docs/specs/secret-delivery-v1.md §4.5), likewise.
    #[cfg(feature = "delivery")]
    pub fn sealed_secret_parse(bytes: &[u8]) -> Option<ParsedEnvelope> {
        parsed_envelope(&crate::delivery::sealed_secret::parse(bytes).ok()?)
    }

    #[cfg(feature = "delivery")]
    fn parsed_envelope(e: &crate::delivery::format::Envelope<'_>) -> Option<ParsedEnvelope> {
        let mut fields = Vec::new();
        fields.extend_from_slice(e.delivery_key_id());
        fields.extend_from_slice(e.signer_pubkey());
        fields.extend_from_slice(e.envelope_id());
        fields.extend_from_slice(&e.created_at().to_le_bytes());
        fields.extend_from_slice(&e.expires_at().to_le_bytes());
        fields.extend_from_slice(e.kem_ciphertext());
        fields.extend_from_slice(e.nonce());
        fields.extend_from_slice(e.encrypted());
        fields.extend_from_slice(e.signature()?);
        Some(ParsedEnvelope {
            service: e.service().to_string(),
            secret_name: e.secret_name().map(str::to_string),
            created_at: e.created_at(),
            expires_at: e.expires_at(),
            envelope_id: *e.envelope_id(),
            fields,
        })
    }

    /// Steps 1 to 7 of docs/specs/dek-delivery-v1.md §7.1 for `bytes`, on
    /// the fixed host of [`envelope_host`]: structure, service, delivery
    /// key, pinned signer, signature, time, replay. `state` is the
    /// service's replay state file, if it has one; one that does not parse
    /// counts as none. No secret, no provider, no file. `Err` is the
    /// reason code of the refusal.
    #[cfg(feature = "delivery")]
    pub fn envelope_check(bytes: &[u8], state: Option<&[u8]>) -> Result<(), i32> {
        let envelope = crate::delivery::format::parse(bytes).map_err(|_| crate::status::ENVELOPE_MALFORMED)?;
        check_on_the_fixed_host(&envelope, None, state)
    }

    /// The same steps of docs/specs/secret-delivery-v1.md §7.1 for a sealed
    /// secret asked for as [`envelope_host::SECRET_NAME`].
    #[cfg(feature = "delivery")]
    pub fn sealed_secret_check(bytes: &[u8], state: Option<&[u8]>) -> Result<(), i32> {
        let sealed = crate::delivery::sealed_secret::parse(bytes).map_err(|_| crate::status::ENVELOPE_MALFORMED)?;
        check_on_the_fixed_host(&sealed, Some(envelope_host::SECRET_NAME), state)
    }

    #[cfg(feature = "delivery")]
    fn check_on_the_fixed_host(
        envelope: &crate::delivery::format::Envelope<'_>,
        secret_name: Option<&str>,
        state: Option<&[u8]>,
    ) -> Result<(), i32> {
        use crate::delivery::host;
        host::check_service(envelope, envelope_host::SERVICE).map_err(|e| e.status)?;
        if let Some(name) = secret_name {
            host::check_secret_name(envelope, name).map_err(|e| e.status)?;
        }
        host::check_public(
            envelope,
            &host::Acceptance {
                delivery_key_ids: &[envelope_host::DELIVERY_KEY_ID],
                pinned_signers: &[envelope_host::PINNED_SIGNER],
                now: envelope_host::NOW,
                max_lifetime_seconds: envelope_host::MAX_LIFETIME_SECONDS,
                clock_skew_seconds: envelope_host::CLOCK_SKEW_SECONDS,
            },
        )
        .map_err(|e| e.status)?;
        let state = state.and_then(|bytes| crate::delivery::files::ReplayState::from_bytes(bytes).ok());
        host::check_replay(envelope, state.as_ref(), envelope_host::NOW, envelope_host::CLOCK_SKEW_SECONDS)
            .map(|_| ())
            .map_err(|e| e.status)
    }

    /// The delivery key file parser (`DeliveryKeyFile::from_bytes`): the
    /// file re-encoded from what was parsed, or `None` when it is refused
    /// as `FILE_MALFORMED`.
    #[cfg(feature = "delivery")]
    pub fn delivery_key_file_parse(bytes: &[u8]) -> Option<Vec<u8>> {
        crate::delivery::files::DeliveryKeyFile::from_bytes(bytes).ok().map(|file| file.to_bytes())
    }

    /// A replay state file, parsed (`ReplayState::from_bytes`): its floor,
    /// the envelopes it remembers as `(created_at, envelope_id)`, and the
    /// file re-encoded. `None` when it is refused as `FILE_MALFORMED`.
    #[cfg(feature = "delivery")]
    #[allow(clippy::type_complexity)]
    pub fn delivery_state_file_parse(bytes: &[u8]) -> Option<(u64, Vec<(u64, [u8; 16])>, Vec<u8>)> {
        crate::delivery::files::ReplayState::from_bytes(bytes).ok().map(|s| (s.floor, s.entries.clone(), s.to_bytes()))
    }

    /// The replay check of §5.3 against the state in `state` (`None`, or
    /// bytes that are no state file: nothing accepted yet), for an
    /// envelope checked when the clock reads `now`: the state file after
    /// accepting it, or `None` when it is refused.
    #[cfg(feature = "delivery")]
    pub fn delivery_replay_step(state: Option<&[u8]>, created_at: u64, envelope_id: &[u8; 16], now: u64) -> Option<Vec<u8>> {
        use crate::delivery::files;
        let state = state.and_then(|bytes| files::ReplayState::from_bytes(bytes).ok());
        files::accept(state.as_ref(), created_at, envelope_id, now).ok().map(|next| next.to_bytes())
    }

    /// `secure_file::resolve_trusted` under the developer-model rule for
    /// configuration (root or this user, nothing group- or other-writable).
    /// `Err` carries `raw_os_error` for an OS refusal and none for a trust one.
    pub fn resolve_trusted(path: &std::path::Path) -> std::io::Result<Option<std::path::PathBuf>> {
        crate::secure_file::resolve_trusted(path, &crate::secure_file::Owner::RootOrCurrentUser)
    }
}
