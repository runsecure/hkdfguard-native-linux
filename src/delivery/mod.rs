//! Signed, ML-KEM-encrypted DEK delivery (ADR-0004;
//! docs/specs/dek-delivery-v1.md): a pipeline seals a DEK to a host's
//! ML-KEM-1024 delivery key and signs the envelope with an ML-DSA-87 key
//! the host's policy pins; the host verifies everything public first,
//! decrypts inside protected memory, and wraps the DEK exactly as it wraps
//! a plaintext one. A named secret travels the same way, one to a file, as
//! a sealed secret (ADR-0008; docs/specs/secret-delivery-v1.md).
//!
//! This file is the interface the `hkdfguard` CLI reaches through
//! [`crate::admin`] -- never the C ABI, which this feature does not touch.
//! It compiles in every build. The implementation is behind the `delivery`
//! Cargo feature:
//!
//! - `format`: the envelope's layout and its parser (§4);
//! - `sealed_secret`: the same for a sealed secret;
//! - `seal`: sealing, signing, verifying, decapsulating (§4.2, §4.3);
//! - `files`: the delivery key file and the replay state file (§5.2, §5.3);
//! - `host`: the delivery directory, the delivery-key lifecycle, and
//!   `wrap` from an envelope (§5, §7).
//!
//! In a build without the feature every operation here fails with
//! `DELIVERY_UNSUPPORTED`, except [`refuse_plaintext_delivery`] and
//! [`refuse_plaintext_secret`], which only read the policy (and such a build treats a policy that requires
//! signed delivery as invalid).

use crate::admin::AdminError;
use crate::error::status;

#[cfg(all(test, feature = "delivery"))]
mod acvp;
#[cfg(feature = "delivery")]
pub(crate) mod files;
#[cfg(feature = "delivery")]
pub(crate) mod format;
#[cfg(feature = "delivery")]
pub(crate) mod host;
#[cfg(feature = "delivery")]
pub(crate) mod seal;
#[cfg(feature = "delivery")]
pub(crate) mod sealed_secret;
#[cfg(all(test, feature = "delivery"))]
mod review;
#[cfg(all(test, feature = "delivery"))]
mod secret_tests;
#[cfg(all(test, feature = "delivery"))]
mod tests;
#[cfg(feature = "delivery")]
pub(crate) mod wiped_stack;

/// An ML-KEM-1024 encapsulation key: a delivery key's public half.
pub const ENCAPSULATION_KEY_LEN: usize = 1568;
/// An ML-DSA-87 public key, raw.
pub const SIGNER_PUBLIC_KEY_LEN: usize = 2592;
/// An ML-DSA-87 public key as a DER `SubjectPublicKeyInfo`.
pub const SIGNER_PUBLIC_KEY_DER_LEN: usize = 2614;
/// A signing key file: the 32-byte FIPS 204 seed.
pub const SIGNER_SEED_LEN: usize = 32;
/// An ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// The message representative an external signer may be given instead of `M`.
pub const MU_LEN: usize = 64;
/// A delivery key's ID and a signer's fingerprint: a SHA-256.
pub const FINGERPRINT_LEN: usize = 32;
pub const ENVELOPE_ID_LEN: usize = 16;
/// The largest envelope: one for a 128-byte service name.
pub const MAX_ENVELOPE_LEN: usize = 9047;
/// The largest unsigned envelope.
pub const MAX_UNSIGNED_ENVELOPE_LEN: usize = 4420;
/// The largest sealed secret: one for a 128-byte service name and a
/// 64-byte secret name.
pub const MAX_SEALED_SECRET_LEN: usize = 9338;
/// The largest unsigned sealed secret, and so the largest file
/// [`attach_signature`] takes.
pub const MAX_UNSIGNED_SEALED_SECRET_LEN: usize = 4711;
/// The shortest and longest lifetime the sealing commands give a delivery,
/// in seconds. A host also refuses one older than its policy allows
/// (`delivery.max_envelope_lifetime_seconds`), whatever its lifetime.
pub const MIN_LIFETIME_SECONDS: u64 = 60;
pub const MAX_LIFETIME_SECONDS: u64 = 86_400;

#[cfg(feature = "delivery")]
const _: () = {
    assert!(ENCAPSULATION_KEY_LEN == format::EK_LEN);
    assert!(SIGNER_PUBLIC_KEY_LEN == format::SIGNER_PUBKEY_LEN);
    assert!(SIGNER_PUBLIC_KEY_DER_LEN == seal::SIGNER_SPKI_LEN);
    assert!(SIGNER_SEED_LEN == seal::SIGNER_SEED_LEN);
    assert!(SIGNATURE_LEN == format::SIGNATURE_LEN);
    assert!(MU_LEN == seal::MU_LEN);
    assert!(FINGERPRINT_LEN == format::FINGERPRINT_LEN);
    assert!(ENVELOPE_ID_LEN == format::ENVELOPE_ID_LEN);
    assert!(MAX_ENVELOPE_LEN == format::MAX_ENVELOPE_LEN);
    assert!(MAX_UNSIGNED_ENVELOPE_LEN == format::MAX_UNSIGNED_LEN);
    assert!(MAX_SEALED_SECRET_LEN == sealed_secret::MAX_SEALED_SECRET_LEN);
    assert!(MAX_UNSIGNED_SEALED_SECRET_LEN == sealed_secret::MAX_UNSIGNED_LEN);
};

fn refusal(status: i32, message: impl Into<String>) -> AdminError {
    AdminError { status, message: message.into() }
}

#[cfg(not(feature = "delivery"))]
fn unsupported() -> AdminError {
    refusal(
        status::DELIVERY_UNSUPPORTED,
        "this build of hkdfguard has no envelope delivery: it was built without the `delivery` feature. Plaintext \
         delivery (wrap --dek-stdin | --dek-file, protect --secret-stdin | --secret-file) works as before",
    )
}

/// `service` as the library uses it: valid, and lower-cased.
fn normalized_service(service: &str) -> Result<String, AdminError> {
    match crate::service_name_problem(service) {
        None => Ok(crate::normalize_service(service)),
        Some(problem) => Err(refusal(status::INVALID_SERVICE_NAME, format!("invalid service name: {problem}"))),
    }
}

/// A service's delivery key, as the setup calls report it.
#[derive(Clone)]
pub struct DeliveryKey {
    /// The ML-KEM-1024 encapsulation key: what the pipeline seals to.
    pub encapsulation_key: Box<[u8; ENCAPSULATION_KEY_LEN]>,
    /// Its ID and fingerprint: `SHA-256(encapsulation_key)`.
    pub id: [u8; FINGERPRINT_LEN],
    /// Whether this call generated it; `false` when it already existed.
    pub created: bool,
}

#[cfg(feature = "delivery")]
impl From<host::DeliveryKey> for DeliveryKey {
    fn from(key: host::DeliveryKey) -> Self {
        DeliveryKey { encapsulation_key: key.encapsulation_key, id: key.id, created: key.created }
    }
}

/// Whether the policy lets `wrap` take a plaintext DEK for `service`:
/// `Some` is the refusal (`SIGNED_DELIVERY_REQUIRED`), recorded as audit
/// event 2013, when `delivery.require_signed_delivery` covers the service.
///
/// Reads the policy and nothing else: no DEK, no provider, no key file.
/// `None` in every other case, an invalid service name and a policy that
/// cannot be used included -- `wrap` then goes on exactly as it always
/// has, and reports those through the checks it already makes.
///
/// A rule of the CLI's `wrap` alone. The C ABI never asks: an application
/// calling `hkdfguard_wrap_dek` is not bound by it, so this governs the
/// deployment workflow and is not a security boundary against a local
/// process allowed to call the library.
pub fn refuse_plaintext_delivery(service: &str) -> Option<AdminError> {
    let service = normalized_service(service).ok()?;
    let _policy = crate::policy::snapshot_for_call();
    let settings = crate::policy::delivery_settings().ok()?;
    if !settings.requires_signed_delivery(&service) {
        return None;
    }
    crate::audit::plaintext_delivery_refused(&service);
    Some(refusal(
        status::SIGNED_DELIVERY_REQUIRED,
        format!(
            "the policy requires signed delivery for service \"{service}\" (delivery.require_signed_delivery): a plaintext \
             DEK is refused, and was not read. Deliver it in an envelope, with --dek-envelope-stdin or \
             --dek-envelope-file <path>"
        ),
    ))
}

/// Whether the policy lets `protect` take the plaintext secret
/// `secret_name` for `service`: [`refuse_plaintext_delivery`], for
/// `delivery.require_signed_secrets`. An invalid secret name also decides
/// nothing here: `protect`'s own check reports it.
pub fn refuse_plaintext_secret(service: &str, secret_name: &str) -> Option<AdminError> {
    let service = normalized_service(service).ok()?;
    if !crate::crypto::is_valid_secret_name(secret_name) {
        return None;
    }
    let _policy = crate::policy::snapshot_for_call();
    let settings = crate::policy::delivery_settings().ok()?;
    if !settings.requires_signed_secrets(&service) {
        return None;
    }
    crate::audit::plaintext_secret_refused(&service, secret_name);
    Some(refusal(
        status::SIGNED_DELIVERY_REQUIRED,
        format!(
            "the policy requires signed secrets for service \"{service}\" (delivery.require_signed_secrets): a plaintext \
             secret is refused, and was not read. Deliver it sealed, with --secret-envelope-stdin or \
             --secret-envelope-file <path>"
        ),
    ))
}

/// `delivery-key create`: the service's delivery key, generated if it has
/// none. A setup call: serialized and held to the latency floor, root only
/// under the production model (`KEK_ACCESS_DENIED`), and the service's KEK
/// must exist (`KEK_NOT_FOUND`). Audited (1013) when a key is generated.
pub fn create_delivery_key(service: &str) -> Result<DeliveryKey, AdminError> {
    let service = normalized_service(service)?;
    #[cfg(feature = "delivery")]
    {
        host::create_delivery_key(&service).map(DeliveryKey::from)
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = service;
        Err(unsupported())
    }
}

/// `delivery-key show`: the service's current delivery key -- with
/// `previous`, the one a rotation kept -- read from its file. Read-only:
/// no provider or KEK is reached, nothing is created, and the caller need
/// only be able to read the delivery directory (root, or its group).
/// `DELIVERY_KEY_NOT_FOUND` when the service has no such key.
pub fn show_delivery_key(service: &str, previous: bool) -> Result<DeliveryKey, AdminError> {
    let service = normalized_service(service)?;
    #[cfg(feature = "delivery")]
    {
        host::show_delivery_key(&service, previous).map(DeliveryKey::from)
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = (service, previous);
        Err(unsupported())
    }
}

/// `delivery-key rotate`: a new current key; the old one stays accepted as
/// the previous key until it is retired. Returns the new key and the
/// previous key's ID. Refused while the service still has a previous key.
/// A setup call, as [`create_delivery_key`]; audited (1014).
pub fn rotate_delivery_key(service: &str) -> Result<(DeliveryKey, [u8; FINGERPRINT_LEN]), AdminError> {
    let service = normalized_service(service)?;
    #[cfg(feature = "delivery")]
    {
        host::rotate_delivery_key(&service).map(|(key, previous)| (DeliveryKey::from(key), previous))
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = service;
        Err(unsupported())
    }
}

/// `delivery-key retire`: removes the service's previous delivery key, if
/// its ID is `fingerprint`; refuses anything else, the current key
/// included. A setup call, as [`create_delivery_key`]; audited (1014).
pub fn retire_delivery_key(service: &str, fingerprint: &[u8; FINGERPRINT_LEN]) -> Result<(), AdminError> {
    let service = normalized_service(service)?;
    #[cfg(feature = "delivery")]
    {
        host::retire_delivery_key(&service, fingerprint)
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = (service, fingerprint);
        Err(unsupported())
    }
}

/// A DEK or secret wrapped from a delivery whose output is not yet
/// written. It holds the service's delivery lock: no other delivery to that
/// service can be checked or recorded until this one is committed or
/// dropped.
///
/// Dropping it without [`PendingDelivery::commit`] records nothing and
/// releases the lock: the envelope may be delivered again.
#[derive(Debug)]
pub struct PendingDelivery {
    #[cfg(feature = "delivery")]
    inner: host::PendingDelivery,
}

impl PendingDelivery {
    /// The envelope's ID: public.
    pub fn envelope_id(&self) -> [u8; ENVELOPE_ID_LEN] {
        #[cfg(feature = "delivery")]
        {
            self.inner.envelope_id()
        }
        #[cfg(not(feature = "delivery"))]
        {
            [0; ENVELOPE_ID_LEN]
        }
    }

    /// The fingerprint of the pinned signer that signed the envelope.
    pub fn signer(&self) -> [u8; FINGERPRINT_LEN] {
        #[cfg(feature = "delivery")]
        {
            self.inner.signer()
        }
        #[cfg(not(feature = "delivery"))]
        {
            [0; FINGERPRINT_LEN]
        }
    }

    /// Once the key file is written: records the envelope as accepted, so
    /// it is never accepted again, writes audit event 1015 (1017 for a
    /// sealed secret), and releases the lock. If this fails the key file is written all the same, and
    /// the envelope is not recorded.
    pub fn commit(self) -> Result<(), AdminError> {
        #[cfg(feature = "delivery")]
        {
            self.inner.commit()
        }
        #[cfg(not(feature = "delivery"))]
        {
            Err(unsupported())
        }
    }
}

/// Wraps the DEK inside `envelope` for `service`: the checks of
/// docs/specs/dek-delivery-v1.md §7.1 in their fixed order -- structure,
/// service, delivery key, pinned signer, signature, time, replay -- and
/// only then the unwrap of the delivery key's seed, decapsulation and
/// decryption, in protected memory, and the wrap under the service's KEK.
///
/// Returns the wrapped payload and the pending delivery. The plaintext DEK
/// never leaves the library. Every refusal carries its reason code and
/// writes one audit record (2012 for an envelope reason).
pub fn wrap_from_envelope(service: &str, envelope: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    let service = normalized_service(service)?;
    #[cfg(feature = "delivery")]
    {
        host::wrap_from_envelope(&service, envelope).map(|(wrapped, inner)| (wrapped, PendingDelivery { inner }))
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = (service, envelope);
        Err(unsupported())
    }
}

/// Wraps the secret inside `sealed` for `service` under `secret_name`:
/// steps 0 to 9 of docs/specs/secret-delivery-v1.md §7.1, which are
/// [`wrap_from_envelope`]'s with the secret's name checked after the
/// service's. The payload is the one `hkdfguard_wrap_secret` makes.
pub fn wrap_from_sealed_secret(service: &str, secret_name: &str, sealed: &[u8]) -> Result<(Vec<u8>, PendingDelivery), AdminError> {
    let service = normalized_service(service)?;
    if !crate::crypto::is_valid_secret_name(secret_name) {
        return Err(refusal(status::INVALID_ARGUMENT, "invalid secret name"));
    }
    #[cfg(feature = "delivery")]
    {
        host::wrap_from_sealed_secret(&service, secret_name, sealed).map(|(wrapped, inner)| (wrapped, PendingDelivery { inner }))
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = (service, sealed);
        Err(unsupported())
    }
}

// ---------------------------------------------------------------------
// The pipeline side: no policy, no provider, no file (§8.4 to §8.7).
// ---------------------------------------------------------------------

/// Who signs the envelope [`seal_dek`] builds.
pub enum SealSigner<'a> {
    /// This signing key: the 32-byte FIPS 204 seed of a signing key file.
    Key(&'a [u8; SIGNER_SEED_LEN]),
    /// A signer outside the tool (a KMS or HSM), whose public key file
    /// this is -- raw, or a DER `SubjectPublicKeyInfo`. The envelope comes
    /// back unsigned, with what to sign.
    External(&'a [u8]),
}

/// What `seal-dek` was asked for.
pub struct SealRequest<'a> {
    pub service: &'a str,
    /// The host's encapsulation key, as read from its file.
    pub encapsulation_key: &'a [u8],
    /// The fingerprint the pipeline pinned for it: how it knows the host.
    pub encapsulation_key_fingerprint: &'a [u8; FINGERPRINT_LEN],
    /// `expires_at - created_at`.
    pub lifetime_seconds: u64,
    pub dek: &'a [u8; crate::crypto::DEK_LEN],
    pub signer: SealSigner<'a>,
}

/// What `seal-dek` made.
pub struct SealedDek {
    /// The envelope: signed for [`SealSigner::Key`], unsigned for
    /// [`SealSigner::External`].
    pub envelope: Vec<u8>,
    /// For an external signer, the two forms of what it signs, with an
    /// empty FIPS 204 context: `M`, and the 64-byte `mu` for a signer that
    /// cannot take a message of `M`'s length.
    pub signing_input: Option<(Vec<u8>, [u8; MU_LEN])>,
    pub envelope_id: [u8; ENVELOPE_ID_LEN],
    /// Unix seconds.
    pub created_at: u64,
    pub expires_at: u64,
}

/// `seal-dek`: seals `dek` into an envelope for one service on one host
/// (§8.6). Draws the encapsulation randomness, the envelope ID and the
/// nonce from the OS generator, takes `created_at` from the clock, and
/// with [`SealSigner::Key`] signs with the hedged (randomized) variant.
pub fn seal_dek(request: &SealRequest<'_>) -> Result<SealedDek, AdminError> {
    #[cfg(feature = "delivery")]
    {
        seal_dek_with(request, wiped_stack::StackLock::AsPolicySays)
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = request;
        Err(unsupported())
    }
}

/// [`seal_dek`], with the protected stacks' lock rule given: the pipeline
/// package's `ProtectedDek` requires the lock and never reads a policy.
#[cfg(feature = "delivery")]
pub(crate) fn seal_dek_with(request: &SealRequest<'_>, lock: wiped_stack::StackLock) -> Result<SealedDek, AdminError> {
    let to = SealTo {
        service: request.service,
        encapsulation_key: request.encapsulation_key,
        encapsulation_key_fingerprint: request.encapsulation_key_fingerprint,
        lifetime_seconds: request.lifetime_seconds,
        signer: &request.signer,
    };
    seal_content_with(&to, seal::Content::Dek(request.dek), unix_now()?, lock)
}

/// Where a delivery goes, for how long, and who signs it.
#[cfg(feature = "delivery")]
pub(crate) struct SealTo<'a> {
    pub service: &'a str,
    pub encapsulation_key: &'a [u8],
    pub encapsulation_key_fingerprint: &'a [u8; FINGERPRINT_LEN],
    pub lifetime_seconds: u64,
    pub signer: &'a SealSigner<'a>,
}

/// Unix seconds, for `created_at`.
#[cfg(feature = "delivery")]
pub(crate) fn unix_now() -> Result<u64, AdminError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| refusal(status::INTERNAL_ERROR, "this machine's clock is set before 1970"))
}

/// Seals a DEK or a secret's block for one service on one host.
#[cfg(feature = "delivery")]
pub(crate) fn seal_content_with(
    request: &SealTo<'_>,
    content: seal::Content<'_>,
    created_at: u64,
    lock: wiped_stack::StackLock,
) -> Result<SealedDek, AdminError> {
    use zeroize::Zeroizing;

    let service = normalized_service(request.service)?;
    let ek: &[u8; ENCAPSULATION_KEY_LEN] = request.encapsulation_key.try_into().map_err(|_| {
        refusal(
            status::INVALID_ARGUMENT,
            format!(
                "the encapsulation key is {} bytes; an ML-KEM-1024 encapsulation key is {ENCAPSULATION_KEY_LEN}",
                request.encapsulation_key.len()
            ),
        )
    })?;
    if !seal::encapsulation_key_is_valid(ek) {
        return Err(refusal(status::INVALID_ARGUMENT, "the encapsulation key is not a valid ML-KEM-1024 key"));
    }
    let actual = seal::fingerprint(ek);
    if actual != *request.encapsulation_key_fingerprint {
        return Err(refusal(
            status::INVALID_ARGUMENT,
            format!(
                "the encapsulation key's fingerprint is {}, not the {} given: this is not the delivery key that was \
                 pinned for the host; nothing was sealed",
                hex(&actual),
                hex(request.encapsulation_key_fingerprint)
            ),
        ));
    }
    if !(MIN_LIFETIME_SECONDS..=MAX_LIFETIME_SECONDS).contains(&request.lifetime_seconds) {
        return Err(refusal(
            status::INVALID_ARGUMENT,
            format!(
                "an envelope's lifetime is {MIN_LIFETIME_SECONDS} seconds to 24 hours, not {} seconds",
                request.lifetime_seconds
            ),
        ));
    }
    let signer_pubkey: Box<[u8; SIGNER_PUBLIC_KEY_LEN]> = match *request.signer {
        SealSigner::Key(seed) => wiped_stack::run_with(lock, || Box::new(seal::signer_public_from_seed(seed)))?,
        SealSigner::External(file) => Box::new(*seal::signer_public_key(file).map_err(|why| {
            refusal(status::INVALID_ARGUMENT, format!("the signer's public key can't be used: {why}"))
        })?),
    };

    let rng_failed = |_| refusal(status::CRYPTO_ERROR, "the OS random number generator failed");
    let mut m = Zeroizing::new([0u8; 32]); // as secret as the shared secret it decides
    getrandom::fill(&mut m[..]).map_err(rng_failed)?;
    let mut envelope_id = [0u8; ENVELOPE_ID_LEN];
    getrandom::fill(&mut envelope_id).map_err(rng_failed)?;
    let mut nonce = [0u8; format::NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(rng_failed)?;
    let expires_at = created_at + request.lifetime_seconds;

    // On a stack of its own, wiped when the call returns: the shared
    // secret and K pass through the crates' frames (see `wiped_stack`).
    let fields = seal::SealFields {
        service: &service,
        ek,
        signer_pubkey: &signer_pubkey,
        envelope_id: &envelope_id,
        created_at,
        expires_at,
        encapsulation_randomness: &m,
        nonce: &nonce,
    };
    let unsigned = wiped_stack::run_with(lock, || seal::seal_content(&fields, content))?
        .map_err(|why| refusal(status::CRYPTO_ERROR, why))?;
    let message = format::message(&unsigned);
    match *request.signer {
        SealSigner::Key(seed) => {
            let mut rnd = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut rnd[..]).map_err(rng_failed)?;
            let signature = wiped_stack::run_with(lock, || Box::new(seal::sign(seed, &message, &rnd)))?;
            let mut envelope = unsigned;
            envelope.extend_from_slice(&signature[..]);
            Ok(SealedDek { envelope, signing_input: None, envelope_id, created_at, expires_at })
        }
        SealSigner::External(_) => {
            let mu = seal::mu(&signer_pubkey, &message);
            Ok(SealedDek { envelope: unsigned, signing_input: Some((message, mu)), envelope_id, created_at, expires_at })
        }
    }
}

/// `attach-signature`: completes an unsigned envelope or sealed secret,
/// told apart by its magic, with an external signer's signature (§8.7). The signature is verified against the
/// envelope's own `signer_pubkey`, over `M` with an empty context, before
/// anything is returned: one made over the wrong input, with a non-empty
/// context, or by another key is caught here and not on the host.
pub fn attach_signature(unsigned_envelope: &[u8], signature: &[u8]) -> Result<Vec<u8>, AdminError> {
    #[cfg(feature = "delivery")]
    {
        let kind = format::Kind::of(unsigned_envelope);
        let (parsed, what, sealer) = match kind {
            format::Kind::Dek => (format::parse_unsigned(unsigned_envelope), "delivery envelope", "seal-dek"),
            format::Kind::Secret => (sealed_secret::parse_unsigned(unsigned_envelope), "sealed secret", "seal-secret"),
        };
        let envelope = parsed.map_err(|why| refusal(status::ENVELOPE_MALFORMED, format!("this is not an unsigned {what}: {why}")))?;
        let signature: &[u8; SIGNATURE_LEN] = signature.try_into().map_err(|_| {
            refusal(
                status::INVALID_ARGUMENT,
                format!("the signature is {} bytes; an ML-DSA-87 signature is {SIGNATURE_LEN} raw bytes", signature.len()),
            )
        })?;
        if !seal::verify(envelope.signer_pubkey(), &format::message(envelope.unsigned()), signature) {
            return Err(refusal(
                status::ENVELOPE_SIGNATURE_INVALID,
                format!(
                    "the signature does not verify under the {}'s signer key ({}); nothing was written. The usual \
                     causes: the signer used a non-empty context string, signed something other than the message or mu \
                     that {sealer} wrote, or is not the key given to {sealer} as --signer-public-key",
                    kind.noun(),
                    hex(&seal::fingerprint(envelope.signer_pubkey()))
                ),
            ));
        }
        let mut signed = Vec::with_capacity(unsigned_envelope.len() + SIGNATURE_LEN);
        signed.extend_from_slice(unsigned_envelope);
        signed.extend_from_slice(signature);
        Ok(signed)
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = (unsigned_envelope, signature);
        Err(unsupported())
    }
}

/// `signer-key create`: a new ML-DSA-87 key pair. The 32-byte seed is
/// drawn from the OS generator straight into `seed`, the caller's (locked)
/// buffer; the public key comes back.
pub fn generate_signer_key(seed: &mut [u8; SIGNER_SEED_LEN]) -> Result<Box<[u8; SIGNER_PUBLIC_KEY_LEN]>, AdminError> {
    #[cfg(feature = "delivery")]
    {
        getrandom::fill(seed).map_err(|_| refusal(status::CRYPTO_ERROR, "the OS random number generator failed"))?;
        wiped_stack::run(|| Box::new(seal::signer_public_from_seed(seed)))
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = seed;
        Err(unsupported())
    }
}

/// `delivery-signer fingerprint`: the fingerprint of a signer's public key
/// file, in either of its two forms (§8.5). Both give the same value: the
/// SHA-256 of the raw key.
pub fn signer_fingerprint(public_key_file: &[u8]) -> Result<[u8; FINGERPRINT_LEN], AdminError> {
    #[cfg(feature = "delivery")]
    {
        seal::signer_public_key(public_key_file)
            .map(|key| seal::fingerprint(key))
            .map_err(|why| refusal(status::INVALID_ARGUMENT, format!("this is not an ML-DSA-87 public key: {why}")))
    }
    #[cfg(not(feature = "delivery"))]
    {
        let _ = public_key_file;
        Err(unsupported())
    }
}

#[cfg(feature = "delivery")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
