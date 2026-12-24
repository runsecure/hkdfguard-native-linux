//! The delivery envelope's wire format, version 1, suite 1
//! (docs/specs/dek-delivery-v1.md §4.1), and its parser (§4.4).
//!
//! The view a parser returns, [`Envelope`], also serves a sealed secret
//! (docs/specs/secret-delivery-v1.md §4), whose layout differs only in its
//! magic, its secret name and the size of what it encrypts. That format's
//! own sizes, labels and parser are `super::sealed_secret`'s.
//!
//! Pure: no file, policy, clock or key. Everything an [`Envelope`] hands
//! out is a slice of the bytes it was parsed from, and until the signature
//! has been verified (§7.1 step 5) all of it is untrusted.

use super::sealed_secret;

/// `"HKDE"`.
pub(crate) const MAGIC: [u8; 4] = *b"HKDE";
pub(crate) const VERSION: u8 = 1;
/// ML-KEM-1024, SP 800-108 HMAC-SHA-256, AES-256-GCM, ML-DSA-87.
pub(crate) const SUITE: u8 = 1;

/// An ML-KEM-1024 encapsulation key.
pub(crate) const EK_LEN: usize = 1568;
/// `SHA-256(ek)`: a delivery key's ID, and a signer's fingerprint.
pub(crate) const FINGERPRINT_LEN: usize = 32;
/// An ML-DSA-87 public key.
pub(crate) const SIGNER_PUBKEY_LEN: usize = 2592;
pub(crate) const ENVELOPE_ID_LEN: usize = 16;
/// An ML-KEM-1024 ciphertext.
pub(crate) const KEM_CIPHERTEXT_LEN: usize = 1568;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const DEK_LEN: usize = crate::crypto::DEK_LEN;
/// The AES-256-GCM ciphertext of the DEK, then the 16-byte tag.
pub(crate) const ENCRYPTED_DEK_LEN: usize = DEK_LEN + crate::crypto::TAG_LEN;
/// An ML-DSA-87 signature.
pub(crate) const SIGNATURE_LEN: usize = 4627;

/// The longest service name, and so the largest `service_len`.
pub(crate) const MAX_SERVICE_LEN: usize = crate::MAX_SERVICE_LEN;

/// Every byte before `service`: magic, version, suite, `service_len`.
pub(super) const PREFIX_LEN: usize = 4 + 1 + 1 + 2;
/// An unsigned envelope apart from its service name.
pub(crate) const UNSIGNED_FIXED_LEN: usize = PREFIX_LEN
    + FINGERPRINT_LEN
    + SIGNER_PUBKEY_LEN
    + ENVELOPE_ID_LEN
    + 8
    + 8
    + KEM_CIPHERTEXT_LEN
    + NONCE_LEN
    + ENCRYPTED_DEK_LEN;
/// An envelope apart from its service name.
pub(crate) const FIXED_LEN: usize = UNSIGNED_FIXED_LEN + SIGNATURE_LEN;
pub(crate) const MIN_ENVELOPE_LEN: usize = FIXED_LEN + 1;
pub(crate) const MAX_ENVELOPE_LEN: usize = FIXED_LEN + MAX_SERVICE_LEN;
pub(crate) const MAX_UNSIGNED_LEN: usize = UNSIGNED_FIXED_LEN + MAX_SERVICE_LEN;

const _: () = assert!(UNSIGNED_FIXED_LEN == 4292 && FIXED_LEN == 8919);
const _: () = assert!(MIN_ENVELOPE_LEN == 8920 && MAX_ENVELOPE_LEN == 9047);

/// What the signature is over begins with this: the 25-byte label and a
/// zero byte (§4.3). The FIPS 204 context string is empty, always.
pub(crate) const SIGN_LABEL: &[u8; 26] = b"hkdfguard-dek-delivery-v1\0";

/// The SP 800-108 label of the key that encrypts the DEK (§4.2).
pub(crate) const KDF_LABEL: &[u8] = b"hkdfguard-delivery-v1";

/// What a delivery carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A DEK, in an envelope (`"HKDE"`).
    Dek,
    /// A named secret: a sealed secret (`"HKSE"`).
    Secret,
}

impl Kind {
    /// The kind whose magic `bytes` starts with. Everything this module
    /// signs or derives a key over starts with its magic, so the label is
    /// always the one of the format it is used for.
    pub(crate) fn of(bytes: &[u8]) -> Kind {
        if bytes.starts_with(&sealed_secret::MAGIC) {
            Kind::Secret
        } else {
            Kind::Dek
        }
    }

    /// What messages call it.
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Kind::Dek => "envelope",
            Kind::Secret => "sealed secret",
        }
    }

    /// What messages call what is inside it.
    pub(crate) fn content(self) -> &'static str {
        match self {
            Kind::Dek => "DEK",
            Kind::Secret => "secret",
        }
    }

    /// The length of what is encrypted: ciphertext, then tag.
    fn encrypted_len(self) -> usize {
        match self {
            Kind::Dek => ENCRYPTED_DEK_LEN,
            Kind::Secret => sealed_secret::ENCRYPTED_SECRET_LEN,
        }
    }

    fn sign_label(self) -> &'static [u8] {
        match self {
            Kind::Dek => SIGN_LABEL,
            Kind::Secret => sealed_secret::SIGN_LABEL,
        }
    }

    pub(crate) fn kdf_label(self) -> &'static [u8] {
        match self {
            Kind::Dek => KDF_LABEL,
            Kind::Secret => sealed_secret::KDF_LABEL,
        }
    }
}

/// A parsed envelope or sealed secret, signed or not: a view of the bytes
/// it was parsed from, which passed every rule of its format's parser.
#[derive(Clone, Copy)]
pub(crate) struct Envelope<'a> {
    kind: Kind,
    bytes: &'a [u8],
    service_len: usize,
    /// The secret name's length; 0 for a DEK's envelope, which has none.
    name_len: usize,
    signed: bool,
}

impl std::fmt::Debug for Envelope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the bytes: an envelope's fields reach a message only
        // through the few accessors a caller picks.
        f.debug_struct("Envelope").field("len", &self.bytes.len()).field("signed", &self.signed).finish()
    }
}

/// Parses a complete, signed envelope. `Err` is the sentence for the
/// `ENVELOPE_MALFORMED` refusal; it names lengths and numbers, never the
/// envelope's bytes.
pub(crate) fn parse(bytes: &[u8]) -> Result<Envelope<'_>, String> {
    parse_as(bytes, true)
}

/// Parses an unsigned envelope: the same bytes without `signature`.
pub(crate) fn parse_unsigned(bytes: &[u8]) -> Result<Envelope<'_>, String> {
    parse_as(bytes, false)
}

fn parse_as(bytes: &[u8], signed: bool) -> Result<Envelope<'_>, String> {
    let (fixed, what) = if signed { (FIXED_LEN, "an envelope") } else { (UNSIGNED_FIXED_LEN, "an unsigned envelope") };
    // 1. The length: nothing below reads a field it has not bounded.
    if bytes.len() < fixed + 1 || bytes.len() > fixed + MAX_SERVICE_LEN {
        let hint = match Kind::of(bytes) {
            Kind::Dek => "",
            // Always longer than a signed envelope, so only here.
            Kind::Secret => "; it starts as a sealed secret does: deliver it with protect --secret-envelope-file",
        };
        return Err(format!(
            "it is {} bytes, and {what} is {} to {} bytes{hint}",
            bytes.len(),
            fixed + 1,
            fixed + MAX_SERVICE_LEN
        ));
    }
    // 2. Magic, version, suite.
    if bytes[..4] != MAGIC {
        return Err("it does not start with \"HKDE\"".to_string());
    }
    if bytes[4] != VERSION {
        return Err(format!("its version is {}, and this library understands version {VERSION}", bytes[4]));
    }
    if bytes[5] != SUITE {
        return Err(format!("its suite is {}, and this library understands suite {SUITE}", bytes[5]));
    }
    // 3. service_len, and the exact total it implies.
    let service_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    if !(1..=MAX_SERVICE_LEN).contains(&service_len) {
        return Err(format!("its service name length is {service_len}, outside 1..={MAX_SERVICE_LEN}"));
    }
    if bytes.len() != fixed + service_len {
        return Err(format!(
            "it is {} bytes, and {what} with a {service_len}-byte service name is exactly {} bytes",
            bytes.len(),
            fixed + service_len
        ));
    }
    let envelope = Envelope { kind: Kind::Dek, bytes, service_len, name_len: 0, signed };
    // 4. A valid service name, already in normalized form.
    check_service_name(&bytes[PREFIX_LEN..PREFIX_LEN + service_len])?;
    // 5. The times.
    check_times(envelope.created_at(), envelope.expires_at())?;
    Ok(envelope)
}

/// Both parsers' rule for the service name: valid, and normalized.
pub(super) fn check_service_name(bytes: &[u8]) -> Result<(), String> {
    let name = std::str::from_utf8(bytes).map_err(|_| "its service name is not a valid service name".to_string())?;
    if crate::service_name_problem(name).is_some() {
        return Err("its service name is not a valid service name".to_string());
    }
    if crate::normalize_service(name) != name {
        return Err("its service name is not in normalized (lower-case) form".to_string());
    }
    Ok(())
}

/// Both parsers' rule for the times.
pub(super) fn check_times(created_at: u64, expires_at: u64) -> Result<(), String> {
    if created_at > i64::MAX as u64 || expires_at > i64::MAX as u64 {
        return Err("one of its times is not a Unix time".to_string());
    }
    if expires_at <= created_at {
        return Err("it expires no later than it was created".to_string());
    }
    Ok(())
}

impl<'a> Envelope<'a> {
    /// The view of a sealed secret, for its parser, which has checked that
    /// `bytes` is exactly the length these name.
    pub(super) fn of_secret(bytes: &'a [u8], service_len: usize, name_len: usize, signed: bool) -> Self {
        Envelope { kind: Kind::Secret, bytes, service_len, name_len, signed }
    }

    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    /// Where the fields both formats share begin: after the service name,
    /// and in a sealed secret after `name_len` and the secret name.
    fn body(&self) -> usize {
        PREFIX_LEN
            + self.service_len
            + match self.kind {
                Kind::Dek => 0,
                Kind::Secret => 1 + self.name_len,
            }
    }

    fn field<const N: usize>(&self, offset_in_body: usize) -> &'a [u8; N] {
        let start = self.body() + offset_in_body;
        self.bytes[start..start + N].try_into().expect("the parser bounded every field")
    }

    /// The normalized service name the envelope was sealed for.
    pub(crate) fn service(&self) -> &'a str {
        std::str::from_utf8(&self.bytes[PREFIX_LEN..PREFIX_LEN + self.service_len]).expect("the parser checked the service name")
    }

    /// The name of the secret it carries; `None` for a DEK's envelope.
    pub(crate) fn secret_name(&self) -> Option<&'a str> {
        let start = PREFIX_LEN + self.service_len + 1;
        (self.kind == Kind::Secret)
            .then(|| std::str::from_utf8(&self.bytes[start..start + self.name_len]).expect("the parser checked the secret name"))
    }

    /// `SHA-256(ek)` of the delivery key it was sealed to.
    pub(crate) fn delivery_key_id(&self) -> &'a [u8; FINGERPRINT_LEN] {
        self.field(0)
    }

    pub(crate) fn signer_pubkey(&self) -> &'a [u8; SIGNER_PUBKEY_LEN] {
        self.field(FINGERPRINT_LEN)
    }

    pub(crate) fn envelope_id(&self) -> &'a [u8; ENVELOPE_ID_LEN] {
        self.field(FINGERPRINT_LEN + SIGNER_PUBKEY_LEN)
    }

    /// Unix seconds.
    pub(crate) fn created_at(&self) -> u64 {
        u64::from_le_bytes(*self.field(FINGERPRINT_LEN + SIGNER_PUBKEY_LEN + ENVELOPE_ID_LEN))
    }

    /// Unix seconds.
    pub(crate) fn expires_at(&self) -> u64 {
        u64::from_le_bytes(*self.field(FINGERPRINT_LEN + SIGNER_PUBKEY_LEN + ENVELOPE_ID_LEN + 8))
    }

    pub(crate) fn kem_ciphertext(&self) -> &'a [u8; KEM_CIPHERTEXT_LEN] {
        self.field(FINGERPRINT_LEN + SIGNER_PUBKEY_LEN + ENVELOPE_ID_LEN + 16)
    }

    fn header_len(&self) -> usize {
        self.body() + FINGERPRINT_LEN + SIGNER_PUBKEY_LEN + ENVELOPE_ID_LEN + 16 + KEM_CIPHERTEXT_LEN
    }

    /// Every byte from `magic` through `kem_ciphertext`: what the key that
    /// encrypts its content is bound to.
    pub(crate) fn header(&self) -> &'a [u8] {
        &self.bytes[..self.header_len()]
    }

    pub(crate) fn nonce(&self) -> &'a [u8; NONCE_LEN] {
        self.bytes[self.header_len()..self.header_len() + NONCE_LEN].try_into().expect("the parser bounded every field")
    }

    /// Every byte from `magic` through `nonce`: the AEAD's associated data.
    pub(crate) fn aad(&self) -> &'a [u8] {
        &self.bytes[..self.header_len() + NONCE_LEN]
    }

    fn unsigned_len(&self) -> usize {
        self.header_len() + NONCE_LEN + self.kind.encrypted_len()
    }

    /// The AES-256-GCM ciphertext of the DEK, or of the secret's block,
    /// then the tag.
    pub(crate) fn encrypted(&self) -> &'a [u8] {
        &self.bytes[self.header_len() + NONCE_LEN..self.unsigned_len()]
    }

    /// Every byte before `signature`: the unsigned envelope, and what `M`
    /// is the label followed by.
    pub(crate) fn unsigned(&self) -> &'a [u8] {
        &self.bytes[..self.unsigned_len()]
    }

    /// The signature; `None` for an unsigned envelope.
    pub(crate) fn signature(&self) -> Option<&'a [u8; SIGNATURE_LEN]> {
        self.signed.then(|| self.bytes[self.unsigned_len()..].try_into().expect("the parser bounded every field"))
    }
}

/// `M` (§4.3): the label of `unsigned`'s own format, then `unsigned`: an
/// envelope or a sealed secret without its signature. Public bytes.
pub(crate) fn message(unsigned: &[u8]) -> Vec<u8> {
    let label = Kind::of(unsigned).sign_label();
    let mut m = Vec::with_capacity(label.len() + unsigned.len());
    m.extend_from_slice(label);
    m.extend_from_slice(unsigned);
    m
}

/// The fields of an unsigned envelope, for [`write_header`].
pub(crate) struct HeaderFields<'a> {
    /// Valid and normalized: the caller checked.
    pub service: &'a str,
    /// The secret's name, valid, for a sealed secret; `None` for a DEK's
    /// envelope. It decides which of the two formats is written.
    pub secret_name: Option<&'a str>,
    pub delivery_key_id: &'a [u8; FINGERPRINT_LEN],
    pub signer_pubkey: &'a [u8; SIGNER_PUBKEY_LEN],
    pub envelope_id: &'a [u8; ENVELOPE_ID_LEN],
    pub created_at: u64,
    pub expires_at: u64,
    pub kem_ciphertext: &'a [u8; KEM_CIPHERTEXT_LEN],
}

/// `header` (§4.2): every byte from `magic` through `kem_ciphertext`, into
/// a buffer with room for the rest of the envelope.
pub(crate) fn write_header(f: &HeaderFields<'_>) -> Vec<u8> {
    let (fixed, magic) = match f.secret_name {
        None => (FIXED_LEN, &MAGIC),
        Some(name) => (sealed_secret::FIXED_LEN + name.len(), &sealed_secret::MAGIC),
    };
    let mut out = Vec::with_capacity(fixed + f.service.len());
    out.extend_from_slice(magic);
    out.push(VERSION); // both formats are at version 1, suite 1
    out.push(SUITE);
    out.extend_from_slice(&(f.service.len() as u16).to_le_bytes());
    out.extend_from_slice(f.service.as_bytes());
    if let Some(name) = f.secret_name {
        out.push(name.len() as u8); // at most 64: the caller checked
        out.extend_from_slice(name.as_bytes());
    }
    out.extend_from_slice(f.delivery_key_id);
    out.extend_from_slice(f.signer_pubkey);
    out.extend_from_slice(f.envelope_id);
    out.extend_from_slice(&f.created_at.to_le_bytes());
    out.extend_from_slice(&f.expires_at.to_le_bytes());
    out.extend_from_slice(f.kem_ciphertext);
    out
}
