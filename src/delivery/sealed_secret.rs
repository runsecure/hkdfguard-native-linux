//! The sealed secret's wire format, version 1, suite 1
//! (docs/specs/secret-delivery-v1.md §4): its sizes and labels, its parser
//! (§4.5) and the padded block it encrypts (§4.2).
//!
//! Pure, as `super::format` is. The view it parses to is that module's
//! [`Envelope`]: every field after the names is laid out alike.

use super::format::{self, Envelope, PREFIX_LEN, SIGNATURE_LEN, SUITE, VERSION};
use crate::crypto::{SECRET_BLOCK_LEN, SECRET_MAX_LEN, SECRET_NAME_MAX_LEN, TAG_LEN};

/// `"HKSE"`.
pub(crate) const MAGIC: [u8; 4] = *b"HKSE";

/// The AES-256-GCM ciphertext of the block, then the 16-byte tag.
pub(crate) const ENCRYPTED_SECRET_LEN: usize = SECRET_BLOCK_LEN + TAG_LEN;

/// An unsigned sealed secret apart from its two names.
pub(crate) const UNSIGNED_FIXED_LEN: usize =
    format::UNSIGNED_FIXED_LEN - format::ENCRYPTED_DEK_LEN + ENCRYPTED_SECRET_LEN + 1; // and `name_len`
/// A sealed secret apart from its two names.
pub(crate) const FIXED_LEN: usize = UNSIGNED_FIXED_LEN + SIGNATURE_LEN;
const MAX_NAMES_LEN: usize = format::MAX_SERVICE_LEN + SECRET_NAME_MAX_LEN;
pub(crate) const MAX_SEALED_SECRET_LEN: usize = FIXED_LEN + MAX_NAMES_LEN;
pub(crate) const MAX_UNSIGNED_LEN: usize = UNSIGNED_FIXED_LEN + MAX_NAMES_LEN;

const _: () = assert!(UNSIGNED_FIXED_LEN == 4519 && FIXED_LEN == 9146);
const _: () = assert!(MAX_SEALED_SECRET_LEN == 9338 && MAX_UNSIGNED_LEN == 4711);
// So the length alone tells a signed one from any DEK envelope.
const _: () = assert!(format::MAX_ENVELOPE_LEN < FIXED_LEN + 2);

/// What the signature is over begins with this (§4.4).
pub(crate) const SIGN_LABEL: &[u8; 29] = b"hkdfguard-secret-delivery-v1\0";

/// The SP 800-108 label of the key that encrypts the block (§4.3).
pub(crate) const KDF_LABEL: &[u8] = b"hkdfguard-sealed-secret-v1";

/// Parses a complete, signed sealed secret. `Err` is the sentence for the
/// `ENVELOPE_MALFORMED` refusal; it names lengths and numbers, never the
/// input's bytes.
pub(crate) fn parse(bytes: &[u8]) -> Result<Envelope<'_>, String> {
    parse_as(bytes, true)
}

/// Parses an unsigned one: the same bytes without `signature`.
pub(crate) fn parse_unsigned(bytes: &[u8]) -> Result<Envelope<'_>, String> {
    parse_as(bytes, false)
}

fn parse_as(bytes: &[u8], signed: bool) -> Result<Envelope<'_>, String> {
    let (fixed, what) = if signed { (FIXED_LEN, "a sealed secret") } else { (UNSIGNED_FIXED_LEN, "an unsigned sealed secret") };
    // 1. The length: nothing below reads a field it has not bounded.
    if bytes.len() < fixed + 2 || bytes.len() > fixed + MAX_NAMES_LEN {
        let hint = if bytes.starts_with(&format::MAGIC) {
            "; it starts as a DEK's envelope does: deliver it with wrap --dek-envelope-file"
        } else {
            ""
        };
        return Err(format!(
            "it is {} bytes, and {what} is {} to {} bytes{hint}",
            bytes.len(),
            fixed + 2,
            fixed + MAX_NAMES_LEN
        ));
    }
    // 2. Magic, version, suite.
    if bytes[..4] != MAGIC {
        return Err("it does not start with \"HKSE\"".to_string());
    }
    if bytes[4] != VERSION {
        return Err(format!("its version is {}, and this library understands version {VERSION}", bytes[4]));
    }
    if bytes[5] != SUITE {
        return Err(format!("its suite is {}, and this library understands suite {SUITE}", bytes[5]));
    }
    // 3. The service name: valid, and already in normalized form.
    let service_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    if !(1..=format::MAX_SERVICE_LEN).contains(&service_len) {
        return Err(format!("its service name length is {service_len}, outside 1..={}", format::MAX_SERVICE_LEN));
    }
    // Rule 1 leaves thousands of bytes after the longest names.
    let name_at = PREFIX_LEN + service_len + 1;
    format::check_service_name(&bytes[PREFIX_LEN..name_at - 1])?;
    // 4. The secret's name.
    let name_len = bytes[name_at - 1] as usize;
    if !(1..=SECRET_NAME_MAX_LEN).contains(&name_len) {
        return Err(format!("its secret name length is {name_len}, outside 1..={SECRET_NAME_MAX_LEN}"));
    }
    if !std::str::from_utf8(&bytes[name_at..name_at + name_len]).is_ok_and(crate::crypto::is_valid_secret_name) {
        return Err("its secret name is not a valid secret name".to_string());
    }
    // 5. The times.
    let sealed = Envelope::of_secret(bytes, service_len, name_len, signed);
    format::check_times(sealed.created_at(), sealed.expires_at())?;
    // 6. The exact total the two names imply. No field read above depends
    // on it: the times are within rule 1's shortest length.
    if bytes.len() != fixed + service_len + name_len {
        return Err(format!(
            "it is {} bytes, and {what} with a {service_len}-byte service name and a {name_len}-byte secret name is \
             exactly {} bytes",
            bytes.len(),
            fixed + service_len + name_len
        ));
    }
    Ok(sealed)
}

/// Writes the length of the secret a block holds: its first `len` bytes
/// after the length are the secret, and the rest the caller has zeroed.
#[cfg(any(test, feature = "pipeline"))]
pub(crate) fn set_block_len(block: &mut [u8; SECRET_BLOCK_LEN], len: usize) {
    debug_assert!((1..=SECRET_MAX_LEN).contains(&len) && block[2 + len..].iter().all(|&b| b == 0));
    block[..2].copy_from_slice(&(len as u16).to_le_bytes());
}

/// Whether a decrypted block is one the sealer makes (§4.5): a length from
/// 1 to 256, and only zeros after the secret.
pub(crate) fn block_is_valid(block: &[u8; SECRET_BLOCK_LEN]) -> bool {
    let len = u16::from_le_bytes([block[0], block[1]]) as usize;
    (1..=SECRET_MAX_LEN).contains(&len) && block[2 + len..].iter().all(|&b| b == 0)
}
