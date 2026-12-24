//! The envelope's cryptography (docs/specs/dek-delivery-v1.md §4.2, §4.3):
//! sealing a DEK to a delivery key, the signature over `M`, and the host's
//! decapsulation and decryption. A sealed secret's is the same under labels
//! of its own (docs/specs/secret-delivery-v1.md §4.3, §4.4). Pure: no file, policy, clock or provider,
//! and every random value is an argument, so the vectors can fix them.
//!
//! ML-KEM-1024 and ML-DSA-87 are RustCrypto's `ml-kem` and `ml-dsa`
//! (ADR-0004 §7), which the NIST ACVP vectors hold to FIPS 203 and FIPS 204
//! (`super::acvp`).

use super::format::{
    self, Envelope, HeaderFields, Kind, DEK_LEN, EK_LEN, FINGERPRINT_LEN, KEM_CIPHERTEXT_LEN, NONCE_LEN, SIGNATURE_LEN,
    SIGNER_PUBKEY_LEN,
};
use crate::crypto::SECRET_BLOCK_LEN;
use aes_gcm::{AeadInOut, Aes256Gcm, Key, KeyInit, Nonce, Tag};
use ml_dsa::MlDsa87;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The FIPS 203 seed `d || z` a delivery key pair is derived from.
pub(crate) const DELIVERY_SEED_LEN: usize = 64;
/// The FIPS 204 seed a signer's key pair is derived from: a signing key file.
pub(crate) const SIGNER_SEED_LEN: usize = 32;
/// The message representative FIPS 204 derives from `M` and the signer's key.
pub(crate) const MU_LEN: usize = 64;
/// The ML-KEM shared secret, and the key derived from it.
pub(crate) const KEY_LEN: usize = 32;

/// The DER `SubjectPublicKeyInfo` prefix of an `id-ml-dsa-87` public key
/// (RFC 9881): what a KMS or `openssl pkey -pubout -outform DER` puts in
/// front of the 2592 raw bytes. Confirmed against OpenSSL 3.5; the vectors
/// carry such a key.
pub(crate) const SIGNER_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A,
    0x21, 0x00,
];
pub(crate) const SIGNER_SPKI_LEN: usize = SIGNER_SPKI_PREFIX.len() + SIGNER_PUBKEY_LEN;

/// `SHA-256(key)`: a delivery key's ID, or a signer's fingerprint.
pub(crate) fn fingerprint(key: &[u8]) -> [u8; FINGERPRINT_LEN] {
    Sha256::digest(key).into()
}

/// A signer's public key as read from a file: the 2592 raw bytes, or its
/// 2614-byte DER `SubjectPublicKeyInfo`, told apart by length (§8.5).
pub(crate) fn signer_public_key(file: &[u8]) -> Result<&[u8; SIGNER_PUBKEY_LEN], String> {
    let raw = match file.len() {
        SIGNER_PUBKEY_LEN => file,
        SIGNER_SPKI_LEN if file[..SIGNER_SPKI_PREFIX.len()] == SIGNER_SPKI_PREFIX => &file[SIGNER_SPKI_PREFIX.len()..],
        SIGNER_SPKI_LEN => {
            return Err(format!(
                "it is {SIGNER_SPKI_LEN} bytes but does not start with the DER SubjectPublicKeyInfo header of an \
                 ML-DSA-87 key"
            ))
        }
        other => {
            return Err(format!(
                "it is {other} bytes; an ML-DSA-87 public key is {SIGNER_PUBKEY_LEN} raw bytes, or {SIGNER_SPKI_LEN} \
                 as a DER SubjectPublicKeyInfo"
            ))
        }
    };
    Ok(raw.try_into().expect("both arms leave the raw key"))
}

fn encapsulation_key(ek: &[u8; EK_LEN]) -> Option<ml_kem::EncapsulationKey<MlKem1024>> {
    let encoded: &ml_kem::Key<ml_kem::EncapsulationKey<MlKem1024>> = ek[..].try_into().ok()?;
    ml_kem::EncapsulationKey::<MlKem1024>::new(encoded).ok()
}

/// The FIPS 203 encapsulation-key check (§7.2 of the standard): every
/// coefficient is in range.
pub(crate) fn encapsulation_key_is_valid(ek: &[u8; EK_LEN]) -> bool {
    encapsulation_key(ek).is_some()
}

/// `K` (§4.2), written straight into `out`:
/// `HMAC-SHA-256(ss, [1]_32 || label || 0x00 || SHA-256(header) || [256]_32)`,
/// the wrapping suite's SP 800-108 framing. The label is that of the format
/// `header` belongs to: `hkdfguard-delivery-v1` for a DEK's envelope,
/// `hkdfguard-sealed-secret-v1` for a sealed secret.
pub(crate) fn derive_key(shared_secret: &[u8; KEY_LEN], header: &[u8], out: &mut [u8; KEY_LEN]) {
    use hmac::digest::FixedOutput;
    use hmac::{Hmac, Mac};

    let block = kdf_input(header);
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(shared_secret).expect("HMAC accepts any key length");
    mac.update(&block);
    mac.finalize_into(out.into());
    crate::reveal_probe::record(out.as_ptr(), out.len(), "K (delivery key-derivation output)");
}

/// The KDF's one PRF input. Public: it holds a hash of the header.
pub(crate) fn kdf_input(header: &[u8]) -> Vec<u8> {
    crate::crypto::kdf_block(Kind::of(header).kdf_label(), &Sha256::digest(header))
}

// The derived key as the cipher's key type, by reference.
fn aes_key(key: &[u8; KEY_LEN]) -> &Key<Aes256Gcm> {
    key.into()
}

/// Everything that goes into an unsigned delivery but what it carries. The
/// three random values (`encapsulation_randomness`, `envelope_id`,
/// `nonce`) and the times are the caller's: the OS generator and the clock
/// for the sealing commands, fixed values for the vectors.
pub(crate) struct SealFields<'a> {
    /// Valid and normalized.
    pub service: &'a str,
    /// The host's encapsulation key.
    pub ek: &'a [u8; EK_LEN],
    pub signer_pubkey: &'a [u8; SIGNER_PUBKEY_LEN],
    pub envelope_id: &'a [u8; format::ENVELOPE_ID_LEN],
    pub created_at: u64,
    pub expires_at: u64,
    /// FIPS 203's `m`: 32 uniformly random bytes, never reused.
    pub encapsulation_randomness: &'a [u8; 32],
    pub nonce: &'a [u8; NONCE_LEN],
}

/// What a delivery carries, in the clear: it decides the format.
#[derive(Clone, Copy)]
pub(crate) enum Content<'a> {
    Dek(&'a [u8; DEK_LEN]),
    /// A secret's valid name, and its padded block
    /// (docs/specs/secret-delivery-v1.md §4.2). Only the pipeline package
    /// seals one.
    #[cfg_attr(not(any(test, feature = "pipeline")), allow(dead_code))]
    Secret { name: &'a str, block: &'a [u8; SECRET_BLOCK_LEN] },
}

/// Seals `content` into an unsigned envelope or sealed secret (§4.1
/// without `signature`). The shared secret, `K` and this function's copy of
/// the plaintext are wiped before it returns. `Err` only for an
/// encapsulation key that fails its check.
pub(crate) fn seal_content(i: &SealFields<'_>, content: Content<'_>) -> Result<Vec<u8>, &'static str> {
    let (secret_name, plaintext) = match content {
        Content::Dek(dek) => (None, &dek[..]),
        Content::Secret { name, block } => (Some(name), &block[..]),
    };
    let ek = encapsulation_key(i.ek).ok_or("the encapsulation key is not a valid ML-KEM-1024 key")?;
    let m: &ml_kem::B32 = i.encapsulation_randomness[..].try_into().expect("32 bytes");
    let (kem_ciphertext, shared) = ek.encapsulate_deterministic(m);
    let mut shared_secret = Zeroizing::new([0u8; KEY_LEN]);
    shared_secret.copy_from_slice(&shared);
    {
        let mut shared = shared;
        shared.zeroize(); // the copy the crate returned by value
    }
    let kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN] = kem_ciphertext[..].try_into().expect("an ML-KEM-1024 ciphertext");

    let mut out = format::write_header(&HeaderFields {
        service: i.service,
        secret_name,
        delivery_key_id: &fingerprint(i.ek),
        signer_pubkey: i.signer_pubkey,
        envelope_id: i.envelope_id,
        created_at: i.created_at,
        expires_at: i.expires_at,
        kem_ciphertext,
    });
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    derive_key(&shared_secret, &out, &mut key);
    shared_secret.zeroize();
    out.extend_from_slice(i.nonce); // `out` is now the AAD

    // Encrypted in place in a self-wiping copy, as the wrapping suite does.
    let mut whole = Zeroizing::new([0u8; SECRET_BLOCK_LEN]); // the larger of the two
    let buf = &mut whole[..plaintext.len()];
    buf.copy_from_slice(plaintext);
    let cipher = Aes256Gcm::new(aes_key(&key));
    let tag = cipher.encrypt_inout_detached(&Nonce::from(*i.nonce), &out, (&mut *buf).into());
    drop(cipher); // wipes its key schedule
    key.zeroize();
    let tag: Tag = tag.map_err(|_| "AES-256-GCM encryption failed")?;
    out.extend_from_slice(buf); // ciphertext now
    out.extend_from_slice(&tag);
    Ok(out)
}

fn verifying_key(signer_pubkey: &[u8; SIGNER_PUBKEY_LEN]) -> ml_dsa::VerifyingKey<MlDsa87> {
    let encoded: &ml_dsa::EncodedVerifyingKey<MlDsa87> = signer_pubkey[..].try_into().expect("an ML-DSA-87 public key");
    ml_dsa::VerifyingKey::<MlDsa87>::decode(encoded)
}

/// `mu` (§4.3): the 64-byte message representative FIPS 204 computes from
/// the signer's public key and `M`, with an empty context. What a signer
/// that cannot take a message as long as `M` is given instead.
pub(crate) fn mu(signer_pubkey: &[u8; SIGNER_PUBKEY_LEN], message: &[u8]) -> [u8; MU_LEN] {
    use ml_dsa::signature::digest::Update;

    let mu = verifying_key(signer_pubkey)
        .compute_mu(
            |h| {
                h.update(message);
                Ok(())
            },
            &[],
        )
        .expect("an empty context is never too long");
    mu[..].try_into().expect("mu is 64 bytes")
}

/// The signer's public key, from its seed.
pub(crate) fn signer_public_from_seed(seed: &[u8; SIGNER_SEED_LEN]) -> [u8; SIGNER_PUBKEY_LEN] {
    use ml_dsa::signature::Keypair;

    let mut xi = ml_dsa::Seed::from(*seed);
    let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi);
    xi.zeroize();
    key.verifying_key().encode()[..].try_into().expect("an ML-DSA-87 public key")
}

/// `ML-DSA-87.Sign(sk, M, ctx = "")` (§4.3): pure ML-DSA, never
/// HashML-DSA, with an empty context. `rnd` is FIPS 204's per-signature
/// randomness: 32 random bytes for the hedged variant `seal-dek` uses, 32
/// zero bytes for the deterministic one of the tests and vectors.
pub(crate) fn sign(seed: &[u8; SIGNER_SEED_LEN], message: &[u8], rnd: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
    let mut xi = ml_dsa::Seed::from(*seed);
    let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi); // wipes itself when dropped
    xi.zeroize();
    let rnd: &ml_dsa::B32 = rnd[..].try_into().expect("32 bytes");
    // FIPS 204 Algorithm 2 formats M' = 0x00 || len(ctx) || ctx || M and
    // calls Sign_internal: the two zero bytes are the pure-signing domain
    // separator and the empty context's length.
    let signature = key.expanded_key().sign_internal(&[&[0u8, 0u8], message], rnd);
    signature.encode()[..].try_into().expect("an ML-DSA-87 signature")
}

/// `ML-DSA-87.Verify(pk, M, signature, ctx = "")`. A verifier never accepts
/// a `mu` from outside: everything is computed from `message`.
pub(crate) fn verify(signer_pubkey: &[u8; SIGNER_PUBKEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    let Ok(signature) = ml_dsa::Signature::<MlDsa87>::try_from(&signature[..]) else {
        return false; // not an encoding FIPS 204's sigDecode accepts
    };
    verifying_key(signer_pubkey).verify_with_context(message, &[], &signature)
}

/// The encapsulation key a delivery seed derives.
pub(crate) fn delivery_ek_from_seed(seed: &[u8; DELIVERY_SEED_LEN]) -> [u8; EK_LEN] {
    let mut copy = ml_kem::Seed::from(*seed);
    let key = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(copy); // wipes itself when dropped
    copy.zeroize();
    key.encapsulation_key().to_bytes()[..].try_into().expect("an ML-KEM-1024 encapsulation key")
}

/// Why [`decapsulate`] produced nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SeedDoesNotMatch;

/// Derives the key pair from `seed`, checks that its encapsulation key is
/// `expected_ek` (§5.2: a mismatch decapsulates nothing), and writes the
/// shared secret of `kem_ciphertext` into `shared_secret`.
///
/// ML-KEM rejects implicitly: a ciphertext that was not made for this key
/// yields a shared secret all the same, a pseudorandom one, and what it
/// then fails is the DEK's authentication.
///
/// The expanded decapsulation key is built by `ml-kem`, on the heap, and
/// wipes itself when dropped here (its `zeroize` feature); the crate hands
/// the shared secret back by value, and that copy is wiped once it has
/// been written to `shared_secret`.
pub(crate) fn decapsulate(
    seed: &[u8; DELIVERY_SEED_LEN],
    expected_ek: &[u8; EK_LEN],
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    shared_secret: &mut [u8; KEY_LEN],
) -> Result<(), SeedDoesNotMatch> {
    let mut copy = ml_kem::Seed::from(*seed);
    let key = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(copy);
    copy.zeroize();
    if key.encapsulation_key().to_bytes()[..] != expected_ek[..] {
        return Err(SeedDoesNotMatch);
    }
    let ciphertext: &ml_kem::Ciphertext<MlKem1024> = kem_ciphertext[..].try_into().expect("an ML-KEM-1024 ciphertext");
    let mut shared = key.decapsulate(ciphertext);
    drop(key);
    shared_secret.copy_from_slice(&shared);
    shared.zeroize();
    crate::reveal_probe::record(shared_secret.as_ptr(), shared_secret.len(), "ML-KEM shared secret");
    Ok(())
}

/// Decrypts what the envelope carries in place in `plaintext`, under
/// `key`. On failure `plaintext` is wiped: it may hold unauthenticated
/// bytes. `Err` also when `plaintext` is not the length of what this kind
/// of delivery carries.
pub(crate) fn decrypt_content(key: &[u8; KEY_LEN], envelope: &Envelope<'_>, plaintext: &mut [u8]) -> Result<(), ()> {
    let (ciphertext, tag) = envelope.encrypted().split_at_checked(plaintext.len()).ok_or(())?;
    let tag = Tag::try_from(tag).map_err(|_| ())?;
    plaintext.copy_from_slice(ciphertext); // still ciphertext
    let what = match envelope.kind() {
        Kind::Dek => "DEK (envelope output)",
        Kind::Secret => "secret (sealed secret output)",
    };
    crate::reveal_probe::record(plaintext.as_ptr(), plaintext.len(), what);
    let cipher = Aes256Gcm::new(aes_key(key));
    let opened = cipher.decrypt_inout_detached(&Nonce::from(*envelope.nonce()), envelope.aad(), (&mut *plaintext).into(), &tag);
    drop(cipher); // wipes its key schedule
    if opened.is_err() {
        plaintext.zeroize();
        return Err(());
    }
    Ok(())
}

/// [`SealFields`] and a DEK, for the tests that build envelopes.
#[cfg(test)]
pub(crate) struct SealInputs<'a> {
    pub service: &'a str,
    pub ek: &'a [u8; EK_LEN],
    pub signer_pubkey: &'a [u8; SIGNER_PUBKEY_LEN],
    pub envelope_id: &'a [u8; format::ENVELOPE_ID_LEN],
    pub created_at: u64,
    pub expires_at: u64,
    pub encapsulation_randomness: &'a [u8; 32],
    pub nonce: &'a [u8; NONCE_LEN],
    pub dek: &'a [u8; DEK_LEN],
}

/// [`seal_content`] for a DEK.
#[cfg(test)]
pub(crate) fn seal_unsigned(i: &SealInputs<'_>) -> Result<Vec<u8>, &'static str> {
    let fields = SealFields {
        service: i.service,
        ek: i.ek,
        signer_pubkey: i.signer_pubkey,
        envelope_id: i.envelope_id,
        created_at: i.created_at,
        expires_at: i.expires_at,
        encapsulation_randomness: i.encapsulation_randomness,
        nonce: i.nonce,
    };
    seal_content(&fields, Content::Dek(i.dek))
}
