//! The sealed-value format (docs/specs/aead-sessions-v1.md §3): pure
//! functions, no state.
//!
//! ```text
//! value = base64( nonce(12) || ciphertext(n) || tag(16) )
//! ```
//!
//! AES-256-GCM is keyed by the DEK itself, so its values are byte for byte
//! the .NET `AesGcmCryptoProvider`'s and every port's. ChaCha20-Poly1305 is
//! keyed by `K_chacha`, one SP 800-108 block under the DEK, so one key never
//! drives two ciphers. Nothing in a value says which algorithm made it; the
//! caller names it every time.
//!
//! Both ciphers run in place, with detached tags, through the `aead` 0.6
//! `AeadInOut` trait both crates implement. Each cipher instance is built on
//! the stack for one call and wipes its key schedule when dropped (the
//! crates' `zeroize` feature).

use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use base64ct::{Base64, Encoding};
use chacha20poly1305::ChaCha20Poly1305;
use std::os::raw::c_int;
use zeroize::Zeroizing;

use crate::error::status;

pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;
/// `HKDFGUARD_AEAD_OVERHEAD`: a decoded value is this much longer than its
/// plaintext.
pub(crate) const OVERHEAD: usize = NONCE_LEN + TAG_LEN;
/// `HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN`: the largest plaintext whose value,
/// with its NUL, still fits an `int`.
pub(crate) const MAX_PLAINTEXT_LEN: usize = 1_610_612_705;
const _: () = assert!(value_len(MAX_PLAINTEXT_LEN) < c_int::MAX as usize);
const _: () = assert!(value_len(MAX_PLAINTEXT_LEN + 1) + 1 > c_int::MAX as usize);

/// `HKDFGUARD_AEAD_VALUE_LEN(n)`: characters in the value of an `n`-byte
/// plaintext, not counting the NUL.
pub(crate) const fn value_len(n: usize) -> usize {
    4 * (n + OVERHEAD).div_ceil(3)
}

/// An `HKDFGUARD_AEAD_*` algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Algorithm {
    /// `HKDFGUARD_AEAD_AES_256_GCM` (1): keyed by the DEK.
    AesGcm256,
    /// `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2): keyed by `K_chacha`.
    ChachaPoly,
}

impl Algorithm {
    /// The algorithm a caller's `algorithm` argument names, if any.
    pub(crate) fn from_c(algorithm: c_int) -> Option<Self> {
        match algorithm {
            1 => Some(Algorithm::AesGcm256),
            2 => Some(Algorithm::ChachaPoly),
            _ => None,
        }
    }

    /// Its name in audit records and the CLI.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Algorithm::AesGcm256 => "aesgcm256",
            Algorithm::ChachaPoly => "chachapoly",
        }
    }

    /// Its position in per-algorithm arrays.
    pub(crate) fn index(self) -> usize {
        match self {
            Algorithm::AesGcm256 => 0,
            Algorithm::ChachaPoly => 1,
        }
    }

    /// The value it has in `K_chacha`'s KDF context (and in the C ABI).
    fn id(self) -> u8 {
        match self {
            Algorithm::AesGcm256 => 1,
            Algorithm::ChachaPoly => 2,
        }
    }
}

/// The SP 800-108 label `K_chacha` is derived under.
const AEAD_LABEL: &[u8] = b"hkdfguard-aead-v1";
/// The KDF input length: `[1]_32 || label || 0x00 || context(1) || [256]_32`.
pub(crate) const CHACHA_KDF_INPUT_LEN: usize = 4 + AEAD_LABEL.len() + 1 + 1 + 4;

/// `K_chacha`'s PRF input (spec §3.2): one counter-mode block, framed as
/// `crypto::kdf_block` frames the wrapping key's, with the algorithm's
/// value as the whole context. No service name: a value depends only on
/// the DEK and the algorithm.
pub(crate) fn chacha_kdf_input() -> [u8; CHACHA_KDF_INPUT_LEN] {
    let mut input = [0u8; CHACHA_KDF_INPUT_LEN];
    input[..4].copy_from_slice(&1u32.to_be_bytes());
    input[4..4 + AEAD_LABEL.len()].copy_from_slice(AEAD_LABEL);
    input[4 + AEAD_LABEL.len()] = 0x00;
    input[5 + AEAD_LABEL.len()] = Algorithm::ChachaPoly.id();
    input[6 + AEAD_LABEL.len()..].copy_from_slice(&256u32.to_be_bytes());
    input
}

/// Derives `K_chacha` from `dek`, finalizing the HMAC straight into `out`
/// (a session's protected staging region). `hmac` pads the DEK into a block
/// on the stack, which is zeroed before this returns.
pub(crate) fn derive_chacha_key(dek: &[u8; 32], out: &mut [u8; 32]) {
    use hmac::digest::FixedOutput;
    use hmac::{Hmac, KeyInit, Mac};
    crate::stack_scrub::run(|| {
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(dek).expect("HMAC accepts any key length");
        mac.update(&chacha_kdf_input());
        mac.finalize_into(out.into());
    });
}

/// A fresh 96-bit nonce from the OS CSPRNG.
fn fresh_nonce() -> Result<[u8; NONCE_LEN], c_int> {
    #[cfg(any(test, hkdfguard_test_paths))]
    if let Some(nonce) = nonce_seam::take() {
        return Ok(nonce);
    }
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| status::CRYPTO_ERROR)?;
    Ok(nonce)
}

/// Encrypts `buf` in place under `key`, returning the tag.
fn seal_in_place(algorithm: Algorithm, key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], ()> {
    let nonce = (*nonce).into();
    let tag = match algorithm {
        Algorithm::AesGcm256 => Aes256Gcm::new(key.into()).encrypt_inout_detached(&nonce, aad, buf.into()),
        Algorithm::ChachaPoly => ChaCha20Poly1305::new(key.into()).encrypt_inout_detached(&nonce, aad, buf.into()),
    }
    .map_err(|_| ())?;
    Ok(tag.into())
}

/// Checks `tag` and, only if it holds, decrypts `buf` in place.
fn open_in_place(
    algorithm: Algorithm,
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), ()> {
    let nonce = (*nonce).into();
    let tag = (*tag).into();
    match algorithm {
        Algorithm::AesGcm256 => Aes256Gcm::new(key.into()).decrypt_inout_detached(&nonce, aad, buf.into(), &tag),
        Algorithm::ChachaPoly => ChaCha20Poly1305::new(key.into()).decrypt_inout_detached(&nonce, aad, buf.into(), &tag),
    }
    .map_err(|_| ())
}

/// Seals `plaintext` and writes its value, then a NUL, into `out`, which
/// must hold at least `value_len(plaintext.len()) + 1` bytes. Returns the
/// value's length (without the NUL).
///
/// The plaintext is copied once, into a self-wiping scratch buffer
/// allocated at its final size (`nonce || plaintext || tag`), encrypted in
/// place there, and only then encoded: no copy of it is left anywhere but
/// the caller's input.
pub(crate) fn encrypt_into(algorithm: Algorithm, key: &[u8; 32], aad: &[u8], plaintext: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    let n = plaintext.len();
    let len = value_len(n);
    if out.len() <= len {
        return Err(status::BUFFER_TOO_SMALL); // checked by the caller first; kept so this function is safe alone
    }
    let nonce = fresh_nonce()?;
    let mut sealed: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    sealed.try_reserve_exact(OVERHEAD + n).map_err(|_| status::INTERNAL_ERROR)?;
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(plaintext);
    let tag = seal_in_place(algorithm, key, &nonce, aad, &mut sealed[NONCE_LEN..]).map_err(|_| status::CRYPTO_ERROR)?;
    sealed.extend_from_slice(&tag); // within the reserved capacity: never reallocates
    let written = Base64::encode(&sealed, &mut out[..len]).map_err(|_| status::INTERNAL_ERROR)?.len();
    debug_assert_eq!(written, len);
    out[len] = 0;
    Ok(len)
}

/// The bytes of a value, strictly decoded (spec §3.4): the standard
/// alphabet, padded, canonical, nothing else; and at least the 28 bytes of
/// a nonce and a tag. Anything else is `CIPHERTEXT_MALFORMED`.
pub(crate) fn decode(value: &[u8]) -> Result<Vec<u8>, c_int> {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(status::CIPHERTEXT_MALFORMED);
    }
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(value.len() / 4 * 3).map_err(|_| status::INTERNAL_ERROR)?;
    decoded.resize(value.len() / 4 * 3, 0);
    // base64ct is constant time in the text, and strict: it refuses any
    // character outside the alphabet (whitespace, NUL, '-', '_', ':'),
    // missing or misplaced padding, and non-canonical trailing bits.
    let len = Base64::decode(value, &mut decoded).map_err(|_| status::CIPHERTEXT_MALFORMED)?.len();
    decoded.truncate(len);
    if decoded.len() < OVERHEAD {
        return Err(status::CIPHERTEXT_MALFORMED);
    }
    Ok(decoded)
}

/// Opens a decoded value (from [`decode`]) into `out`, which must hold at
/// least `decoded.len() - OVERHEAD` bytes. The ciphertext is copied into
/// `out` and decrypted there only once its tag is verified; on a failed
/// check `out` holds ciphertext, which the caller zeroes. Returns the
/// plaintext length.
pub(crate) fn decrypt_into(algorithm: Algorithm, key: &[u8; 32], aad: &[u8], decoded: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    let n = decoded.len().checked_sub(OVERHEAD).ok_or(status::CIPHERTEXT_MALFORMED)?;
    if out.len() < n {
        return Err(status::BUFFER_TOO_SMALL);
    }
    let (nonce, rest) = decoded.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(n);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| status::CIPHERTEXT_MALFORMED)?;
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| status::CIPHERTEXT_MALFORMED)?;
    let buf = &mut out[..n];
    buf.copy_from_slice(ciphertext);
    open_in_place(algorithm, key, nonce, aad, buf, tag).map_err(|_| status::CIPHERTEXT_AUTH_FAILED)?;
    Ok(n)
}

/// The nonce override (spec §11.3): the next encryption on this thread
/// uses the nonce given. Compiled only into test builds.
#[cfg(any(test, hkdfguard_test_paths))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod nonce_seam {
    use super::NONCE_LEN;
    use std::cell::Cell;

    thread_local! {
        static NEXT: Cell<Option<[u8; NONCE_LEN]>> = const { Cell::new(None) };
    }

    pub(crate) fn set_next(nonce: [u8; NONCE_LEN]) {
        NEXT.with(|n| n.set(Some(nonce)));
    }

    pub(super) fn take() -> Option<[u8; NONCE_LEN]> {
        NEXT.with(|n| n.take())
    }
}

#[cfg(test)]
pub(crate) mod vectors {
    //! The spec's known-answer vectors, from the JSON file.

    pub(crate) fn json() -> serde_json_lite::Value {
        // Compiled in, so the tests also run where the source tree isn't
        // (scripts/hardware-tests/make-bundle.sh).
        serde_json_lite::parse(include_str!("../../docs/specs/aead-sessions-v1-vectors.json"))
    }

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex: {s}");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    pub(crate) fn dek() -> [u8; 32] {
        unhex(json()["dek"].as_str()).try_into().expect("a 32-byte DEK")
    }

    /// Just enough JSON for the vector file: objects, arrays, strings,
    /// integers, booleans and null. Test-only, so no new dependency.
    pub(crate) mod serde_json_lite {
        use std::collections::BTreeMap;

        #[derive(Clone, Debug, PartialEq)]
        pub(crate) enum Value {
            Null,
            Bool(bool),
            Num(i64),
            Str(String),
            Arr(Vec<Value>),
            Obj(BTreeMap<String, Value>),
        }

        static NULL: Value = Value::Null;

        impl std::ops::Index<&str> for Value {
            type Output = Value;
            fn index(&self, key: &str) -> &Value {
                match self {
                    Value::Obj(m) => m.get(key).unwrap_or(&NULL),
                    _ => &NULL,
                }
            }
        }

        impl Value {
            pub(crate) fn as_str(&self) -> &str {
                match self {
                    Value::Str(s) => s,
                    other => panic!("not a string: {other:?}"),
                }
            }
            pub(crate) fn as_i64(&self) -> i64 {
                match self {
                    Value::Num(n) => *n,
                    other => panic!("not a number: {other:?}"),
                }
            }
            pub(crate) fn as_array(&self) -> &[Value] {
                match self {
                    Value::Arr(a) => a,
                    other => panic!("not an array: {other:?}"),
                }
            }
            pub(crate) fn is_null(&self) -> bool {
                matches!(self, Value::Null)
            }
        }

        pub(crate) fn parse(text: &str) -> Value {
            let bytes = text.as_bytes();
            let mut i = 0;
            let v = value(bytes, &mut i);
            skip_ws(bytes, &mut i);
            assert_eq!(i, bytes.len(), "trailing JSON");
            v
        }

        fn skip_ws(b: &[u8], i: &mut usize) {
            while *i < b.len() && b[*i].is_ascii_whitespace() {
                *i += 1;
            }
        }

        fn value(b: &[u8], i: &mut usize) -> Value {
            skip_ws(b, i);
            match b[*i] {
                b'{' => {
                    *i += 1;
                    let mut m = BTreeMap::new();
                    loop {
                        skip_ws(b, i);
                        if b[*i] == b'}' {
                            *i += 1;
                            return Value::Obj(m);
                        }
                        let Value::Str(k) = value(b, i) else { panic!("object key") };
                        skip_ws(b, i);
                        assert_eq!(b[*i], b':');
                        *i += 1;
                        m.insert(k, value(b, i));
                        skip_ws(b, i);
                        if b[*i] == b',' {
                            *i += 1;
                        }
                    }
                }
                b'[' => {
                    *i += 1;
                    let mut a = Vec::new();
                    loop {
                        skip_ws(b, i);
                        if b[*i] == b']' {
                            *i += 1;
                            return Value::Arr(a);
                        }
                        a.push(value(b, i));
                        skip_ws(b, i);
                        if b[*i] == b',' {
                            *i += 1;
                        }
                    }
                }
                b'"' => {
                    *i += 1;
                    let mut s = String::new();
                    loop {
                        let c = b[*i];
                        *i += 1;
                        match c {
                            b'"' => return Value::Str(s),
                            b'\\' => {
                                let e = b[*i];
                                *i += 1;
                                match e {
                                    b'n' => s.push('\n'),
                                    b't' => s.push('\t'),
                                    b'r' => s.push('\r'),
                                    b'u' => {
                                        let code = u32::from_str_radix(std::str::from_utf8(&b[*i..*i + 4]).unwrap(), 16).unwrap();
                                        *i += 4;
                                        s.push(char::from_u32(code).expect("no surrogates in the vectors"));
                                    }
                                    other => s.push(other as char),
                                }
                            }
                            _ => {
                                // Copy a whole UTF-8 sequence.
                                let start = *i - 1;
                                let mut end = *i;
                                while end < b.len() && (b[end] & 0xC0) == 0x80 {
                                    end += 1;
                                }
                                s.push_str(std::str::from_utf8(&b[start..end]).unwrap());
                                *i = end;
                            }
                        }
                    }
                }
                b't' => {
                    *i += 4;
                    Value::Bool(true)
                }
                b'f' => {
                    *i += 5;
                    Value::Bool(false)
                }
                b'n' => {
                    *i += 4;
                    Value::Null
                }
                _ => {
                    let start = *i;
                    while *i < b.len() && (b[*i] == b'-' || b[*i].is_ascii_digit()) {
                        *i += 1;
                    }
                    Value::Num(std::str::from_utf8(&b[start..*i]).unwrap().parse().unwrap())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::vectors::{dek, json, unhex};
    use super::*;

    #[test]
    fn the_chacha_key_is_the_vectors_and_its_input_is_27_bytes() {
        let v = json();
        assert_eq!(CHACHA_KDF_INPUT_LEN, 27);
        assert_eq!(chacha_kdf_input().to_vec(), unhex(v["chachapoly_key"]["kdf_input"].as_str()));
        let mut key = [0u8; 32];
        derive_chacha_key(&dek(), &mut key);
        assert_eq!(key.to_vec(), unhex(v["chachapoly_key"]["key"].as_str()));
    }

    fn key_for(algorithm: Algorithm) -> [u8; 32] {
        match algorithm {
            Algorithm::AesGcm256 => dek(),
            Algorithm::ChachaPoly => {
                let mut k = [0u8; 32];
                derive_chacha_key(&dek(), &mut k);
                k
            }
        }
    }

    #[test]
    fn every_valid_vector_encrypts_deterministically_and_decrypts() {
        let v = json();
        let cases = v["valid"].as_array();
        assert!(!cases.is_empty());
        for case in cases {
            let id = case["id"].as_str();
            let algorithm = Algorithm::from_c(case["algorithm"].as_i64() as c_int).unwrap();
            assert_eq!(algorithm.name(), case["algorithm_name"].as_str(), "{id}");
            let key = key_for(algorithm);
            let nonce: [u8; NONCE_LEN] = unhex(case["nonce"].as_str()).try_into().unwrap();
            let aad = unhex(case["aad"].as_str());
            let plaintext = unhex(case["plaintext"].as_str());
            let expected = case["value"].as_str();

            nonce_seam::set_next(nonce);
            let mut out = vec![0xA5u8; value_len(plaintext.len()) + 1];
            let len = encrypt_into(algorithm, &key, &aad, &plaintext, &mut out).unwrap();
            assert_eq!(len, expected.len(), "{id}");
            assert_eq!(&out[..len], expected.as_bytes(), "{id}");
            assert_eq!(out[len], 0, "{id}: NUL-terminated");

            let decoded = decode(expected.as_bytes()).unwrap();
            let mut back = vec![0u8; plaintext.len()];
            assert_eq!(decrypt_into(algorithm, &key, &aad, &decoded, &mut back), Ok(plaintext.len()), "{id}");
            assert_eq!(back, plaintext, "{id}");
        }
    }

    #[test]
    fn every_invalid_vector_fails_with_its_code() {
        let v = json();
        let cases = v["invalid"].as_array();
        assert!(cases.len() >= 16);
        for case in cases {
            let id = case["id"].as_str();
            let expect = case["expect"].as_str();
            let value = case["value"].as_str().as_bytes();
            let aad = if case["aad"].is_null() { Vec::new() } else { unhex(case["aad"].as_str()) };
            let result = match Algorithm::from_c(case["algorithm"].as_i64() as c_int) {
                None => Err(status::ALGORITHM_UNSUPPORTED),
                Some(algorithm) => decode(value).and_then(|decoded| {
                    let mut out = vec![0u8; decoded.len() - OVERHEAD];
                    decrypt_into(algorithm, &key_for(algorithm), &aad, &decoded, &mut out)
                }),
            };
            let code = result.expect_err(id);
            let want = match expect {
                "CIPHERTEXT_MALFORMED" => status::CIPHERTEXT_MALFORMED,
                "CIPHERTEXT_AUTH_FAILED" => status::CIPHERTEXT_AUTH_FAILED,
                "ALGORITHM_UNSUPPORTED" => status::ALGORITHM_UNSUPPORTED,
                other => panic!("{id}: unknown expectation {other}"),
            };
            assert_eq!(code, want, "{id}: {}", case["why"].as_str());
        }
    }

    #[test]
    fn decoding_is_strict() {
        // A good 28-byte value, then near misses.
        let good = Base64::encode_string(&[7u8; 28]);
        assert!(decode(good.as_bytes()).is_ok());
        let mut bad: Vec<Vec<u8>> = vec![
            Vec::new(),
            good.trim_end_matches('=').as_bytes().to_vec(), // unpadded
            format!("{good}\n").into_bytes(),
            format!(" {good}").into_bytes(),
            format!("enc::v1::{good}").into_bytes(),
            good.replace('B', "-").into_bytes(),
        ];
        let mut with_nul = good.clone().into_bytes();
        with_nul[4] = 0;
        bad.push(with_nul);
        for b in &bad {
            assert_eq!(decode(b), Err(status::CIPHERTEXT_MALFORMED), "{:?}", String::from_utf8_lossy(b));
        }
        // Non-canonical trailing bits: 28 bytes is 9⅓ groups, so the last
        // group carries one byte and two '=' ; its second character's low
        // four bits must be zero.
        let mut chars: Vec<u8> = good.clone().into_bytes();
        let last = chars.len() - 3;
        assert_eq!(&chars[last + 1..], b"==");
        let canonical = chars[last];
        chars[last] = if canonical == b'A' { b'B' } else { canonical ^ 1 };
        assert_eq!(decode(&chars), Err(status::CIPHERTEXT_MALFORMED), "non-canonical bits");
        // 27 bytes decode fine but are too short for a nonce and a tag.
        assert_eq!(decode(Base64::encode_string(&[7u8; 27]).as_bytes()), Err(status::CIPHERTEXT_MALFORMED));
    }

    #[test]
    fn value_len_is_base64_of_the_sealed_length() {
        for n in 0..=1000usize {
            assert_eq!(value_len(n), base64ct::Base64::encoded_len(&vec![0u8; n + OVERHEAD]), "n = {n}");
        }
        assert_eq!(value_len(MAX_PLAINTEXT_LEN), 2_147_483_644);
        assert!(value_len(MAX_PLAINTEXT_LEN + 1) + 1 > c_int::MAX as usize);
    }

    #[test]
    fn the_header_constants_are_these() {
        let header = include_str!("../../include/hkdfguard.h");
        for (name, value) in [
            ("HKDFGUARD_AEAD_AES_256_GCM", "1"),
            ("HKDFGUARD_AEAD_CHACHA20_POLY1305", "2"),
            ("HKDFGUARD_AEAD_OVERHEAD", "28"),
            ("HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN", "1610612705"),
        ] {
            let line = header
                .lines()
                .find(|l| l.starts_with("#define") && l.split_whitespace().nth(1) == Some(name))
                .unwrap_or_else(|| panic!("{name} missing from the header"));
            assert_eq!(line.split_whitespace().nth(2), Some(value), "{line}");
        }
        assert_eq!(OVERHEAD, 28);
        assert!(header.contains("#define HKDFGUARD_AEAD_VALUE_LEN(n)        (4 * (((n) + HKDFGUARD_AEAD_OVERHEAD + 2) / 3))"));
    }

    #[test]
    fn the_two_algorithms_never_open_each_others_values() {
        for (a, b) in [(Algorithm::AesGcm256, Algorithm::ChachaPoly), (Algorithm::ChachaPoly, Algorithm::AesGcm256)] {
            let mut out = vec![0u8; value_len(5) + 1];
            let len = encrypt_into(a, &key_for(a), b"aad", b"hello", &mut out).unwrap();
            let decoded = decode(&out[..len]).unwrap();
            let mut back = [0u8; 5];
            assert_eq!(decrypt_into(b, &key_for(b), b"aad", &decoded, &mut back), Err(status::CIPHERTEXT_AUTH_FAILED));
        }
    }

    #[test]
    fn nonces_are_fresh() {
        let key = [9u8; 32];
        let mut seen = std::collections::HashSet::new();
        let mut out = vec![0u8; value_len(1) + 1];
        for _ in 0..10_000 {
            let len = encrypt_into(Algorithm::AesGcm256, &key, b"", b"x", &mut out).unwrap();
            let decoded = decode(&out[..len]).unwrap();
            assert!(seen.insert(decoded[..NONCE_LEN].to_vec()), "a nonce repeated");
        }
    }
}
