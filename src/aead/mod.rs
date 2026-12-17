//! `hkdfguard_encrypt` and `hkdfguard_decrypt`
//! (docs/specs/aead-sessions-v1.md, ADR-0003): encrypt and decrypt caller
//! data with a key file's DEK, kept in protected memory as that key file's
//! implicit session. `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped`
//! and `hkdfguard_wrapped_key_release` (§16, ADR-0005) do the same with a
//! payload the caller holds in place of the key file.
//!
//! This module holds the two calls' logic in the spec's normative order of
//! checks (§4.4); `lib.rs` holds the `extern "C"` wrappers. The pieces:
//!
//! - [`format`]: the value format, pure functions;
//! - [`cache`]: sessions, the find-or-open path, fork;
//! - [`slab`]: the protected slots keys live and are revealed in;
//! - [`keys`]: DEK commitments and encryption budgets;
//! - [`refresh`]: the refresher thread and its attempts;
//! - [`clock`]: the boot clock.

pub(crate) mod cache;
pub(crate) mod clock;
pub(crate) mod format;
pub(crate) mod keys;
pub(crate) mod refresh;
pub(crate) mod slab;

#[cfg(test)]
mod tests;

use crate::audit::{self, Op};
use crate::error::status;
use cache::{CallerIdentity, LookupKey, Session, Status};
use format::Algorithm;
use keys::Consumed;
use std::os::raw::{c_char, c_int};
use std::sync::Arc;

/// Whether `a..a+a_len` and `b..b+b_len` share a byte.
pub(crate) fn overlaps(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a.is_null() || b.is_null() || a_len == 0 || b_len == 0 {
        return false;
    }
    let (a, b) = (a as usize, b as usize);
    a < b.saturating_add(b_len) && b < a.saturating_add(a_len)
}

/// A caller's pointer and length as a slice: empty for a zero length,
/// `None` for a negative length or a NULL pointer with a positive one.
///
/// # Safety
/// A non-NULL `ptr` is readable for `len` bytes, for the call.
unsafe fn input<'a>(ptr: *const u8, len: c_int) -> Option<&'a [u8]> {
    match (ptr.is_null(), len) {
        (_, l) if l < 0 => None,
        (_, 0) => Some(&[]),
        (true, _) => None,
        // SAFETY: per the contract.
        (false, l) => Some(unsafe { std::slice::from_raw_parts(ptr, l as usize) }),
    }
}

/// Where the caller's key is: a key file's path, or a payload (§16).
#[derive(Clone, Copy)]
pub(crate) enum KeyArg {
    File(*const c_char),
    Payload(*const u8, c_int),
}

impl KeyArg {
    fn ops(self) -> (Op, Op) {
        match self {
            KeyArg::File(_) => (Op::Encrypt, Op::Decrypt),
            KeyArg::Payload(..) => (Op::EncryptWrapped, Op::DecryptWrapped),
        }
    }

    /// The payload's bytes as a pointer and length, for the overlap check.
    fn payload_span(self) -> (*const u8, usize) {
        match self {
            KeyArg::File(_) => (std::ptr::null(), 0),
            KeyArg::Payload(p, len) => (p, usize::try_from(len).unwrap_or(0)),
        }
    }

    /// Step 1 for the key: a payload is never NULL nor empty (§16.2.1).
    fn argument_ok(self) -> bool {
        match self {
            KeyArg::File(_) => true,
            KeyArg::Payload(p, len) => !p.is_null() && len >= 1,
        }
    }
}

/// The key argument, checked (the path's NUL scan, or the payload's
/// length) after the service: the bytes a lookup key is built from.
enum CheckedKey<'a> {
    File(&'a [u8]),
    Payload(&'a [u8]),
}

/// Step 3's path check, or §16.2.2 step 4's payload length.
fn check_key<'a>(arg: KeyArg) -> Result<CheckedKey<'a>, c_int> {
    match arg {
        KeyArg::File(path) => crate::cstr_path_bytes(path).map(CheckedKey::File),
        KeyArg::Payload(p, len) => {
            if len as usize > crate::crypto::MAX_WRAPPED_LEN {
                return Err(status::PAYLOAD_MALFORMED); // as hkdfguard_unwrap_dek refuses it, unread
            }
            // SAFETY: caller contract: `payload` is readable for
            // `payload_len` bytes; `argument_ok` held (non-NULL, >= 1).
            Ok(CheckedKey::Payload(unsafe { std::slice::from_raw_parts(p, len as usize) }))
        }
    }
}

/// The session's lookup key for the caller (§5.1, §16.3).
fn lookup_key(identity: &CallerIdentity, service: &[u8], key: &CheckedKey<'_>) -> Result<LookupKey, c_int> {
    match key {
        CheckedKey::File(path) => {
            let key = LookupKey::new(identity, service, path);
            if !key.path_is_whole() {
                // The path changed under the call, between being measured
                // and being copied into the key: only a caller writing its
                // own argument mid-call gets here.
                return Err(status::INVALID_ARGUMENT);
            }
            Ok(key)
        }
        CheckedKey::Payload(payload) => Ok(LookupKey::wrapped(identity, service, payload)),
    }
}

/// Finds or opens the session, then runs `f` with the key `algorithm`
/// uses, under the session's read lock (§4.4 steps 5-6, and decrypt's
/// 6-7). `key` names the caller's identity as well as the pair (§5.1),
/// so the session found is never another identity's. An ended session (idle, or its file replaced, since the lookup)
/// is looked up again.
fn with_key<R>(
    op: Op,
    key: &LookupKey,
    algorithm: Algorithm,
    mut f: impl FnMut(&Arc<Session>, &[u8; 32]) -> Result<R, c_int>,
) -> Result<R, c_int> {
    let cache = cache::cache();
    loop {
        let session = cache.find_or_open(op, key)?;
        let k = session.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        match k.status {
            Status::Ended => continue,
            Status::Suspended => return Err(status::SESSION_SUSPENDED),
            Status::Active => {}
        }
        if k.expired(clock::now_ns()) {
            drop(k);
            session.expire(op);
            return Err(status::SESSION_SUSPENDED);
        }
        // The age limits (§17.4), on the wall clock, after the suspended
        // check and before the budget.
        if k.ages.any() {
            let encrypt = matches!(op, Op::Encrypt | Op::EncryptWrapped);
            if let Err(refusal) = crate::dek_age::check(&k.ages, session.dek_created_at, crate::wall_clock::now_secs(), encrypt) {
                let ages = k.ages;
                drop(k);
                return Err(cache.refuse_by_age(op, &session, &ages, refusal));
            }
        }
        // SAFETY: `k` is held, and `k.active` is its active region.
        let key = unsafe { session.key(k.active, algorithm) };
        return f(&session, key);
    }
}

/// The logic behind `hkdfguard_encrypt`. `capacity` is `*out_len` as
/// declared on entry (0 when `out_len` is NULL).
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_impl(
    service: *const c_char,
    key_arg: KeyArg,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    plaintext: *const u8,
    plaintext_len: c_int,
    out: *mut c_char,
    out_len: *mut c_int,
    capacity: c_int,
) -> c_int {
    let out = out.cast::<u8>();
    if out_len.is_null() {
        return status::INVALID_ARGUMENT; // no declared capacity, so nothing can be safely zeroed
    }
    // Overlap is refused without writing anything: zeroing `out` would
    // destroy the caller's input.
    let cap = usize::try_from(capacity).unwrap_or(0);
    let (payload_ptr, payload_len) = key_arg.payload_span();
    if overlaps(out, cap, aad, usize::try_from(aad_len).unwrap_or(0))
        || overlaps(out, cap, plaintext, usize::try_from(plaintext_len).unwrap_or(0))
        || overlaps(out, cap, payload_ptr, payload_len)
    {
        return status::INVALID_ARGUMENT;
    }
    let fail = |code: c_int| {
        crate::zero_caller_buffer(out, capacity);
        code
    };
    let (op, _) = key_arg.ops();

    // 1. Arguments.
    // SAFETY: caller contract: each non-NULL input is readable for its length.
    let (Some(aad), Some(plaintext)) = (unsafe { input(aad, aad_len) }, unsafe { input(plaintext, plaintext_len) }) else {
        return fail(status::INVALID_ARGUMENT);
    };
    if capacity < 0 || (out.is_null() && capacity > 0) || plaintext.len() > format::MAX_PLAINTEXT_LEN || !key_arg.argument_ok() {
        return fail(status::INVALID_ARGUMENT);
    }
    // 2. Algorithm.
    let Some(algorithm) = Algorithm::from_c(algorithm) else {
        return fail(status::ALGORITHM_UNSUPPORTED);
    };
    // 3. Service and path (a payload's length, §16.2.2 step 4).
    let service = match crate::cstr_service_bytes(service) {
        Ok(s) => s,
        Err(code) => return fail(code),
    };
    let checked = match check_key(key_arg) {
        Ok(k) => k,
        Err(code) => return fail(code),
    };
    // 4. Capacity: known from the arguments alone, so a size probe reaches
    // no file and no provider. Writes nothing to `out`.
    let needed = format::value_len(plaintext.len()) + 1;
    if cap < needed {
        // SAFETY: out_len is non-NULL (checked above); `needed` fits (MAX_PLAINTEXT_LEN).
        unsafe { *out_len = needed as c_int };
        return status::BUFFER_TOO_SMALL;
    }
    // The session is the caller identity's own (§5.1).
    let identity = match CallerIdentity::current() {
        Ok(id) => id,
        Err(code) => return fail(code),
    };
    let key = match lookup_key(&identity, service.as_bytes(), &checked) {
        Ok(k) => k,
        Err(code) => return fail(code),
    };
    // SAFETY: `out` is non-NULL (cap > 0) and writable for `cap` bytes.
    let out_slice = unsafe { std::slice::from_raw_parts_mut(out, cap) };

    // 5-8. Session, suspension and expiry, budget, encryption.
    let result = with_key(op, &key, algorithm, |session, k| {
        match session.budget(algorithm).consume() {
            Consumed::Ok => {}
            Consumed::Warning { count, limit } => {
                audit::encryption_warning(&session.service, session.source.audit(), algorithm.name(), count, limit)
            }
            Consumed::Refused { first, limit } => {
                if first {
                    audit::encryption_limit(&session.service, session.source.audit(), algorithm.name(), limit);
                }
                return Err(status::ENCRYPTION_LIMIT_REACHED);
            }
        }
        format::encrypt_into(algorithm, k, aad, plaintext, out_slice)
    });
    match result {
        Ok(len) => {
            // SAFETY: out_len is non-NULL.
            unsafe { *out_len = len as c_int };
            status::OK
        }
        Err(code) => fail(code),
    }
}

/// The logic behind `hkdfguard_decrypt`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decrypt_impl(
    service: *const c_char,
    key_arg: KeyArg,
    algorithm: c_int,
    aad: *const u8,
    aad_len: c_int,
    value: *const c_char,
    value_len: c_int,
    out: *mut u8,
    out_len: *mut c_int,
    capacity: c_int,
) -> c_int {
    let value = value.cast::<u8>();
    if out_len.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let cap = usize::try_from(capacity).unwrap_or(0);
    let (payload_ptr, payload_len) = key_arg.payload_span();
    if overlaps(out, cap, aad, usize::try_from(aad_len).unwrap_or(0))
        || overlaps(out, cap, value, usize::try_from(value_len).unwrap_or(0))
        || overlaps(out, cap, payload_ptr, payload_len)
    {
        return status::INVALID_ARGUMENT;
    }
    let fail = |code: c_int| {
        crate::zero_caller_buffer(out, capacity);
        code
    };
    let (_, op) = key_arg.ops();

    // 1. Arguments.
    // SAFETY: caller contract, as for encrypt.
    let (Some(aad), Some(value)) = (unsafe { input(aad, aad_len) }, unsafe { input(value, value_len) }) else {
        return fail(status::INVALID_ARGUMENT);
    };
    if capacity < 0 || (out.is_null() && capacity > 0) || !key_arg.argument_ok() {
        return fail(status::INVALID_ARGUMENT);
    }
    // 2. Algorithm.
    let Some(algorithm) = Algorithm::from_c(algorithm) else {
        return fail(status::ALGORITHM_UNSUPPORTED);
    };
    // 3. Service and path (a payload's length, §16.2.3 step 4).
    let service = match crate::cstr_service_bytes(service) {
        Ok(s) => s,
        Err(code) => return fail(code),
    };
    let checked = match check_key(key_arg) {
        Ok(k) => k,
        Err(code) => return fail(code),
    };
    // 4. The value, before any key file is read: a malformed value never
    // opens a session.
    let decoded = match format::decode(value) {
        Ok(d) => d,
        Err(code) => return fail(code),
    };
    // 5. Capacity.
    let needed = decoded.len() - format::OVERHEAD;
    if cap < needed {
        // SAFETY: out_len is non-NULL; `needed` < value_len <= c_int::MAX.
        unsafe { *out_len = needed as c_int };
        return status::BUFFER_TOO_SMALL;
    }
    let identity = match CallerIdentity::current() {
        Ok(id) => id,
        Err(code) => return fail(code),
    };
    let key = match lookup_key(&identity, service.as_bytes(), &checked) {
        Ok(k) => k,
        Err(code) => return fail(code),
    };
    let out_slice: &mut [u8] = if cap == 0 {
        &mut []
    } else {
        // SAFETY: `out` is non-NULL (cap > 0) and writable for `cap` bytes.
        unsafe { std::slice::from_raw_parts_mut(out, cap) }
    };

    // 6-8. Session, suspension and expiry, decryption.
    let result = with_key(op, &key, algorithm, |session, k| {
        let r = format::decrypt_into(algorithm, k, aad, &decoded, out_slice);
        if r == Err(status::CIPHERTEXT_AUTH_FAILED) {
            session.note_auth_failure(algorithm);
        }
        r
    });
    match result {
        Ok(len) => {
            // SAFETY: out_len is non-NULL.
            unsafe { *out_len = len as c_int };
            status::OK
        }
        Err(code) => fail(code),
    }
}

/// The logic behind `hkdfguard_wrapped_key_release` (§16.2.4).
pub(crate) fn wrapped_key_release_impl(service: *const c_char, payload: *const u8, payload_len: c_int) -> c_int {
    // 1. Arguments.
    let arg = KeyArg::Payload(payload, payload_len);
    if !arg.argument_ok() {
        return status::INVALID_ARGUMENT;
    }
    // 2. Service.
    let service = match crate::cstr_service_bytes(service) {
        Ok(s) => s,
        Err(code) => return code,
    };
    // 3. Payload length.
    let checked = match check_key(arg) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let identity = match CallerIdentity::current() {
        Ok(id) => id,
        Err(code) => return code,
    };
    let key = match lookup_key(&identity, service.as_bytes(), &checked) {
        Ok(k) => k,
        Err(code) => return code,
    };
    // 4-6. A forked child's `cache()` is a fresh one, so it finds nothing
    // inherited to end.
    cache::cache().release(&key);
    status::OK
}
