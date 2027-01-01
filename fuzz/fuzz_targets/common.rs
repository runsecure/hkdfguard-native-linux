//! Shared by every C ABI harness: the one-time policy and KEK setup, the
//! C-ABI call helpers, and the contract checks every call must satisfy.
//!
//! The library must be built with `--cfg hkdfguard_test_paths` so that it
//! reads `HKDFGUARD_POLICY_FILE` and accepts a policy owned by this user.
//! `HKDFGUARD_FUZZ_DIR` names a `0700` directory whose every ancestor is
//! owned by root or this user and writable by nobody else (the library
//! refuses files under anything else; see `src/test_tmp.rs`), and which is
//! beneath a built-in key file root, `/etc/hkdfguard/keys` or
//! `/var/lib/hkdfguard/keys`: [`FUZZ_POLICY`] names no `key_files.roots`.
#![allow(dead_code)]

use arbitrary::Arbitrary;
use std::ffi::CString;
use std::fs;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

use hkdfguard::{
    hkdfguard_create_kek, hkdfguard_decrypt, hkdfguard_decrypt_wrapped, hkdfguard_encrypt, hkdfguard_encrypt_wrapped,
    hkdfguard_unwrap_dek, hkdfguard_unwrap_secret, hkdfguard_wrap_dek, hkdfguard_wrap_secret, hkdfguard_wrapped_key_release, status,
};

/// The service whose ephemeral KEK the harness creates at startup.
pub const SERVICE: &str = "com.hkdfguard.fuzz";
/// The same name, as the C ABI must treat it: case-insensitively.
pub const SERVICE_UPPER: &str = "COM.HKDFGUARD.Fuzz";
/// A valid service name no KEK was ever created for.
pub const OTHER_SERVICE: &str = "com.hkdfguard.other";
/// A generous payload buffer: the header's HKDFGUARD_WRAPPED_MAX_LEN is smaller.
pub const BIG: usize = 1024;

pub fn dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::var_os("HKDFGUARD_FUZZ_DIR")
            .map(PathBuf::from)
            .expect("set HKDFGUARD_FUZZ_DIR to a private directory (see fuzz/fuzz_targets/common.rs)");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    })
}

pub fn policy_path() -> PathBuf {
    dir().join(format!("policy-{}.toml", std::process::id()))
}

pub const FUZZ_POLICY: &str = "security_model = \"developer\"\n\
    [selection]\nmode = \"require\"\nprovider = \"ephemeral\"\n\
    [startup_behavior]\nsetup_min_delay_ms = 0\n\
    [session]\nrequire_locked_memory = false\n";

pub fn write_policy(doc: &str) {
    let path = policy_path();
    fs::write(&path, doc).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// Once per process: abort on any panic (one the library catches at the
/// ABI boundary would otherwise be invisible to the fuzzer), install the
/// fuzz policy, and create the ephemeral KEK for [`SERVICE`].
pub fn setup() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            eprintln!("PANIC (aborting so the fuzzer records it): {info}");
            std::process::abort();
        }));
        write_policy(FUZZ_POLICY);
        std::env::set_var("HKDFGUARD_POLICY_FILE", policy_path());
        let svc = CString::new(SERVICE).unwrap();
        let rc = hkdfguard_create_kek(svc.as_ptr());
        assert_eq!(rc, status::OK, "fuzz setup: hkdfguard_create_kek");
    });
}

pub fn known_dek() -> [u8; 32] {
    let mut dek = [0u8; 32];
    for (i, b) in dek.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }
    dek
}

/// A genuine payload for [`SERVICE`] and [`known_dek`], wrapped once.
pub fn genuine_payload() -> &'static Vec<u8> {
    static PAYLOAD: OnceLock<Vec<u8>> = OnceLock::new();
    PAYLOAD.get_or_init(|| {
        setup();
        let svc = CString::new(SERVICE).unwrap();
        let dek = known_dek();
        let mut out = vec![0u8; BIG];
        let mut out_len: c_int = BIG as c_int;
        let rc = hkdfguard_wrap_dek(svc.as_ptr(), dek.as_ptr(), 32, out.as_mut_ptr(), &mut out_len);
        assert_eq!(rc, status::OK, "fuzz setup: hkdfguard_wrap_dek");
        out.truncate(out_len as usize);
        out
    })
}

#[derive(Arbitrary, Debug, Clone)]
pub enum Service {
    Fuzz,
    FuzzUpper,
    Other,
    Raw(Vec<u8>),
    Null,
}

impl Service {
    /// The C string to pass; `None` is a NULL pointer. Interior NULs end
    /// the string, as C would see it.
    pub fn cstring(&self) -> Option<CString> {
        let bytes: &[u8] = match self {
            Service::Fuzz => SERVICE.as_bytes(),
            Service::FuzzUpper => SERVICE_UPPER.as_bytes(),
            Service::Other => OTHER_SERVICE.as_bytes(),
            Service::Raw(b) => b,
            Service::Null => return None,
        };
        let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
        Some(CString::new(&bytes[..end]).unwrap())
    }

    pub fn is_fuzz(&self) -> bool {
        match self {
            Service::Fuzz | Service::FuzzUpper => true,
            Service::Raw(b) => self.cstring().map_or(false, |c| c.as_bytes().eq_ignore_ascii_case(SERVICE.as_bytes())) && !b.is_empty(),
            _ => false,
        }
    }
}

/// How the caller's output buffer is presented: its declared capacity
/// (negative included), and whether `out` or `out_len` is NULL.
#[derive(Arbitrary, Debug, Clone)]
pub struct Call {
    pub cap: i16,
    pub out_null: bool,
    pub out_len_null: bool,
}

impl Call {
    pub fn cap(&self) -> c_int {
        self.cap as c_int
    }
    /// Pointers valid, capacity non-negative: a call the contract promises
    /// an answer to.
    pub fn well_formed(&self) -> bool {
        !self.out_null && !self.out_len_null && self.cap >= 0
    }
}

pub const FILL: u8 = 0xAA;

pub struct Ret {
    pub rc: c_int,
    /// `*out_len` after the call, when `out_len` was not NULL.
    pub out_len: Option<c_int>,
    /// The caller's buffer: `max(cap, 0)` bytes, [`FILL`] before the call.
    pub buf: Vec<u8>,
}

impl Ret {
    pub fn untouched(&self) -> bool {
        self.buf.iter().all(|&b| b == FILL)
    }
    pub fn zeroed(&self) -> bool {
        self.buf.iter().all(|&b| b == 0)
    }
    pub fn written(&self) -> &[u8] {
        let n = self.out_len.unwrap_or(0).clamp(0, self.buf.len() as c_int) as usize;
        &self.buf[..n]
    }
}

/// Runs `f(out, out_len)` with the buffer `call` describes.
pub fn with_buffer(call: &Call, f: impl FnOnce(*mut u8, *mut c_int) -> c_int) -> Ret {
    let cap = call.cap();
    let mut buf = vec![FILL; cap.max(0) as usize];
    let out = if call.out_null { ptr::null_mut() } else { buf.as_mut_ptr() };
    let mut out_len = cap;
    let out_len_ptr = if call.out_len_null { ptr::null_mut() } else { &mut out_len as *mut c_int };
    let rc = f(out, out_len_ptr);
    Ret { rc, out_len: (!call.out_len_null).then_some(out_len), buf }
}

pub fn unwrap(service: &Service, payload: &[u8], call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let len: c_int = payload.len().try_into().expect("payload longer than c_int");
    with_buffer(call, |out, out_len| hkdfguard_unwrap_dek(svc_ptr, payload.as_ptr(), len, out, out_len))
}

/// What every call must satisfy whatever it returned. `zero_on_failure`:
/// the function promises the caller's declared capacity is zeroed on any
/// failure (unwrap, open_file), rather than left alone.
pub fn check_contract(ret: &Ret, call: &Call, zero_on_failure: bool) {
    assert_ne!(ret.rc, status::INTERNAL_ERROR, "INTERNAL_ERROR: a panic was caught at the ABI boundary");
    assert!(ret.rc <= 0, "unknown positive status {}", ret.rc);
    if call.out_len_null {
        assert!(ret.untouched(), "out_len NULL, but the buffer was written (rc {})", ret.rc);
    }
    if let Some(n) = ret.out_len {
        if ret.rc == status::OK {
            assert!(n >= 0 && n <= call.cap().max(0), "OK but *out_len {n} exceeds the capacity {}", call.cap());
        }
    }
    if zero_on_failure && ret.rc != status::OK && !call.out_len_null && !call.out_null {
        assert!(ret.zeroed(), "failure (rc {}) left bytes in the caller's buffer", ret.rc);
    }
}

// ---- secrets (hkdfguard_wrap_secret / hkdfguard_unwrap_secret) ----

/// The secret name the genuine secret payload is wrapped under.
pub const SECRET_NAME: &str = "vault.password";
/// Another valid name: the genuine payload must never open under it.
pub const OTHER_SECRET_NAME: &str = "ssl.certificate";
/// `HKDFGUARD_SECRET_MAX_LEN`: the capacity unwrap_secret requires.
pub const SECRET_MAX: usize = 256;

pub fn known_secret() -> &'static [u8] {
    b"correct horse battery staple\0\xff"
}

/// A genuine secret payload for [`SERVICE`], [`SECRET_NAME`] and [`known_secret`].
pub fn genuine_secret_payload() -> &'static Vec<u8> {
    static PAYLOAD: OnceLock<Vec<u8>> = OnceLock::new();
    PAYLOAD.get_or_init(|| {
        setup();
        let (rc, payload) = wrap_secret_ok(SERVICE, SECRET_NAME, known_secret());
        assert_eq!(rc, status::OK, "fuzz setup: hkdfguard_wrap_secret");
        payload
    })
}

/// `hkdfguard_wrap_secret` with a generous buffer.
pub fn wrap_secret_ok(service: &str, name: &str, secret: &[u8]) -> (c_int, Vec<u8>) {
    let (svc, nm) = (CString::new(service).unwrap(), CString::new(name).unwrap());
    let mut out = vec![0u8; BIG];
    let mut out_len: c_int = BIG as c_int;
    let rc = hkdfguard_wrap_secret(svc.as_ptr(), nm.as_ptr(), secret.as_ptr(), secret.len() as c_int, out.as_mut_ptr(), &mut out_len);
    out.truncate(if rc == status::OK { out_len as usize } else { 0 });
    (rc, out)
}

/// The library's secret-name rule, restated independently: 1..=64 bytes
/// of `[a-z0-9._-]`, no normalization.
pub fn name_is_valid(name: &[u8]) -> bool {
    (1..=64).contains(&name.len()) && name.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

#[derive(Arbitrary, Debug, Clone)]
pub enum SecretName {
    Genuine,
    Other,
    /// The genuine name in uppercase: a different name, not a spelling.
    Upper,
    Raw(Vec<u8>),
    /// More than 64 bytes with no NUL inside the limit: the bounded scan must stop.
    Unterminated,
    Null,
}

impl SecretName {
    /// The bytes to pass and whether they're NUL-terminated within the
    /// buffer; `None` is a NULL pointer.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        let mut b: Vec<u8> = match self {
            SecretName::Genuine => SECRET_NAME.into(),
            SecretName::Other => OTHER_SECRET_NAME.into(),
            SecretName::Upper => SECRET_NAME.to_ascii_uppercase().into(),
            SecretName::Raw(b) => {
                let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                b[..end].to_vec()
            }
            // Exactly the 65 bytes the bounded scan may read, so that under
            // AddressSanitizer one byte further is a finding.
            SecretName::Unterminated => return Some(vec![b'a'; 65]),
            SecretName::Null => return None,
        };
        b.push(0);
        Some(b)
    }

    /// The name as C would see it, when it is a terminated string.
    pub fn as_c(&self) -> Option<Vec<u8>> {
        match self {
            SecretName::Unterminated | SecretName::Null => None,
            _ => self.bytes().map(|mut b| {
                b.pop();
                b
            }),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.as_c().is_some_and(|n| name_is_valid(&n))
    }

    pub fn is_genuine(&self) -> bool {
        self.as_c().as_deref() == Some(SECRET_NAME.as_bytes())
    }
}

/// `hkdfguard_unwrap_secret` under `service`/`name`, with the buffer `call` describes.
pub fn unwrap_secret(service: &Service, name: &SecretName, payload: &[u8], call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let name_buf = name.bytes();
    let name_ptr = name_buf.as_ref().map_or(ptr::null(), |b| b.as_ptr().cast());
    let len: c_int = payload.len().try_into().expect("payload longer than c_int");
    with_buffer(call, |out, out_len| hkdfguard_unwrap_secret(svc_ptr, name_ptr, payload.as_ptr(), len, out, out_len))
}

// ---- strings at the edge of readable memory ----

/// A byte string placed so that its last byte is the last readable byte
/// before an inaccessible page: reading one byte past it is a SIGSEGV, in
/// any build, with or without a sanitizer. What a C caller's string looks
/// like when it ends at the end of a mapping -- and what an unterminated
/// one must be treated as.
pub struct Guarded {
    base: *mut u8,
    map_len: usize,
    start: *mut u8,
}

impl Guarded {
    pub fn new(bytes: &[u8]) -> Guarded {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let data_len = bytes.len().div_ceil(page).max(1) * page;
        let map_len = data_len + page;
        // SAFETY: a fresh anonymous private mapping; the kernel picks the address.
        let base = unsafe {
            libc::mmap(ptr::null_mut(), map_len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(base, libc::MAP_FAILED, "mmap of a guarded string");
        let base = base.cast::<u8>();
        // SAFETY: the last page of the mapping just made; the bytes are
        // copied to the `bytes.len()` bytes that end where it starts.
        let start = unsafe {
            assert_eq!(libc::mprotect(base.add(data_len).cast(), page, libc::PROT_NONE), 0, "mprotect of the guard page");
            let start = base.add(data_len - bytes.len());
            ptr::copy_nonoverlapping(bytes.as_ptr(), start, bytes.len());
            start
        };
        Guarded { base, map_len, start }
    }

    pub fn ptr(&self) -> *const std::os::raw::c_char {
        self.start.cast()
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, unmapped once.
        unsafe { libc::munmap(self.base.cast(), self.map_len) };
    }
}

// ---- encrypt and decrypt (hkdfguard_encrypt / hkdfguard_decrypt) ----

/// The AAD the genuine values are bound to, as a port binds a secret name.
pub const AEAD_AAD: &[u8] = b"HkdfGuard.EncryptedConfiguration:FUZZ";
pub const AES: c_int = 1;
pub const CHACHA: c_int = 2;
pub const AEAD_OVERHEAD: usize = 28;

pub fn aead_plaintext() -> &'static [u8] {
    b"Server=db.internal;Password=correct horse\0\xff"
}

/// HKDFGUARD_AEAD_VALUE_LEN(n): characters in the value, without the NUL.
pub fn value_len(n: usize) -> usize {
    4 * (n + AEAD_OVERHEAD).div_ceil(3)
}

/// A key file holding [`genuine_payload`] (so [`known_dek`]), written once.
pub fn aead_key_file() -> &'static CString {
    static FILE: OnceLock<CString> = OnceLock::new();
    FILE.get_or_init(|| {
        use std::os::unix::ffi::OsStrExt;
        let path = dir().join(format!("aead-key-{}.bin", std::process::id()));
        let _ = fs::remove_file(&path);
        fs::write(&path, genuine_payload()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        CString::new(path.as_os_str().as_bytes()).unwrap()
    })
}

/// Which key file path a call names.
#[derive(Arbitrary, Debug, Clone)]
pub enum KeyPath {
    Genuine,
    /// The same file through `/./`: another spelling, so another session.
    Spelled,
    Missing,
    Null,
}

impl KeyPath {
    pub fn cstring(&self) -> Option<CString> {
        let genuine = aead_key_file().to_bytes();
        match self {
            KeyPath::Genuine => Some(aead_key_file().clone()),
            KeyPath::Spelled => {
                let cut = genuine.iter().rposition(|&b| b == b'/').unwrap();
                let mut spelled = genuine[..cut].to_vec();
                spelled.extend_from_slice(b"/.");
                spelled.extend_from_slice(&genuine[cut..]);
                Some(CString::new(spelled).unwrap())
            }
            KeyPath::Missing => {
                let mut missing = genuine.to_vec();
                missing.extend_from_slice(b".missing");
                Some(CString::new(missing).unwrap())
            }
            KeyPath::Null => None,
        }
    }
    pub fn opens(&self) -> bool {
        matches!(self, KeyPath::Genuine | KeyPath::Spelled)
    }
}

/// The algorithm argument.
#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum Alg {
    Aes,
    Chacha,
    Raw(i32),
}

impl Alg {
    pub fn c(self) -> c_int {
        match self {
            Alg::Aes => AES,
            Alg::Chacha => CHACHA,
            Alg::Raw(n) => n,
        }
    }
    pub fn valid(self) -> bool {
        matches!(self.c(), AES | CHACHA)
    }
}

/// The AAD argument: bytes, or NULL with a length.
#[derive(Arbitrary, Debug, Clone)]
pub enum Aad {
    Genuine,
    Empty,
    Raw(Vec<u8>),
    /// NULL, with this length: valid only when 0.
    Null(u8),
}

impl Aad {
    pub fn bytes(&self) -> Option<Vec<u8>> {
        match self {
            Aad::Genuine => Some(AEAD_AAD.to_vec()),
            Aad::Empty => Some(Vec::new()),
            Aad::Raw(b) => Some(b.clone()),
            Aad::Null(_) => None,
        }
    }
    /// (pointer, length) as passed.
    pub fn arg(&self, held: &Option<Vec<u8>>) -> (*const u8, c_int) {
        match (self, held) {
            (Aad::Null(n), _) => (ptr::null(), *n as c_int),
            (_, Some(b)) => (if b.is_empty() { ptr::null() } else { b.as_ptr() }, b.len() as c_int),
            (_, None) => (ptr::null(), 0),
        }
    }
    pub fn well_formed(&self) -> bool {
        !matches!(self, Aad::Null(n) if *n != 0)
    }
    /// The AAD as bytes the cipher sees, when well formed.
    pub fn effective(&self) -> Option<Vec<u8>> {
        match self {
            Aad::Null(0) => Some(Vec::new()),
            Aad::Null(_) => None,
            _ => self.bytes(),
        }
    }
}

/// `plaintext_null`: pass NULL with the plaintext's length.
pub fn encrypt_with(service: &Service, path: &KeyPath, alg: c_int, aad: &Aad, plaintext: &[u8], plaintext_null: bool, call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let path = path.cstring();
    let path_ptr = path.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let held = aad.bytes();
    let (aad_ptr, aad_len) = aad.arg(&held);
    let pt_ptr = if plaintext_null { ptr::null() } else { plaintext.as_ptr() };
    let pt_len = plaintext.len() as c_int;
    with_buffer(call, |out, out_len| hkdfguard_encrypt(svc_ptr, path_ptr, alg, aad_ptr, aad_len, pt_ptr, pt_len, out.cast(), out_len))
}

pub fn encrypt(service: &Service, path: &KeyPath, alg: c_int, aad: &Aad, plaintext: Option<&[u8]>, call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let path = path.cstring();
    let path_ptr = path.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let held = aad.bytes();
    let (aad_ptr, aad_len) = aad.arg(&held);
    let (pt_ptr, pt_len) = plaintext.map_or((ptr::null(), 0), |p| (p.as_ptr(), p.len() as c_int));
    with_buffer(call, |out, out_len| hkdfguard_encrypt(svc_ptr, path_ptr, alg, aad_ptr, aad_len, pt_ptr, pt_len, out.cast(), out_len))
}

pub fn decrypt(service: &Service, path: &KeyPath, alg: c_int, aad: &Aad, value: Option<&[u8]>, call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let path = path.cstring();
    let path_ptr = path.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let held = aad.bytes();
    let (aad_ptr, aad_len) = aad.arg(&held);
    let (v_ptr, v_len) = value.map_or((ptr::null(), 0), |v| (v.as_ptr(), v.len() as c_int));
    with_buffer(call, |out, out_len| hkdfguard_decrypt(svc_ptr, path_ptr, alg, aad_ptr, aad_len, v_ptr.cast(), v_len, out, out_len))
}

/// HKDFGUARD_WRAPPED_MAX_LEN: the longest payload the wrapped-key calls read.
pub const WRAPPED_MAX_LEN: usize = 284;

/// Payloads of [`known_dek`] for [`SERVICE`]: [`genuine_payload`] first,
/// then three more wraps of the same DEK (each its own session, all one
/// DEK, so every one decrypts [`genuine_values`]).
pub fn wrapped_payloads() -> &'static [Vec<u8>; 4] {
    static PAYLOADS: OnceLock<[Vec<u8>; 4]> = OnceLock::new();
    PAYLOADS.get_or_init(|| {
        setup();
        let svc = CString::new(SERVICE).unwrap();
        let dek = known_dek();
        std::array::from_fn(|i| {
            if i == 0 {
                return genuine_payload().clone();
            }
            let mut out = vec![0u8; BIG];
            let mut out_len: c_int = BIG as c_int;
            let rc = hkdfguard_wrap_dek(svc.as_ptr(), dek.as_ptr(), 32, out.as_mut_ptr(), &mut out_len);
            assert_eq!(rc, status::OK, "fuzz setup: hkdfguard_wrap_dek");
            out.truncate(out_len as usize);
            out
        })
    })
}

pub fn encrypt_wrapped(service: &Service, payload: Option<&[u8]>, alg: c_int, aad: &Aad, plaintext: Option<&[u8]>, call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let (p_ptr, p_len) = payload.map_or((ptr::null(), 0), |p| (p.as_ptr(), p.len() as c_int));
    let held = aad.bytes();
    let (aad_ptr, aad_len) = aad.arg(&held);
    let (pt_ptr, pt_len) = plaintext.map_or((ptr::null(), 0), |p| (p.as_ptr(), p.len() as c_int));
    with_buffer(call, |out, out_len| {
        hkdfguard_encrypt_wrapped(svc_ptr, p_ptr, p_len, alg, aad_ptr, aad_len, pt_ptr, pt_len, out.cast(), out_len)
    })
}

pub fn decrypt_wrapped(service: &Service, payload: Option<&[u8]>, alg: c_int, aad: &Aad, value: Option<&[u8]>, call: &Call) -> Ret {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let (p_ptr, p_len) = payload.map_or((ptr::null(), 0), |p| (p.as_ptr(), p.len() as c_int));
    let held = aad.bytes();
    let (aad_ptr, aad_len) = aad.arg(&held);
    let (v_ptr, v_len) = value.map_or((ptr::null(), 0), |v| (v.as_ptr(), v.len() as c_int));
    with_buffer(call, |out, out_len| {
        hkdfguard_decrypt_wrapped(svc_ptr, p_ptr, p_len, alg, aad_ptr, aad_len, v_ptr.cast(), v_len, out, out_len)
    })
}

pub fn release_wrapped(service: &Service, payload: Option<&[u8]>) -> c_int {
    let svc = service.cstring();
    let svc_ptr = svc.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let (p_ptr, p_len) = payload.map_or((ptr::null(), 0), |p| (p.as_ptr(), p.len() as c_int));
    hkdfguard_wrapped_key_release(svc_ptr, p_ptr, p_len)
}

/// A buffer with room for anything these harnesses encrypt or decrypt.
pub const AEAD_FULL: Call = Call { cap: i16::MAX, out_null: false, out_len_null: false };

/// Genuine values of [`aead_plaintext`] under [`AEAD_AAD`]: AES, then ChaCha.
pub fn genuine_values() -> &'static [Vec<u8>; 2] {
    static VALUES: OnceLock<[Vec<u8>; 2]> = OnceLock::new();
    VALUES.get_or_init(|| {
        setup();
        [AES, CHACHA].map(|alg| {
            let ret = encrypt(&Service::Fuzz, &KeyPath::Genuine, alg, &Aad::Genuine, Some(aead_plaintext()), &AEAD_FULL);
            assert_eq!(ret.rc, status::OK, "fuzz setup: hkdfguard_encrypt");
            ret.written().to_vec()
        })
    })
}

/// What every encrypt and decrypt call must satisfy, whatever it returned:
/// BUFFER_TOO_SMALL writes nothing; every other failure zeroes the
/// declared capacity (when both pointers are there and it isn't negative).
pub fn check_aead_contract(ret: &Ret, call: &Call) {
    check_contract(ret, call, false);
    if ret.rc == status::BUFFER_TOO_SMALL {
        assert!(ret.untouched(), "BUFFER_TOO_SMALL wrote to the buffer");
        let n = ret.out_len.expect("BUFFER_TOO_SMALL without out_len");
        assert!(n > call.cap(), "BUFFER_TOO_SMALL asks for {n}, not above the capacity {}", call.cap());
    } else if ret.rc != status::OK && call.well_formed() {
        assert!(ret.zeroed(), "failure (rc {}) left bytes in the caller's buffer", ret.rc);
    }
}
