//! Shared setup for the encrypt/decrypt integration tests: a policy that
//! selects the external-secret provider, a KEK in a private mount, and key
//! files in a private directory. Needs a `--cfg hkdfguard_test_paths`
//! library, which reads HKDFGUARD_POLICY_FILE.

#![allow(dead_code)]

use hkdfguard::{hkdfguard_create_kek, hkdfguard_decrypt, hkdfguard_encrypt, hkdfguard_wrap_dek, status};
use std::ffi::CString;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[path = "../../src/test_tmp.rs"]
mod test_tmp;

pub const AES: c_int = 1;
pub const CHACHA: c_int = 2;

pub struct World {
    pub dir: tempfile::TempDir,
    pub service: CString,
}

/// Writes the policy (with `session` as its `[session]` body), provisions
/// `service`'s KEK, and points the library at it. Once per test process.
pub fn world(service: &str, session: &str) -> World {
    let dir = test_tmp::private_tempdir();
    let mount = dir.path().join("mount");
    std::fs::create_dir(&mount).unwrap();
    std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o700)).unwrap();
    let kek = mount.join(service);
    let mut key = [0u8; 32];
    getrandom(&mut key);
    std::fs::write(&kek, key).unwrap();
    std::fs::set_permissions(&kek, std::fs::Permissions::from_mode(0o600)).unwrap();
    let policy = dir.path().join("policy.toml");
    std::fs::write(
        &policy,
        test_tmp::with_key_roots(&format!(
            "security_model = \"developer\"\n[selection]\nmode = \"require\"\nprovider = \"external-secret\"\n\
             [external_secret]\ndir = \"{}\"\n[session]\n{session}\n",
            mount.display()
        )),
    )
    .unwrap();
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::env::set_var("HKDFGUARD_POLICY_FILE", &policy);
    let service = CString::new(service).unwrap();
    assert_eq!(hkdfguard_create_kek(service.as_ptr()), status::OK);
    World { dir, service }
}

fn getrandom(buf: &mut [u8]) {
    // SAFETY: getrandom(2) writes at most `buf.len()` bytes into `buf`.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    assert_eq!(n, buf.len() as isize);
}

impl World {
    /// A key file `name` holding `dek`, wrapped for this world's service.
    pub fn key_file(&self, dek: &[u8; 32], name: &str) -> CString {
        let mut buf = [0u8; 512];
        let mut len = buf.len() as c_int;
        assert_eq!(hkdfguard_wrap_dek(self.service.as_ptr(), dek.as_ptr(), 32, buf.as_mut_ptr(), &mut len), status::OK);
        let path = self.dir.path().join(name);
        write_replacing(&path, &buf[..len as usize]);
        CString::new(path.into_os_string().into_encoded_bytes()).unwrap()
    }

    pub fn path_of(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

/// Replaces `path` whole (a new inode), owner-only, as deployments do.
pub fn write_replacing(path: &Path, contents: &[u8]) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

pub fn value_len(n: usize) -> usize {
    4 * (n + 28).div_ceil(3)
}

pub fn encrypt(service: &CString, path: &CString, algorithm: c_int, aad: &[u8], plaintext: &[u8]) -> Result<String, c_int> {
    let mut out = vec![0u8; value_len(plaintext.len()) + 1];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_encrypt(
        service.as_ptr(),
        path.as_ptr(),
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        plaintext.as_ptr(),
        plaintext.len() as c_int,
        out.as_mut_ptr().cast(),
        &mut len,
    );
    if rc != status::OK {
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(String::from_utf8(out).unwrap())
}

pub fn decrypt(service: &CString, path: &CString, algorithm: c_int, aad: &[u8], value: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut out = vec![0u8; value.len()];
    let mut len = out.len() as c_int;
    let rc = hkdfguard_decrypt(
        service.as_ptr(),
        path.as_ptr(),
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        value.as_ptr().cast(),
        value.len() as c_int,
        out.as_mut_ptr(),
        &mut len,
    );
    if rc != status::OK {
        return Err(rc);
    }
    out.truncate(len as usize);
    Ok(out)
}

/// The mappings with `flag` in their VmFlags, as (start, end).
pub fn mappings_with(flag: &str) -> Vec<(usize, usize)> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut found = Vec::new();
    let mut current = None;
    for line in smaps.lines() {
        if let Some((range, _)) = line.split_once(' ') {
            if let Some((a, b)) = range.split_once('-') {
                if let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) {
                    current = Some((a, b));
                    continue;
                }
            }
        }
        if let (Some(range), Some(flags)) = (current, line.strip_prefix("VmFlags:")) {
            if flags.split_whitespace().any(|f| f == flag) {
                found.push(range);
            }
        }
    }
    found
}
