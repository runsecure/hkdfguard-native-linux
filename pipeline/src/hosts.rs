//! The hosts file of a sealed-mode agent (ADR-0006 decision 6): which
//! hosts the DEK may be sealed to, each by its pinned fingerprint.
//!
//! ```toml
//! [[hosts]]
//! name = "orders-01"
//! encapsulation_key = "keys/orders-01.ek"   # relative to this file's folder
//! fingerprint = "<64 hex>"
//! ```

use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The most hosts one agent seals to.
pub const MAX_HOSTS: usize = 256;

/// The longest hosts file read.
const MAX_FILE_LEN: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    hosts: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    encapsulation_key: String,
    fingerprint: String,
}

/// One host from the file, its key read and checked against its pin.
pub struct Host {
    pub name: String,
    pub encapsulation_key: Vec<u8>,
    pub fingerprint: [u8; 32],
}

/// Whether `name` may name a host: `[A-Za-z0-9._-]{1,64}`, not `.` or
/// `..`. It becomes a folder under `<out>/hosts/`.
pub fn valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses the file's text: strictly (unknown keys, duplicate names or
/// fingerprints, bad names or fingerprints, no hosts or too many, are
/// refused). Returns each host's name, key path and pin.
pub fn parse(text: &str) -> Result<Vec<(String, String, [u8; 32])>, String> {
    let file: File = toml::from_str(text).map_err(|e| format!("not a valid hosts file: {}", e.message()))?;
    if file.hosts.is_empty() {
        return Err("it names no hosts".to_string());
    }
    if file.hosts.len() > MAX_HOSTS {
        return Err(format!("it names {} hosts; at most {MAX_HOSTS} are allowed", file.hosts.len()));
    }
    let mut out: Vec<(String, String, [u8; 32])> = Vec::with_capacity(file.hosts.len());
    for entry in file.hosts {
        if !valid_host_name(&entry.name) {
            return Err(format!(
                "host name {:?} is not allowed: use 1 to 64 of A-Z a-z 0-9 . _ -, not \".\" or \"..\"",
                entry.name
            ));
        }
        let fingerprint = crate::parse_fingerprint(&entry.fingerprint)
            .ok_or_else(|| format!("host {}: the fingerprint must be 64 hex characters", entry.name))?;
        if out.iter().any(|(n, _, _)| n == &entry.name) {
            return Err(format!("host {} is named twice", entry.name));
        }
        if out.iter().any(|(_, _, f)| f == &fingerprint) {
            return Err(format!("host {}: its fingerprint is already pinned for another host", entry.name));
        }
        if entry.encapsulation_key.is_empty() {
            return Err(format!("host {}: encapsulation_key is empty", entry.name));
        }
        out.push((entry.name, entry.encapsulation_key, fingerprint));
    }
    Ok(out)
}

/// Reads and checks a hosts file and every key it names.
///
/// The file decides where the DEK may go, so it must be trusted to be
/// what was committed: not a symlink, a regular file, owned by root or
/// this user, and writable by nobody else (`0644`, as git checks it
/// out, is fine). The keys need no such check: each is checked against
/// its pin.
pub fn load(path: &Path) -> Result<Vec<Host>, String> {
    use hkdfguard::admin::{FileRequirements, Owner};
    use std::io::Read;
    let shown = path.display();
    let requirements =
        FileRequirements { owner: Some(Owner::RootOrCurrentUser), forbidden_mode_bits: 0o022, follow_symlinks: false, allow_group_read_if_root_owned: false };
    let mut file = hkdfguard::admin::open_checked(path, &requirements).map_err(|e| format!("--hosts {shown} can't be used: {e}"))?;
    let mut text = String::new();
    (&mut file).take(MAX_FILE_LEN as u64 + 1).read_to_string(&mut text).map_err(|e| format!("could not read --hosts {shown}: {e}"))?;
    if text.len() > MAX_FILE_LEN {
        return Err(format!("--hosts {shown} is over 1 MiB"));
    }
    let base = path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let mut hosts = Vec::new();
    for (name, key_path, fingerprint) in parse(&text).map_err(|e| format!("--hosts {shown}: {e}"))? {
        let key_path = base.join(&key_path);
        let key = read_public(&key_path).map_err(|e| format!("host {name}: {e}"))?;
        hkdfguard::admin::check_encapsulation_key(&key, &fingerprint)
            .map_err(|e| format!("host {name}: {}: {}", key_path.display(), e.message))?;
        hosts.push(Host { name, encapsulation_key: key, fingerprint });
    }
    Ok(hosts)
}

/// A public file: not a symlink, a regular file, bounded.
pub fn read_public(path: &Path) -> Result<Vec<u8>, String> {
    use hkdfguard::admin::FileRequirements;
    use std::io::Read;
    let requirements = FileRequirements { owner: None, forbidden_mode_bits: 0, follow_symlinks: false, allow_group_read_if_root_owned: false };
    let mut file = hkdfguard::admin::open_checked(path, &requirements).map_err(|e| format!("{} can't be used: {e}", path.display()))?;
    let mut bytes = Vec::new();
    (&mut file).take(64 * 1024 + 1).read_to_end(&mut bytes).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if bytes.len() > 64 * 1024 {
        return Err(format!("{} is over 64 KiB", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const FP2: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    #[test]
    fn a_good_file_parses() {
        let hosts = parse(&format!(
            "[[hosts]]\nname = \"a-1\"\nencapsulation_key = \"k/a.ek\"\nfingerprint = \"{FP}\"\n\
             [[hosts]]\nname = \"b.2\"\nencapsulation_key = \"k/b.ek\"\nfingerprint = \"{FP2}\"\n"
        ))
        .unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].0, "a-1");
        assert_eq!(hosts[1].2, [2u8; 32]);
    }

    #[test]
    fn a_bad_file_is_refused() {
        let one = |name: &str, fp: &str| format!("[[hosts]]\nname = \"{name}\"\nencapsulation_key = \"k\"\nfingerprint = \"{fp}\"\n");
        for (text, why) in [
            (String::new(), "no hosts table"),
            ("hosts = []".to_string(), "empty"),
            (one("..", FP), "dot-dot"),
            (one("a/b", FP), "slash"),
            (one("", FP), "empty name"),
            (one(&"x".repeat(65), FP), "too long"),
            (one("a", "abc"), "short fingerprint"),
            (one("a", FP) + &one("a", FP2), "duplicate name"),
            (one("a", FP) + &one("b", FP), "duplicate fingerprint"),
            (one("a", FP) + "extra = 1\n", "unknown key"),
            (format!("[[hosts]]\nname = \"a\"\nencapsulation_key = \"k\"\nfingerprint = \"{FP}\"\nport = 1\n"), "unknown host key"),
        ] {
            assert!(parse(&text).is_err(), "{why} should be refused");
        }
    }
}
