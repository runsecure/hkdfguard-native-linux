//! What a value is bound to: its purpose, and the associated data the
//! ports bind (aead-sessions-v1 §15.3), byte for byte.

/// `--purpose`, as `hkdfguard decrypt --purpose`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `"HkdfGuard.EncryptedConfiguration:" + NAME`: encrypted
    /// configuration, pipeline output, `secrets.json`, per-file secrets.
    Configuration,
    /// `"HkdfGuard.Cache:" + NAME`.
    Cache,
    /// No AAD.
    None,
}

impl Purpose {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "configuration" => Some(Purpose::Configuration),
            "cache" => Some(Purpose::Cache),
            "none" => Some(Purpose::None),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Purpose::Configuration => "configuration",
            Purpose::Cache => "cache",
            Purpose::None => "none",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Purpose::Configuration => 1,
            Purpose::Cache => 2,
            Purpose::None => 3,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Purpose::Configuration),
            2 => Some(Purpose::Cache),
            3 => Some(Purpose::None),
            _ => None,
        }
    }

    /// The AAD for a secret `name`: the prefix and the name's UTF-8 with
    /// ASCII `a`-`z` upper-cased and every other byte unchanged. Empty
    /// for [`Purpose::None`].
    pub fn aad(self, name: &str) -> Vec<u8> {
        let prefix: &[u8] = match self {
            Purpose::Configuration => b"HkdfGuard.EncryptedConfiguration:",
            Purpose::Cache => b"HkdfGuard.Cache:",
            Purpose::None => return Vec::new(),
        };
        let mut aad = Vec::with_capacity(prefix.len() + name.len());
        aad.extend_from_slice(prefix);
        aad.extend(name.bytes().map(|b| b.to_ascii_uppercase()));
        aad
    }
}

/// Checks a secret name as `hkdfguard decrypt` does: required, non-empty,
/// for every purpose but `none`, and refused with `none`.
pub fn check_secret_name(purpose: Purpose, name: Option<&str>) -> Result<(), String> {
    match (purpose, name) {
        (Purpose::None, Some(_)) => Err("--secret-name does not go with --purpose none, whose AAD is empty".to_string()),
        (Purpose::None, None) => Ok(()),
        (_, None) => Err("missing required --secret-name <name> (or --purpose none)".to_string()),
        (_, Some("")) => Err("--secret-name must not be empty".to_string()),
        (_, Some(_)) => Ok(()),
    }
}

/// The greatest key version the ports can read: theirs is a 32-bit signed
/// integer.
pub const MAX_KEY_VERSION: u32 = i32::MAX as u32;

/// `--key-version`'s value.
pub fn parse_key_version(text: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .ok()
        .filter(|version| *version <= MAX_KEY_VERSION)
        .ok_or_else(|| format!("--key-version is a whole number from 0 to {MAX_KEY_VERSION}"))
}

/// The `enc::v<n>::` prefix the ports write before a value.
pub fn with_key_version(value: &str, key_version: Option<u32>) -> String {
    match key_version {
        Some(n) => format!("enc::v{n}::{value}"),
        None => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_aad_is_the_ports_aad() {
        assert_eq!(Purpose::Configuration.aad("ConnectionStrings:Orders"), b"HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:ORDERS");
        assert_eq!(Purpose::Cache.aad("k"), b"HkdfGuard.Cache:K");
        assert_eq!(Purpose::None.aad("ignored"), b"");
        // Only ASCII a-z changes: no Unicode case mapping.
        assert_eq!(Purpose::Cache.aad("ß-é-z"), "HkdfGuard.Cache:ß-é-Z".as_bytes());
    }

    #[test]
    fn names_are_checked_as_decrypt_checks_them() {
        assert!(check_secret_name(Purpose::Configuration, Some("x")).is_ok());
        assert!(check_secret_name(Purpose::Configuration, None).is_err());
        assert!(check_secret_name(Purpose::Cache, Some("")).is_err());
        assert!(check_secret_name(Purpose::None, Some("x")).is_err());
        assert!(check_secret_name(Purpose::None, None).is_ok());
        for p in [Purpose::Configuration, Purpose::Cache, Purpose::None] {
            assert_eq!(Purpose::from_code(p.code()), Some(p));
            assert_eq!(Purpose::from_name(p.name()), Some(p));
        }
    }

    #[test]
    fn a_key_version_no_port_can_read_is_refused() {
        assert_eq!(parse_key_version("0"), Ok(0));
        assert_eq!(parse_key_version("2147483647"), Ok(MAX_KEY_VERSION));
        for bad in ["2147483648", "4294967295", "4294967296", "-1", "", "x"] {
            assert!(parse_key_version(bad).unwrap_err().contains("2147483647"), "{bad}");
        }
    }

    #[test]
    fn a_key_version_is_the_ports_prefix() {
        assert_eq!(with_key_version("AAAA", Some(3)), "enc::v3::AAAA");
        assert_eq!(with_key_version("AAAA", None), "AAAA");
    }
}
