//! hkdfguard-pipeline (ADR-0006): the pieces of the agent and its
//! command-line client that can be tested without a process: the socket
//! protocol, the hosts file, the values' associated data, the manifest,
//! and durations.
//!
//! Everything that touches the DEK is the library's
//! (`hkdfguard::admin::ProtectedDek`). This crate has no `unsafe` code.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod hosts;
#[cfg(target_os = "linux")]
pub mod manifest;
#[cfg(target_os = "linux")]
pub mod protocol;
#[cfg(target_os = "linux")]
pub mod values;

/// The environment variable `start` prints for later calls to find the agent.
pub const AGENT_VARIABLE: &str = "HKDFGUARD_PIPELINE_AGENT";

/// Default and longest agent lifetime (`start --ttl`).
pub const DEFAULT_TTL_SECONDS: u64 = 3600;
pub const MAX_TTL_SECONDS: u64 = 24 * 3600;

/// The least `RLIMIT_MEMLOCK` the agent starts with: the DEK's mapping,
/// a signing key's, and one 2 MiB protected stack at a time, with room.
pub const MIN_MEMLOCK_BYTES: u64 = 4 << 20;

/// Parses `<seconds | Ns | Nm | Nh>`, as `hkdfguard seal-dek --expires-in`.
pub fn parse_duration(text: &str) -> Option<u64> {
    let (digits, unit) = match text.as_bytes().last()? {
        b's' => (&text[..text.len() - 1], 1),
        b'm' => (&text[..text.len() - 1], 60),
        b'h' => (&text[..text.len() - 1], 3600),
        _ => (text, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() > 9 {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly 64 hex characters (either case) as 32 bytes.
pub fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_as_seal_dek_parses_them() {
        assert_eq!(parse_duration("90"), Some(90));
        assert_eq!(parse_duration("90s"), Some(90));
        assert_eq!(parse_duration("15m"), Some(900));
        assert_eq!(parse_duration("2h"), Some(7200));
        for bad in ["", "s", "1d", "-1", "1.5h", " 1", "1 h", "9999999999"] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn fingerprints_are_64_hex_characters() {
        let text = "00".repeat(31) + "fF";
        assert_eq!(parse_fingerprint(&text).unwrap()[31], 0xff);
        assert_eq!(parse_fingerprint(&text[1..]), None);
        assert_eq!(parse_fingerprint(&("g".to_string() + &text[1..])), None);
        assert_eq!(hex(&[0xab, 0x01]), "ab01");
    }
}
