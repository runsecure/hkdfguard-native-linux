//! `manifest.json` (ADR-0006 decision 8): what an export made, for the
//! deployment and the audit trail. Public: it holds no secret and no
//! value, only names.

use crate::hex;

/// One value the agent encrypted.
pub struct ValueRecord {
    pub name: String,
    pub purpose: &'static str,
    pub algorithm: &'static str,
    pub key_version: Option<u32>,
}

/// One host an envelope was sealed for.
pub struct HostRecord {
    pub name: String,
    pub delivery_key_id: [u8; 32],
    pub envelope_id: [u8; 16],
    pub created_at: u64,
    pub expires_at: u64,
}

/// How the DEK left the agent.
pub enum Export {
    Sealed { signer_fingerprint: [u8; 32], signed: bool, hosts: Vec<HostRecord> },
    Plain,
}

pub struct Manifest<'a> {
    pub service: &'a str,
    pub started_at: u64,
    pub exported_at: u64,
    pub values: &'a [ValueRecord],
    pub export: Export,
}

/// A JSON string literal.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Manifest<'_> {
    pub fn to_json(&self) -> String {
        let mut j = String::from("{\n");
        j += "  \"format\": \"hkdfguard-pipeline-manifest-v1\",\n";
        j += &format!("  \"service\": {},\n", json_string(self.service));
        j += &format!("  \"started_at\": {},\n", self.started_at);
        j += &format!("  \"exported_at\": {},\n", self.exported_at);
        j += &format!("  \"value_count\": {},\n", self.values.len());
        j += "  \"values\": [";
        for (i, v) in self.values.iter().enumerate() {
            j += if i == 0 { "\n" } else { ",\n" };
            let version = v.key_version.map_or("null".to_string(), |n| n.to_string());
            j += &format!(
                "    {{ \"name\": {}, \"purpose\": \"{}\", \"algorithm\": \"{}\", \"key_version\": {version} }}",
                json_string(&v.name),
                v.purpose,
                v.algorithm
            );
        }
        j += if self.values.is_empty() { "],\n" } else { "\n  ],\n" };
        match &self.export {
            Export::Plain => {
                j += "  \"mode\": \"plain\",\n";
                j += "  \"dek_exported\": \"plaintext\"\n";
            }
            Export::Sealed { signer_fingerprint, signed, hosts } => {
                j += "  \"mode\": \"sealed\",\n";
                j += &format!("  \"signer_fingerprint\": \"{}\",\n", hex(signer_fingerprint));
                j += &format!("  \"signed\": {signed},\n");
                j += "  \"hosts\": [";
                for (i, h) in hosts.iter().enumerate() {
                    j += if i == 0 { "\n" } else { ",\n" };
                    j += &format!(
                        "    {{ \"name\": {}, \"delivery_key_id\": \"{}\", \"envelope_id\": \"{}\", \"created_at\": {}, \"expires_at\": {} }}",
                        json_string(&h.name),
                        hex(&h.delivery_key_id),
                        hex(&h.envelope_id),
                        h.created_at,
                        h.expires_at
                    );
                }
                j += "\n  ]\n";
            }
        }
        j += "}\n";
        j
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
    }

    #[test]
    fn a_manifest_names_what_was_made() {
        let values = [ValueRecord { name: "Db:\"x\"".into(), purpose: "configuration", algorithm: "aesgcm256", key_version: Some(3) }];
        let sealed = Manifest {
            service: "svc",
            started_at: 1,
            exported_at: 2,
            values: &values,
            export: Export::Sealed {
                signer_fingerprint: [0xaa; 32],
                signed: true,
                hosts: vec![HostRecord { name: "h".into(), delivery_key_id: [1; 32], envelope_id: [2; 16], created_at: 10, expires_at: 20 }],
            },
        }
        .to_json();
        assert!(sealed.contains("\"name\": \"Db:\\\"x\\\"\""), "{sealed}");
        assert!(sealed.contains("\"envelope_id\": \"02020202020202020202020202020202\""));
        assert!(sealed.contains("\"key_version\": 3"));
        let plain = Manifest { service: "svc", started_at: 1, exported_at: 2, values: &[], export: Export::Plain }.to_json();
        assert!(plain.contains("\"values\": [],"), "{plain}");
        assert!(plain.contains("\"dek_exported\": \"plaintext\""));
    }
}
