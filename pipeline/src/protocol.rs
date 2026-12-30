//! The agent's socket protocol (ADR-0006 decision 5).
//!
//! One request and one response per connection. Each is one frame: a
//! 4-byte big-endian length, then that many bytes. A body is a tag byte
//! and the tag's fields, in order: `u8`, `u32` and `u64` big-endian, and
//! byte strings as a `u32` length and the bytes. Parsing is strict: an
//! unknown tag, a field past the end, an over-long string or a trailing
//! byte refuses the whole frame.
//!
//! Every frame buffer wipes itself when dropped: a request may carry a
//! secret's plaintext, and a plain-mode export response carries the DEK.

use crate::values::{Purpose, MAX_KEY_VERSION};
use hkdfguard::admin::ValueAlgorithm;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

/// The longest frame: a value's plaintext of 1 MiB, its name and the
/// framing; or a sealed export's envelopes for [`crate::hosts::MAX_HOSTS`]
/// hosts.
pub const MAX_FRAME: usize = 32 << 20;

/// The most plaintext one `encrypt` carries.
pub const MAX_VALUE_LEN: usize = 1 << 20;

/// What a client asks.
pub enum Request {
    Status,
    Encrypt {
        algorithm: ValueAlgorithm,
        purpose: Purpose,
        key_version: Option<u32>,
        /// Empty with [`Purpose::None`].
        name: String,
        plaintext: Zeroizing<Vec<u8>>,
    },
    ExportSealed {
        lifetime_seconds: u64,
        signer: Signer,
    },
    ExportPlain,
    Stop,
}

/// Who signs a sealed export.
pub enum Signer {
    /// The agent opens this signing key file itself, so the seed never
    /// crosses the socket. An absolute path.
    KeyFile(String),
    /// An external signer's public key file's bytes: the envelopes come
    /// back unsigned.
    External(Vec<u8>),
}

/// One host's envelope from a sealed export.
pub struct HostEnvelope {
    pub name: String,
    pub envelope: Vec<u8>,
    /// With an external signer: `M` and `mu`.
    pub signing_input: Option<(Vec<u8>, Vec<u8>)>,
}

/// What the agent answers.
pub enum Response {
    Error(String),
    Status { service: String, mode: String, encryptions: u64, seconds_left: u64 },
    Value(String),
    Sealed { manifest: String, hosts: Vec<HostEnvelope> },
    Plain { manifest: String, dek: Zeroizing<String> },
    Stopped,
}

// ---------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------

struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// `capacity` is reserved up front, so a body holding a secret is
    /// never reallocated (which would leave a copy behind).
    fn new(capacity: usize) -> Self {
        Writer(Zeroizing::new(Vec::with_capacity(capacity)))
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(u32::try_from(v.len()).expect("a field under 4 GiB"));
        self.0.extend_from_slice(v);
    }
}

struct Reader<'a>(&'a [u8]);

type Parse<T> = Result<T, &'static str>;

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Parse<&'a [u8]> {
        if n > self.0.len() {
            return Err("a field runs past the end of the frame");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Parse<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Parse<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Parse<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn bytes(&mut self) -> Parse<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Parse<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "a text field is not UTF-8")
    }
    fn finish(self) -> Parse<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("the frame has trailing bytes")
        }
    }
}

const STATUS: u8 = 1;
const ENCRYPT: u8 = 2;
const EXPORT_SEALED: u8 = 3;
const EXPORT_PLAIN: u8 = 4;
const STOP: u8 = 5;

const R_ERROR: u8 = 0x80;
const R_STATUS: u8 = 0x81;
const R_VALUE: u8 = 0x82;
const R_SEALED: u8 = 0x83;
const R_PLAIN: u8 = 0x84;
const R_STOPPED: u8 = 0x85;

fn algorithm_code(a: ValueAlgorithm) -> u8 {
    match a {
        ValueAlgorithm::AesGcm256 => 1,
        ValueAlgorithm::ChachaPoly => 2,
    }
}

fn algorithm_from(code: u8) -> Parse<ValueAlgorithm> {
    match code {
        1 => Ok(ValueAlgorithm::AesGcm256),
        2 => Ok(ValueAlgorithm::ChachaPoly),
        _ => Err("an unknown algorithm"),
    }
}

impl Request {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w;
        match self {
            Request::Status => {
                w = Writer::new(1);
                w.u8(STATUS);
            }
            Request::Encrypt { algorithm, purpose, key_version, name, plaintext } => {
                w = Writer::new(32 + name.len() + plaintext.len());
                w.u8(ENCRYPT);
                w.u8(algorithm_code(*algorithm));
                w.u8(purpose.code());
                match key_version {
                    Some(v) => {
                        w.u8(1);
                        w.u32(*v);
                    }
                    None => w.u8(0),
                }
                w.bytes(name.as_bytes());
                w.bytes(plaintext);
            }
            Request::ExportSealed { lifetime_seconds, signer } => {
                w = Writer::new(64 + 4096);
                w.u8(EXPORT_SEALED);
                w.u64(*lifetime_seconds);
                match signer {
                    Signer::KeyFile(path) => {
                        w.u8(1);
                        w.bytes(path.as_bytes());
                    }
                    Signer::External(public) => {
                        w.u8(2);
                        w.bytes(public);
                    }
                }
            }
            Request::ExportPlain => {
                w = Writer::new(1);
                w.u8(EXPORT_PLAIN);
            }
            Request::Stop => {
                w = Writer::new(1);
                w.u8(STOP);
            }
        }
        w.0
    }

    pub fn decode(body: &[u8]) -> Parse<Request> {
        let mut r = Reader(body);
        let request = match r.u8()? {
            STATUS => Request::Status,
            ENCRYPT => {
                let algorithm = algorithm_from(r.u8()?)?;
                let purpose = Purpose::from_code(r.u8()?).ok_or("an unknown purpose")?;
                let key_version = match r.u8()? {
                    0 => None,
                    1 => match r.u32()? {
                        v if v <= MAX_KEY_VERSION => Some(v),
                        _ => return Err("a key version no reader accepts"),
                    },
                    _ => return Err("a malformed key version"),
                };
                let name = r.string()?;
                let plaintext = r.bytes()?;
                if plaintext.len() > MAX_VALUE_LEN {
                    return Err("a value over 1 MiB");
                }
                let mut copy = Zeroizing::new(Vec::with_capacity(plaintext.len()));
                copy.extend_from_slice(plaintext);
                Request::Encrypt { algorithm, purpose, key_version, name, plaintext: copy }
            }
            EXPORT_SEALED => {
                let lifetime_seconds = r.u64()?;
                let signer = match r.u8()? {
                    1 => Signer::KeyFile(r.string()?),
                    2 => Signer::External(r.bytes()?.to_vec()),
                    _ => return Err("an unknown signer"),
                };
                Request::ExportSealed { lifetime_seconds, signer }
            }
            EXPORT_PLAIN => Request::ExportPlain,
            STOP => Request::Stop,
            _ => return Err("an unknown request"),
        };
        r.finish()?;
        Ok(request)
    }
}

impl Response {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w;
        match self {
            Response::Error(message) => {
                w = Writer::new(8 + message.len());
                w.u8(R_ERROR);
                w.bytes(message.as_bytes());
            }
            Response::Status { service, mode, encryptions, seconds_left } => {
                w = Writer::new(32 + service.len() + mode.len());
                w.u8(R_STATUS);
                w.bytes(service.as_bytes());
                w.bytes(mode.as_bytes());
                w.u64(*encryptions);
                w.u64(*seconds_left);
            }
            Response::Value(value) => {
                w = Writer::new(8 + value.len());
                w.u8(R_VALUE);
                w.bytes(value.as_bytes());
            }
            Response::Sealed { manifest, hosts } => {
                let size = hosts.iter().map(|h| 64 + h.name.len() + h.envelope.len() + h.signing_input.as_ref().map_or(0, |(m, u)| m.len() + u.len())).sum::<usize>();
                w = Writer::new(16 + manifest.len() + size);
                w.u8(R_SEALED);
                w.bytes(manifest.as_bytes());
                w.u32(u32::try_from(hosts.len()).expect("few hosts"));
                for host in hosts {
                    w.bytes(host.name.as_bytes());
                    w.bytes(&host.envelope);
                    match &host.signing_input {
                        Some((message, mu)) => {
                            w.u8(1);
                            w.bytes(message);
                            w.bytes(mu);
                        }
                        None => w.u8(0),
                    }
                }
            }
            Response::Plain { manifest, dek } => {
                w = Writer::new(16 + manifest.len() + dek.len());
                w.u8(R_PLAIN);
                w.bytes(manifest.as_bytes());
                w.bytes(dek.as_bytes());
            }
            Response::Stopped => {
                w = Writer::new(1);
                w.u8(R_STOPPED);
            }
        }
        w.0
    }

    pub fn decode(body: &[u8]) -> Parse<Response> {
        let mut r = Reader(body);
        let response = match r.u8()? {
            R_ERROR => Response::Error(r.string()?),
            R_STATUS => Response::Status { service: r.string()?, mode: r.string()?, encryptions: r.u64()?, seconds_left: r.u64()? },
            R_VALUE => Response::Value(r.string()?),
            R_SEALED => {
                let manifest = r.string()?;
                let count = r.u32()? as usize;
                if count > crate::hosts::MAX_HOSTS {
                    return Err("too many hosts");
                }
                let mut hosts = Vec::with_capacity(count);
                for _ in 0..count {
                    let name = r.string()?;
                    let envelope = r.bytes()?.to_vec();
                    let signing_input = match r.u8()? {
                        0 => None,
                        1 => Some((r.bytes()?.to_vec(), r.bytes()?.to_vec())),
                        _ => return Err("a malformed signing input"),
                    };
                    hosts.push(HostEnvelope { name, envelope, signing_input });
                }
                Response::Sealed { manifest, hosts }
            }
            R_PLAIN => {
                let manifest = r.string()?;
                let dek = r.bytes()?;
                let mut text = Zeroizing::new(String::with_capacity(dek.len()));
                text.push_str(std::str::from_utf8(dek).map_err(|_| "a DEK that is not text")?);
                Response::Plain { manifest, dek: text }
            }
            R_STOPPED => Response::Stopped,
            _ => return Err("an unknown response"),
        };
        r.finish()?;
        Ok(response)
    }
}

// ---------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------

/// Writes one frame.
pub fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).ok().filter(|&n| n as usize <= MAX_FRAME).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "frame too long")
    })?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Reads one frame into a buffer that wipes itself.
pub fn read_frame(stream: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "a frame of the wrong length"));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut body)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(request: Request) -> Request {
        Request::decode(&request.encode()).expect("decodes")
    }

    #[test]
    fn requests_round_trip() {
        match round_trip(Request::Encrypt {
            algorithm: ValueAlgorithm::ChachaPoly,
            purpose: Purpose::Cache,
            key_version: Some(7),
            name: "a:b".into(),
            plaintext: Zeroizing::new(b"secret".to_vec()),
        }) {
            Request::Encrypt { algorithm, purpose, key_version, name, plaintext } => {
                assert_eq!(algorithm, ValueAlgorithm::ChachaPoly);
                assert_eq!(purpose, Purpose::Cache);
                assert_eq!(key_version, Some(7));
                assert_eq!(name, "a:b");
                assert_eq!(&plaintext[..], b"secret");
            }
            _ => panic!("not an encrypt"),
        }
        match round_trip(Request::ExportSealed { lifetime_seconds: 600, signer: Signer::KeyFile("/k".into()) }) {
            Request::ExportSealed { lifetime_seconds: 600, signer: Signer::KeyFile(p) } => assert_eq!(p, "/k"),
            _ => panic!("not a sealed export"),
        }
        assert!(matches!(round_trip(Request::ExportPlain), Request::ExportPlain));
        assert!(matches!(round_trip(Request::Stop), Request::Stop));
        assert!(matches!(round_trip(Request::Status), Request::Status));
    }

    #[test]
    fn responses_round_trip() {
        let sealed = Response::Sealed {
            manifest: "{}".into(),
            hosts: vec![
                HostEnvelope { name: "a".into(), envelope: vec![1, 2], signing_input: None },
                HostEnvelope { name: "b".into(), envelope: vec![3], signing_input: Some((vec![4], vec![5; 64])) },
            ],
        };
        match Response::decode(&sealed.encode()).unwrap() {
            Response::Sealed { manifest, hosts } => {
                assert_eq!(manifest, "{}");
                assert_eq!(hosts.len(), 2);
                assert_eq!(hosts[1].signing_input.as_ref().unwrap().1.len(), 64);
            }
            _ => panic!(),
        }
        match Response::decode(&Response::Plain { manifest: "m".into(), dek: Zeroizing::new("QUJD".into()) }.encode()).unwrap() {
            Response::Plain { dek, .. } => assert_eq!(dek.as_str(), "QUJD"),
            _ => panic!(),
        }
    }

    #[test]
    fn malformed_frames_are_refused() {
        assert!(Request::decode(&[]).is_err());
        assert!(Request::decode(&[99]).is_err());
        assert!(Request::decode(&[STATUS, 0]).is_err(), "trailing byte");
        let mut enc = Request::Encrypt {
            algorithm: ValueAlgorithm::AesGcm256,
            purpose: Purpose::Configuration,
            key_version: None,
            name: "n".into(),
            plaintext: Zeroizing::new(vec![0; 4]),
        }
        .encode()
        .to_vec();
        enc.truncate(enc.len() - 1);
        assert!(Request::decode(&enc).is_err(), "short field");
        assert!(Request::decode(&[ENCRYPT, 3, 1, 0]).is_err(), "unknown algorithm");
        let versioned = |v: u32| {
            Request::Encrypt {
                algorithm: ValueAlgorithm::AesGcm256,
                purpose: Purpose::Configuration,
                key_version: Some(v),
                name: "n".into(),
                plaintext: Zeroizing::new(vec![0; 4]),
            }
            .encode()
        };
        assert!(Request::decode(&versioned(MAX_KEY_VERSION)).is_ok());
        assert!(Request::decode(&versioned(MAX_KEY_VERSION + 1)).is_err(), "a key version over 32 signed bits");
        // A length that runs past the end is refused, not trusted.
        assert!(Request::decode(&[ENCRYPT, 1, 1, 0, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn frames_are_bounded() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"abc").unwrap();
        assert_eq!(&read_frame(&mut &buf[..]).unwrap()[..], b"abc");
        let huge = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(read_frame(&mut &huge[..]).is_err());
        assert!(read_frame(&mut &[0u8, 0, 0, 0][..]).is_err());
    }
}
