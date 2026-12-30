//! The library's own version, as an ELF note the language bindings read
//! before they load it.
//!
//! The bindings refuse a library older than they support. The package
//! manager's record says which package is installed, not which file is
//! there, and there is no record at all of a library copied from the
//! container overlay image or unpacked from the standalone tarball. The
//! note is in the file itself, so it answers for whichever file is about to
//! be loaded.
//!
//! The format is a contract with every binding; `cargo test` pins its bytes.
//! In section `.note.hkdfguard`, which the linker puts in a `PT_NOTE`
//! segment, all integers little-endian:
//!
//! ```text
//! offset  size  field
//! 0       4     name size   (10)
//! 4       4     version size (N: the text's length, without the padding)
//! 8       4     note type   (1 = version)
//! 12      12    name        ("HKDFGuard", NUL-terminated, zero-padded to 4)
//! 24      N     version     (ASCII, no NUL: Cargo.toml's `version`,
//!                            major.minor.patch, then optionally `-` and a
//!                            pre-release)
//! 24+N          zero padding to 4
//! ```
//!
//! It is a statement by the file about itself, not proof of anything:
//! whoever can replace the file can write any note. The bindings' path and
//! ownership checks are what keep it from being replaced.
//!
//! packaging/check-shipped-binary.sh refuses a shared library without it.

const VERSION: &[u8] = env!("CARGO_PKG_VERSION").as_bytes();

const NOTE_TYPE_VERSION: u32 = 1;

/// The version's length, rounded up to the 4 bytes notes are padded to.
const PADDED: usize = VERSION.len().next_multiple_of(4);

#[repr(C, align(4))]
struct VersionNote {
    name_size: u32,
    version_size: u32,
    note_type: u32,
    name: [u8; 12],
    version: [u8; PADDED],
}

const fn padded_version() -> [u8; PADDED] {
    let mut out = [0; PADDED];
    let mut i = 0;
    while i < VERSION.len() {
        out[i] = VERSION[i];
        i += 1;
    }
    out
}

// `used`: nothing in the library refers to it, so the compiler would drop it.
#[used]
#[cfg_attr(target_os = "linux", link_section = ".note.hkdfguard")]
static VERSION_NOTE: VersionNote = VersionNote {
    name_size: 10u32.to_le(),
    version_size: (VERSION.len() as u32).to_le(),
    note_type: NOTE_TYPE_VERSION.to_le(),
    name: *b"HKDFGuard\0\0\0",
    version: padded_version(),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_note_has_the_bytes_the_bindings_read() {
        let mut expected = Vec::new();
        expected.extend_from_slice(&10u32.to_le_bytes());
        expected.extend_from_slice(&(VERSION.len() as u32).to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(b"HKDFGuard\0\0\0");
        expected.extend_from_slice(VERSION);
        while expected.len() % 4 != 0 {
            expected.push(0);
        }
        // SAFETY: a repr(C) static of integers and byte arrays, without
        // padding between or after its fields: every byte is initialized.
        let actual = unsafe {
            std::slice::from_raw_parts((&raw const VERSION_NOTE).cast::<u8>(), size_of::<VersionNote>())
        };
        assert_eq!(actual, expected);
    }

    // What the bindings parse: three numbers, then nothing or a pre-release.
    #[test]
    fn the_version_is_one_the_bindings_can_read() {
        let text = std::str::from_utf8(VERSION).unwrap();
        let (numbers, pre_release) = text.split_once('-').map_or((text, None), |(n, p)| (n, Some(p)));
        let numbers: Vec<u16> = numbers.split('.').map(|n| n.parse().unwrap()).collect();
        assert_eq!(numbers.len(), 3);
        if let Some(p) = pre_release {
            assert!(!p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        }
    }
}
