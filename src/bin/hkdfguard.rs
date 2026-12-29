//! CLI tool for setting up a service's persistent KEK, wrapping DEKs and
//! secrets under it, and retiring a KEK. Four subcommands, deliberately
//! separate:
//!
//! - `provision` -- ensure a KEK exists for a service, and print its
//!   fingerprint. With `retire`, the only place the setup calls
//!   (`hkdfguard_kek_exists`, `hkdfguard_create_kek`,
//!   `hkdfguard_kek_fingerprint`) are made. They are deliberately slow (see
//!   the library's setup-call latency floor) and meant to run once, at
//!   deployment time.
//! - `retire` -- permanently delete a service's KEK, given the fingerprint
//!   `provision` printed for it. TPM2 and PKCS#11 only (see
//!   `admin::retire_kek`); it goes through the library's Rust-only admin
//!   API, the one deliberate exception to the C-ABI-only rule below, so
//!   that no application linking the shared library through its C ABI can
//!   delete a KEK. A Rust program depending on the crate could call it
//!   too; what stops it is the API's own checks (root only under the
//!   production model, and the exact fingerprint), not reachability.
//! - `wrap` -- wrap a caller-supplied Data Encryption Key (DEK) under the
//!   service's KEK and write the wrapped payload to a file. It never
//!   creates a KEK: if none is provisioned, it fails and says to run
//!   `provision`. That keeps the fast, repeatable operation free of the
//!   setup calls, and makes "the KEK is missing" a loud, specific error
//!   instead of something quietly fixed on the fly.
//! - `protect` -- `wrap` for a secret (a password, 1 to 256 bytes), bound
//!   to a `--secret-name` that must be given again to unwrap it (see
//!   `hkdfguard_wrap_secret`). Written to a key file exactly as `wrap`
//!   writes one, for `hkdfguard_open_secret_file`, or with `--stdout`
//!   printed as base64 for the caller to store -- in which case nothing on
//!   disk is checked, and whoever stores it must keep it writable only by
//!   root or a deployer: anyone who can replace a payload, and can wrap
//!   under the service's KEK, can substitute a secret they know. The
//!   secret is read as is (one trailing newline ignored), or as base64
//!   with `--base64`, from `--secret-stdin` or `--secret-file`, under the
//!   same rules as the DEK below.
//!
//! ## Security model
//!
//! Under the library's production security model (the default; see
//! `hkdfguard_security_model`) the three duties are split:
//!
//! - **Security admin** -- `provision` and `retire`: root only. The library
//!   itself refuses to create a KEK, or retire one, for anyone else.
//! - **Deployment admin** -- `wrap`, and `protect --key-file-path`: root, or a *deployer* (a direct member
//!   of `hkdfguard-deployers`, or of a group the policy lists in
//!   `deployer_groups`). Only their key files are trusted by
//!   `hkdfguard_open_file`, so `wrap` refuses anyone else before reading
//!   the DEK, and checks the key file's folders against the library's own
//!   rule (`admin::first_untrusted_dir`, under `admin::key_file_writer_trust`).
//! - **Application** -- unwraps, through the library; it cannot persist a
//!   key file its own service would accept.
//!
//! Under the developer model none of this applies, as before.
//!
//! `provision` and `wrap` call into the `hkdfguard` library through its stable C ABI, the
//! same interface any other-language caller uses -- this tool takes no
//! shortcut through the library's internal Rust types.
//!
//! The KEK's `service` identity is exactly the caller-supplied
//! `--service-name`; there is no further structure to it.
//!
//! Usage:
//! ```text
//! hkdfguard provision --service-name|-sn <name>
//!
//! hkdfguard retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>
//!
//! hkdfguard wrap \
//!     --key-file-path|-kf <path> \
//!     --service-name|-sn <name> \
//!     (--dek-stdin | --dek-file <path>) \
//!     [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]
//!
//! hkdfguard protect \
//!     --service-name|-sn <name> --secret-name|-sid <name> \
//!     (--secret-stdin | --secret-file <path>) [--base64] \
//!     [--fingerprint|-fp <64 hex chars>] \
//!     (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout)
//! ```
//!
//! ## Supplying the DEK
//!
//! The DEK is base64 (of exactly 32 raw bytes) and is read either from
//! standard input or from a file. It is deliberately **not** accepted as a
//! command-line argument: argv is world-readable through
//! `/proc/<pid>/cmdline` for the life of the process, so every DEK ever
//! deployed would be exposed to any process running as the same user. It
//! is deliberately not read from an environment variable either, for the
//! same reason applied to `/proc/<pid>/environ` -- which is additionally
//! inherited by every child process (this matches the reasoning already
//! applied to the PKCS#11 PIN; see `src/provider/pkcs11.rs`).
//!
//! ```text
//! # stdin -- printf is a shell builtin, so nothing reaches argv
//! printf '%s' "$DEK_B64" | hkdfguard wrap -kf key.bin -sn svc --dek-stdin
//!
//! # file -- e.g. a Kubernetes/Vault secret mount or a systemd credential
//! hkdfguard wrap -kf key.bin -sn svc --dek-file "$CREDENTIALS_DIRECTORY/dek"
//! ```
//!
//! A `--dek-file` must be a regular file, must not be a symlink, must be
//! owned by root or by this process's user, and must grant no access to
//! group or others (e.g. mode `0400`/`0600`). Its folder, and every folder
//! above it up to `/`, must be a real folder (no symbolic links), owned by
//! root or this process's user, and not writable by group or others --
//! sticky ones such as `/tmp` included -- unless it is sticky and on a read-only mount
//! (see [`require_private_dek_folder`]). A single trailing newline
//! (optionally CRLF) is ignored on both paths.
//!
//! What this tool cannot fix: if the *caller* puts the DEK in an
//! environment variable, or pipes it with a non-builtin `echo` (argv
//! again), the exposure moves upstream. Whatever drives this tool has to
//! avoid both.
//!
//! ## Overwriting
//!
//! The key file's folder must be a real folder at the path spelled: no
//! symbolic link anywhere above the file (see [`require_real_folder`]),
//! checked before the DEK is read and again on the open descriptor. Nor
//! may that folder, or any folder above it up to `/`, be writable by group
//! or others -- sticky folders such as `/tmp`, `/var/tmp` and `/dev/shm`
//! included (see [`require_unshared_folder`]): the library refuses to read
//! a key file under one, so `wrap` refuses to write it there, also before
//! the DEK is read. Under the developer model only the folders' modes are
//! checked, not who owns them: `wrap` may run as root into a folder the
//! application's account owns. Under the production model the library's
//! answer for each folder's owner and group decides, as it will when the
//! key file is read.
//!
//! A key file is never written in place. The wrap is completed in memory
//! first; the payload is then written to a hidden temporary file in the
//! key file's folder, synced, and only then given its real name -- by a
//! hard link that fails if the name is taken, or, with `--force`, by a
//! `rename(2)` over the existing file, which replaces it in one step (see
//! [`stage_key_file`] and [`publish_key_file`]). So any failure -- no KEK
//! provisioned, provider unavailable, bad DEK input, a full disk, a folder
//! that refuses the write -- leaves the key file that was already there
//! exactly as it was, and never a partial one.
//!
//! The file `--force` replaced is then securely overwritten through a
//! descriptor opened, and checked, before the rename (see
//! [`open_for_shredding`]); a file with more than one hard link is refused
//! up front, and one that turns out to still have a name afterwards is
//! left alone. One this account may not write to is replaced without being
//! overwritten, and the tool warns that it wasn't (see [`OldKeyFile`]).
//! The overwrite is a best-effort measure against a plain read
//! of the disk: it cannot guarantee erasure on copy-on-write or
//! log-structured filesystems (e.g. btrfs, ZFS), or on flash storage doing
//! wear-leveling remaps, where the original blocks may still exist
//! elsewhere.

use base64ct::{Base64, Encoding as _};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::raw::c_int;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroize;
use hkdfguard::admin::{DEPLOYERS_GROUP, OVER_BROAD_GROUPS};
use hkdfguard::{
    admin, harden_flags, hkdfguard_create_kek, hkdfguard_harden_process_with_flags, hkdfguard_kek_exists,
    hkdfguard_decrypt, hkdfguard_kek_fingerprint, hkdfguard_open_file, hkdfguard_security_model, hkdfguard_wrap_dek, hkdfguard_wrap_secret,
    status,
};

// rw-------: the owning deployment user only. The payload is ciphertext,
// but anyone who can both read it and reach the provider (a `tss` group
// member, on a TPM host) can unwrap it, so group read is not the default.
// A deployment that wants a group to read it grants that deliberately.
const KEY_FILE_MODE: u32 = 0o600;
// With --group: rw-r-----, the owner plus that one group, read-only. The
// Windows tool's --group grants the same (owner read/write, the group read).
const KEY_FILE_GROUP_MODE: u32 = 0o640;

// Groups --group refuses are the library's OVER_BROAD_GROUPS (the ones it
// refuses as deployer groups too): each covers essentially every account on
// a typical host, or the host's administrators or log readers -- granting
// one read access is no narrower than world-readable for this purpose.
// Matched by resolved gid, so a numeric gid can't dodge the list. gid 0 and
// the overflow gid 65534 are refused whatever their names.

// hkdfguard_security_model's value for the production model.
const SECURITY_MODEL_PRODUCTION: c_int = 0;

// Number of (all-zero pass, random pass) rounds `shred_replaced` runs on
// the file `--force` replaced -- 2 passes per round, so this yields 8 total
// overwrites as specified.
const SECURE_DELETE_ROUNDS: usize = 4;

const PROGRAM_NAME: &str = "hkdfguard";
const DEK_LEN: usize = 32;
// Mirrors the library's own cap (see cstr_to_service in src/lib.rs) so this
// tool can give a specific, immediate error instead of relying on the
// library's generic INVALID_ARGUMENT.
const MAX_SERVICE_LEN: usize = 128;
// Generous starting capacity for the wrapped payload -- see
// hkdfguard_wrap_dek's own doc comment ("at most a few hundred bytes").
// Retried once at the library-reported size on BUFFER_TOO_SMALL, so this
// only needs to be a reasonable common case, not an absolute upper bound.
const INITIAL_WRAPPED_CAPACITY: usize = 512;
// Upper bound on the DEK input read from stdin or a file. Base64 of 32
// bytes is 44 characters; this leaves room for a trailing newline (or
// CRLF) and nothing more, so a wrong file fails fast instead of being
// slurped into memory.
const MAX_DEK_INPUT_LEN: usize = 64;
// Room to base64-decode any accepted input: base64 decodes 4 characters
// to at most 3 bytes, and `decode_slice` checks against that estimate.
const MAX_DECODED_LEN: usize = MAX_DEK_INPUT_LEN / 4 * 3;
// `protect`'s limits, mirroring the library's (HKDFGUARD_SECRET_MAX_LEN,
// HKDFGUARD_SECRET_NAME_MAX_LEN), so the tool can say exactly what is wrong.
const SECRET_MAX_LEN: usize = 256;
const SECRET_NAME_MAX_LEN: usize = 64;
// Upper bound on `protect`'s input: a UTF-8 byte-order mark, base64 of the
// longest secret (344 characters; the raw secret is shorter), and a CRLF.
const MAX_SECRET_INPUT_LEN: usize = 3 + SECRET_MAX_LEN.div_ceil(3) * 4 + 2;
const MAX_SECRET_DECODED_LEN: usize = MAX_SECRET_INPUT_LEN / 4 * 3;
// HKDFGUARD_WRAPPED_MAX_LEN: room for any DEK payload (`rewrap` reads one,
// and is given the new one, in a buffer this size).
const MAX_PAYLOAD_LEN: usize = 284;
// Room for any wrapped secret (HKDFGUARD_SECRET_WRAPPED_MAX_LEN is 510):
// every secret is padded to the same size, so no retry is ever needed.
const INITIAL_SECRET_WRAPPED_CAPACITY: usize = 512;
const TERMINAL_SECRET_MESSAGE: &str = "refusing to read the secret from an interactive terminal, where it would be \
                                       echoed and kept in the scrollback; pipe it in instead, e.g. \
                                       printf '%s' \"$SECRET\" | hkdfguard protect ... --secret-stdin";
// Mode bits that must be clear on a --dek-file: no access at all for
// group or others.
const FORBID_GROUP_OTHER_ACCESS: u32 = 0o077;
// Any DEK input that isn't strict, padded, standard base64 -- the Windows
// tool's wording. Deliberately fixed: it names no character, offset or bit
// pattern, so a mistyped DEK never puts part of itself into a log.
const INVALID_BASE64_DEK_MESSAGE: &str =
    "the DEK input is not valid base64 (standard alphabet, padded, at most one trailing newline)";
// Refusing to read the DEK from an interactive terminal -- the Windows
// tool's wording.
const TERMINAL_DEK_MESSAGE: &str = "refusing to read the DEK from an interactive terminal, where it would be \
                                    echoed and kept in the scrollback; pipe it in instead, e.g. \
                                    printf '%s' \"$DEK_B64\" | hkdfguard wrap ... --dek-stdin";
// Refusing UTF-16 DEK input -- the Windows tool's wording.
const UTF16_DEK_MESSAGE: &str = "the DEK input is UTF-16 encoded; send it as ASCII or UTF-8 base64 text \
                                 (in PowerShell, set [Console]::OutputEncoding or $OutputEncoding to UTF-8)";

// Where the base64 DEK, or `protect`'s secret, is read from. Never argv,
// never the environment -- see this file's header comment.
#[derive(Debug, PartialEq, Eq)]
enum DekSource {
    Stdin,
    File(String),
    // The DEK arrives in a signed, ML-KEM-encrypted envelope
    // (docs/specs/dek-delivery-v1.md), or `protect`'s secret in a sealed
    // secret (docs/specs/secret-delivery-v1.md), read as raw bytes. The
    // library opens it; this program never sees what is inside.
    EnvelopeStdin,
    EnvelopeFile(String),
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Provision {
        service_name: String,
    },
    Wrap {
        key_file_path: String,
        service_name: String,
        dek_source: DekSource,
        force: bool,
        // --group: who besides the owner may read the key file. None: no one.
        group: Option<String>,
        // --fingerprint: the KEK the operator recorded at provision time.
        // When set, nothing is written unless the payload was sealed to it.
        expected_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
    },
    Retire {
        service_name: String,
        // --fingerprint: the KEK the operator means to delete, as printed
        // by `provision`. Nothing is deleted unless the KEK matches it.
        fingerprint: [u8; FINGERPRINT_LEN],
    },
    // Re-wraps a key file in place under the service's current KEK
    // (docs/specs/aead-sessions-v1.md §17.6).
    Rewrap {
        key_file_path: String,
        service_name: String,
        fingerprint: Option<[u8; FINGERPRINT_LEN]>,
    },
    Decrypt(DecryptArgs),
    // Envelope delivery (docs/specs/dek-delivery-v1.md §8).
    DeliveryKeyCreate {
        service_name: String,
        public_key_out: String,
    },
    DeliveryKeyRotate {
        service_name: String,
        public_key_out: String,
    },
    DeliveryKeyRetire {
        service_name: String,
        fingerprint: [u8; FINGERPRINT_LEN],
    },
    // Read-only: the public key the service already has.
    DeliveryKeyShow {
        service_name: String,
        // --previous: the key a rotation kept, not the current one.
        previous: bool,
        // --public-key-out <path>, or None for --stdout (base64).
        public_key_out: Option<String>,
    },
    DeliverySignerFingerprint {
        public_key: String,
        service_name: Option<String>,
    },
    SignerKeyCreate {
        private_key_out: String,
        public_key_out: String,
    },
    // Boxed: with its three paths, a duration and a fingerprint it is far
    // larger than any other command.
    SealDek(Box<SealDekArgs>),
    AttachSignature {
        envelope: String,
        signature: String,
        out: String,
    },
    Protect {
        service_name: String,
        // --secret-name: bound into the wrapping key's label; needed again
        // to unwrap.
        secret_name: String,
        source: DekSource,
        // --base64: the input is base64 of the secret, not the secret itself.
        base64: bool,
        output: ProtectOutput,
        expected_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
    },
}

// `seal-dek` (docs/specs/dek-delivery-v1.md §8.6): one DEK, sealed into an
// envelope for one service on one host.
#[derive(Debug, PartialEq, Eq)]
struct SealDekArgs {
    service_name: String,
    // --to: the host's encapsulation key file.
    to: String,
    // --to-fingerprint: what the pipeline pinned for that key.
    to_fingerprint: [u8; FINGERPRINT_LEN],
    // --expires-in, in seconds.
    lifetime_seconds: u64,
    dek_source: DekSource,
    out: String,
    signing: SealSigning,
}

// Who signs the envelope `seal-dek` writes.
#[derive(Debug, PartialEq, Eq)]
enum SealSigning {
    // --sign-key: this signing key file.
    Key(String),
    // --unsigned: a signer outside the tool. The envelope is written
    // unsigned, with both forms of what that signer signs.
    External { signer_public_key: String, message_out: String, mu_out: String },
}

// `decrypt` (docs/specs/aead-sessions-v1.md §15): one value, decrypted
// through hkdfguard_decrypt with a key file's DEK.
#[derive(Debug, PartialEq, Eq)]
struct DecryptArgs {
    key_file_path: String,
    service_name: String,
    algorithm: c_int,
    value: ValueSource,
    aad: DecryptAad,
    output: OutputMode,
}

// Where the encrypted value comes from. Unlike a DEK, it may be an
// argument: it is ciphertext.
#[derive(Debug, PartialEq, Eq)]
enum ValueSource {
    Arg(String),
    Stdin,
    File(String),
}

// The AAD, as the ports bind it (§15.3), or given outright.
#[derive(Debug, PartialEq, Eq)]
enum DecryptAad {
    Purpose { prefix: &'static str, secret_name: String },
    Empty,
    Hex(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum OutputMode {
    Text,
    Raw,
    Base64,
}

// The CLI's own failure categories (§15.6): stable stems tests match on
// every platform.
const VALUE_MALFORMED: &str = "value is not a valid encrypted value";
const PLAINTEXT_NOT_TEXT: &str = "plaintext is not printable text; use --raw or --base64";
// Most text a value may be, from stdin or a file.
const MAX_VALUE_INPUT_LEN: usize = 1 << 20;

// Where `protect` puts the wrapped secret: exactly one, always explicit.
#[derive(Debug, PartialEq, Eq)]
enum ProtectOutput {
    // --key-file-path: a key file, written as `wrap` writes one, for
    // hkdfguard_open_secret_file.
    KeyFile {
        key_file_path: String,
        force: bool,
        group: Option<String>,
    },
    // --stdout: base64 on stdout, for the caller to store.
    Stdout,
}

// A KEK fingerprint: a fixed HMAC output of the KEK (see crypto.rs).
const FINGERPRINT_LEN: usize = 32;

enum ParseOutcome {
    Run(Command),
    Help,
}

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 {PROGRAM_NAME} provision --service-name|-sn <name>\n\
         \x20 {PROGRAM_NAME} wrap --key-file-path|-kf <path> --service-name|-sn <name>\n\
         \x20      (--dek-stdin | --dek-file <path> | --dek-envelope-stdin | --dek-envelope-file <path>)\n\
         \x20      [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]\n\
         \x20 {PROGRAM_NAME} protect --service-name|-sn <name> --secret-name|-sid <name>\n\
         \x20      ((--secret-stdin | --secret-file <path>) [--base64]\n\
         \x20       | --secret-envelope-stdin | --secret-envelope-file <path>) [--fingerprint|-fp <64 hex chars>]\n\
         \x20      (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout)\n\
         \x20 {PROGRAM_NAME} rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <64 hex chars>]\n\
         \x20 {PROGRAM_NAME} retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>\n\
         \x20 {PROGRAM_NAME} decrypt --key-file-path|-kf <path> --service-name|-sn <name> --algorithm|-alg <aesgcm256|chachapoly>\n\
         \x20      (--value|-v <base64> | --value-stdin | --value-file <path>)\n\
         \x20      (--secret-name|-sid <name> [--purpose configuration|cache] | --purpose none | --aad-hex <hex>)\n\
         \x20      [--raw | --base64]\n\
         \x20 {PROGRAM_NAME} delivery-key create|rotate --service-name|-sn <name> --public-key-out <path>\n\
         \x20 {PROGRAM_NAME} delivery-key retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>\n\
         \x20 {PROGRAM_NAME} delivery-key show --service-name|-sn <name> (--public-key-out <path> | --stdout) [--previous]\n\
         \x20 {PROGRAM_NAME} delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]\n\
         \x20 {PROGRAM_NAME} signer-key create --private-key-out <path> --public-key-out <path>\n\
         \x20 {PROGRAM_NAME} seal-dek --service-name|-sn <name> --to <encapsulation-key-file> --to-fingerprint <64 hex chars>\n\
         \x20      --expires-in <seconds | Ns | Nm | Nh> (--dek-stdin | --dek-file <path>) --out <path>\n\
         \x20      (--sign-key <signing-key-file>\n\
         \x20       | --unsigned --signer-public-key <path> --message-out <path> --mu-out <path>)\n\
         \x20 {PROGRAM_NAME} attach-signature --envelope <unsigned-envelope-file> --signature <path> --out <path>\n\
         \n\
         provision  ensures a KEK exists for the service, and prints its fingerprint: record\n\
         \x20          it. Run once, at deployment time; with retire, the only commands that\n\
         \x20          make the (deliberately slow) setup calls.\n\
         wrap       wraps a DEK under the service's existing KEK and writes the payload to\n\
         \x20          --key-file-path, readable by its owner only, or also by --group's\n\
         \x20          members (mode 0640). Fails if the KEK has not been provisioned.\n\
         \x20          Prints the fingerprint of the KEK it wrapped under; with --fingerprint,\n\
         \x20          writes nothing unless that is the KEK given.\n\
         rewrap     re-wraps a key file in place under the service's current KEK: the same\n\
         \x20          DEK, with the same creation time, in a new payload, for moving a\n\
         \x20          service to a new KEK. Not DEK rotation. Fails, changing nothing, if\n\
         \x20          the file is already under the current KEK, unless --fingerprint names\n\
         \x20          it; with --fingerprint, re-wraps only to that KEK. The file keeps its\n\
         \x20          owner and group, and its mode less group write and any access for\n\
         \x20          others; it is replaced atomically. Retiring a KEK makes every payload\n\
         \x20          under it unrecoverable: the two fingerprints rewrap prints must differ.\n\
         protect    wraps a secret (a password, 1 to 256 bytes) under the service's existing\n\
         \x20          KEK, bound to --secret-name (lowercase letters, digits, '.', '_', '-'),\n\
         \x20          which must be given again to unwrap it. Writes it to --key-file-path as\n\
         \x20          wrap does (for hkdfguard_open_secret_file), or prints it as base64 with\n\
         \x20          --stdout: then store it where only root or a deployer can write. The\n\
         \x20          secret is read as is (one trailing newline ignored), or as base64 with\n\
         \x20          --base64 -- needed for a binary secret or one ending in a newline.\n\
         \x20          --secret-envelope-* takes a secret sealed by hkdfguard-pipeline\n\
         \x20          seal-secret instead: signed, encrypted to this host's delivery key,\n\
         \x20          accepted once, and only until it expires or is older than the policy\n\
         \x20          allows.\n\
         retire     permanently deletes the service's KEK, only if its fingerprint is the\n\
         \x20          one given; every DEK wrapped under it becomes unrecoverable. TPM2 and\n\
         \x20          PKCS#11 only.\n\
         decrypt    decrypts one value written by hkdfguard_encrypt or by a .NET, Go, Java,\n\
         \x20          Node or Python port, and prints the plaintext (then a newline; --raw:\n\
         \x20          the exact bytes; --base64: base64 of them). The value is bare base64:\n\
         \x20          strip an enc::v<n>:: prefix first. The AAD is the ports' own:\n\
         \x20          \"HkdfGuard.EncryptedConfiguration:\" (--purpose configuration, the\n\
         \x20          default) or \"HkdfGuard.Cache:\" (--purpose cache) plus the secret name,\n\
         \x20          ASCII letters upper-cased. Needs only what the application needs: to\n\
         \x20          read the key file and reach the provider.\n\
         \n\
         Delivering a DEK in an envelope: the DEK is encrypted to an ML-KEM-1024 key\n\
         this host holds for the service and signed with an ML-DSA-87 key the policy\n\
         pins, so no plaintext DEK travels. wrap --dek-envelope-* verifies the signature\n\
         before any key is touched, and wraps the DEK as it wraps a plaintext one.\n\
         delivery-key     (host, root) create makes the service's delivery key, or returns\n\
         \x20                the one it has: it writes the public key to --public-key-out and\n\
         \x20                prints its fingerprint, which the pipeline pins. rotate makes a new\n\
         \x20                current key and keeps the old one accepted until retire removes it.\n\
         \x20                show reveals the public key the service already has, changing\n\
         \x20                nothing: to --public-key-out (the fingerprint on stdout), or with\n\
         \x20                --stdout as base64. It needs only read access to the delivery\n\
         \x20                directory (root, or its group), no KEK and no provider.\n\
         delivery-signer  fingerprint prints a signer public key's fingerprint; with\n\
         \x20                --service-name, the line to add to the policy's\n\
         \x20                [delivery.pinned_signers].\n\
         signer-key       (pipeline) create makes an ML-DSA-87 key pair. Use it for delivery\n\
         \x20                envelopes and nothing else.\n\
         seal-dek         (pipeline) seals a DEK into an envelope for one service on one host.\n\
         \x20                With --unsigned it writes the envelope unsigned, and the message\n\
         \x20                and its 64-byte mu for a KMS or HSM to sign (ML-DSA-87, pure, empty\n\
         \x20                context).\n\
         attach-signature (pipeline) checks such a signature and completes the envelope, or\n\
         \x20                the sealed secret, that --envelope names.\n\
         The pipeline commands need no policy, provider or KEK.\n\
         \n\
         Under the production security model (the default), provision and retire need\n\
         root, and wrap, rewrap and protect --key-file-path need root or a member of\n\
         {DEPLOYERS_GROUP} (or of a group the policy lists in deployer_groups): the\n\
         library trusts only their key files.\n\
         \n\
         The DEK is base64 of exactly 32 bytes, read from stdin or a file -- never\n\
         from a command-line argument or an environment variable, both of which are\n\
         readable by other processes of the same user.\n\
         \n\
         Examples:\n\
         \x20 {PROGRAM_NAME} provision -sn svc\n\
         \x20 printf '%s' \"$DEK_B64\" | {PROGRAM_NAME} wrap -kf key.bin -sn svc --dek-stdin\n\
         \x20 {PROGRAM_NAME} wrap -kf key.bin -sn svc --dek-file \"$CREDENTIALS_DIRECTORY/dek\"\n\
         \x20 {PROGRAM_NAME} wrap -kf key.bin -sn svc --dek-envelope-file dek.envelope\n\
         \x20 printf '%s' \"$PASS\" | {PROGRAM_NAME} protect -sn svc -sid ssl.certificate --secret-stdin -kf cert.pass\n\
         \x20 {PROGRAM_NAME} protect -sn svc -sid vault.password --secret-file /run/secrets/vault --stdout\n\
         \x20 {PROGRAM_NAME} protect -sn svc -sid ssl.certificate --secret-envelope-file ssl.certificate.sealed -kf cert.pass\n\
         \x20 {PROGRAM_NAME} rewrap -kf key.bin -sn svc\n\
         \x20 {PROGRAM_NAME} decrypt -kf key.bin -sn svc -alg aesgcm256 -sid ConnectionStrings:Db -v \"${{VALUE#enc::v*::}}\"\n\
         \x20 printf '%s' \"$VALUE\" | {PROGRAM_NAME} decrypt -kf key.bin -sn svc -alg chachapoly --purpose none --value-stdin --raw"
    );
}

// The value after a flag that takes one: present, non-empty, and not
// starting with "-". Without that last rule a forgotten value swallows the
// next flag: `wrap -kf --force ...` would write a key file named "--force"
// and silently drop --force. Flags themselves (-sn, -kf, -g, ...) are
// unaffected; only what is consumed as a value is checked. No legitimate
// value starts with "-": service names and groups can't, and a path can be
// written ./-name. `long_name` is the flag's long form, for the messages.
fn take_value(arg: &str, long_name: &str, args: &mut impl Iterator<Item = String>) -> Result<String, String> {
    let value = args.next().ok_or_else(|| format!("{arg} requires a value"))?;
    if value.is_empty() {
        return Err(format!("{long_name} must not be empty"));
    }
    if value.starts_with('-') {
        if long_name == "--value" {
            // An encrypted value is never echoed, even one that can't be
            // one (spec 15.2): no valid value starts with "-".
            return Err(format!(
                "{arg} requires a value, but the next argument starts with \"-\", which no encrypted value does \
                 (the standard base64 alphabet has no \"-\")"
            ));
        }
        return Err(format!(
            "{arg} requires a value, but the next argument is {value:?}; a value can't start with \"-\" (write a path like that as ./{value})"
        ));
    }
    Ok(value)
}

// Parses `--service-name|-sn <value>` when `arg` is that flag; the shared
// piece of both subcommands' argument loops.
fn take_service_name(arg: &str, args: &mut impl Iterator<Item = String>) -> Result<String, String> {
    take_value(arg, "--service-name", args)
}

// Stores a flag's value, refusing a second one rather than letting the last
// win: `-kf a.key ... -kf b.key` is ambiguous about which file the operator
// meant, and silently picking one is how the wrong key file gets written or
// the wrong service's KEK gets used. `flag` is the flag's long name.
fn set_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("give {flag} at most once"));
    }
    *slot = Some(value);
    Ok(())
}

// The command line as UTF-8 strings, or the (1-based) position of the
// first argument that isn't valid UTF-8 -- reported as a usage error
// rather than the panic `std::env::args()` raises.
fn utf8_args(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Vec<String>, String> {
    args.enumerate()
        .map(|(i, a)| a.into_string().map_err(|_| format!("argument {i} is not valid UTF-8")))
        .collect()
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut args = args.skip(1); // skip argv[0]

    let subcommand = match args.next() {
        None => {
            return Err(format!(
                "missing subcommand: expected `provision`, `wrap`, `rewrap`, `protect`, `retire` or `decrypt`, or {DELIVERY_COMMANDS}"
            ))
        }
        Some(s) if s == "--help" || s == "-h" || s == "help" => return Ok(ParseOutcome::Help),
        Some(s) => s,
    };

    match subcommand.as_str() {
        "provision" => parse_provision(&mut args),
        "wrap" => parse_wrap(&mut args),
        "retire" => parse_retire(&mut args),
        "rewrap" => parse_rewrap(&mut args),
        "protect" => parse_protect(&mut args),
        "decrypt" => parse_decrypt(&mut args),
        "delivery-key" => parse_delivery_key(&mut args),
        "delivery-signer" => parse_delivery_signer(&mut args),
        "signer-key" => parse_signer_key(&mut args),
        "seal-dek" => parse_seal_dek(&mut args),
        "attach-signature" => parse_attach_signature(&mut args),
        other => Err(format!(
            "unknown subcommand {other:?}: expected `provision`, `wrap`, `rewrap`, `protect`, `retire` or `decrypt`, or {DELIVERY_COMMANDS}"
        )),
    }
}

// The envelope-delivery subcommands, for the two messages above.
const DELIVERY_COMMANDS: &str =
    "a delivery command (`delivery-key`, `delivery-signer`, `signer-key`, `seal-dek`, `attach-signature`)";

fn parse_provision(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut service_name: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--key-file-path" | "-kf" | "--dek-stdin" | "--dek-file" | "--dek-envelope-stdin" | "--dek-envelope-file" | "--force"
            | "-f" | "--group" | "-g" => {
                return Err(format!("{arg} is not valid for `provision`; it belongs to `wrap`"))
            }
            other => return Err(format!("unrecognized argument for `provision`: {other}")),
        }
    }

    let service_name = service_name.ok_or("provision: missing required --service-name|-sn")?;
    Ok(ParseOutcome::Run(Command::Provision { service_name }))
}

fn parse_retire(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut service_name: Option<String> = None;
    let mut fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--fingerprint" | "-fp" => {
                let value = take_value(&arg, "--fingerprint", args)?;
                set_once(&mut fingerprint, "--fingerprint", parse_fingerprint_hex(&value)?)?;
            }
            "--key-file-path" | "-kf" | "--dek-stdin" | "--dek-file" | "--dek-envelope-stdin" | "--dek-envelope-file" | "--force"
            | "-f" | "--group" | "-g" => {
                return Err(format!("{arg} is not valid for `retire`; it belongs to `wrap`"))
            }
            other => return Err(format!("unrecognized argument for `retire`: {other}")),
        }
    }

    let service_name = service_name.ok_or("retire: missing required --service-name|-sn")?;
    let fingerprint = fingerprint
        .ok_or("retire: missing required --fingerprint|-fp (the 64-hex-character value printed by provision)")?;
    Ok(ParseOutcome::Run(Command::Retire { service_name, fingerprint }))
}

fn parse_rewrap(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut key_file_path: Option<String> = None;
    let mut service_name: Option<String> = None;
    let mut fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--key-file-path" | "-kf" => {
                let value = take_value(&arg, "--key-file-path", args)?;
                set_once(&mut key_file_path, "--key-file-path", value)?;
            }
            // The KEK the key file must be under when the command returns.
            "--fingerprint" | "-fp" => {
                let value = take_value(&arg, "--fingerprint", args)?;
                set_once(&mut fingerprint, "--fingerprint", parse_fingerprint_hex(&value)?)?;
            }
            "--dek-stdin" | "--dek-file" | "--dek-envelope-stdin" | "--dek-envelope-file" | "--force" | "-f" | "--group" | "-g" => {
                return Err(format!(
                    "{arg} is not valid for `rewrap`: it re-wraps the key file's own DEK, in place, keeping its owner \
                     and group"
                ))
            }
            other => return Err(format!("unrecognized argument for `rewrap`: {other}")),
        }
    }

    let key_file_path = key_file_path.ok_or("rewrap: missing required --key-file-path|-kf")?;
    let service_name = service_name.ok_or("rewrap: missing required --service-name|-sn")?;
    Ok(ParseOutcome::Run(Command::Rewrap { key_file_path, service_name, fingerprint }))
}

// Exactly 64 hex digits, either case. No separators or prefixes: the value
// is meant to be pasted from provision's output, and a strict format keeps
// a truncated paste from ever looking valid.
fn parse_fingerprint_hex(text: &str) -> Result<[u8; FINGERPRINT_LEN], String> {
    let digits = text.as_bytes();
    if digits.len() != FINGERPRINT_LEN * 2 {
        return Err(format!(
            "--fingerprint must be exactly {} hex characters, got {}",
            FINGERPRINT_LEN * 2,
            digits.len()
        ));
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; FINGERPRINT_LEN];
    for (i, [hi, lo]) in digits.as_chunks::<2>().0.iter().enumerate() {
        match (nibble(*hi), nibble(*lo)) {
            (Some(hi), Some(lo)) => out[i] = hi << 4 | lo,
            _ => return Err("--fingerprint must contain only hex characters (0-9, a-f)".to_string()),
        }
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_wrap(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut key_file_path: Option<String> = None;
    let mut service_name: Option<String> = None;
    let mut dek_source: Option<DekSource> = None;
    let mut force = false;
    let mut group: Option<String> = None;
    let mut expected_fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;

    // Rejects a second DEK source rather than letting the last one win:
    // silently ignoring one of two explicitly-requested inputs is exactly
    // the kind of ambiguity that leads to wrapping the wrong key.
    // Exactly one of the four, the two envelope sources included: with two
    // plaintext flags the message is the one it has always been.
    fn set_source(slot: &mut Option<DekSource>, source: DekSource) -> Result<(), String> {
        let is_envelope = |s: &DekSource| matches!(s, DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_));
        match slot {
            Some(first) if is_envelope(first) || is_envelope(&source) => {
                return Err("give exactly one of --dek-stdin, --dek-file, --dek-envelope-stdin or --dek-envelope-file".to_string())
            }
            Some(_) => return Err("give exactly one of --dek-stdin or --dek-file".to_string()),
            None => {}
        }
        *slot = Some(source);
        Ok(())
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--force" | "-f" => {
                if force {
                    return Err("give --force at most once".to_string());
                }
                force = true;
            }
            "--dek-envelope-stdin" => set_source(&mut dek_source, DekSource::EnvelopeStdin)?,
            "--dek-envelope-file" => {
                let value = take_value(&arg, "--dek-envelope-file", args)?;
                set_source(&mut dek_source, DekSource::EnvelopeFile(value))?;
            }
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--key-file-path" | "-kf" => {
                let value = take_value(&arg, "--key-file-path", args)?;
                set_once(&mut key_file_path, "--key-file-path", value)?;
            }
            "--group" | "-g" => {
                let value = take_value(&arg, "--group", args)?;
                set_once(&mut group, "--group", value)?;
            }
            "--fingerprint" | "-fp" => {
                let value = take_value(&arg, "--fingerprint", args)?;
                set_once(&mut expected_fingerprint, "--fingerprint", parse_fingerprint_hex(&value)?)?;
            }
            "--dek-stdin" => set_source(&mut dek_source, DekSource::Stdin)?,
            "--dek-file" => {
                let value = take_value(&arg, "--dek-file", args)?;
                set_source(&mut dek_source, DekSource::File(value))?;
            }
            other => return Err(format!("unrecognized argument for `wrap`: {other}")),
        }
    }

    let key_file_path = key_file_path.ok_or("wrap: missing required --key-file-path|-kf")?;
    let service_name = service_name.ok_or("wrap: missing required --service-name|-sn")?;
    let dek_source = dek_source.ok_or(
        "wrap: missing required --dek-stdin or --dek-file <path> (or, for a DEK delivered in an envelope, \
         --dek-envelope-stdin or --dek-envelope-file <path>)",
    )?;

    Ok(ParseOutcome::Run(Command::Wrap {
        key_file_path,
        service_name,
        dek_source,
        force,
        group,
        expected_fingerprint,
    }))
}

fn parse_protect(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut key_file_path: Option<String> = None;
    let mut to_stdout = false;
    let mut service_name: Option<String> = None;
    let mut secret_name: Option<String> = None;
    let mut source: Option<DekSource> = None;
    let mut base64 = false;
    let mut force = false;
    let mut group: Option<String> = None;
    let mut expected_fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;

    fn set_source(slot: &mut Option<DekSource>, source: DekSource) -> Result<(), String> {
        let is_envelope = |s: &DekSource| matches!(s, DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_));
        match slot {
            Some(first) if is_envelope(first) || is_envelope(&source) => {
                return Err("give exactly one of --secret-stdin, --secret-file, --secret-envelope-stdin or --secret-envelope-file".to_string())
            }
            Some(_) => return Err("give exactly one of --secret-stdin or --secret-file".to_string()),
            None => {}
        }
        *slot = Some(source);
        Ok(())
    }
    fn set_flag(flag: &mut bool, name: &str) -> Result<(), String> {
        if *flag {
            return Err(format!("give {name} at most once"));
        }
        *flag = true;
        Ok(())
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--secret-name" | "-sid" => {
                let value = take_value(&arg, "--secret-name", args)?;
                set_once(&mut secret_name, "--secret-name", value)?;
            }
            "--key-file-path" | "-kf" => {
                let value = take_value(&arg, "--key-file-path", args)?;
                set_once(&mut key_file_path, "--key-file-path", value)?;
            }
            "--stdout" => set_flag(&mut to_stdout, "--stdout")?,
            "--secret-stdin" => set_source(&mut source, DekSource::Stdin)?,
            "--secret-file" => {
                let value = take_value(&arg, "--secret-file", args)?;
                set_source(&mut source, DekSource::File(value))?;
            }
            "--secret-envelope-stdin" => set_source(&mut source, DekSource::EnvelopeStdin)?,
            "--secret-envelope-file" => {
                let value = take_value(&arg, "--secret-envelope-file", args)?;
                set_source(&mut source, DekSource::EnvelopeFile(value))?;
            }
            "--base64" => set_flag(&mut base64, "--base64")?,
            "--force" | "-f" => set_flag(&mut force, "--force")?,
            "--group" | "-g" => {
                let value = take_value(&arg, "--group", args)?;
                set_once(&mut group, "--group", value)?;
            }
            "--fingerprint" | "-fp" => {
                let value = take_value(&arg, "--fingerprint", args)?;
                set_once(&mut expected_fingerprint, "--fingerprint", parse_fingerprint_hex(&value)?)?;
            }
            "--dek-stdin" | "--dek-file" => {
                return Err(format!("{arg} is not valid for `protect`; give the secret with --secret-stdin or --secret-file"))
            }
            other => return Err(format!("unrecognized argument for `protect`: {other}")),
        }
    }

    let service_name = service_name.ok_or("protect: missing required --service-name|-sn")?;
    let secret_name = secret_name.ok_or("protect: missing required --secret-name|-sid")?;
    let source = source.ok_or(
        "protect: missing required --secret-stdin or --secret-file <path> (or, for a secret delivered sealed, \
         --secret-envelope-stdin or --secret-envelope-file <path>)",
    )?;
    if base64 && matches!(source, DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_)) {
        return Err("protect: --base64 applies only to --secret-stdin and --secret-file: a sealed secret is raw bytes".to_string());
    }
    let output = match (key_file_path, to_stdout) {
        (Some(_), true) => return Err("protect: give exactly one of --key-file-path or --stdout".to_string()),
        (None, false) => return Err("protect: missing required --key-file-path|-kf <path> or --stdout".to_string()),
        (Some(key_file_path), false) => ProtectOutput::KeyFile { key_file_path, force, group },
        (None, true) => {
            if force || group.is_some() {
                return Err("protect: --force and --group apply only to --key-file-path".to_string());
            }
            ProtectOutput::Stdout
        }
    };
    Ok(ParseOutcome::Run(Command::Protect { service_name, secret_name, source, base64, output, expected_fingerprint }))
}

fn parse_decrypt(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut key_file_path: Option<String> = None;
    let mut service_name: Option<String> = None;
    let mut secret_name: Option<String> = None;
    let mut algorithm: Option<c_int> = None;
    let mut value: Option<ValueSource> = None;
    let mut purpose: Option<String> = None;
    let mut aad_hex: Option<Vec<u8>> = None;
    let mut output: Option<OutputMode> = None;

    fn set_value(slot: &mut Option<ValueSource>, source: ValueSource) -> Result<(), String> {
        if slot.is_some() {
            return Err("give exactly one of --value, --value-stdin or --value-file".to_string());
        }
        *slot = Some(source);
        Ok(())
    }
    fn set_output(slot: &mut Option<OutputMode>, mode: OutputMode) -> Result<(), String> {
        if slot.is_some() {
            return Err("give at most one of --raw or --base64".to_string());
        }
        *slot = Some(mode);
        Ok(())
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--key-file-path" | "-kf" => {
                let v = take_value(&arg, "--key-file-path", args)?;
                set_once(&mut key_file_path, "--key-file-path", v)?;
            }
            "--secret-name" | "-sid" => {
                let v = take_value(&arg, "--secret-name", args)?;
                set_once(&mut secret_name, "--secret-name", v)?;
            }
            "--algorithm" | "-alg" => {
                let v = take_value(&arg, "--algorithm", args)?;
                let alg = match v.as_str() {
                    "aesgcm256" => 1,
                    "chachapoly" => 2,
                    other => return Err(format!("--algorithm must be aesgcm256 or chachapoly, not {other:?}")),
                };
                set_once(&mut algorithm, "--algorithm", alg)?;
            }
            "--value" | "-v" => {
                let v = take_value(&arg, "--value", args)?;
                set_value(&mut value, ValueSource::Arg(v))?;
            }
            "--value-stdin" => set_value(&mut value, ValueSource::Stdin)?,
            "--value-file" => {
                let v = take_value(&arg, "--value-file", args)?;
                set_value(&mut value, ValueSource::File(v))?;
            }
            "--purpose" => {
                let v = take_value(&arg, "--purpose", args)?;
                if !matches!(v.as_str(), "configuration" | "cache" | "none") {
                    return Err(format!("--purpose must be configuration, cache or none, not {v:?}"));
                }
                set_once(&mut purpose, "--purpose", v)?;
            }
            "--aad-hex" => {
                // May be empty (--aad-hex ""), unlike other values.
                let v = args.next().ok_or("--aad-hex requires a value (\"\" for none)")?;
                if v.starts_with('-') {
                    return Err(format!("--aad-hex requires a value, but the next argument is {v:?}"));
                }
                set_once(&mut aad_hex, "--aad-hex", parse_hex(&v).ok_or("--aad-hex must be an even number of hex digits")?)?;
            }
            "--raw" => set_output(&mut output, OutputMode::Raw)?,
            "--base64" => set_output(&mut output, OutputMode::Base64)?,
            "--dek-stdin" | "--dek-file" | "--secret-stdin" | "--secret-file" | "--stdout" | "--force" | "-f" | "--group" | "-g"
            | "--fingerprint" | "-fp" => return Err(format!("{arg} is not valid for `decrypt`")),
            other => return Err(format!("unrecognized argument for `decrypt`: {other}")),
        }
    }

    let key_file_path = key_file_path.ok_or("decrypt: missing required --key-file-path|-kf")?;
    let service_name = service_name.ok_or("decrypt: missing required --service-name|-sn")?;
    let algorithm = algorithm.ok_or("decrypt: missing required --algorithm|-alg <aesgcm256|chachapoly>")?;
    let value = value.ok_or("decrypt: missing required --value, --value-stdin or --value-file <path>")?;
    let aad = match (aad_hex, purpose.as_deref(), secret_name) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err("decrypt: --aad-hex can't be combined with --secret-name or --purpose".to_string())
        }
        (Some(hex), None, None) => DecryptAad::Hex(hex),
        (None, Some("none"), Some(_)) => return Err("decrypt: --purpose none takes no --secret-name".to_string()),
        (None, Some("none"), None) => DecryptAad::Empty,
        (None, _, None) => {
            return Err("decrypt: missing required --secret-name|-sid (or --purpose none, or --aad-hex)".to_string())
        }
        (None, p, Some(secret_name)) => DecryptAad::Purpose {
            prefix: if p == Some("cache") { "HkdfGuard.Cache:" } else { "HkdfGuard.EncryptedConfiguration:" },
            secret_name,
        },
    };
    Ok(ParseOutcome::Run(Command::Decrypt(DecryptArgs {
        key_file_path,
        service_name,
        algorithm,
        value,
        aad,
        output: output.unwrap_or(OutputMode::Text),
    })))
}

// Even-length hex, either case, or None.
fn parse_hex(text: &str) -> Option<Vec<u8>> {
    // Digits only: from_str_radix would also take a sign ("+1").
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| text.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok())).collect()
}

// Reads at most `MAX_DEK_INPUT_LEN` bytes from `src` into a single
// pre-sized, self-zeroing buffer.
//
// The buffer is allocated at full size up front and never grown, because
// `read_to_end` reallocates as it goes and leaves the intermediate copies
// un-wiped in freed memory -- the same reasoning the library applies to
// its own secret-file reads. Input longer than the limit is rejected
// rather than truncated, so a wrong file can't silently decode to a
// plausible-looking key.
//
// Reads into `buf` (the caller's `DekScratch`) and returns how many bytes
// it filled.
fn read_bounded(src: &mut dyn Read, what: &str, buf: &mut [u8; MAX_DEK_INPUT_LEN + 1]) -> Result<usize, String> {
    read_bounded_into(src, what, buf, &format!("expected base64 of a {DEK_LEN}-byte DEK"))
}

// `read_bounded`, into any buffer: at most `buf.len() - 1` bytes are
// accepted. `expected` says what the input should have been, for the
// too-long message.
fn read_bounded_into(src: &mut dyn Read, what: &str, buf: &mut [u8], expected: &str) -> Result<usize, String> {
    let limit = buf.len() - 1;
    let mut filled = 0;
    while filled < buf.len() {
        match src.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to read {what}: {e}")),
        }
    }
    if filled > limit {
        // UTF-16 doubles the text, so it is over the limit long before
        // decode_dek could say why: name it here instead.
        if buf.starts_with(b"\xFF\xFE") || buf.starts_with(b"\xFE\xFF") {
            return Err(UTF16_DEK_MESSAGE.to_string());
        }
        return Err(format!("{what} is longer than {limit} bytes; {expected}"));
    }
    Ok(filled)
}

// Opens a --dek-file with the same hardening the library applies to its
// own secret files: O_NOFOLLOW so a symlink fails the open outright, and
// ownership/permission checks made against the *opened descriptor* rather
// than the path, so nothing can be swapped between the check and the read.
fn read_dek_file(path: &str, buf: &mut [u8; MAX_DEK_INPUT_LEN + 1]) -> Result<usize, String> {
    read_private_input_file("--dek-file", "the DEK", path, buf, &format!("expected base64 of a {DEK_LEN}-byte DEK"))
}

// `read_dek_file`, for any input flag (`--dek-file`, `--secret-file`) and
// buffer: `flag` and `what` name the flag and what it holds, for messages.
fn read_private_input_file(flag: &str, what: &str, path: &str, buf: &mut [u8], expected: &str) -> Result<usize, String> {
    // No symbolic link in the folders above it either, as for the key file
    // (and as the Windows tool requires of its --dek-file): a redirected
    // folder could make the deployment wrap a DEK someone else planted.
    // O_NOFOLLOW below covers the file itself; `require_opened_at` confirms
    // the descriptor is the file at the spelled path. Opened through
    // `spelled`, the path that was checked, never `path` as given: the kernel
    // would follow a link before a `..` in it into another folder (see
    // require_real_folder). Messages still show the operator's spelling.
    let spelled = require_real_folder(Path::new(path))?;
    require_private_input_folder(flag, what, path, &spelled)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY) // a FIFO must fail the regular-file check below, not block the open
        .open(&spelled)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!("{flag} {path} is a symlink; refusing to follow it")
            } else {
                format!("failed to open {flag} {path}: {e}")
            }
        })?;
    require_opened_at(&file, Path::new(path), &spelled)?;

    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {flag} {path}: {e}"))?;
    if !meta.file_type().is_file() {
        // A FIFO here would block the read indefinitely; a directory or
        // device makes no sense as a key source.
        return Err(format!("{flag} {path} is not a regular file"));
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    require_trusted_input_owner(flag, path, meta.uid(), unsafe { libc::geteuid() })?;
    let offending = meta.mode() & FORBID_GROUP_OTHER_ACCESS;
    if offending != 0 {
        return Err(format!(
            "{flag} {path} permissions are too broad (mode {:o}; bits {offending:o} must be clear)",
            meta.mode() & 0o7777
        ));
    }
    // Nor may a POSIX ACL entry let anyone else read or write it: with one,
    // the mode's group bits are only the ACL's mask.
    let grants = admin::acl_grants_of_file(&file).map_err(|e| format!("failed to check {flag} {path}: {e}"))?;
    if let Some(problem) = admin::acl_problem(&grants, &admin::Owner::RootOrCurrentUser, true, true) {
        return Err(format!("{flag} {path}: {problem}; remove the entry (setfacl -b {path})"));
    }

    read_bounded_into(&mut file, flag, buf, expected)
}

// An input file (`--dek-file`, `--secret-file`) is trusted only when root
// or this process's user owns it: anyone else could have chosen its bytes.
fn require_trusted_input_owner(flag: &str, path: &str, owner: u32, euid: u32) -> Result<(), String> {
    if owner != 0 && owner != euid {
        return Err(format!("{flag} {path} is owned by uid {owner}, which is neither root nor this process's user"));
    }
    Ok(())
}

// Decodes the base64 DEK text, tolerating exactly one trailing newline
// (optionally CRLF) so a file written by `printf '%s\n'` or an editor
// still works, and a leading UTF-8 byte-order mark, which some Windows
// tools (PowerShell, .NET) prepend; a UTF-16 byte-order mark is refused as
// such, since the fix is on the sending side. Then strict standard base64
// (the `+/` alphabet, canonical padding, zero unused bits): no other
// whitespace anywhere. Decoded with base64ct, in constant time with respect
// to the secret text, and any failure reported with one fixed message. The Windows tool applies these rules exactly, so the
// same input is accepted or refused on both. Only base64 is accepted: raw
// 32-byte input fails to decode with a clear error rather than being
// silently misinterpreted.
//
// Decodes into `out` (the caller's `DekScratch`), never into a fresh
// allocation, and returns the DEK as a slice of it.
fn decode_dek<'a>(text: &[u8], out: &'a mut [u8; MAX_DECODED_LEN]) -> Result<&'a [u8], String> {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        return Err(UTF16_DEK_MESSAGE.to_string());
    }
    let trimmed = match text.strip_suffix(b"\n") {
        Some(t) => t.strip_suffix(b"\r").unwrap_or(t),
        None => text,
    };
    if trimmed.is_empty() {
        return Err("the DEK input is empty".to_string());
    }

    // Constant time over the secret text (base64ct: no data-dependent branch
    // or table lookup), and the error carries no input data either way.
    let len = Base64::decode(trimmed, out).map_err(|_| INVALID_BASE64_DEK_MESSAGE.to_string())?.len();
    if len != DEK_LEN {
        return Err(format!("the DEK must decode to exactly {DEK_LEN} bytes, got {len}"));
    }
    Ok(&out[..DEK_LEN])
}

// Every copy of the DEK this program makes -- the base64 text it reads,
// and the bytes that decodes to -- in one fixed allocation, never grown or
// moved, zeroed before it's freed. When the whole process isn't already
// locked into RAM (`lock_memory`), this allocation is, by itself, with
// mlock(2): it is a page or two, well inside even a 64 KiB RLIMIT_MEMLOCK.
// One allocation, not one per buffer, because mlock works on whole pages
// and locks don't nest: unlocking one of two buffers that shared a page
// would unlock the other.
//
// This covers the CLI's own copies. The library's transient copies (on
// its stack, while it wraps) are covered only by `lock_memory`'s
// mlockall.
//
// Generic over the two buffers' sizes: `DekScratch` for `wrap`,
// `SecretScratch` for `protect`.
struct Scratch<const TEXT: usize, const DECODED: usize> {
    text: [u8; TEXT],
    decoded: [u8; DECODED],
    locked: bool,
}

type DekScratch = Scratch<{ MAX_DEK_INPUT_LEN + 1 }, MAX_DECODED_LEN>;
type SecretScratch = Scratch<{ MAX_SECRET_INPUT_LEN + 1 }, MAX_SECRET_DECODED_LEN>;

impl<const TEXT: usize, const DECODED: usize> Scratch<TEXT, DECODED> {
    fn new() -> Box<Self> {
        let mut scratch = Box::new(Scratch { text: [0; TEXT], decoded: [0; DECODED], locked: false });
        if !PROCESS_MEMORY_LOCKED.load(std::sync::atomic::Ordering::Relaxed) {
            // SAFETY: the range is this live, heap-pinned allocation.
            let rc = unsafe { libc::mlock((&raw const *scratch).cast(), std::mem::size_of::<Self>()) };
            if rc == 0 {
                scratch.locked = true;
            } else {
                eprintln!(
                    "warning: could not lock the key material's buffer into memory (mlock: {}); it could be written to swap",
                    std::io::Error::last_os_error()
                );
            }
        }
        scratch
    }
}

impl<const TEXT: usize, const DECODED: usize> Drop for Scratch<TEXT, DECODED> {
    fn drop(&mut self) {
        self.text.zeroize();
        self.decoded.zeroize();
        if self.locked {
            // SAFETY: the same range `new` locked; still allocated here.
            unsafe { libc::munlock((&raw const *self).cast(), std::mem::size_of::<Self>()) };
        }
    }
}

// Reads and decodes the DEK from wherever the caller pointed us, into
// `scratch`, and returns it as a slice of `scratch.decoded`.
fn load_dek<'a>(source: &DekSource, scratch: &'a mut DekScratch) -> Result<&'a [u8], String> {
    let len = match source {
        DekSource::Stdin => {
            // A DEK typed or pasted at a terminal is echoed and stays in the
            // scrollback: refuse a terminal outright rather than read it.
            // SAFETY: isatty takes a descriptor number and only inspects it.
            if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
                return Err(TERMINAL_DEK_MESSAGE.to_string());
            }
            // Straight from descriptor 0, never through `std::io::stdin()`:
            // that is a BufReader whose 8 KiB heap buffer would receive the
            // DEK first and keep it, unwiped and unlocked, for the life of
            // the process. ManuallyDrop: the File must not close stdin.
            // SAFETY: descriptor 0 is open -- Rust's runtime reopens
            // /dev/null on any standard descriptor that is closed when the
            // process starts, so it can't be a file this program opened --
            // and stays open for the process's lifetime; nothing else in
            // this program reads it, and ManuallyDrop never closes it.
            let mut fd0 = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDIN_FILENO) });
            read_bounded(&mut *fd0, "the DEK on stdin", &mut scratch.text)?
        }
        DekSource::File(path) => read_dek_file(path, &mut scratch.text)?,
        DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_) => {
            return Err("an envelope is opened by the library, never decoded as a DEK".to_string())
        }
    };
    let dek = decode_dek(&scratch.text[..len], &mut scratch.decoded);
    scratch.text.zeroize(); // the base64 text has served its only purpose; don't wait for scope exit
    dek
}

// `protect`'s input as the secret it stands for, decoded into `out`.
//
// The same framing rules as `decode_dek`: a leading UTF-8 byte-order mark
// is skipped, a UTF-16 one refused, and exactly one trailing newline
// (optionally CRLF) ignored, so `printf '%s\n'` and editors work. Then:
//
// - raw (the default): the remaining bytes are the secret, exactly. A
//   secret that really ends in a newline, starts with a byte-order mark,
//   or is binary must be given with --base64;
// - --base64: strict, padded, standard base64 of the secret, decoded in
//   constant time, with one fixed message for any malformed input.
//
// Either way 1..=SECRET_MAX_LEN bytes; no error message ever includes any
// of the input.
fn decode_secret<'a>(text: &[u8], base64: bool, out: &'a mut [u8; MAX_SECRET_DECODED_LEN]) -> Result<&'a [u8], String> {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        return Err("the secret input is UTF-16 encoded; send it as UTF-8 (or as base64, with --base64)".to_string());
    }
    let trimmed = match text.strip_suffix(b"\n") {
        Some(t) => t.strip_suffix(b"\r").unwrap_or(t),
        None => text,
    };
    if trimmed.is_empty() {
        return Err("the secret input is empty".to_string());
    }
    let len = if base64 {
        Base64::decode(trimmed, out)
            .map_err(|_| "the secret input is not valid base64 (standard alphabet, padded, at most one trailing newline)".to_string())?
            .len()
    } else {
        if trimmed.len() > out.len() {
            return Err(format!("the secret is longer than {SECRET_MAX_LEN} bytes"));
        }
        out[..trimmed.len()].copy_from_slice(trimmed);
        trimmed.len()
    };
    if len == 0 || len > SECRET_MAX_LEN {
        out.zeroize();
        return Err(format!("the secret must be 1 to {SECRET_MAX_LEN} bytes, got {len}"));
    }
    Ok(&out[..len])
}

// Reads `protect`'s secret from wherever the caller pointed us, into
// `scratch`, and returns it as a slice of `scratch.decoded`. The input
// text is wiped before returning, as in `load_dek`.
fn load_secret<'a>(source: &DekSource, base64: bool, scratch: &'a mut SecretScratch) -> Result<&'a [u8], String> {
    let expected = format!("expected a secret of at most {SECRET_MAX_LEN} bytes (or its base64, with --base64)");
    let len = match source {
        DekSource::Stdin => {
            // SAFETY: isatty takes a descriptor number and only inspects it.
            if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
                return Err(TERMINAL_SECRET_MESSAGE.to_string());
            }
            // Straight from descriptor 0, never `std::io::stdin()`'s
            // buffer -- see `load_dek`.
            // SAFETY: as in `load_dek`: descriptor 0 is open for the
            // process's lifetime, and ManuallyDrop never closes it.
            let mut fd0 = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDIN_FILENO) });
            read_bounded_into(&mut *fd0, "the secret on stdin", &mut scratch.text, &expected)?
        }
        DekSource::File(path) => read_private_input_file("--secret-file", "the secret", path, &mut scratch.text, &expected)?,
        DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_) => return Err("a secret is never read from an envelope".to_string()),
    };
    let secret = decode_secret(&scratch.text[..len], base64, &mut scratch.decoded);
    scratch.text.zeroize();
    secret
}

// `--secret-name`: the library's rule (1..=64 bytes of lowercase ASCII
// letters, digits, '.', '_' and '-'), checked here too for a specific
// message. Not normalized: the name is bound into the key exactly as
// given, so `Vault.Password` is refused rather than quietly lowered.
fn validate_secret_name(name: &str) -> Result<CString, String> {
    if name.is_empty() || name.len() > SECRET_NAME_MAX_LEN {
        return Err(format!("--secret-name must be 1 to {SECRET_NAME_MAX_LEN} bytes, got {}", name.len()));
    }
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
        return Err(format!(
            "--secret-name {name:?} may contain only lowercase ASCII letters, digits, '.', '_' and '-'"
        ));
    }
    Ok(CString::new(name).expect("the secret-name charset excludes NUL"))
}

// Wraps `secret` under `service`'s *existing* KEK, bound to `name`.
fn wrap_secret(service: &CString, service_display: &str, name: &CString, secret: &[u8]) -> Result<Vec<u8>, String> {
    let mut wrapped = vec![0u8; INITIAL_SECRET_WRAPPED_CAPACITY];
    let mut wrapped_len: c_int = wrapped.len() as c_int;
    let rc = hkdfguard_wrap_secret(
        service.as_ptr(),
        name.as_ptr(),
        secret.as_ptr(),
        secret.len() as c_int,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );
    if rc == status::KEK_NOT_FOUND {
        return Err(format!(
            "no KEK is provisioned for service \"{service_display}\"; run \
             `{PROGRAM_NAME} provision --service-name {service_display}` first"
        ));
    }
    if rc != status::OK {
        return Err(format!("hkdfguard_wrap_secret failed: {}", describe_status(rc)));
    }
    wrapped.truncate(wrapped_len as usize);
    Ok(wrapped)
}

// Maps a library status code to a human-readable description, for a
// clearer error message than a bare integer. Covers every code the Linux
// library can return (the shared table's Windows/macOS-only codes, and
// KEK_INVALID, which Linux never returns, fall through to "unknown"). Only the message depends on this: the tool's own exit
// codes don't.
fn describe_status(code: c_int) -> String {
    match code {
        status::INVALID_ARGUMENT => "invalid argument (bad DEK length, etc.)".to_string(),
        status::BUFFER_TOO_SMALL => "the output buffer was too small".to_string(),
        status::PROVIDER_UNAVAILABLE => "no KEK provider is available on this host".to_string(),
        status::PROVIDER_ERROR => "the selected KEK provider failed".to_string(),
        status::CRYPTO_ERROR => "a cryptographic operation failed".to_string(),
        status::INTERNAL_ERROR => "an internal error occurred in the hkdfguard library".to_string(),
        status::INVALID_SERVICE_NAME => "the service name is missing, empty, too long, or contains an invalid character".to_string(),
        status::POLICY_INVALID => {
            "the hkdfguard policy file is missing, invalid or can't be trusted (see the library's log for why)".to_string()
        }
        status::PAYLOAD_MALFORMED => "the wrapped payload is malformed".to_string(),
        status::PAYLOAD_AUTH_FAILED => {
            "the wrapped payload failed authentication (tampered, wrong service, or wrong KEK)".to_string()
        }
        status::PAYLOAD_UNSUPPORTED => "the wrapped payload's version is not supported".to_string(),
        status::KEK_FINGERPRINT_MISMATCH => {
            "the wrapped payload's KEK fingerprint does not match the current KEK for this service".to_string()
        }
        status::KEK_NOT_FOUND => "no KEK exists yet for this service".to_string(),
        status::KEK_ACCESS_DENIED => {
            "this account may not do that: under the production security model only root creates or retires a KEK \
             (run it as root, e.g. with sudo)"
                .to_string()
        }
        status::PROCESS_HARDENING_FAILED => {
            "could not disable core dumps / ptrace access for this process".to_string()
        }
        status::FILE_NOT_FOUND => "the key file, or a directory in its path, does not exist".to_string(),
        status::FILE_ACCESS_DENIED => "permission to open the key file was denied".to_string(),
        status::FILE_IO => "the key file is not a regular file, or reading it failed".to_string(),
        status::FILE_TOO_SHORT => "the key file is shorter than a wrapped DEK".to_string(),
        status::FILE_TOO_LONG => "the key file is longer than a wrapped DEK".to_string(),
        status::FILE_PLAINTEXT_KEY => {
            "the key file looks like an UNWRAPPED DEK; treat it as a key exposure".to_string()
        }
        status::FILE_MALFORMED => "the key file is not a well-formed wrapped DEK".to_string(),
        status::FILE_UNTRUSTED => {
            "the key file, or a directory in its path, is owned by someone the security model doesn't trust, or \
             writable by someone else (sticky /tmp-style directories included)"
                .to_string()
        }
        status::FILE_OUTSIDE_ROOTS => {
            "the key file is not under a folder the policy allows key files in (key_files.roots; by default \
             /etc/hkdfguard/keys and /var/lib/hkdfguard/keys)"
                .to_string()
        }
        status::SESSION_SUSPENDED => {
            "the key file's session is suspended: its DEK could not be revealed again from the key file and KEK \
             (see the audit log); retry later"
                .to_string()
        }
        status::SESSION_LIMIT_REACHED => "this process already holds the policy's maximum number of key files".to_string(),
        status::ENCRYPTION_LIMIT_REACHED => "this key has reached its encryption limit in this process; rotate the DEK".to_string(),
        status::ALGORITHM_UNSUPPORTED => "the algorithm is not one this library supports".to_string(),
        status::CIPHERTEXT_MALFORMED => VALUE_MALFORMED.to_string(),
        status::CIPHERTEXT_AUTH_FAILED => {
            "the value failed authentication: wrong key file, service, secret name, purpose or algorithm, or the value \
             was altered"
                .to_string()
        }
        status::MEMORY_PROTECTION_FAILED => {
            "the session's key memory could not be locked or isolated as the policy requires (raise RLIMIT_MEMLOCK, \
             or see session.require_locked_memory)"
                .to_string()
        }
        status::KEY_ROTATION_REQUIRED => {
            "the key is older than the policy's payloads.encrypt_max_age_seconds: encrypt with a new DEK; decryption \
             still works"
                .to_string()
        }
        status::PAYLOAD_EXPIRED => {
            "the key is older than the policy's payloads.max_age_seconds, or dated in the future while an age limit \
             is set, and can't be used (see the audit log, event 2014)"
                .to_string()
        }
        status::DELIVERY_UNSUPPORTED => "this build of hkdfguard has no envelope delivery".to_string(),
        status::DELIVERY_KEY_NOT_FOUND => "the service has no such delivery key on this host".to_string(),
        status::ENVELOPE_MALFORMED => "not a delivery this version understands".to_string(),
        status::ENVELOPE_WRONG_SERVICE => "it was sealed for another service".to_string(),
        status::ENVELOPE_WRONG_DELIVERY_KEY => {
            "it was sealed to a key that is not this service's current or previous delivery key".to_string()
        }
        status::ENVELOPE_SIGNER_UNTRUSTED => "its signer is not pinned for this service in the policy".to_string(),
        status::ENVELOPE_SIGNATURE_INVALID => "its signature does not verify".to_string(),
        status::ENVELOPE_EXPIRED => {
            "it has expired, is not yet valid, or is older than the policy allows".to_string()
        }
        status::ENVELOPE_REPLAYED => "it was accepted before, or is older than one that was".to_string(),
        status::ENVELOPE_AUTH_FAILED => "its content failed authentication after decapsulation".to_string(),
        status::SIGNED_DELIVERY_REQUIRED => {
            "the policy requires this service's DEK or secrets to be delivered signed and sealed".to_string()
        }
        status::ENVELOPE_WRONG_SECRET => "the sealed secret was sealed under another secret name".to_string(),
        status::LINUX_GROUP_INVALID => format!(
            "a deployer group can't be used: one listed in the policy's deployer_groups (or {DEPLOYERS_GROUP}) \
             doesn't exist, is over-broad, or can't be looked up (see the library's log for which)"
        ),
        other => format!("unknown status code {other}"),
    }
}

// Wraps `dek` under `service`'s *existing* KEK. Never provisions one: a
// missing KEK is reported with the exact command that fixes it.
fn wrap_dek(service: &CString, service_display: &str, dek: &[u8]) -> Result<Vec<u8>, String> {
    let mut wrapped = vec![0u8; INITIAL_WRAPPED_CAPACITY];
    let mut wrapped_len: c_int = wrapped.len() as c_int;

    let mut rc = hkdfguard_wrap_dek(
        service.as_ptr(),
        dek.as_ptr(),
        dek.len() as c_int,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );

    if rc == status::BUFFER_TOO_SMALL {
        // `wrapped_len` now holds the size the library actually needs; retry once at that size.
        wrapped = vec![0u8; wrapped_len as usize];
        rc = hkdfguard_wrap_dek(
            service.as_ptr(),
            dek.as_ptr(),
            dek.len() as c_int,
            wrapped.as_mut_ptr(),
            &mut wrapped_len,
        );
    }

    if rc == status::KEK_NOT_FOUND {
        return Err(format!(
            "no KEK is provisioned for service \"{service_display}\"; run \
             `{PROGRAM_NAME} provision --service-name {service_display}` first"
        ));
    }
    if rc != status::OK {
        return Err(format!("hkdfguard_wrap_dek failed: {}", describe_status(rc)));
    }

    wrapped.truncate(wrapped_len as usize);
    Ok(wrapped)
}

// Enforces that `--service-name` -- the string actually used as the KEK's
// identity -- contains only ASCII alphanumeric characters or '.', doesn't
// start with '.', and has no two consecutive dots: the same rules the
// library itself applies (see cstr_to_service in src/lib.rs), checked here
// too so the tool can give a specific message instead of a bare status code.
fn validate_service_charset(service: &str) -> Result<(), String> {
    if !service.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
        return Err(format!(
            "service name \"{service}\" must contain only alphanumeric characters or '.'"
        ));
    }
    if service.starts_with('.') {
        return Err(format!("service name \"{service}\" must not start with '.'"));
    }
    if service.contains("..") {
        return Err(format!("service name \"{service}\" must not contain consecutive dots"));
    }
    Ok(())
}

// Validates and normalizes `--service-name` in place, returning it as the
// C string both subcommands hand to the library. Lowercased to match the
// library's own normalization (the ABI treats the name case-insensitively),
// so what's printed here always reflects the actual KEK identity used. Not
// secret -- a logical identifier, not key material.
fn prepare_service(service_name: &mut str) -> Result<CString, String> {
    if service_name.len() > MAX_SERVICE_LEN {
        return Err(format!(
            "--service-name must be at most {MAX_SERVICE_LEN} bytes, got {}",
            service_name.len()
        ));
    }
    validate_service_charset(service_name)?;
    service_name.make_ascii_lowercase();
    CString::new(&*service_name).map_err(|_| "the service name must not contain a NUL byte".to_string())
}

// Looks a group up by name, or by gid when `spec` is all digits, returning
// its gid and name. `None` if no such group exists.
fn lookup_group(spec: &str) -> Result<Option<(libc::gid_t, String)>, String> {
    lookup_group_from(spec, GROUP_LOOKUP_INITIAL_BUF)
}

// getgr*_r need room for the whole entry, member list included, and report
// ERANGE when it doesn't fit -- routine for a large directory (LDAP, AD)
// group. Start here and double on ERANGE, up to GROUP_LOOKUP_MAX_BUF.
const GROUP_LOOKUP_INITIAL_BUF: usize = 16 * 1024;
const GROUP_LOOKUP_MAX_BUF: usize = 1024 * 1024;

fn lookup_group_from(spec: &str, initial_buf: usize) -> Result<Option<(libc::gid_t, String)>, String> {
    let by_gid = !spec.is_empty() && spec.bytes().all(|b| b.is_ascii_digit());
    let gid: libc::gid_t = if by_gid { spec.parse().map_err(|_| format!("--group {spec} is not a valid gid"))? } else { 0 };
    let name = if by_gid { None } else { Some(CString::new(spec).map_err(|_| "--group must not contain a NUL byte".to_string())?) };

    let mut size = initial_buf.max(1);
    loop {
        // SAFETY: an all-zero `group` (null pointers, zero ids) is a valid
        // out-parameter; getgr*_r fills it.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let mut buf = vec![0u8; size];
        let rc = match &name {
            // SAFETY: every pointer is to a live, correctly sized local.
            None => unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut result) },
            // SAFETY: as above; `name` is NUL-terminated.
            Some(name) => unsafe { libc::getgrnam_r(name.as_ptr(), &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut result) },
        };
        if rc == libc::ERANGE && size < GROUP_LOOKUP_MAX_BUF {
            size = (size * 2).min(GROUP_LOOKUP_MAX_BUF);
            continue;
        }
        if rc != 0 {
            return Err(format!("could not look up group {spec}: {}", std::io::Error::from_raw_os_error(rc)));
        }
        if result.is_null() {
            return Ok(None);
        }
        // SAFETY: getgr*_r set gr_name to a NUL-terminated string inside `buf`.
        let found = unsafe { std::ffi::CStr::from_ptr(grp.gr_name) }.to_string_lossy().into_owned();
        return Ok(Some((grp.gr_gid, found)));
    }
}

// Resolves --group to the gid the key file is given, refusing a group that
// doesn't exist or is over-broad (see OVER_BROAD_GROUPS). Done before the
// DEK is read or any provider reached, so a bad --group costs nothing.
fn resolve_key_file_group(spec: &str) -> Result<(libc::gid_t, String), String> {
    let (gid, name) = lookup_group(spec)?.ok_or_else(|| format!("--group \"{spec}\" does not name a group on this host"))?;
    // Fails closed: if a listed group can't be looked up, whether it is this
    // gid can't be ruled out, so --group is refused rather than allowed.
    let mut listed = false;
    for broad in OVER_BROAD_GROUPS {
        if *broad == name {
            listed = true;
            break;
        }
        match lookup_group(broad) {
            Ok(Some((g, _))) if g == gid => {
                listed = true;
                break;
            }
            Ok(_) => {}
            Err(e) => {
                return Err(format!(
                    "--group \"{spec}\": can't confirm it isn't the over-broad group \"{broad}\" ({e}); refusing"
                ))
            }
        }
    }
    if gid == 0 || gid == 65534 || listed {
        return Err(format!(
            "--group \"{spec}\" ({name}, gid {gid}) is an over-broad group (it covers essentially every account, or the \
             host's administrators); name a dedicated group for the service that unwraps this key"
        ));
    }
    Ok((gid, name))
}

// Whether anything at all occupies `path` -- including a dangling symlink,
// which `Path::exists` (it follows links) reports as absent, and which the
// `create_new` below would then fail on with a misleading "already exists".
fn path_is_taken(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

// The absolute path `path` spells, relative paths resolved against the
// current directory and `.`/`..` resolved lexically -- no link followed.
// What every check below compares the real location against: anything
// that differs means a link redirected the path.
fn spelled_absolute(path: &Path) -> Result<PathBuf, String> {
    let absolute = std::path::absolute(path).map_err(|e| format!("failed to resolve {}: {e}", path.display()))?;
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            Component::Prefix(_) => return Err(format!("{} is not a Unix path", path.display())),
        }
    }
    Ok(out)
}

// The folder the key file is named in must be a real folder at the place
// spelled: no symbolic link anywhere in it. `create_new` and `O_NOFOLLOW`
// only guard the last component, so without this a symlinked folder above
// the key file is followed silently -- and whoever can plant one where the
// operator writes could redirect an (often root) `wrap --force` into
// overwriting and deleting a file in another folder. Refused, not
// tolerated, as the Windows tool refuses junctions and links above the
// path: there is no legitimate reason for a key file to be reached through
// one. Spell the real path instead (`/run`, not `/var/run`).
//
// Returns the checked path, and callers must use *that* for every
// filesystem call that follows -- never `path` itself. The check resolves
// `..` as text, but the kernel follows a symbolic link before applying a
// `..` after it: `keys/link/../k` is checked as `keys/k`, yet handed to the
// kernel it names `k` beside wherever `link` points. The returned path has
// no `..` left, so the kernel reaches exactly the folder that was checked.
fn require_real_folder(path: &Path) -> Result<PathBuf, String> {
    let spelled = spelled_absolute(path)?;
    let folder = spelled.parent().ok_or_else(|| format!("{} has no parent folder", path.display()))?;
    let real = fs::canonicalize(folder).map_err(|e| format!("failed to resolve the folder of {}: {e}", path.display()))?;
    if real != folder {
        return Err(format!(
            "{}'s folder {} resolves through a symbolic link to {}; the path must be a real path with \
             no links in it",
            path.display(),
            folder.display(),
            real.display()
        ));
    }
    Ok(spelled)
}

// The key file `wrap`, `rewrap` or `protect` is about to write must be
// beneath a folder the policy allows key files in (`key_files.roots`, by
// default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys): the library
// refuses to open one anywhere else (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS).
// Asked before the DEK is read or a provider reached. `checked` is what
// `require_real_folder` returned: its folder is a real one, so the path
// is the file's real path and compares as the library will compare it.
fn require_within_key_file_roots(shown: &str, checked: &Path) -> Result<(), String> {
    match admin::key_file_roots_refusal(checked) {
        Ok(None) => Ok(()),
        Ok(Some(roots)) => Err(format!(
            "{shown} is not under a folder the policy allows key files in ({roots}; key_files.roots); the library \
             would refuse to open it (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS). Write it under one of those folders, or add \
             its folder to key_files.roots. Nothing was written"
        )),
        Err(e) => Err(format!("{}; nothing was written", e.message)),
    }
}

// What the library's security model says about the key file `wrap` is
// about to write, asked before anything is touched: under the production
// model, the library trusts only key files owned by root or a deployer, so
// anyone else is refused here -- nothing would ever open what they wrote.
fn require_may_persist_key_files() -> Result<(), String> {
    let (mut model, mut may_write): (c_int, c_int) = (0, 0);
    let rc = hkdfguard_security_model(&mut model, &mut may_write);
    if rc != status::OK {
        return Err(format!("hkdfguard_security_model failed: {}; nothing was written", describe_status(rc)));
    }
    let production = model == SECURITY_MODEL_PRODUCTION;
    if production && may_write != 1 {
        // SAFETY: geteuid takes no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        return Err(format!(
            "under the production security model this account (uid {euid}) may not persist key files: the library \
             trusts only key files owned by root or a deployer, a member of {DEPLOYERS_GROUP} or of a group the \
             policy lists in deployer_groups. Run wrap as root, or as a deployer. Nothing was written"
        ));
    }
    Ok(())
}

// `wrap` only: the key file's folder, and every folder above it up to `/`,
// must be ones the library would trust -- `trust`, from
// `admin::key_file_writer_trust`. The library refuses to read a key file
// under any other folder (HKDFGUARD_ERR_FILE_UNTRUSTED), so writing one
// there would only hand the application a file it can never open; better
// to say so before the DEK is read or a provider is touched. `spelled` is
// what `require_real_folder` returned, so its folder is the real one and
// every ancestor is too, and no link in it needs following.
//
// The judgment is the library's own (`admin::first_untrusted_dir`): no
// folder writable by others, sticky (`/tmp`, `/var/tmp`, `/dev/shm`) or
// not; under the production model, each folder owned by root or a
// deployer, and writable through its group only if that is a deployer
// group (a `root:hkdfguard-deployers 2775` folder the deployers share).
// Under the developer model only modes are judged, not owners: `wrap` often
// runs as root into a folder owned by the application's account, which the
// library -- running as that account -- accepts. A folder on a read-only
// mount is not writable whatever its mode bits say.
fn require_unshared_folder(path: &Path, spelled: &Path, trust: &dyn admin::PrincipalTrust) -> Result<(), String> {
    let folder = spelled.parent().ok_or_else(|| format!("{} has no parent folder", path.display()))?;
    let Some((dir, problem)) = admin::first_untrusted_dir(folder, trust) else {
        return Ok(());
    };
    let which = if dir == folder { "the key file's folder" } else { "a folder above the key file" };
    Err(match problem {
        admin::DirProblem::Owner(uid) => format!(
            "{which}, {}, is owned by uid {uid}, whom the library does not trust with key files under the \
             production security model (root, or a member of {DEPLOYERS_GROUP} or of a policy deployer_groups \
             group); it would refuse to read a key file at {} (HKDFGUARD_ERR_FILE_UNTRUSTED)",
            dir.display(),
            path.display()
        ),
        admin::DirProblem::Writable { mode } => {
            let sticky = if mode & 0o1000 != 0 { " (sticky, like /tmp, which is not enough)" } else { "" };
            format!(
                "{which}, {}, is writable by group or others (mode {mode:o}){sticky}; the library would refuse to \
                 read a key file at {} (HKDFGUARD_ERR_FILE_UNTRUSTED), because someone else could replace it. \
                 Write the key file into a folder that only its owner (or root) can write to, all the way up to /",
                dir.display(),
                path.display()
            )
        }
        admin::DirProblem::Acl(problem) => format!(
            "{which}, {}: {problem}; the library would refuse to read a key file at {} \
             (HKDFGUARD_ERR_FILE_UNTRUSTED), because someone else could replace it. Remove the entry \
             (setfacl -x), or write the key file elsewhere",
            dir.display(),
            path.display()
        ),
        admin::DirProblem::Fuse(problem) => format!(
            "{which}, {}: {problem}; the library would refuse to read a key file at {} (HKDFGUARD_ERR_FILE_UNTRUSTED)",
            dir.display(),
            path.display()
        ),
        admin::DirProblem::NotADirectory => format!("failed to check folder {}: not a directory", dir.display()),
        admin::DirProblem::Unexaminable(e) => format!("failed to check folder {}: {e}", dir.display()),
    })
}

// --dek-file only: the DEK file's folder, and every folder above it up to
// `/`, is held to the rule the library applies to every file it reads:
// owned by root or this process's user, and not writable by group or
// others -- sticky (`/tmp`, `/var/tmp`, `/dev/shm`) or not. Otherwise
// someone else could put a DEK of their choosing at the path, and the
// application would end up encrypting under a key they know. As in the
// library, a sticky folder on a read-only mount is exempt: a Kubernetes Secret
// volume is `1777` but nobody can write to it. The judgment is the
// library's (`admin::first_untrusted_dir`). `spelled` is what
// `require_real_folder` returned, so its folder is the real one.
fn require_private_input_folder(flag: &str, what: &str, path: &str, spelled: &Path) -> Result<(), String> {
    let folder = spelled.parent().ok_or_else(|| format!("{flag} {path} has no parent folder"))?;
    match admin::first_untrusted_dir(folder, &admin::Owner::RootOrCurrentUser) {
        None => Ok(()),
        Some((dir, problem)) => Err(describe_input_folder_problem(flag, what, path, &dir, problem)),
    }
}

// The message for `require_private_input_folder`'s refusal of `dir`.
fn describe_input_folder_problem(flag: &str, what: &str, path: &str, dir: &Path, problem: admin::DirProblem) -> String {
    match problem {
        admin::DirProblem::Owner(uid) => format!(
            "{flag} {path}: folder {} is owned by uid {uid}, which is neither root nor this process's user, \
             so someone else could replace {what} file",
            dir.display()
        ),
        admin::DirProblem::Writable { mode } => {
            let sticky = if mode & 0o1000 != 0 { " (sticky, like /tmp, which is not enough)" } else { "" };
            format!(
                "{flag} {path}: folder {} is writable by group or others (mode {mode:o}){sticky}, so someone else \
                 could replace {what} file. Keep it in a folder only its owner (or root) can write to, all the way up to /",
                dir.display()
            )
        }
        admin::DirProblem::Acl(problem) => format!(
            "{flag} {path}: folder {}: {problem}, so someone else could replace {what} file. Remove the entry \
             (setfacl -x), or keep the file elsewhere",
            dir.display()
        ),
        admin::DirProblem::Fuse(problem) => format!("{flag} {path}: folder {}: {problem}, so it could serve any {what} file", dir.display()),
        admin::DirProblem::NotADirectory => format!("failed to check {flag} {path}'s folder {}: not a directory", dir.display()),
        admin::DirProblem::Unexaminable(e) => format!("failed to check {flag} {path}'s folder {}: {e}", dir.display()),
    }
}

// After an open: `file` must be the file at `spelled` (see
// `require_real_folder`) -- nothing was swapped between the folder check
// and the open. The library's own post-open check (`admin::verify_opened`):
// where the kernel says the descriptor is (/proc/self/fd), and its device
// and inode against what the spelled path names now.
fn require_opened_at(file: &File, path: &Path, spelled: &Path) -> Result<(), String> {
    admin::verify_opened(file, spelled)
        .map_err(|e| format!("{} changed while it was being opened; refusing to use it ({e})", path.display()))
}

// Largest existing file `--force` will overwrite. A wrapped key is a few
// hundred bytes; something far bigger at the key path isn't one, and
// overwriting it would also mean allocating and writing that much eight
// times over.
const MAX_REPLACEABLE_KEY_FILE_LEN: u64 = 64 * 1024;

// Opens the file `--force` is about to replace, for `shred_replaced` to
// overwrite once the new key file has taken its name. Called before the
// rename, so everything refused here leaves both files as they were.
//
// Only ever a regular file, and only the one at `path` itself: a symlink
// there is refused rather than followed (following it would overwrite
// whatever it points at -- any file this user can write), as are a FIFO
// (which would block the open forever), a directory, and a device. So is a
// file with more than one name (hard links): the overwrite passes write
// the file itself, so they would also destroy the contents at its other
// name -- any file someone could link into the key's folder. The Windows
// tool refuses the same. The descriptor is opened `O_NOFOLLOW|O_NONBLOCK`,
// relative to the key folder's descriptor, and re-checked against what
// was examined, so nothing swapped in between gets overwritten either.
//
// `OldKeyFile::Unwritable` if the file can't be opened for writing
// (EACCES/EPERM -- this tool doesn't own it): it is still replaced, but
// not overwritten first, and the caller warns that it wasn't. Destroying
// the old bytes is worth attempting, but not worth failing the whole
// command over when this process isn't even allowed to write to the file
// it's replacing -- matches this project's macOS/Windows tools. Never
// silent: an operator relying on the overwrite must hear it didn't happen.
fn open_for_shredding(dir: &File, name: &CStr, path: &Path) -> Result<OldKeyFile, String> {
    let refuse = |why: &str| format!("{} {why}; refusing to replace it", path.display());
    let check = |mode: u32, nlink: u64, len: u64| -> Result<usize, String> {
        if mode & libc::S_IFMT != libc::S_IFREG {
            return Err(refuse("is not a regular file (a symlink, directory, FIFO, or device)"));
        }
        if nlink != 1 {
            return Err(refuse(&format!(
                "has {nlink} hard links; the key file must have exactly one name, so that overwriting it cannot alter a \
                 file at some other path"
            )));
        }
        if len > MAX_REPLACEABLE_KEY_FILE_LEN {
            return Err(refuse(&format!("is {len} bytes, far larger than any wrapped key")));
        }
        Ok(len as usize)
    };

    // Every stat and open below is relative to the key folder's descriptor
    // (`open_key_folder`), never a path the kernel resolves again.
    let examined = stat_at(dir, name).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    // st_nlink is a u64 on x86_64 and a u32 on aarch64.
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(examined.st_nlink);
    check(examined.st_mode, nlink, u64::try_from(examined.st_size).unwrap_or(u64::MAX))?;

    let file = match open_at(dir, name, libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY, 0) {
        Ok(file) => file,
        // Checked above: a regular file with one name.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(OldKeyFile::Unwritable(e)),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(refuse("changed to a symlink")),
        Err(e) => return Err(format!("failed to open {} to replace it: {e}", path.display())),
    };
    let opened = file.metadata().map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if (opened.dev(), opened.ino()) != (examined.st_dev, examined.st_ino) {
        return Err(refuse("was replaced while it was being examined"));
    }
    let len = check(opened.mode(), opened.nlink(), opened.len())?;
    Ok(OldKeyFile::Shred(file, len))
}

// The file `--force` replaces, as `open_for_shredding` found it.
enum OldKeyFile {
    // Opened for writing: `shred_replaced` overwrites it after the rename.
    Shred(File, usize),
    // This account may not write to it, so it is replaced without being
    // overwritten. Why the open was refused.
    Unwritable(std::io::Error),
}

// Overwrites the file `--force` just replaced for `SECURE_DELETE_ROUNDS`
// rounds -- each round first an all-zero-bit pass, then a pass of fresh
// random bits, fsync'd after every pass -- through the descriptor
// `open_for_shredding` returned. The rename has already removed its only
// name, so the kernel frees it when the descriptor closes.
//
// Only while it has no name left: if it still has one -- someone moved it
// aside between the check and the rename, so the rename replaced something
// else -- overwriting it would destroy a file that still exists. It is
// left alone then, and so is whatever the rename replaced.
fn shred_replaced(mut file: File, len: usize, path: &Path) -> Result<(), String> {
    let links = file.metadata().map_err(|e| format!("failed to stat the replaced {}: {e}", path.display()))?.nlink();
    if links != 0 {
        return Err(format!(
            "the file replaced at {} was moved while it was being replaced and still has {links} name(s); it was \
             left as it is, not overwritten",
            path.display()
        ));
    }
    let mut buf = vec![0u8; len];
    for _ in 0..SECURE_DELETE_ROUNDS {
        buf.iter_mut().for_each(|b| *b = 0); // pass: overwrite with bit 0 throughout
        overwrite_pass(&mut file, path, &buf)?;

        getrandom::fill(&mut buf).map_err(|e| format!("random overwrite of {} failed: {e}", path.display()))?; // pass: overwrite with a fresh random bit pattern
        overwrite_pass(&mut file, path, &buf)?;
    }
    Ok(())
}

// Rewinds to the start of `file` and writes `buf` (the same length as the
// file, per `shred_replaced`), fsync'ing before returning so this pass is
// durable on disk before the next one begins.
fn overwrite_pass(file: &mut File, path: &Path, buf: &[u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("secure delete: failed to seek {}: {e}", path.display()))?;
    file.write_all(buf)
        .map_err(|e| format!("secure delete: failed to write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("secure delete: failed to sync {}: {e}", path.display()))
}

// `provision`: with `retire`, the only place the setup calls are made. Always calls
// hkdfguard_create_kek, whether or not the KEK exists, as the Windows tool
// does: for an existing KEK that call loads it through the provider
// (`load_kek`) -- on TPM2, loading its key file into the TPM and checking
// it against the pinned Name; on PKCS#11, finding the key pair on the
// token -- so a key that exists on disk but won't load on this TPM, or
// doesn't match its pin, fails here at deployment rather than at the first
// wrap. kek_exists alone can't tell: on TPM2 it only reads the key file.
// kek_exists is still asked first, only to report the outcome precisely --
// "provisioned" versus "already provisioned". Neither call changes an
// existing KEK.
fn run_provision(mut service_name: String) -> Result<(), String> {
    let service_c = prepare_service(&mut service_name)?;

    let mut exists: c_int = 0;
    let rc = hkdfguard_kek_exists(service_c.as_ptr(), &mut exists);
    if rc != status::OK {
        return Err(format!("hkdfguard_kek_exists failed: {}", describe_status(rc)));
    }

    let rc = hkdfguard_create_kek(service_c.as_ptr());
    if rc != status::OK {
        return Err(format!(
            "hkdfguard_create_kek failed for service \"{service_name}\": {} (see the messages above for the \
             provider's reason)",
            describe_status(rc)
        ));
    }
    let fingerprint = read_kek_fingerprint(&service_c).map_err(|rc| {
        format!(
            "the KEK for service \"{service_name}\" exists but its fingerprint could not be read: {}",
            describe_status(rc)
        )
    })?;
    if exists == 1 {
        report(
            "the KEK was verified",
            &format!(
                "KEK already provisioned for service \"{service_name}\"; verified, nothing to do\n\
                 fingerprint: {} -- confirm it matches the one recorded when this service was provisioned",
                hex(&fingerprint)
            ),
        )
    } else {
        report(
            "the KEK was provisioned",
            &format!(
                "KEK provisioned for service \"{service_name}\"\nfingerprint: {} -- record this; retire requires it",
                hex(&fingerprint)
            ),
        )
    }
}

// Writes `text` and a newline to standard output and flushes it. Used in
// place of `println!`, which panics -- exit status 101 and a Rust panic
// message -- when the write fails: a reader that closed its end of the
// pipe, a full disk behind a redirect.
//
// Through `write_fd1`, not `std::io::stdout()`: std reports a write to a
// descriptor that isn't open for writing (EBADF) as a success, and the
// command would then say it had printed what went nowhere.
fn write_stdout(text: &str) -> std::io::Result<()> {
    let mut line = Vec::with_capacity(text.len() + 1);
    line.extend_from_slice(text.as_bytes());
    line.push(b'\n');
    write_fd1(&line)
}

// Writes all of `bytes` to file descriptor 1 with write(2) itself. Two
// things `std::io::stdout()` does are unwanted here: it turns EBADF -- a
// standard output that is closed, or open only for reading -- into
// success, so a command would exit 0 having delivered nothing; and it
// copies what it is given into a buffer of its own that is never wiped,
// which for `decrypt` is the plaintext.
fn write_fd1(bytes: &[u8]) -> std::io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        // SAFETY: `rest` is readable for `rest.len()` bytes; write(2) reads
        // at most that many and keeps nothing.
        let n = unsafe { libc::write(libc::STDOUT_FILENO, rest.as_ptr().cast(), rest.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        rest = &rest[n as usize..];
    }
    Ok(())
}

// Prints what a command did, once it has done it. If standard output
// can't be written, the same lines go to standard error -- a new KEK's
// fingerprint is printed nowhere else -- and the command fails, saying
// that `done` happened all the same.
fn report(done: &str, text: &str) -> Result<(), String> {
    write_stdout(text).map_err(|e| {
        eprintln!("{text}");
        format!("{done}, but the lines above could not be written to standard output: {e}")
    })
}

// The fingerprint of the KEK `service` resolves to now, through the C ABI;
// the status code when it can't be read.
fn read_kek_fingerprint(service: &CString) -> Result<[u8; FINGERPRINT_LEN], c_int> {
    let mut out = [0u8; FINGERPRINT_LEN];
    let mut out_len = FINGERPRINT_LEN as c_int;
    let rc = hkdfguard_kek_fingerprint(service.as_ptr(), out.as_mut_ptr(), &mut out_len);
    if rc != status::OK {
        return Err(rc);
    }
    if out_len != FINGERPRINT_LEN as c_int {
        return Err(status::INTERNAL_ERROR);
    }
    Ok(out)
}

// `retire`: deletes the service's KEK for good, through the library's
// Rust-only admin API (deliberately not in the C ABI, so no application
// linking the library can call it). The library confirms the fingerprint
// twice -- against the KEK the service resolves to, and on the exact
// objects it deletes -- so nothing is deleted on a mismatch, and a KEK
// that can't be confirmed is never deleted.
fn run_retire(mut service_name: String, fingerprint: [u8; FINGERPRINT_LEN]) -> Result<(), String> {
    let service_c = prepare_service(&mut service_name)?;
    match admin::retire_kek(&service_name, &fingerprint) {
        Ok(provider) => report(
            "the KEK was retired",
            &format!(
                "retired KEK for service \"{service_name}\" (fingerprint {}, provider {})\n\
                 every payload wrapped under it is now permanently unrecoverable",
                hex(&fingerprint),
                provider.as_str()
            ),
        ),
        Err(e) if e.status == status::KEK_NOT_FOUND => {
            Err(format!("no KEK exists for service \"{service_name}\"; nothing to retire"))
        }
        Err(e) if e.status == status::KEK_FINGERPRINT_MISMATCH => Err(match read_kek_fingerprint(&service_c) {
            Ok(current) => format!(
                "fingerprint mismatch for service \"{service_name}\": the current KEK is {}, not {}; nothing was deleted",
                hex(&current),
                hex(&fingerprint)
            ),
            Err(_) => format!(
                "fingerprint mismatch for service \"{service_name}\": the current KEK is not {}; nothing was deleted",
                hex(&fingerprint)
            ),
        }),
        Err(e) => Err(format!(
            "could not retire the KEK for service \"{service_name}\": {} ({})",
            e.message,
            describe_status(e.status)
        )),
    }
}

// Where `wrap`, or `protect --key-file-path`, will write its key file,
// once every check that needs nothing secret has passed: `checked` is the
// path `require_real_folder` returned, which every filesystem call uses;
// `shown` is the operator's spelling, for messages.
struct KeyFileTarget {
    checked: PathBuf,
    shown: String,
    force: bool,
    group: Option<(libc::gid_t, String)>,
}

// The key file checks, made before the DEK or secret is read or any
// provider is touched.
fn prepare_key_file_target(key_file_path: String, force: bool, group: Option<String>) -> Result<KeyFileTarget, String> {
    // Before anything else -- reading the DEK, any provider work -- the key
    // file's folder must be a real folder at its spelled location. Every
    // filesystem call below then uses the path that check returns, never
    // `key_file_path` as given (see require_real_folder); messages still
    // show the operator's spelling. Checked again, with the open
    // descriptor, when the file is replaced and created below.
    let checked = require_real_folder(Path::new(&key_file_path))?;
    // Someone the library would trust with a key file: under the
    // production model, root or a deployer, or nothing is written.
    require_may_persist_key_files()?;
    // And not in a folder (or under one) that someone untrusted can write
    // to, sticky /tmp included: the library would refuse to read the key
    // file there, so refuse to write it (see require_unshared_folder).
    let trust = admin::key_file_writer_trust().map_err(|e| e.message)?;
    require_unshared_folder(Path::new(&key_file_path), &checked, &*trust)?;
    // And beneath a folder the policy allows key files in (key_files.roots):
    // the library opens no key file anywhere else. Asked after the folder
    // checks, in the library's order: a key file someone else could
    // replace is that first, wherever it is.
    require_within_key_file_roots(&key_file_path, &checked)?;

    // Fast, friendly pre-check: fail before reading the DEK or touching
    // the provider if the output path obviously already exists and --force
    // wasn't passed. The final `create_new` open below is the actual
    // correctness guarantee against the exists-then-create race; this is
    // purely a fail-fast convenience on top of it.
    if path_is_taken(&checked) && !force {
        return Err(format!("{key_file_path} already exists; pass --force|-f to overwrite"));
    }
    let group = group.as_deref().map(resolve_key_file_group).transpose()?;
    Ok(KeyFileTarget { checked, shown: key_file_path, force, group })
}

// The KEK this payload was actually sealed to, as the library embedded
// it in the payload it just returned -- not from a separate
// hkdfguard_kek_fingerprint call, so there is no window between "which
// KEK?" and "wrap under it", and what is checked and printed is exactly
// what the output will carry. With --fingerprint, this is the operator's
// assertion of which KEK the secret may be committed to: on a mismatch
// (the service's KEK replaced, re-provisioned, or on another provider
// than expected) nothing is written, and with --force the existing key
// file is left as it was. `function` and `what` name the wrap call and
// what it wrapped, for the messages.
fn confirm_fingerprint(
    wrapped: &[u8],
    expected: Option<[u8; FINGERPRINT_LEN]>,
    service_name: &str,
    function: &str,
    what: &str,
) -> Result<[u8; FINGERPRINT_LEN], String> {
    let used = admin::payload_fingerprint(wrapped)
        .ok_or_else(|| format!("{function} returned a payload with no readable KEK fingerprint; nothing was written"))?;
    if let Some(expected) = expected {
        if used != expected {
            return Err(format!(
                "fingerprint mismatch for service \"{service_name}\": the service's KEK is {}, not {}; nothing was \
                 written -- {what} was NOT committed to that key",
                hex(&used),
                hex(&expected)
            ));
        }
    }
    Ok(used)
}

// The line every successful wrap prints about the KEK it used.
fn fingerprint_line(used: &[u8; FINGERPRINT_LEN], confirmed: bool) -> String {
    format!(
        "fingerprint: {}{}",
        hex(used),
        if confirmed { " (confirmed)" } else { " -- confirm it matches the one recorded when this service was provisioned" }
    )
}

// Writes `wrapped` to the key file: in full to a temporary file beside it
// first, then under its real name, so until that last step the folder
// holds exactly what it held before, whatever fails. Returns who may
// access the file, for the success message.
fn write_key_file(target: &KeyFileTarget, wrapped: &[u8]) -> Result<String, String> {
    let mode = if target.group.is_some() { KEY_FILE_GROUP_MODE } else { KEY_FILE_MODE };
    let staged = stage_key_file(&target.checked, &target.shown, wrapped, target.group.as_ref(), mode)?;
    if let Some(warning) = publish_key_file(staged, &target.checked, &target.shown, target.force)? {
        eprintln!("{PROGRAM_NAME}: warning: {warning}");
    }
    Ok(match &target.group {
        Some((_, name)) => format!("owner read/write + {name} read-only"),
        None => "owner read/write".to_string(),
    })
}

// `wrap`: no setup calls. The wrap is completed in memory before the
// existing key file (if any) is touched, so a failure -- most likely "no
// KEK provisioned" -- never costs the caller the key file they had.
fn run_wrap(
    key_file_path: String,
    mut service_name: String,
    dek_source: DekSource,
    force: bool,
    group: Option<String>,
    expected_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
) -> Result<(), String> {
    if matches!(dek_source, DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_)) {
        return run_wrap_envelope(key_file_path, service_name, dek_source, force, group, expected_fingerprint);
    }
    // A plaintext DEK, for a service the policy opted into envelopes only
    // (delivery.require_signed_delivery): refused from the flags and the
    // policy alone, before the DEK is read, any provider reached, or the
    // key file or its folder looked at. For every other service -- and for
    // a service name or policy the checks below will refuse anyway -- this
    // decides nothing, and wrap goes on exactly as it always has.
    if let Some(refusal) = admin::refuse_plaintext_delivery(&service_name) {
        return Err(format!("{} ({})", refusal.message, status_name(refusal.status)));
    }
    let target = prepare_key_file_target(key_file_path, force, group)?;
    let service_c = prepare_service(&mut service_name)?;

    let wrapped = {
        // The plaintext DEK is scoped as tightly as possible: read and
        // decode it into a locked scratch buffer, wrap it, and let
        // `DekScratch`'s `Drop` scrub it the instant this block ends --
        // immediately after wrap_dek is done with it, rather than at the
        // end of this function, which would leave it sitting in memory,
        // unused but unwiped, through the file write below. `load_dek`
        // wipes the base64 text it read on the way out, so no copy of that
        // survives this line either.
        let mut scratch = DekScratch::new();
        let dek = load_dek(&dek_source, &mut scratch)?;
        wrap_dek(&service_c, &service_name, dek)?
        // `scratch` is zeroed (and unlocked) here, as this block ends --
        // immediately after wrap_dek returns the wrapped (encrypted, no
        // longer secret) form, which is the only thing that survives past
        // this point.
    };

    let used_fingerprint =
        confirm_fingerprint(&wrapped, expected_fingerprint, &service_name, "hkdfguard_wrap_dek", "the DEK")?;
    let access = write_key_file(&target, &wrapped)?;
    report(
        "the wrapped key was written",
        &format!(
            "wrapped key written to {} ({} bytes, {access}, service \"{service_name}\")\n{}",
            target.shown,
            wrapped.len(),
            fingerprint_line(&used_fingerprint, expected_fingerprint.is_some())
        ),
    )
}

// `rewrap` (docs/specs/aead-sessions-v1.md §17.6): the key file's DEK,
// moved by the library to the service's current KEK without leaving it,
// written back over the file atomically with the file's owner, group and
// mode. Who may run it, and which folders, are `wrap --force`'s rules.
fn run_rewrap(key_file_path: String, mut service_name: String, expected: Option<[u8; FINGERPRINT_LEN]>) -> Result<(), String> {
    let target = prepare_key_file_target(key_file_path, true, None)?;
    let service_c = prepare_service(&mut service_name)?;
    let shown = target.shown.clone();

    // 2. The key file, with every check hkdfguard_open_file makes.
    let path_c = CString::new(target.checked.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("{shown}: the path contains a NUL byte"))?;
    let mut old = [0u8; MAX_PAYLOAD_LEN];
    let mut old_len = old.len() as c_int;
    let rc = hkdfguard_open_file(path_c.as_ptr(), old.as_mut_ptr(), &mut old_len);
    if rc != status::OK {
        return Err(format!("{shown}: HKDFGUARD_ERR_{}: {}", status_name(rc), describe_status(rc)));
    }
    let old = &old[..old_len as usize];
    let old_fingerprint =
        admin::payload_fingerprint(old).ok_or_else(|| format!("{shown}: the payload names no KEK fingerprint"))?;
    // Who owns it now, and its mode, for the file that replaces it. Before
    // any provider is reached: a re-wrap that can't be written wastes an
    // unwrap and a wrap, and is audited as one that failed.
    let meta = fs::symlink_metadata(&target.checked).map_err(|e| format!("{shown}: can't be examined: {e}"))?;
    let read = ReadKeyFile { dev: meta.dev(), ino: meta.ino(), bytes: old };
    require_may_give(&shown, meta.uid(), meta.gid())?;
    let mode = rewrapped_mode(meta.mode());
    let group = (meta.gid(), format!("gid {}", meta.gid()));

    // 3. The KEK the service resolves to now, and the one the operator means.
    let current = read_kek_fingerprint(&service_c).map_err(|rc| {
        format!(
            "the current KEK for service \"{service_name}\" can't be read: HKDFGUARD_ERR_{}: {}; {shown} was not touched",
            status_name(rc),
            describe_status(rc)
        )
    })?;
    if let Some(expected) = expected {
        if expected != current {
            return Err(format!(
                "fingerprint mismatch for service \"{service_name}\": its current KEK is {}, not {}; {shown} was not \
                 touched. Provision the KEK you meant, or move the service to the provider that holds it, first",
                hex(&current),
                hex(&expected)
            ));
        }
    }
    // Already under it: re-wrapping would change nothing, and a no-op that
    // looked like success could be followed by retiring the only KEK the
    // file opens under.
    if old_fingerprint == current {
        let unchanged = format!("{shown} is unchanged: it is already under service \"{service_name}\"'s current KEK {}", hex(&current));
        if expected.is_some() {
            return report("nothing needed re-wrapping", &format!("{unchanged}; nothing was re-wrapped"));
        }
        return Err(format!(
            "{unchanged}, so there was nothing to re-wrap. If a new KEK was to replace it, it does not exist yet: \
             provision it (or move the service to the provider that holds it) and run rewrap again. To confirm this \
             KEK is the one meant, pass --fingerprint {}",
            hex(&current)
        ));
    }

    // 4. The re-wrap, in the library. Event 1016 waits for the file to be
    // replaced: `pending` dropped before then writes the re-wrap's failure,
    // naming the file.
    let pending = admin::rewrap_key_file_payload(&service_name, old, &target.checked)
        .map_err(|e| format!("{shown}: HKDFGUARD_ERR_{}: {}", status_name(e.status), describe_status(e.status)))?;
    let new_fingerprint = admin::payload_fingerprint(pending.payload());
    if new_fingerprint != Some(current) {
        return Err(format!(
            "service \"{service_name}\"'s KEK changed while {shown} was being re-wrapped (now {}, was {}); {shown} was \
             not touched. Run rewrap again",
            new_fingerprint.map(|f| hex(&f)).unwrap_or_else(|| "(unreadable)".to_string()),
            hex(&current)
        ));
    }

    // 5. Replaced atomically: staged beside it, flushed, put in its place
    // if that is still the file read in step 2, the folder flushed. A
    // failure before then leaves what is there as it was.
    let staged = stage_key_file_owned(&target.checked, &shown, pending.payload(), Some(meta.uid()), Some(&group), mode)?;
    let mut published = false;
    let result = publish_key_file_reporting(staged, &target.checked, &shown, true, Some(&read), &mut published);
    let new = pending.payload().to_vec();
    if published {
        pending.commit();
    }
    if let Some(warning) = result? {
        eprintln!("{PROGRAM_NAME}: warning: {warning}");
    }

    // 6. One line.
    let created = admin::payload_dek_created_at(&new).map(rfc3339_utc).unwrap_or_else(|| "(unavailable)".to_string());
    report(
        "the key file was re-wrapped",
        &format!(
            "re-wrapped {shown} (service \"{service_name}\"): old KEK {}, new KEK {}, dek_created_at {created}",
            hex(&old_fingerprint),
            hex(&current)
        ),
    )
}

// The re-wrapped key file's mode: the old one's permission bits, owner
// read/write and group read at most, and owner read always. Nothing is
// added; write for the group and anything for others are dropped. So 0400
// stays 0400 and 0440 stays 0440 (aead-sessions-v1.md §17.6).
fn rewrapped_mode(old: u32) -> u32 {
    (old & KEY_FILE_GROUP_MODE) | 0o400
}

// `rewrap` keeps the key file's owner and group. Only root may give a file
// to another account, and only root or a member may give it a group:
// checked before any provider is reached, rather than discovered when the
// re-wrapped file is staged.
fn require_may_give(shown: &str, owner: libc::uid_t, gid: libc::gid_t) -> Result<(), String> {
    // SAFETY: geteuid/getegid take no arguments and cannot fail.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if may_give(owner, gid, euid, egid, &supplementary_groups()) {
        return Ok(());
    }
    Err(format!(
        "{shown} is owned by uid {owner}, group gid {gid}, and the re-wrapped file must keep both: only root, or uid \
         {owner} as a member of gid {gid}, can give it them. Run rewrap as root; {shown} was not touched"
    ))
}

fn may_give(owner: libc::uid_t, gid: libc::gid_t, euid: libc::uid_t, egid: libc::gid_t, groups: &[libc::gid_t]) -> bool {
    euid == 0 || (owner == euid && (gid == egid || groups.contains(&gid)))
}

// This process's supplementary groups. Empty if they can't be read, which
// `may_give` then judges as no membership.
fn supplementary_groups() -> Vec<libc::gid_t> {
    // SAFETY: a zero count asks only for the number of groups.
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if n <= 0 {
        return Vec::new();
    }
    let mut groups = vec![0; n as usize];
    // SAFETY: `groups` is writable for `n` gid_t values.
    let got = unsafe { libc::getgroups(n, groups.as_mut_ptr()) };
    groups.truncate(got.max(0) as usize);
    groups
}

// Seconds since the epoch as RFC 3339 UTC, e.g. 2026-12-16T09:30:00Z.
fn rfc3339_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

// `protect`: `wrap`, for a secret (a password) bound to a secret name,
// written to a key file exactly as `wrap` writes one -- or, with --stdout,
// printed as base64 for the caller to store. No setup calls.
fn run_protect(
    mut service_name: String,
    secret_name: String,
    source: DekSource,
    base64: bool,
    output: ProtectOutput,
    expected_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
) -> Result<(), String> {
    let sealed = matches!(source, DekSource::EnvelopeStdin | DekSource::EnvelopeFile(_));
    // As in `run_wrap`: a plaintext secret, for a service the policy opted
    // into sealed ones only (delivery.require_signed_secrets).
    if !sealed {
        if let Some(refusal) = admin::refuse_plaintext_secret(&service_name, &secret_name) {
            return Err(format!("{} ({})", refusal.message, status_name(refusal.status)));
        }
    }
    // Every check that needs nothing secret, first.
    let target = match output {
        ProtectOutput::KeyFile { key_file_path, force, group } => {
            Some(prepare_key_file_target(key_file_path, force, group)?)
        }
        ProtectOutput::Stdout => None,
    };
    let name_c = validate_secret_name(&secret_name)?;
    let service_c = prepare_service(&mut service_name)?;

    // Dropping `pending` on a failure below records nothing: the sealed
    // secret may be delivered again.
    let (wrapped, pending) = if sealed {
        let bytes = read_delivery(&source, "--secret-envelope-file", "the sealed secret", admin::MAX_SEALED_SECRET_LEN)?;
        let (wrapped, pending) = admin::wrap_from_sealed_secret(&service_name, &secret_name, &bytes)
            .map_err(|e| format!("the sealed secret was not accepted: {}; nothing was written", describe_admin_error(&e)))?;
        (wrapped, Some(pending))
    } else {
        // As in `run_wrap`: the plaintext lives only in the locked scratch
        // buffer, zeroed when this block ends.
        let mut scratch = SecretScratch::new();
        let secret = load_secret(&source, base64, &mut scratch)?;
        (wrap_secret(&service_c, &service_name, &name_c, secret)?, None)
    };
    // Once the payload is out: records the sealed secret as accepted.
    let commit = |to: &str| match pending {
        None => Ok(()),
        Some(pending) => pending.commit().map_err(|e| {
            format!(
                "the protected secret was written to {to}, but the sealed secret was not recorded as accepted, so it could be \
                 delivered again until it expires: {}",
                describe_admin_error(&e)
            )
        }),
    };

    let function = if sealed { "the wrap from the sealed secret" } else { "hkdfguard_wrap_secret" };
    let used_fingerprint = confirm_fingerprint(&wrapped, expected_fingerprint, &service_name, function, "the secret")?;
    let fingerprint = fingerprint_line(&used_fingerprint, expected_fingerprint.is_some());
    match target {
        Some(target) => {
            let access = write_key_file(&target, &wrapped)?;
            commit(&target.shown)?;
            report(
                "the protected secret was written",
                &format!(
                    "protected secret written to {} ({} bytes, {access}, service \"{service_name}\", secret \"{secret_name}\")\n{fingerprint}",
                    target.shown,
                    wrapped.len()
                ),
            )
        }
        None => {
            // stdout carries the payload alone, so it can be captured as
            // is; everything else goes to stderr.
            let mut text = [0u8; INITIAL_SECRET_WRAPPED_CAPACITY.div_ceil(3) * 4];
            // `wrap_secret` never returns more than INITIAL_SECRET_WRAPPED_CAPACITY bytes.
            let encoded = Base64::encode(&wrapped, &mut text).expect("`text` holds the base64 of the largest payload");
            // The payload is this command's whole product: if it can't
            // be written, nothing was produced.
            write_stdout(encoded)
                .map_err(|e| format!("could not write the protected secret to standard output: {e}; nothing was stored"))?;
            commit("standard output")?;
            eprintln!(
                "protected secret printed as base64 ({} bytes wrapped, service \"{service_name}\", secret \"{secret_name}\"). \
                 Store it where only root or a deployer can write: anyone who can replace it, and can wrap under \
                 this service's KEK, can substitute a secret they know",
                wrapped.len()
            );
            eprintln!("{fingerprint}");
            Ok(())
        }
    }
}

// The key file's folder, opened once its checks have passed
// (`require_real_folder`, `require_unshared_folder`). Every create, link,
// rename and remove that follows is made relative to this descriptor, so
// a folder moved, or swapped for a link, after the checks can't redirect
// any of them: under the developer model a root `wrap` often writes into a
// folder the application's account owns, and can change. Confirmed to be
// the folder spelled, as the library confirms every file it opens.
fn open_key_folder(spelled: &Path, shown: &str) -> Result<(File, PathBuf), String> {
    use std::os::unix::ffi::OsStrExt;
    let folder = spelled.parent().ok_or_else(|| format!("{shown} has no parent folder"))?.to_path_buf();
    let c = CString::new(folder.as_os_str().as_bytes()).map_err(|_| format!("{shown}: the path contains a NUL byte"))?;
    // SAFETY: a NUL-terminated path; these flags take no mode argument.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("failed to open the folder of {shown}: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: a descriptor just opened, owned by nothing else.
    let dir = unsafe { File::from_raw_fd(fd) };
    admin::verify_opened(&dir, &folder)
        .map_err(|e| format!("the folder of {shown} changed while it was being opened; refusing to use it ({e})"))?;
    Ok((dir, folder))
}

// What `name` in `dir` is, the name itself if it is a link.
fn stat_at(dir: &File, name: &CStr) -> std::io::Result<libc::stat> {
    // SAFETY: an all-zero `stat` is a valid value for fstatat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor, a NUL-terminated name, and a `stat` that
    // lives for the call.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

// openat(2) on `name` in `dir`, close-on-exec.
fn open_at(dir: &File, name: &CStr, flags: c_int, mode: libc::mode_t) -> std::io::Result<File> {
    // SAFETY: a valid descriptor and a NUL-terminated name; `mode` is read
    // only with O_CREAT, as openat's variadic argument.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, libc::c_uint::from(mode)) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just opened, owned by nothing else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

// Whether `name` in `dir` is `file` itself (device and inode).
fn is_file_at(file: &File, dir: &File, name: &CStr) -> bool {
    match (file.metadata(), stat_at(dir, name)) {
        (Ok(opened), Ok(named)) => (opened.dev(), opened.ino()) == (named.st_dev, named.st_ino),
        _ => false,
    }
}

// `remove_created_file`, relative to the key folder's descriptor.
fn remove_created_at(dir: &File, name: &CStr, file: &File) {
    if is_file_at(file, dir, name) {
        // SAFETY: a valid descriptor and a NUL-terminated name.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    }
}

// Gives `file` the name `name` in `dir`: the open file itself, through
// /proc/self/fd, whatever its staged name `temp_name` refers to by now.
// Where /proc isn't mounted, by `temp_name`, which the caller has just
// confirmed is `file` (and confirms again once it is named).
fn link_opened_at(file: &File, dir: &File, temp_name: &CStr, name: &CStr) -> std::io::Result<()> {
    let own = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).expect("no NUL in a number");
    // SAFETY: NUL-terminated paths and valid descriptors.
    if unsafe { libc::linkat(libc::AT_FDCWD, own.as_ptr(), dir.as_raw_fd(), name.as_ptr(), libc::AT_SYMLINK_FOLLOW) } == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() != Some(libc::ENOENT) || Path::new("/proc/self/fd").exists() {
        return Err(e);
    }
    // SAFETY: as above.
    if unsafe { libc::linkat(dir.as_raw_fd(), temp_name.as_ptr(), dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    Err(std::io::Error::last_os_error())
}

// Removes the file this run created -- but only if `path` still names
// that very file: the same device and inode as the open descriptor. Linux
// can't unlink through a descriptor, so this is the nearest thing to it; a
// file someone renamed into place after the fact is left alone. Best
// effort: it only ever runs on a path that is already failing.
fn remove_created_file(path: &Path, file: &File) {
    let (Ok(opened), Ok(named)) = (file.metadata(), fs::symlink_metadata(path)) else {
        return;
    };
    if (opened.dev(), opened.ino()) == (named.dev(), named.ino()) {
        let _ = fs::remove_file(path);
    }
}

// A key file written in full under a temporary name, waiting for
// `publish_key_file` to give it its real one.
struct StagedKeyFile {
    // The key file's folder (`open_key_folder`), where it was checked, and
    // the key file's and the staged file's names in it.
    dir: File,
    folder: PathBuf,
    name: CString,
    temp_name: CString,
    file: File,
    // The staged file's path, for messages and the signal handler.
    temp: PathBuf,
    // Until the staged file has its real name or is removed.
    interrupted: RemoveOnSignal,
}

// The temporary file a terminating signal should take with it, as a C
// string the handler can pass straight to unlink(2); null when there is
// none.
static STAGED_TEMP: std::sync::atomic::AtomicPtr<libc::c_char> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

// Runs on SIGINT, SIGTERM and SIGHUP while a key file is staged: removes
// the temporary file, then lets the signal end the process as it would
// have. Only async-signal-safe calls: unlink, signal, raise.
extern "C" fn remove_staged_temp(signal: libc::c_int) {
    let temp = STAGED_TEMP.load(std::sync::atomic::Ordering::SeqCst);
    if !temp.is_null() {
        // SAFETY: a non-null STAGED_TEMP is a NUL-terminated string that is
        // never freed (see `RemoveOnSignal::arm`).
        unsafe { libc::unlink(temp) };
    }
    // SAFETY: both take plain integers. The signal is blocked while its
    // handler runs, so the one raised here is delivered, with the default
    // action restored, as soon as this returns: the process ends exactly
    // as it would have with no handler.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

// While this lives, a signal that ends the run removes the staged
// temporary file first, so Ctrl-C or a `systemctl stop` in the middle of a
// wrap leaves nothing behind in the key folder. (SIGKILL and a power cut
// can't be caught: the file they leave is a hidden `.<name>.hkdfguard-<hex>`
// holding the wrapped payload, which is ciphertext.)
struct RemoveOnSignal {
    // The CLI stages one file per run; this binary's tests stage many, on
    // several threads, and there is one STAGED_TEMP. They take turns.
    #[cfg(test)]
    _one_at_a_time: std::sync::MutexGuard<'static, ()>,
}

impl RemoveOnSignal {
    fn arm(temp: &Path) -> Result<Self, String> {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::atomic::Ordering;
        #[cfg(test)]
        let one_at_a_time = {
            static STAGING: std::sync::Mutex<()> = std::sync::Mutex::new(());
            STAGING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let name = std::ffi::CString::new(temp.as_os_str().as_bytes()).map_err(|_| "the key file path holds a NUL byte".to_string())?;
        // Never freed: the handler may be reading it at any moment after
        // this, and the CLI stages one file per run.
        STAGED_TEMP.store(name.into_raw(), Ordering::SeqCst);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: an all-zero `sigaction` is valid (an empty mask, no
            // flags); the handler is an `extern "C" fn(c_int)`, which is
            // what a handler without SA_SIGINFO is; `action` lives for the
            // call and no old action is asked for.
            let installed = unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = remove_staged_temp as extern "C" fn(libc::c_int) as libc::sighandler_t;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(signal, &action, std::ptr::null_mut())
            };
            if installed != 0 {
                let e = std::io::Error::last_os_error();
                STAGED_TEMP.store(std::ptr::null_mut(), Ordering::SeqCst);
                return Err(format!("could not arrange for an interrupted run to clean up after itself: {e}"));
            }
        }
        Ok(RemoveOnSignal {
            #[cfg(test)]
            _one_at_a_time: one_at_a_time,
        })
    }
}

impl Drop for RemoveOnSignal {
    fn drop(&mut self) {
        // The handlers stay: with nothing staged they only end the process.
        STAGED_TEMP.store(std::ptr::null_mut(), std::sync::atomic::Ordering::SeqCst);
    }
}

// Writes `wrapped` to a new hidden file in `path`'s folder, named after it
// plus a random suffix, with its final group and mode, and flushes it to
// storage. On any failure the temporary file is removed again, so nothing
// is left behind. `shown` is the path as the operator spelled it, for
// messages.
//
// `create_new` with `O_NOFOLLOW` and `.mode(KEY_FILE_MODE)` create the file
// atomically, never through anything already there, and with no window in
// which it has broader (umask-derived) permissions. With --group, the file
// goes to that group on the open descriptor before a byte is written, so
// it never holds the payload under any other group; the mode widens to
// 0640 only after the group is right. A non-root caller can only give
// groups it belongs to: the kernel's rule, reported plainly.
fn stage_key_file(
    path: &Path,
    shown: &str,
    wrapped: &[u8],
    group: Option<&(libc::gid_t, String)>,
    mode: u32,
) -> Result<StagedKeyFile, String> {
    stage_key_file_owned(path, shown, wrapped, None, group, mode)
}

// `stage_key_file`, giving the file to `owner` as well (`rewrap`, which
// keeps the replaced file's owner and group) on the open descriptor before
// a byte is written. Only root can give a file to another account: the
// kernel's rule, reported plainly.
fn stage_key_file_owned(
    path: &Path,
    shown: &str,
    wrapped: &[u8],
    owner: Option<libc::uid_t>,
    group: Option<&(libc::gid_t, String)>,
    mode: u32,
) -> Result<StagedKeyFile, String> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let spelled = require_real_folder(path)?;
    let name = spelled.file_name().ok_or_else(|| format!("{shown} names no file"))?.as_bytes().to_vec();
    let (dir, folder) = open_key_folder(&spelled, shown)?;
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| format!("the OS random number generator failed: {e}"))?;
    let temp_bytes = [&b"."[..], &name, format!(".hkdfguard-{}", hex(&suffix)).as_bytes()].concat();
    let nul = |_| format!("{shown}: the path contains a NUL byte");
    let temp = folder.join(std::ffi::OsString::from_vec(temp_bytes.clone()));
    let (name, temp_name) = (CString::new(name).map_err(nul)?, CString::new(temp_bytes).map_err(nul)?);
    // Before the file exists, so there is no moment it could be orphaned in.
    let interrupted = RemoveOnSignal::arm(&temp)?;

    // Created in the folder that was checked, through its descriptor:
    // never through anything already there, and never anywhere else.
    let mut file = open_at(&dir, &temp_name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW, KEY_FILE_MODE)
        .map_err(|e| format!("failed to create a temporary file beside {shown}: {e}"))?;
    let result = (|| {
        // A default ACL on the folder was copied onto the new file: removed
        // before a byte is written, so only the owner and --group can read
        // it, and its mode, set below, is the whole story.
        admin::strip_acl(&file).map_err(|e| format!("failed to remove the ACL {shown} inherited from its folder: {e}"))?;
        if let Some(uid) = owner {
            // SAFETY: a valid open descriptor; gid -1 leaves the group as it is.
            if unsafe { libc::fchown(file.as_raw_fd(), uid, libc::gid_t::MAX) } != 0 {
                let e = std::io::Error::last_os_error();
                return Err(format!("could not give {shown} to uid {uid}: {e} (only root can give a file to another account)"));
            }
        }
        if let Some((gid, group_name)) = group {
            // SAFETY: a valid open descriptor; uid -1 leaves the owner as it is.
            if unsafe { libc::fchown(file.as_raw_fd(), libc::uid_t::MAX, *gid) } != 0 {
                let e = std::io::Error::last_os_error();
                return Err(format!(
                    "could not give {shown} to group \"{group_name}\": {e} (only root, or a member of the group, can)"
                ));
            }
        }
        file.write_all(wrapped).map_err(|e| format!("failed to write {shown}: {e}"))?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("failed to set permissions on {shown}: {e}"))?;
        file.sync_all().map_err(|e| format!("failed to flush {shown} to storage: {e}"))
    })();
    if let Err(e) = result {
        remove_created_at(&dir, &temp_name, &file);
        return Err(e);
    }
    Ok(StagedKeyFile { dir, folder, name, temp_name, file, temp, interrupted })
}

// Gives the staged key file its real name, `path`, and flushes the folder,
// so a reported success survives a crash. The temporary name this run
// created is gone afterwards, whatever happens.
//
// With no file at `path`, a hard link: it fails if one appeared meanwhile,
// so a key file is never replaced without --force. With --force and a file
// there, `rename(2)` over it: one step, so `path` names the old key file
// or the new one at every moment, never neither. The old file is opened
// and checked first (`open_for_shredding`); anything refused there leaves
// both as they were. Once the rename is done the new key file is in place,
// so a failure overwriting the old one -- or not being allowed to try -- is
// returned as a warning, not an error. The folder is flushed before the
// old file is overwritten, so a crash can't leave `path` naming a file
// already destroyed; and the old file is overwritten before the checks
// that follow the rename, so none of them failing leaves it intact on the
// disk.
fn publish_key_file(staged: StagedKeyFile, path: &Path, shown: &str, force: bool) -> Result<Option<String>, String> {
    publish_key_file_reporting(staged, path, shown, force, None, &mut false)
}

// The key file `rewrap` read, which the re-wrapped one may replace.
struct ReadKeyFile<'a> {
    dev: u64,
    ino: u64,
    bytes: &'a [u8],
}

impl ReadKeyFile<'_> {
    // Whether `name` in `dir` is still that file, holding those bytes.
    fn is_still_at(&self, dir: &File, name: &CStr) -> std::io::Result<bool> {
        let file = open_at(dir, name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY, 0)?;
        let meta = file.metadata()?;
        if (meta.dev(), meta.ino()) != (self.dev, self.ino) {
            return Ok(false);
        }
        let mut now = Vec::with_capacity(self.bytes.len() + 1);
        file.take(self.bytes.len() as u64 + 1).read_to_end(&mut now)?;
        Ok(now == self.bytes)
    }
}

fn changed_meanwhile(shown: &str) -> String {
    format!(
        "{shown} was changed, replaced or removed by something else while it was being re-wrapped; it was left as it is \
         now. If it holds a new key file that still needs re-wrapping, run rewrap again"
    )
}

fn not_compared(shown: &str, e: &std::io::Error) -> String {
    format!("{shown} could not be compared with the key file that was read ({e}); it was not replaced")
}

// Exchanges what `a` and `b` in `dir` name, in one step: both names exist
// throughout.
fn exchange_at(dir: &File, a: &CStr, b: &CStr) -> std::io::Result<()> {
    #[cfg(test)]
    if test_hooks::exchange_unsupported() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: a valid descriptor and NUL-terminated names.
    if unsafe { libc::renameat2(dir.as_raw_fd(), a.as_ptr(), dir.as_raw_fd(), b.as_ptr(), libc::RENAME_EXCHANGE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// Holds back the signals `RemoveOnSignal` handles while it lives; one that
// arrives meanwhile is delivered when it is dropped.
struct SignalsHeld {
    before: libc::sigset_t,
}

impl SignalsHeld {
    fn hold() -> Self {
        // SAFETY: an all-zero `sigset_t` is valid storage for sigemptyset
        // and pthread_sigmask to fill; both sets live for the calls. None
        // of these can fail with these arguments.
        unsafe {
            let mut held: libc::sigset_t = std::mem::zeroed();
            let mut before: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut held);
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::sigaddset(&mut held, signal);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &held, &mut before);
            SignalsHeld { before }
        }
    }
}

impl Drop for SignalsHeld {
    fn drop(&mut self) {
        // SAFETY: the mask pthread_sigmask returned in `hold`; no old one
        // is asked for.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.before, std::ptr::null_mut()) };
    }
}

// Puts the staged `file` at `name` in place of the file `read` describes,
// and of no other. rename(2) can't compare, and destroys what it replaces.
// So the two names are exchanged, which destroys nothing, and the file
// that came out is compared: if it is not the one that was read, it is
// newer, and goes back (`put_back`). No lock is involved, so this holds
// whatever wrote the newer file, and nobody can block it by holding one.
//
// On success the old file has lost its name, as after a rename. On failure
// `name` holds what something else put there, except where the message
// says otherwise.
//
// Once exchanged, the temporary name may be a newer key file's only one,
// so from just before then a signal must not remove it: `interrupted` is
// let go, and the signals wait until the names are settled.
//
// A filesystem that can't exchange names (EINVAL; ENOSYS from a kernel or
// sandbox without the call) gets a plain rename, straight after the
// caller's comparison: only there is a file that lands between the two
// still overwritten.
#[allow(clippy::too_many_arguments)]
fn replace_only_over(
    read: &ReadKeyFile,
    dir: &File,
    name: &CStr,
    temp_name: &CStr,
    file: &File,
    shown: &str,
    temp: &Path,
    interrupted: &mut Option<RemoveOnSignal>,
) -> Result<(), String> {
    #[cfg(test)]
    test_hooks::before_exchange(temp);
    let _held = SignalsHeld::hold();
    drop(interrupted.take());
    if let Err(e) = exchange_at(dir, temp_name, name) {
        let result = match e.raw_os_error() {
            Some(libc::EINVAL | libc::ENOSYS) => {
                // SAFETY: a valid descriptor and NUL-terminated names.
                if unsafe { libc::renameat(dir.as_raw_fd(), temp_name.as_ptr(), dir.as_raw_fd(), name.as_ptr()) } == 0 {
                    return Ok(());
                }
                format!("failed to replace {shown}: {}", std::io::Error::last_os_error())
            }
            Some(libc::ENOENT) => changed_meanwhile(shown),
            _ => format!("failed to replace {shown}: {e}"),
        };
        remove_created_at(dir, temp_name, file);
        return Err(result);
    }
    #[cfg(test)]
    test_hooks::after_exchange(temp);

    let why = match read.is_still_at(dir, temp_name) {
        Ok(true) => {
            // The old file, just confirmed. If its name can't be removed,
            // the caller finds it still has one and warns.
            // SAFETY: a valid descriptor and a NUL-terminated name.
            unsafe { libc::unlinkat(dir.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Ok(());
        }
        Ok(false) => changed_meanwhile(shown),
        Err(e) => not_compared(shown, &e),
    };
    match put_back(dir, name, temp_name, file) {
        Ok(()) => Err(why),
        Err(e) => Err(format!(
            "{shown} was replaced by something else just as the re-wrapped file took its name, and the newer file could \
             not be put back ({e}). It may be the only copy of a new key: look for it at {}, and check it and {shown} \
             before using or deleting either",
            temp.display()
        )),
    }
}

// How many newer key files in a row `put_back` gives way to.
const PUT_BACK_ATTEMPTS: usize = 16;

// After an exchange that put `file` at `name` and moved a newer file to
// `temp_name`: exchanges them back, and removes `file`. If what comes out
// is not what this run last put at `name`, something newer still had
// landed there, so that goes back in turn, and the one it had replaced is
// removed. Until it succeeds nothing is removed, so an error leaves the
// newer file at one of the two names.
fn put_back(dir: &File, name: &CStr, temp_name: &CStr, file: &File) -> std::io::Result<()> {
    let mut placed = file.try_clone()?;
    for _ in 0..PUT_BACK_ATTEMPTS {
        // Held open, so that its inode number can't be another file's.
        let newer = open_at(dir, temp_name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
        exchange_at(dir, temp_name, name)?;
        if is_file_at(&placed, dir, temp_name) {
            dir.sync_all()?;
            remove_created_at(dir, temp_name, &placed);
            return Ok(());
        }
        placed = newer;
    }
    Err(std::io::Error::other("it kept being replaced"))
}

// `publish_key_file`, setting `published` once the new key file has taken
// its name: from then on a failure is about a file that was written.
//
// Everything is relative to the folder's descriptor opened at staging, and
// the folder must still be at its checked place when publishing starts.
// The staged name must still be the file this run wrote: one replaced in
// between -- the folder's owner can -- is refused and left alone, and
// nothing is published. Once named, the key file must still be that file.
//
// With `only_over`, the file replaced must be the one it describes:
// `rewrap` spends a while in the provider, and a `wrap --force` that lands
// meanwhile has put a newer DEK there, which the old one must not
// overwrite. It is compared before anything is replaced, and again by
// `replace_only_over`, for a file that lands after the first comparison.
fn publish_key_file_reporting(
    staged: StagedKeyFile,
    path: &Path,
    shown: &str,
    force: bool,
    only_over: Option<&ReadKeyFile>,
    published: &mut bool,
) -> Result<Option<String>, String> {
    // `interrupted` is held to the end: by then the temporary name is gone.
    // (`replace_only_over` lets go of it sooner.)
    let StagedKeyFile { dir, folder, name, temp_name, file, temp, interrupted } = staged;
    let mut interrupted = Some(interrupted);
    #[cfg(test)]
    test_hooks::before_publish(&temp);
    let fail = |e: String| {
        remove_created_at(&dir, &temp_name, &file);
        Err(e)
    };
    let taken = || format!("{shown} already exists; pass --force|-f to overwrite");

    if let Err(e) = admin::verify_opened(&dir, &folder) {
        return fail(format!("the folder of {shown} was moved or replaced after it was checked; nothing was written ({e})"));
    }
    if !is_file_at(&file, &dir, &temp_name) {
        return Err(format!(
            "the temporary file staged for {shown} was replaced or removed before it was published; nothing was written"
        ));
    }
    let replacing = stat_at(&dir, &name).is_ok();
    if replacing && !force {
        return fail(taken());
    }
    let old = if replacing {
        match open_for_shredding(&dir, &name, path) {
            Ok(old) => Some(old),
            Err(e) => return fail(e),
        }
    } else {
        None
    };

    if let Some(read) = only_over {
        let unchanged = if replacing { read.is_still_at(&dir, &name) } else { Ok(false) };
        match unchanged {
            Ok(true) => {}
            Ok(false) => return fail(changed_meanwhile(shown)),
            Err(e) => return fail(not_compared(shown, &e)),
        }
        if let Err(e) = replace_only_over(read, &dir, &name, &temp_name, &file, shown, &temp, &mut interrupted) {
            // Only if the newer file could not be put back.
            *published = is_file_at(&file, &dir, &name);
            return Err(e);
        }
    } else if replacing {
        // SAFETY: a valid descriptor and NUL-terminated names.
        if unsafe { libc::renameat(dir.as_raw_fd(), temp_name.as_ptr(), dir.as_raw_fd(), name.as_ptr()) } != 0 {
            return fail(format!("failed to replace {shown}: {}", std::io::Error::last_os_error()));
        }
    } else {
        match link_opened_at(&file, &dir, &temp_name, &name) {
            Ok(()) => remove_created_at(&dir, &temp_name, &file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return fail(if force {
                    format!("{shown} was created by something else while this wrap ran; nothing was replaced, run it again")
                } else {
                    taken()
                });
            }
            Err(e) => return fail(format!("failed to create {shown}: {e}")),
        }
    }
    *published = true;
    // The folder first, so the new name is on storage before the old file's
    // contents are destroyed. Overwriting flushes the old file each pass,
    // and not every filesystem commits the rename along with that: after a
    // power cut the path could otherwise name the old file again, already
    // overwritten, with the new key file under no name at all. Its result
    // is reported at the end; nothing may return before the old file has
    // been dealt with.
    let folder_synced = dir.sync_all();
    // Then the old file, before anything below can return: the rename has
    // happened, so whatever else goes wrong it has lost its name, and this
    // descriptor is the last chance to overwrite it.
    let old_file_warning = match old {
        None => None,
        Some(OldKeyFile::Shred(old_file, len)) => shred_replaced(old_file, len, path)
            .err()
            .map(|e| format!("{shown} was replaced, but the old file was not securely overwritten: {e}")),
        Some(OldKeyFile::Unwritable(e)) => Some(format!(
            "{shown} was replaced, but the old file was not overwritten first: this account may not write to it \
             ({e}), so its contents may remain on the disk until those blocks are reused. Run --force as the \
             file's owner (or root) to have it overwritten"
        )),
    };
    // An error from here on still carries what happened to the old file.
    let after_publish = |e: String| match &old_file_warning {
        Some(warning) => format!("{e}; {warning}"),
        None => e,
    };

    // The name must now be the very file staged, by device and inode.
    if stat_at(&dir, &name).is_err() {
        return Err(after_publish(format!("could not confirm {shown} was written: it can't be examined")));
    }
    if !is_file_at(&file, &dir, &name) {
        return Err(after_publish(format!(
            "{shown} was replaced by something else right after it was written; check its contents"
        )));
    }
    folder_synced.map_err(|e| {
        after_publish(format!("{shown} was written, but its folder could not be flushed to storage, so it may not survive a crash: {e}"))
    })?;

    Ok(old_file_warning)
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Provision { service_name } => run_provision(service_name),
        Command::Wrap {
            key_file_path,
            service_name,
            dek_source,
            force,
            group,
            expected_fingerprint,
        } => run_wrap(key_file_path, service_name, dek_source, force, group, expected_fingerprint),
        Command::Retire { service_name, fingerprint } => run_retire(service_name, fingerprint),
        Command::Rewrap { key_file_path, service_name, fingerprint } => run_rewrap(key_file_path, service_name, fingerprint),
        Command::Protect {
            service_name,
            secret_name,
            source,
            base64,
            output,
            expected_fingerprint,
        } => run_protect(service_name, secret_name, source, base64, output, expected_fingerprint),
        Command::Decrypt(args) => run_decrypt(args),
        Command::DeliveryKeyCreate { service_name, public_key_out } => run_delivery_key_create(service_name, public_key_out),
        Command::DeliveryKeyRotate { service_name, public_key_out } => run_delivery_key_rotate(service_name, public_key_out),
        Command::DeliveryKeyRetire { service_name, fingerprint } => run_delivery_key_retire(service_name, fingerprint),
        Command::DeliveryKeyShow { service_name, previous, public_key_out } => run_delivery_key_show(service_name, previous, public_key_out),
        Command::DeliverySignerFingerprint { public_key, service_name } => run_delivery_signer_fingerprint(public_key, service_name),
        Command::SignerKeyCreate { private_key_out, public_key_out } => run_signer_key_create(private_key_out, public_key_out),
        Command::SealDek(args) => run_seal_dek(*args),
        Command::AttachSignature { envelope, signature, out } => run_attach_signature(envelope, signature, out),
    }
}

// ---------------------------------------------------------------------
// Envelope delivery (docs/specs/dek-delivery-v1.md §8).
// ---------------------------------------------------------------------

// Every flag some command of this tool takes, for the "not valid for
// this command" message a parser gives another command's flag.
const KNOWN_FLAGS: &[&str] = &[
    "--service-name", "-sn", "--key-file-path", "-kf", "--dek-stdin", "--dek-file", "--dek-envelope-stdin",
    "--dek-envelope-file", "--force", "-f", "--group", "-g", "--fingerprint", "-fp", "--secret-name", "-sid",
    "--secret-stdin", "--secret-file", "--secret-envelope-stdin", "--secret-envelope-file", "--base64", "--stdout", "--algorithm", "-alg", "--value", "-v", "--value-stdin",
    "--value-file", "--purpose", "--aad-hex", "--raw", "--public-key-out", "--private-key-out", "--public-key", "--to",
    "--to-fingerprint", "--expires-in", "--out", "--sign-key", "--unsigned", "--signer-public-key", "--message-out",
    "--mu-out", "--envelope", "--signature", "--previous",
];

// The error for an argument `command` doesn't take: another command's flag
// is named as such, anything else is unrecognized.
fn foreign_argument(command: &str, arg: &str) -> String {
    if KNOWN_FLAGS.contains(&arg) {
        format!("{arg} is not valid for `{command}`")
    } else {
        format!("unrecognized argument for `{command}`: {arg}")
    }
}

// A flag that takes no value, given at most once.
fn set_switch(flag: &mut bool, name: &str) -> Result<(), String> {
    if *flag {
        return Err(format!("give {name} at most once"));
    }
    *flag = true;
    Ok(())
}

// A flag's path value, stored at most once.
fn take_path(slot: &mut Option<String>, arg: &str, long_name: &str, args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let value = take_value(arg, long_name, args)?;
    set_once(slot, long_name, value)
}

// The action word after a two-word command (`delivery-key create`).
fn take_action(command: &str, actions: &str, args: &mut impl Iterator<Item = String>) -> Result<Option<String>, String> {
    match args.next() {
        None => Err(format!("{command}: missing action: expected {actions}")),
        Some(a) if a == "--help" || a == "-h" => Ok(None),
        Some(a) => Ok(Some(a)),
    }
}

fn parse_delivery_key(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    const ACTIONS: &str = "`create`, `rotate`, `retire` or `show`";
    let Some(action) = take_action("delivery-key", ACTIONS, args)? else {
        return Ok(ParseOutcome::Help);
    };
    if !matches!(action.as_str(), "create" | "rotate" | "retire" | "show") {
        return Err(format!("unknown action {action:?} for `delivery-key`: expected {ACTIONS}"));
    }
    let command = format!("delivery-key {action}");
    let retire = action == "retire";
    let show = action == "show";
    let mut service_name: Option<String> = None;
    let mut public_key_out: Option<String> = None;
    let mut fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;
    let (mut to_stdout, mut previous) = (false, false);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--public-key-out" if !retire => take_path(&mut public_key_out, &arg, "--public-key-out", args)?,
            "--stdout" if show => set_switch(&mut to_stdout, "--stdout")?,
            "--previous" if show => set_switch(&mut previous, "--previous")?,
            "--fingerprint" | "-fp" if retire => {
                let value = take_value(&arg, "--fingerprint", args)?;
                set_once(&mut fingerprint, "--fingerprint", parse_fingerprint_hex(&value)?)?;
            }
            other => return Err(foreign_argument(&command, other)),
        }
    }

    let service_name = service_name.ok_or_else(|| format!("{command}: missing required --service-name|-sn"))?;
    Ok(ParseOutcome::Run(match action.as_str() {
        "retire" => Command::DeliveryKeyRetire {
            service_name,
            fingerprint: fingerprint.ok_or(
                "delivery-key retire: missing required --fingerprint|-fp (the previous delivery key's fingerprint, as \
                 rotate printed it)",
            )?,
        },
        // Exactly one place for the key to go, always explicit.
        "show" => match (public_key_out, to_stdout) {
            (Some(_), true) => return Err("delivery-key show: give exactly one of --public-key-out or --stdout".to_string()),
            (None, false) => return Err("delivery-key show: missing required --public-key-out <path> or --stdout".to_string()),
            (public_key_out, _) => Command::DeliveryKeyShow { service_name, previous, public_key_out },
        },
        action => {
            let public_key_out = public_key_out.ok_or_else(|| format!("{command}: missing required --public-key-out <path>"))?;
            if action == "create" {
                Command::DeliveryKeyCreate { service_name, public_key_out }
            } else {
                Command::DeliveryKeyRotate { service_name, public_key_out }
            }
        }
    }))
}

fn parse_delivery_signer(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let Some(action) = take_action("delivery-signer", "`fingerprint`", args)? else {
        return Ok(ParseOutcome::Help);
    };
    if action != "fingerprint" {
        return Err(format!("unknown action {action:?} for `delivery-signer`: expected `fingerprint`"));
    }
    let mut public_key: Option<String> = None;
    let mut service_name: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--public-key" => take_path(&mut public_key, &arg, "--public-key", args)?,
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            other => return Err(foreign_argument("delivery-signer fingerprint", other)),
        }
    }
    let public_key = public_key.ok_or("delivery-signer fingerprint: missing required --public-key <path>")?;
    Ok(ParseOutcome::Run(Command::DeliverySignerFingerprint { public_key, service_name }))
}

fn parse_signer_key(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let Some(action) = take_action("signer-key", "`create`", args)? else {
        return Ok(ParseOutcome::Help);
    };
    if action != "create" {
        return Err(format!("unknown action {action:?} for `signer-key`: expected `create`"));
    }
    let mut private_key_out: Option<String> = None;
    let mut public_key_out: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--private-key-out" => take_path(&mut private_key_out, &arg, "--private-key-out", args)?,
            "--public-key-out" => take_path(&mut public_key_out, &arg, "--public-key-out", args)?,
            other => return Err(foreign_argument("signer-key create", other)),
        }
    }
    let private_key_out = private_key_out.ok_or("signer-key create: missing required --private-key-out <path>")?;
    let public_key_out = public_key_out.ok_or("signer-key create: missing required --public-key-out <path>")?;
    Ok(ParseOutcome::Run(Command::SignerKeyCreate { private_key_out, public_key_out }))
}

// `--expires-in`: digits, then an optional `s`, `m` or `h` (seconds when
// absent), from 60 seconds to 24 hours.
fn parse_lifetime(text: &str) -> Result<u64, String> {
    let malformed =
        || format!("--expires-in {text:?} is not a duration: digits, then an optional s, m or h (seconds when absent), e.g. 900, 15m, 1h");
    let (digits, unit) = match text.as_bytes().last() {
        Some(b's') => (&text[..text.len() - 1], 1),
        Some(b'm') => (&text[..text.len() - 1], 60),
        Some(b'h') => (&text[..text.len() - 1], 3600),
        _ => (text, 1),
    };
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let seconds = digits.parse::<u64>().map_err(|_| malformed())? * unit;
    if !(admin::MIN_LIFETIME_SECONDS..=admin::MAX_LIFETIME_SECONDS).contains(&seconds) {
        return Err(format!(
            "--expires-in {text} is {seconds} seconds; an envelope's lifetime is from {} seconds to 24 hours",
            admin::MIN_LIFETIME_SECONDS
        ));
    }
    Ok(seconds)
}

fn parse_seal_dek(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut service_name: Option<String> = None;
    let mut to: Option<String> = None;
    let mut to_fingerprint: Option<[u8; FINGERPRINT_LEN]> = None;
    let mut lifetime_seconds: Option<u64> = None;
    let mut dek_source: Option<DekSource> = None;
    let mut out: Option<String> = None;
    let mut sign_key: Option<String> = None;
    let mut unsigned = false;
    let mut signer_public_key: Option<String> = None;
    let mut message_out: Option<String> = None;
    let mut mu_out: Option<String> = None;

    fn set_source(slot: &mut Option<DekSource>, source: DekSource) -> Result<(), String> {
        if slot.is_some() {
            return Err("give exactly one of --dek-stdin or --dek-file".to_string());
        }
        *slot = Some(source);
        Ok(())
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--service-name" | "-sn" => set_once(&mut service_name, "--service-name", take_service_name(&arg, args)?)?,
            "--to" => take_path(&mut to, &arg, "--to", args)?,
            "--to-fingerprint" => {
                let value = take_value(&arg, "--to-fingerprint", args)?;
                let fingerprint = parse_fingerprint_hex(&value).map_err(|e| e.replace("--fingerprint", "--to-fingerprint"))?;
                set_once(&mut to_fingerprint, "--to-fingerprint", fingerprint)?;
            }
            "--expires-in" => {
                let value = take_value(&arg, "--expires-in", args)?;
                set_once(&mut lifetime_seconds, "--expires-in", parse_lifetime(&value)?)?;
            }
            "--dek-stdin" => set_source(&mut dek_source, DekSource::Stdin)?,
            "--dek-file" => {
                let value = take_value(&arg, "--dek-file", args)?;
                set_source(&mut dek_source, DekSource::File(value))?;
            }
            "--out" => take_path(&mut out, &arg, "--out", args)?,
            "--sign-key" => take_path(&mut sign_key, &arg, "--sign-key", args)?,
            "--unsigned" => set_switch(&mut unsigned, "--unsigned")?,
            "--signer-public-key" => take_path(&mut signer_public_key, &arg, "--signer-public-key", args)?,
            "--message-out" => take_path(&mut message_out, &arg, "--message-out", args)?,
            "--mu-out" => take_path(&mut mu_out, &arg, "--mu-out", args)?,
            other => return Err(foreign_argument("seal-dek", other)),
        }
    }

    let service_name = service_name.ok_or("seal-dek: missing required --service-name|-sn")?;
    let to = to.ok_or("seal-dek: missing required --to <encapsulation-key-file>")?;
    let to_fingerprint = to_fingerprint.ok_or(
        "seal-dek: missing required --to-fingerprint (the 64-hex-character fingerprint delivery-key create printed for \
         the host's key)",
    )?;
    let lifetime_seconds = lifetime_seconds.ok_or("seal-dek: missing required --expires-in <duration>")?;
    let dek_source = dek_source.ok_or("seal-dek: missing required --dek-stdin or --dek-file <path>")?;
    let out = out.ok_or("seal-dek: missing required --out <path>")?;
    let signing = match (sign_key, unsigned) {
        (Some(_), true) => return Err("seal-dek: give exactly one of --sign-key or --unsigned".to_string()),
        (None, false) => {
            return Err("seal-dek: missing required --sign-key <signing-key-file>, or --unsigned for a signer outside this \
                        tool"
                .to_string())
        }
        (Some(key), false) => {
            for (given, flag) in [(&signer_public_key, "--signer-public-key"), (&message_out, "--message-out"), (&mu_out, "--mu-out")] {
                if given.is_some() {
                    return Err(format!("seal-dek: {flag} goes with --unsigned, not with --sign-key"));
                }
            }
            SealSigning::Key(key)
        }
        (None, true) => SealSigning::External {
            signer_public_key: signer_public_key.ok_or("seal-dek: --unsigned requires --signer-public-key <path>")?,
            message_out: message_out.ok_or("seal-dek: --unsigned requires --message-out <path>")?,
            mu_out: mu_out.ok_or("seal-dek: --unsigned requires --mu-out <path>")?,
        },
    };
    Ok(ParseOutcome::Run(Command::SealDek(Box::new(SealDekArgs {
        service_name,
        to,
        to_fingerprint,
        lifetime_seconds,
        dek_source,
        out,
        signing,
    }))))
}

fn parse_attach_signature(args: &mut impl Iterator<Item = String>) -> Result<ParseOutcome, String> {
    let mut envelope: Option<String> = None;
    let mut signature: Option<String> = None;
    let mut out: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            "--envelope" => take_path(&mut envelope, &arg, "--envelope", args)?,
            "--signature" => take_path(&mut signature, &arg, "--signature", args)?,
            "--out" => take_path(&mut out, &arg, "--out", args)?,
            other => return Err(foreign_argument("attach-signature", other)),
        }
    }
    let envelope = envelope.ok_or("attach-signature: missing required --envelope <unsigned-envelope-file>")?;
    let signature = signature.ok_or("attach-signature: missing required --signature <path>")?;
    let out = out.ok_or("attach-signature: missing required --out <path>")?;
    Ok(ParseOutcome::Run(Command::AttachSignature { envelope, signature, out }))
}

// A library refusal, for the operator: its own sentence, then the reason
// code by name and what that code means.
fn describe_admin_error(e: &admin::AdminError) -> String {
    format!("{} ({}: {})", e.message, status_name(e.status), describe_status(e.status))
}

// Reads a file that holds nothing secret -- an envelope, a public key, a
// signature -- of at most `max_len` bytes. Opened without following a
// symlink at the final component, and it must be a regular file. Its
// owner and mode are not checked: what it holds is public or ciphertext,
// and a signature or a pinned fingerprint is what authenticates it.
fn read_public_file(flag: &str, path: &str, max_len: usize) -> Result<Vec<u8>, String> {
    let bytes = read_public_prefix(flag, path, max_len + 1)?;
    if bytes.len() > max_len {
        return Err(format!("{flag} {path} is longer than {max_len} bytes"));
    }
    Ok(bytes)
}

// The first `limit` bytes of such a file, or all of a shorter one.
fn read_public_prefix(flag: &str, path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY) // a FIFO must fail the regular-file check below, not block the open
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!("{flag} {path} is a symlink; refusing to follow it")
            } else {
                format!("failed to open {flag} {path}: {e}")
            }
        })?;
    let meta = file.metadata().map_err(|e| format!("failed to stat {flag} {path}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{flag} {path} is not a regular file"));
    }
    let mut bytes = Vec::with_capacity(limit);
    file.take(limit as u64).read_to_end(&mut bytes).map_err(|e| format!("failed to read {flag} {path}: {e}"))?;
    Ok(bytes)
}

// The envelope `wrap`, or the sealed secret `protect`, was pointed at: raw
// bytes, at most one more than the largest there is (so one that is too
// long is seen to be, and refused and audited by the library), never
// base64, and no trailing newline stripped. Standard input may be a pipe
// or a file, never a terminal.
fn read_delivery(source: &DekSource, flag: &str, what: &str, max_len: usize) -> Result<Vec<u8>, String> {
    match source {
        DekSource::EnvelopeFile(path) => read_public_prefix(flag, path, max_len + 1),
        _ => {
            // SAFETY: isatty takes a descriptor number and only inspects it.
            if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
                return Err(format!(
                    "refusing to read {what} from an interactive terminal: it is binary; pipe it in, or use {flag} <path>"
                ));
            }
            // SAFETY: as in `load_dek`: descriptor 0 is open for the
            // process's lifetime, and ManuallyDrop never closes it.
            let fd0 = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDIN_FILENO) });
            let mut bytes = Vec::with_capacity(max_len + 1);
            (&*fd0)
                .take(max_len as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("failed to read {what} on stdin: {e}"))?;
            Ok(bytes)
        }
    }
}

// Whether `path` could be created now: nothing has the name. For failing
// before any work is done; the `create_new` open is the guarantee.
fn require_free_output(flag: &str, path: &str) -> Result<(), String> {
    if path_is_taken(Path::new(path)) {
        return Err(format!("{flag} {path} already exists; this command never replaces a file"));
    }
    Ok(())
}

// Creates `path` with exactly `mode` and writes `bytes` to it. Never
// replaces a file, and never writes through a symlink. A file that could
// not be written in full is removed, and what was written of it zeroed
// first: `bytes` may be a signing seed.
fn write_new_file(flag: &str, path: &str, bytes: &[u8], mode: u32) -> Result<File, String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true) // O_EXCL: never through an existing file or symlink
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{flag} {path} already exists; this command never replaces a file")
            } else {
                format!("failed to create {flag} {path}: {e}")
            }
        })?;
    // Exactly `mode`, whatever the umask or a default ACL on the folder gave it.
    let written = file
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    if let Err(e) = written {
        destroy_created_file(Path::new(path), file);
        return Err(format!("failed to write {flag} {path}: {e}"));
    }
    Ok(file)
}

// Removes a file this run created and wrote a secret to: overwritten with
// zeros through `file`, the descriptor that wrote it, flushed, and only
// then unlinked -- if `path` still names that file (`remove_created_file`).
fn destroy_created_file(path: &Path, mut file: File) {
    if let Ok(meta) = file.metadata() {
        let zeros = vec![0u8; meta.len() as usize];
        let _ = file.seek(SeekFrom::Start(0)).and_then(|_| file.write_all(&zeros)).and_then(|()| file.sync_all());
    }
    remove_created_file(path, &file);
}

// What `delivery-key create` and `rotate` print and write: the public key
// to --public-key-out, its fingerprint on standard output.
fn publish_delivery_key(key: &admin::DeliveryKey, public_key_out: &str, done: &str) -> Result<(), String> {
    write_new_file("--public-key-out", public_key_out, &key.encapsulation_key[..], 0o644).map_err(|e| {
        format!(
            "{done}, but its public key was not written: {e}. Read it again with `{PROGRAM_NAME} delivery-key create \
             --public-key-out <path>`. Its fingerprint is {}",
            hex(&key.id)
        )
    })?;
    report(done, &hex(&key.id))
}

fn run_delivery_key_create(mut service_name: String, public_key_out: String) -> Result<(), String> {
    prepare_service(&mut service_name)?;
    require_free_output("--public-key-out", &public_key_out)?;
    let key = admin::create_delivery_key(&service_name).map_err(|e| {
        if e.status == status::KEK_NOT_FOUND {
            format!(
                "no KEK is provisioned for service \"{service_name}\", and a delivery key is sealed under it; run \
                 `{PROGRAM_NAME} provision --service-name {service_name}` first (KEK_NOT_FOUND)"
            )
        } else {
            format!("could not create a delivery key for service \"{service_name}\": {}", describe_admin_error(&e))
        }
    })?;
    eprintln!(
        "{} for service \"{service_name}\"; its public key is in {public_key_out}. Pin the fingerprint printed below in \
         the pipeline, sent by another channel than the file",
        if key.created { "delivery key created" } else { "delivery key already exists" }
    );
    publish_delivery_key(&key, &public_key_out, "the delivery key exists")
}

fn run_delivery_key_rotate(mut service_name: String, public_key_out: String) -> Result<(), String> {
    prepare_service(&mut service_name)?;
    require_free_output("--public-key-out", &public_key_out)?;
    let (key, previous) = admin::rotate_delivery_key(&service_name)
        .map_err(|e| format!("could not rotate the delivery key for service \"{service_name}\": {}", describe_admin_error(&e)))?;
    eprintln!(
        "delivery key rotated for service \"{service_name}\"; the new public key is in {public_key_out}.\n\
         previous key: {} -- envelopes sealed to it are still accepted. Once the pipeline seals to the new key, remove \
         it with:\n  {PROGRAM_NAME} delivery-key retire --service-name {service_name} --fingerprint {}",
        hex(&previous),
        hex(&previous)
    );
    publish_delivery_key(&key, &public_key_out, "the delivery key was rotated")
}

fn run_delivery_key_retire(mut service_name: String, fingerprint: [u8; FINGERPRINT_LEN]) -> Result<(), String> {
    prepare_service(&mut service_name)?;
    admin::retire_delivery_key(&service_name, &fingerprint).map_err(|e| {
        format!("could not retire a delivery key for service \"{service_name}\": {}", describe_admin_error(&e))
    })?;
    report(
        "the previous delivery key was retired",
        &format!(
            "retired previous delivery key {} for service \"{service_name}\"; envelopes sealed to it are no longer accepted",
            hex(&fingerprint)
        ),
    )
}

// `delivery-key show`: reveals the delivery public key the service already
// has -- the current one, or with --previous the one a rotation kept --
// and changes nothing. To a file (raw, as `create` writes it, with the
// fingerprint on standard output), or with --stdout as one line of base64
// (the fingerprint then goes to standard error, so that standard output is
// the key and nothing else). The key is public; what makes it trustworthy
// to a pipeline is the fingerprint, sent by another channel.
fn run_delivery_key_show(mut service_name: String, previous: bool, public_key_out: Option<String>) -> Result<(), String> {
    prepare_service(&mut service_name)?;
    if let Some(path) = &public_key_out {
        require_free_output("--public-key-out", path)?;
    }
    let key = admin::show_delivery_key(&service_name, previous).map_err(|e| {
        format!("could not read the delivery key for service \"{service_name}\": {}", describe_admin_error(&e))
    })?;
    let which = if previous { "previous" } else { "current" };
    match public_key_out {
        Some(path) => {
            write_new_file("--public-key-out", &path, &key.encapsulation_key[..], 0o644)?;
            eprintln!("{which} delivery key for service \"{service_name}\" written to {path}; its fingerprint is printed below");
            report("the public key was written", &hex(&key.id))
        }
        None => {
            eprintln!("{which} delivery key for service \"{service_name}\", fingerprint {}", hex(&key.id));
            write_stdout(&Base64::encode_string(&key.encapsulation_key[..]))
                .map_err(|e| format!("could not write the public key to standard output: {e}"))
        }
    }
}

fn run_delivery_signer_fingerprint(public_key: String, service_name: Option<String>) -> Result<(), String> {
    let service_name = match service_name {
        Some(mut name) => {
            prepare_service(&mut name)?;
            Some(name)
        }
        None => None,
    };
    let key = read_public_file("--public-key", &public_key, admin::SIGNER_PUBLIC_KEY_DER_LEN)?;
    let fingerprint = admin::signer_fingerprint(&key).map_err(|e| format!("--public-key {public_key}: {}", describe_admin_error(&e)))?;
    let text = match service_name {
        // The line to add to the policy's [delivery.pinned_signers] table.
        Some(service) => format!("\"{service}\" = [\"{}\"]", hex(&fingerprint)),
        None => hex(&fingerprint),
    };
    write_stdout(&text).map_err(|e| format!("could not write the fingerprint to standard output: {e}"))
}

// A signing key: the 32-byte FIPS 204 seed, in one locked allocation that
// is wiped when dropped (`Scratch`: `text` receives what is read from the
// file, `decoded` holds the seed).
type SignerScratch = Scratch<{ admin::SIGNER_SEED_LEN + 1 }, { admin::SIGNER_SEED_LEN }>;

fn run_signer_key_create(private_key_out: String, public_key_out: String) -> Result<(), String> {
    require_free_output("--private-key-out", &private_key_out)?;
    require_free_output("--public-key-out", &public_key_out)?;
    let mut scratch = SignerScratch::new();
    let public = admin::generate_signer_key(&mut scratch.decoded)
        .map_err(|e| format!("could not make a signer key: {}", describe_admin_error(&e)))?;
    let private = write_new_file("--private-key-out", &private_key_out, &scratch.decoded, 0o600)?;
    #[cfg(test)]
    test_hooks::signing_key_written(Path::new(&private_key_out));
    drop(scratch); // wiped
    if let Err(e) = write_new_file("--public-key-out", &public_key_out, &public[..], 0o644) {
        // A signing key with no public key beside it would be pinned by
        // nobody. It is a secret: overwritten before it is removed.
        destroy_created_file(Path::new(&private_key_out), private);
        return Err(format!("{e}; the signing key was removed again"));
    }
    let fingerprint = admin::signer_fingerprint(&public[..]).map_err(|e| describe_admin_error(&e))?;
    report(
        "the signer key was created",
        &format!(
            "signer key created: signing key in {private_key_out} (mode 0600), public key in {public_key_out}\n\
             fingerprint: {} -- pin it for each service it may sign for, in the host policy's [delivery.pinned_signers]\n\
             use this key for delivery envelopes and nothing else",
            hex(&fingerprint)
        ),
    )
}

fn run_seal_dek(args: SealDekArgs) -> Result<(), String> {
    let SealDekArgs { mut service_name, to, to_fingerprint, lifetime_seconds, dek_source, out, signing } = args;
    prepare_service(&mut service_name)?;
    require_free_output("--out", &out)?;
    if let SealSigning::External { message_out, mu_out, .. } = &signing {
        require_free_output("--message-out", message_out)?;
        require_free_output("--mu-out", mu_out)?;
    }
    let encapsulation_key = read_public_file("--to", &to, admin::ENCAPSULATION_KEY_LEN)?;

    // The signer: a signing key read under --dek-file's rules into a locked,
    // self-wiping buffer, or an external signer's public key.
    let mut signer_scratch = SignerScratch::new();
    let signer_public_key = match &signing {
        SealSigning::Key(path) => {
            let expected = format!("expected the {}-byte signing key that signer-key create wrote", admin::SIGNER_SEED_LEN);
            let len = read_private_input_file("--sign-key", "the signing key", path, &mut signer_scratch.text, &expected)?;
            if len != admin::SIGNER_SEED_LEN {
                return Err(format!("--sign-key {path} is {len} bytes; {expected}"));
            }
            let (text, decoded) = (&mut signer_scratch.text, &mut signer_scratch.decoded);
            decoded.copy_from_slice(&text[..admin::SIGNER_SEED_LEN]);
            text.zeroize();
            None
        }
        SealSigning::External { signer_public_key, .. } => {
            Some(read_public_file("--signer-public-key", signer_public_key, admin::SIGNER_PUBLIC_KEY_DER_LEN)?)
        }
    };

    let sealed = {
        // The DEK, read and decoded as `wrap --dek-*` reads it, and wiped
        // as this block ends.
        let mut scratch = DekScratch::new();
        let dek: &[u8; DEK_LEN] = load_dek(&dek_source, &mut scratch)?.try_into().map_err(|_| "the DEK must be 32 bytes".to_string())?;
        admin::seal_dek(&admin::SealRequest {
            service: &service_name,
            encapsulation_key: &encapsulation_key,
            encapsulation_key_fingerprint: &to_fingerprint,
            lifetime_seconds,
            dek,
            signer: match &signer_public_key {
                None => admin::SealSigner::Key(&signer_scratch.decoded),
                Some(public) => admin::SealSigner::External(public),
            },
        })
        .map_err(|e| format!("could not seal the DEK: {}", describe_admin_error(&e)))?
    };
    drop(signer_scratch); // wiped

    write_new_file("--out", &out, &sealed.envelope, 0o600)?;
    let summary = format!(
        "service \"{service_name}\", envelope {}, sealed to delivery key {}, expires in {lifetime_seconds} seconds",
        hex(&sealed.envelope_id),
        hex(&to_fingerprint)
    );
    match (&signing, sealed.signing_input) {
        (SealSigning::External { message_out, mu_out, .. }, Some((message, mu))) => {
            write_new_file("--message-out", message_out, &message, 0o600)?;
            write_new_file("--mu-out", mu_out, &mu, 0o600)?;
            report(
                "the unsigned envelope was written",
                &format!(
                    "unsigned envelope written to {out} ({} bytes; {summary})\n\
                     sign {message_out} (the message), or {mu_out} (its 64-byte mu, for a signer that cannot take the \
                     message), with ML-DSA-87, pure, and an empty context; then run {PROGRAM_NAME} attach-signature",
                    sealed.envelope.len()
                ),
            )
        }
        _ => report(
            "the envelope was written",
            &format!("envelope written to {out} ({} bytes; {summary})", sealed.envelope.len()),
        ),
    }
}

fn run_attach_signature(envelope: String, signature: String, out: String) -> Result<(), String> {
    require_free_output("--out", &out)?;
    let unsigned = read_public_file("--envelope", &envelope, admin::MAX_UNSIGNED_SEALED_SECRET_LEN)?;
    let signature_bytes = read_public_file("--signature", &signature, admin::SIGNATURE_LEN)?;
    let signed = admin::attach_signature(&unsigned, &signature_bytes).map_err(|e| describe_admin_error(&e))?;
    write_new_file("--out", &out, &signed, 0o600)?;
    report("the envelope was written", &format!("signature verified; envelope written to {out} ({} bytes)", signed.len()))
}

// `wrap --dek-envelope-*`: the library verifies, decrypts and wraps; only
// the wrapped payload comes back. The key file is then written exactly as
// for a plaintext DEK, and once it is, the envelope is recorded as
// accepted so that it can never be delivered again.
fn run_wrap_envelope(
    key_file_path: String,
    mut service_name: String,
    source: DekSource,
    force: bool,
    group: Option<String>,
    expected_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
) -> Result<(), String> {
    let target = prepare_key_file_target(key_file_path, force, group)?;
    prepare_service(&mut service_name)?;
    let envelope = read_delivery(&source, "--dek-envelope-file", "the envelope", admin::MAX_ENVELOPE_LEN)?;

    // Every refusal carries the library's own sentence and its reason
    // code. (A service whose KEK is gone is refused when the delivery
    // key's seed is unwrapped, as a provider failure that says so.)
    let (wrapped, pending) = admin::wrap_from_envelope(&service_name, &envelope)
        .map_err(|e| format!("the envelope was not accepted: {}; nothing was written", describe_admin_error(&e)))?;

    // Dropping `pending` on either failure below records nothing: the
    // envelope may be delivered again.
    let used_fingerprint =
        confirm_fingerprint(&wrapped, expected_fingerprint, &service_name, "the wrap from the envelope", "the DEK")?;
    let access = write_key_file(&target, &wrapped)?;
    pending.commit().map_err(|e| {
        format!(
            "the wrapped key was written to {}, but the envelope was not recorded as accepted, so it could be delivered \
             again until it expires: {}",
            target.shown,
            describe_admin_error(&e)
        )
    })?;
    report(
        "the wrapped key was written",
        &format!(
            "wrapped key written to {} ({} bytes, {access}, service \"{service_name}\")\n{}",
            target.shown,
            wrapped.len(),
            fingerprint_line(&used_fingerprint, expected_fingerprint.is_some())
        ),
    )
}

// The name of a status code, as the header spells it after HKDFGUARD_ERR_:
// every code the Linux library returns (`every_status_has_its_name` holds
// this list to the library's). "ERROR" only for a code it never does.
fn status_name(code: c_int) -> &'static str {
    match code {
        status::INVALID_ARGUMENT => "INVALID_ARGUMENT",
        status::BUFFER_TOO_SMALL => "BUFFER_TOO_SMALL",
        status::PROVIDER_UNAVAILABLE => "PROVIDER_UNAVAILABLE",
        status::PROVIDER_ERROR => "PROVIDER_ERROR",
        status::CRYPTO_ERROR => "CRYPTO_ERROR",
        status::INTERNAL_ERROR => "INTERNAL_ERROR",
        status::INVALID_SERVICE_NAME => "INVALID_SERVICE_NAME",
        status::POLICY_INVALID => "POLICY_INVALID",
        status::PAYLOAD_MALFORMED => "PAYLOAD_MALFORMED",
        status::PAYLOAD_AUTH_FAILED => "PAYLOAD_AUTH_FAILED",
        status::PAYLOAD_UNSUPPORTED => "PAYLOAD_UNSUPPORTED",
        status::KEK_FINGERPRINT_MISMATCH => "KEK_FINGERPRINT_MISMATCH",
        status::KEK_NOT_FOUND => "KEK_NOT_FOUND",
        status::KEK_ACCESS_DENIED => "KEK_ACCESS_DENIED",
        status::KEK_INVALID => "KEK_INVALID",
        status::PROCESS_HARDENING_FAILED => "PROCESS_HARDENING_FAILED",
        status::FILE_NOT_FOUND => "FILE_NOT_FOUND",
        status::FILE_ACCESS_DENIED => "FILE_ACCESS_DENIED",
        status::FILE_IO => "FILE_IO",
        status::FILE_TOO_SHORT => "FILE_TOO_SHORT",
        status::FILE_TOO_LONG => "FILE_TOO_LONG",
        status::FILE_PLAINTEXT_KEY => "FILE_PLAINTEXT_KEY",
        status::FILE_MALFORMED => "FILE_MALFORMED",
        status::FILE_UNTRUSTED => "FILE_UNTRUSTED",
        status::FILE_OUTSIDE_ROOTS => "FILE_OUTSIDE_ROOTS",
        status::LINUX_GROUP_INVALID => "LINUX_GROUP_INVALID",
        status::SESSION_SUSPENDED => "SESSION_SUSPENDED",
        status::SESSION_LIMIT_REACHED => "SESSION_LIMIT_REACHED",
        status::ENCRYPTION_LIMIT_REACHED => "ENCRYPTION_LIMIT_REACHED",
        status::ALGORITHM_UNSUPPORTED => "ALGORITHM_UNSUPPORTED",
        status::CIPHERTEXT_MALFORMED => "CIPHERTEXT_MALFORMED",
        status::CIPHERTEXT_AUTH_FAILED => "CIPHERTEXT_AUTH_FAILED",
        status::MEMORY_PROTECTION_FAILED => "MEMORY_PROTECTION_FAILED",
        status::KEY_ROTATION_REQUIRED => "KEY_ROTATION_REQUIRED",
        status::PAYLOAD_EXPIRED => "PAYLOAD_EXPIRED",
        status::DELIVERY_UNSUPPORTED => "DELIVERY_UNSUPPORTED",
        status::DELIVERY_KEY_NOT_FOUND => "DELIVERY_KEY_NOT_FOUND",
        status::ENVELOPE_MALFORMED => "ENVELOPE_MALFORMED",
        status::ENVELOPE_WRONG_SERVICE => "ENVELOPE_WRONG_SERVICE",
        status::ENVELOPE_WRONG_DELIVERY_KEY => "ENVELOPE_WRONG_DELIVERY_KEY",
        status::ENVELOPE_SIGNER_UNTRUSTED => "ENVELOPE_SIGNER_UNTRUSTED",
        status::ENVELOPE_SIGNATURE_INVALID => "ENVELOPE_SIGNATURE_INVALID",
        status::ENVELOPE_EXPIRED => "ENVELOPE_EXPIRED",
        status::ENVELOPE_REPLAYED => "ENVELOPE_REPLAYED",
        status::ENVELOPE_AUTH_FAILED => "ENVELOPE_AUTH_FAILED",
        status::SIGNED_DELIVERY_REQUIRED => "SIGNED_DELIVERY_REQUIRED",
        status::ENVELOPE_WRONG_SECRET => "ENVELOPE_WRONG_SECRET",
        _ => "ERROR",
    }
}

// Reads the value from stdin or a file into `buf` (MAX_VALUE_INPUT_LEN + 1
// bytes, allocated once), stripping one trailing LF or CRLF. Empty or
// oversized input is VALUE_MALFORMED.
fn read_value(source: &ValueSource, buf: &mut zeroize::Zeroizing<Vec<u8>>) -> Result<usize, String> {
    let mut len = match source {
        ValueSource::Arg(v) => {
            if v.len() > MAX_VALUE_INPUT_LEN {
                return Err(VALUE_MALFORMED.to_string());
            }
            buf[..v.len()].copy_from_slice(v.as_bytes());
            return Ok(v.len()); // an argument is taken exactly as given
        }
        ValueSource::Stdin => read_bounded_into(&mut std::io::stdin().lock(), "the value", buf, "expected one base64 value")
            .map_err(|_| VALUE_MALFORMED.to_string())?,
        ValueSource::File(path) => {
            // Ciphertext: no owner or mode rule (§15.2), but never through
            // a final symlink, only a regular file, and a bounded read.
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
                .map_err(|e| format!("--value-file {path}: {e}"))?;
            let meta = file.metadata().map_err(|e| format!("--value-file {path}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!("--value-file {path}: not a regular file"));
            }
            read_bounded_into(&mut file, "the value", buf, "expected one base64 value").map_err(|_| VALUE_MALFORMED.to_string())?
        }
    };
    if buf[..len].ends_with(b"\r\n") {
        len -= 2;
    } else if buf[..len].ends_with(b"\n") {
        len -= 1;
    }
    Ok(len)
}

// The plaintext capacity a value needs: its decoded length less the
// nonce and tag, or 0 for text too malformed to size (the library then
// refuses it as CIPHERTEXT_MALFORMED before anything else).
fn plaintext_capacity(value: &[u8]) -> usize {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return 0;
    }
    let padding = value.iter().rev().take(2).take_while(|&&c| c == b'=').count();
    (value.len() / 4 * 3 - padding).saturating_sub(28)
}

// Whether `text` holds a character that could rewrite a terminal: a C0
// control other than TAB or LF, DEL, or a C1 control.
fn has_terminal_controls(text: &str) -> bool {
    text.chars().any(|c| (c < ' ' && c != '\t' && c != '\n') || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c))
}

// Locks a buffer `decrypt` is about to put plaintext in into RAM, when the
// process as a whole isn't locked (`lock_memory`): spec §15.4 has the
// output in locked memory, so a buffer that can't be locked is a refusal,
// not a warning -- nothing has been decrypted yet. Never unlocked: locks
// don't nest, the two buffers may share a page, and the process exits as
// soon as they are wiped.
fn lock_plaintext_buffer(ptr: *const u8, len: usize) -> Result<(), String> {
    if len == 0 || PROCESS_MEMORY_LOCKED.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    // SAFETY: `ptr..ptr+len` is a live heap allocation of the caller's.
    if unsafe { libc::mlock(ptr.cast(), len) } != 0 {
        return Err(format!(
            "could not lock the plaintext's buffer into memory (mlock of {len} bytes: {}), so it could be written to \
             swap; nothing was decrypted. Raise RLIMIT_MEMLOCK (ulimit -l, or LimitMEMLOCK= for a systemd unit), or \
             run with CAP_IPC_LOCK",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn run_decrypt(args: DecryptArgs) -> Result<(), String> {
    let DecryptArgs { key_file_path, mut service_name, algorithm, value, aad, output } = args;
    let service = prepare_service(&mut service_name)?;
    let path = CString::new(key_file_path.as_bytes()).map_err(|_| "--key-file-path must not contain a NUL byte".to_string())?;

    let mut text = zeroize::Zeroizing::new(vec![0u8; MAX_VALUE_INPUT_LEN + 1]);
    let text_len = read_value(&value, &mut text)?;
    if text_len == 0 {
        return Err(VALUE_MALFORMED.to_string());
    }
    let text = &text[..text_len];

    let aad: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(match aad {
        DecryptAad::Empty => Vec::new(),
        DecryptAad::Hex(bytes) => bytes,
        // ASCII a-z upper-cased, every other character unchanged, as the
        // ports' invariant upper-casing does for the names they use.
        DecryptAad::Purpose { prefix, secret_name } => format!("{prefix}{}", secret_name.to_ascii_uppercase()).into_bytes(),
    });

    let capacity = plaintext_capacity(text);
    let mut plaintext = zeroize::Zeroizing::new(vec![0u8; capacity.max(1)]);
    lock_plaintext_buffer(plaintext.as_ptr(), plaintext.capacity())?; // before anything is decrypted into it
    let mut out_len = capacity as c_int;
    let rc = hkdfguard_decrypt(
        service.as_ptr(),
        path.as_ptr(),
        algorithm,
        aad.as_ptr(),
        aad.len() as c_int,
        text.as_ptr().cast(),
        text.len() as c_int,
        if capacity == 0 { std::ptr::null_mut() } else { plaintext.as_mut_ptr() },
        &mut out_len,
    );
    match rc {
        status::OK => {}
        status::CIPHERTEXT_MALFORMED => return Err(VALUE_MALFORMED.to_string()),
        status::BUFFER_TOO_SMALL => return Err(VALUE_MALFORMED.to_string()), // only a value the sizing above misread
        code => return Err(format!("HKDFGUARD_ERR_{}: {}", status_name(code), describe_status(code))),
    }
    let plaintext = &plaintext[..out_len as usize];

    // Sized once, exactly: a Vec that grew would leave the plaintext in
    // the allocation it moved out of, which nothing wipes.
    let rendered_len = match output {
        OutputMode::Raw => plaintext.len(),
        OutputMode::Base64 => Base64::encoded_len(plaintext) + 1,
        OutputMode::Text => plaintext.len() + 1,
    };
    let mut rendered = zeroize::Zeroizing::new(Vec::with_capacity(rendered_len));
    lock_plaintext_buffer(rendered.as_ptr(), rendered.capacity())?; // before the plaintext is copied into it
    match output {
        OutputMode::Raw => rendered.extend_from_slice(plaintext),
        OutputMode::Base64 => {
            // Straight into the self-wiping buffer: base64 of the plaintext
            // is the plaintext, and gets no copy of its own.
            rendered.resize(Base64::encoded_len(plaintext), 0);
            let n = Base64::encode(plaintext, &mut rendered).map_err(|_| "could not encode the plaintext".to_string())?.len();
            rendered.truncate(n);
            rendered.push(b'\n');
        }
        OutputMode::Text => {
            let text = std::str::from_utf8(plaintext).map_err(|_| PLAINTEXT_NOT_TEXT.to_string())?;
            // SAFETY: isatty takes a descriptor and reads nothing else.
            if unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 && has_terminal_controls(text) {
                return Err(PLAINTEXT_NOT_TEXT.to_string());
            }
            rendered.extend_from_slice(plaintext);
            rendered.push(b'\n');
        }
    }
    // With write(2) itself: no copy of the plaintext is left in a stdout
    // buffer, and a standard output that can't be written is an error.
    write_fd1(&rendered).map_err(|e| format!("could not write the plaintext to stdout: {e}"))
}

// `CAP_IPC_LOCK`'s bit in the capability sets of /proc/self/status.
#[cfg(any(target_os = "linux", test))]
const CAP_IPC_LOCK: u32 = 14;

// Whether `mlockall(MCL_CURRENT | MCL_FUTURE)` is safe to apply: only when
// no RLIMIT_MEMLOCK can ever be hit. With a finite limit the kernel either
// refuses MCL_CURRENT outright (virtual size over the limit -- harmless,
// nothing is applied) or accepts it, after which MCL_FUTURE makes any
// allocation that would cross the limit fail and the process abort
// mid-operation. CAP_IPC_LOCK bypasses the limit; so does an unlimited one.
#[cfg(any(target_os = "linux", test))]
fn memory_lock_is_unbounded(cap_eff: Option<u64>, memlock_soft: u64, memlock_hard: u64, infinity: u64) -> bool {
    let has_ipc_lock = cap_eff.is_some_and(|caps| caps & (1u64 << CAP_IPC_LOCK) != 0);
    has_ipc_lock || (memlock_soft == infinity && memlock_hard == infinity)
}

// The effective capability set, from the `CapEff:` line of a
// /proc/<pid>/status document. `None` if absent or malformed.
#[cfg(any(target_os = "linux", test))]
fn parse_cap_eff(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
}

// Set once `lock_memory` has locked the whole process; `DekScratch` then
// doesn't lock (or, worse, later unlock) its own pages.
static PROCESS_MEMORY_LOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Keeps this process's memory -- the plaintext DEK included -- out of swap.
// Applied only when it can't later abort an allocation (see
// `memory_lock_is_unbounded`); otherwise skipped with a warning, since
// default limits for unprivileged users would make it fail or, worse,
// succeed and then kill the process -- and the DEK's own buffer is locked
// by itself instead (`DekScratch`). If it should work and doesn't, that is
// an error.
#[cfg(target_os = "linux")]
fn lock_memory() -> Result<(), String> {
    let cap_eff = fs::read_to_string("/proc/self/status").ok().as_deref().and_then(parse_cap_eff);
    let mut memlock = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes into a valid rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut memlock) } != 0 {
        return Err(format!("could not read RLIMIT_MEMLOCK: {}", std::io::Error::last_os_error()));
    }

    if !memory_lock_is_unbounded(cap_eff, memlock.rlim_cur, memlock.rlim_max, libc::RLIM_INFINITY) {
        eprintln!(
            "warning: memory not locked as a whole: needs CAP_IPC_LOCK or an unlimited \
             RLIMIT_MEMLOCK (e.g. run as root, or LimitMEMLOCK=infinity for a systemd unit); \
             the buffers this command keeps key material or plaintext in are locked instead, but the library's transient copies \
             could be written to swap"
        );
        return Ok(());
    }

    // SAFETY: mlockall takes only flags.
    if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
        return Err(format!(
            "could not lock memory (mlockall): {}",
            std::io::Error::last_os_error()
        ));
    }
    PROCESS_MEMORY_LOCKED.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn lock_memory() -> Result<(), String> {
    Ok(())
}

// Prints the library's warnings and errors to stderr. The library reports
// through the `log` facade and is silent without a logger installed, which
// would hide exactly the messages an operator running this tool needs --
// e.g. the TPM Name to pin when `provision` is refused under
// `tpm.require_pinned_names`, or why a PIN file or secret was rejected.
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{}: {}", record.level().as_str().to_ascii_lowercase(), record.args());
        }
    }
    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn main() -> ExitCode {
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    // Before anything is read: this process holds a plaintext DEK, so it
    // must not be dumpable or debuggable by other processes of the same
    // user. Refuse to run rather than handle a DEK unprotected. The strict
    // flag, as the Windows tool passes: on Linux it also refuses a process
    // that is being traced already, or can't tell (no /proc).
    let rc = hkdfguard_harden_process_with_flags(harden_flags::REQUIRE_PROTECTED_SIGNATURE);
    if rc != status::OK {
        eprintln!("error: {}; refusing to handle key material", describe_status(rc));
        return ExitCode::FAILURE;
    }
    if let Err(e) = lock_memory() {
        eprintln!("error: {e}; refusing to handle key material");
        return ExitCode::FAILURE;
    }
    // An ephemeral KEK would exist only in this process: `provision` would
    // create one that vanishes on exit, and `wrap` would produce a payload
    // nothing could ever unwrap. The library refuses it with an explanation.
    hkdfguard::refuse_ephemeral_keys_in_this_process();
    let parsed = utf8_args(std::env::args_os()).and_then(|args| parse_args(args.into_iter()));
    match parsed {
        Ok(ParseOutcome::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(command)) => match run(command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            print_usage();
            ExitCode::from(2)
        }
    }
}

// Points where a unit test acts as a concurrent attacker would. Per
// thread, so tests running in parallel don't see each other's hooks.
#[cfg(test)]
mod test_hooks {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnOnce(&Path)>;

    thread_local! {
        static BEFORE_PUBLISH: RefCell<Option<Hook>> = RefCell::new(None);
        static SIGNING_KEY_WRITTEN: RefCell<Option<Hook>> = RefCell::new(None);
        static BEFORE_EXCHANGE: RefCell<Option<Hook>> = RefCell::new(None);
        static AFTER_EXCHANGE: RefCell<Option<Hook>> = RefCell::new(None);
        static EXCHANGE_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Runs `hook` with the staged file's path when the next `rewrap` on
    /// this thread has compared the key file and is about to replace it.
    pub(super) fn set_before_exchange(hook: impl FnOnce(&Path) + 'static) {
        BEFORE_EXCHANGE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn before_exchange(temp: &Path) {
        if let Some(hook) = BEFORE_EXCHANGE.with(|h| h.borrow_mut().take()) {
            hook(temp);
        }
    }

    /// Runs `hook` with the staged file's path, which by then names the
    /// file that was replaced, straight after the exchange.
    pub(super) fn set_after_exchange(hook: impl FnOnce(&Path) + 'static) {
        AFTER_EXCHANGE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn after_exchange(temp: &Path) {
        if let Some(hook) = AFTER_EXCHANGE.with(|h| h.borrow_mut().take()) {
            hook(temp);
        }
    }

    /// Whether this thread's exchanges fail as on a filesystem without them.
    pub(super) fn set_exchange_unsupported(unsupported: bool) {
        EXCHANGE_UNSUPPORTED.with(|u| u.set(unsupported));
    }

    pub(super) fn exchange_unsupported() -> bool {
        EXCHANGE_UNSUPPORTED.with(|u| u.get())
    }

    /// Runs `hook` with the staged temporary file's path when the next
    /// `publish_key_file` on this thread starts.
    pub(super) fn set_before_publish(hook: impl FnOnce(&Path) + 'static) {
        BEFORE_PUBLISH.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn before_publish(temp: &Path) {
        if let Some(hook) = BEFORE_PUBLISH.with(|h| h.borrow_mut().take()) {
            hook(temp);
        }
    }

    /// Runs `hook` with the signing key's path once `signer-key create` has
    /// written it.
    pub(super) fn set_signing_key_written(hook: impl FnOnce(&Path) + 'static) {
        SIGNING_KEY_WRITTEN.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn signing_key_written(path: &Path) {
        if let Some(hook) = SIGNING_KEY_WRITTEN.with(|h| h.borrow_mut().take()) {
            hook(path);
        }
    }
}

#[cfg(test)]
#[path = "../test_tmp.rs"]
mod test_tmp;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serial_test::serial;

    #[test]
    fn every_status_the_linux_library_returns_is_described() {
        for code in [
            status::INVALID_ARGUMENT,
            status::BUFFER_TOO_SMALL,
            status::PROVIDER_UNAVAILABLE,
            status::PROVIDER_ERROR,
            status::CRYPTO_ERROR,
            status::INTERNAL_ERROR,
            status::INVALID_SERVICE_NAME,
            status::POLICY_INVALID,
            status::PAYLOAD_MALFORMED,
            status::PAYLOAD_AUTH_FAILED,
            status::PAYLOAD_UNSUPPORTED,
            status::KEK_FINGERPRINT_MISMATCH,
            status::KEK_NOT_FOUND,
            status::PROCESS_HARDENING_FAILED,
            status::FILE_NOT_FOUND,
            status::FILE_ACCESS_DENIED,
            status::FILE_IO,
            status::FILE_TOO_SHORT,
            status::FILE_TOO_LONG,
            status::FILE_PLAINTEXT_KEY,
            status::FILE_MALFORMED,
            status::FILE_UNTRUSTED,
            status::KEY_ROTATION_REQUIRED,
            status::PAYLOAD_EXPIRED,
        ] {
            assert!(!describe_status(code).starts_with("unknown"), "status {code} has no description");
        }
        assert_eq!(describe_status(status::MAC_KEYCHAIN_READ_FAILED), "unknown status code -100");
    }

    // `decrypt` names the code in its message (spec 15.6): never the
    // placeholder, for any code the library can return.
    #[test]
    fn every_status_has_its_name() {
        for code in -128..0 {
            if !describe_status(code).starts_with("unknown") {
                assert_ne!(status_name(code), "ERROR", "status {code} has a description but no name");
            }
        }
        assert_eq!(status_name(status::PAYLOAD_MALFORMED), "PAYLOAD_MALFORMED");
        assert_eq!(status_name(status::MAC_KEYCHAIN_READ_FAILED), "ERROR");
    }

    #[test]
    fn a_value_starting_with_a_dash_is_refused_without_being_echoed() {
        let mut rest = vec!["-AAAAsecretlookingvalue".to_string()].into_iter();
        let err = take_value("-v", "--value", &mut rest).unwrap_err();
        assert!(!err.contains("AAAA"), "{err}");
        let mut rest = vec!["-name".to_string()].into_iter();
        assert!(take_value("-kf", "--key-file-path", &mut rest).unwrap_err().contains("./-name"));
    }

    // Only this user can write to it, whatever the umask, and not under the
    // sticky /tmp: the library refuses a policy, a secret, or a key file in
    // or under any directory others can write to, sticky or not -- so
    // `wrap` refuses to write a key file there, and --dek-file to read one.
    // See src/test_tmp.rs.
    fn private_tempdir() -> tempfile::TempDir {
        test_tmp::private_tempdir()
    }

    fn argv(parts: &[&str]) -> impl Iterator<Item = String> {
        parts.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    // `ParseOutcome` has no `Debug` impl, so pull results out by matching.
    fn expect_run(args: impl Iterator<Item = String>) -> Command {
        match parse_args(args) {
            Ok(ParseOutcome::Run(c)) => c,
            Ok(ParseOutcome::Help) => panic!("expected Run, got Help"),
            Err(e) => panic!("expected Run, got error: {e}"),
        }
    }
    fn expect_parse_err(args: impl Iterator<Item = String>) -> String {
        match parse_args(args) {
            Err(e) => e,
            Ok(_) => panic!("expected a parse error"),
        }
    }

    // Writes `payload` to `path` exactly as `wrap` does: staged, then
    // published.
    fn write_key(path: &Path, payload: &[u8], force: bool) -> Result<Option<String>, String> {
        let staged = stage_key_file(path, &path.display().to_string(), payload, None, KEY_FILE_MODE)?;
        publish_key_file(staged, path, &path.display().to_string(), force)
    }

    // Nothing but `expected` in `dir`: no temporary file left behind.
    fn assert_only(dir: &Path, expected: &[&str]) {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(names, expected, "unexpected files in {}", dir.display());
    }

    #[test]
    fn a_new_key_file_is_created_in_place_with_its_mode() {
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        assert_eq!(write_key(&key, b"payload", false).unwrap(), None);
        assert_eq!(fs::read(&key).unwrap(), b"payload");
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, KEY_FILE_MODE);
        assert_eq!(fs::metadata(&key).unwrap().nlink(), 1, "the temporary name is gone");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn without_force_an_existing_key_file_is_never_touched() {
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        fs::write(&key, b"old payload").unwrap();
        assert!(write_key(&key, b"new payload", false).unwrap_err().contains("already exists"));
        assert_eq!(fs::read(&key).unwrap(), b"old payload");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn force_replaces_the_key_file_in_one_step_and_shreds_the_old_one() {
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let old = vec![0xA5u8; 132];
        fs::write(&key, &old).unwrap();
        // A descriptor on the old file, held across the replacement: what a
        // later read of its blocks would see.
        let mut held = File::open(&key).unwrap();

        assert_eq!(write_key(&key, b"new payload", true).unwrap(), None, "no warning");
        assert_eq!(fs::read(&key).unwrap(), b"new payload");
        assert_only(dir.path(), &["wrapped.key"]);

        assert_eq!(held.metadata().unwrap().nlink(), 0, "the old file has no name left");
        let mut after = Vec::new();
        held.read_to_end(&mut after).unwrap();
        assert_eq!(after.len(), old.len());
        assert_ne!(after, old, "the old payload was overwritten before it was released");
    }

    #[test]
    fn force_warns_when_it_may_not_overwrite_the_file_it_replaces() {
        // A key file this account can't write (another deployer's, or a
        // 0400 one): replaced, since the folder allows it, but not
        // overwritten -- and the operator is told so, not left assuming it was.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // root writes through any mode
        }
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        fs::write(&key, b"old payload").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();

        let warning = write_key(&key, b"new payload", true).unwrap().expect("a warning, not silence");
        assert!(warning.contains("was not overwritten first") && warning.contains("may not write to it"), "{warning}");
        assert_eq!(fs::read(&key).unwrap(), b"new payload", "the replacement still happened");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn force_replaces_an_empty_file_and_creates_a_missing_one() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let empty = base.join("empty.key");
        File::create(&empty).unwrap();
        write_key(&empty, b"payload", true).unwrap();
        assert_eq!(fs::read(&empty).unwrap(), b"payload");

        let missing = base.join("missing.key");
        write_key(&missing, b"payload", true).unwrap();
        assert_eq!(fs::read(&missing).unwrap(), b"payload");
        assert_only(dir.path(), &["empty.key", "missing.key"]);
    }

    #[test]
    fn a_failed_write_leaves_the_old_key_file_exactly_as_it_was() {
        // The case that used to destroy it: the folder refuses new entries,
        // so the new file can't be written. Nothing is overwritten first now.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // root writes through a 0555 folder
        }
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        fs::write(&key, b"old payload").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = write_key(&key, b"new payload", true);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.unwrap_err().contains("temporary file"));
        assert_eq!(fs::read(&key).unwrap(), b"old payload", "the old key file must survive a failed write");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn force_refuses_a_symlink_and_leaves_it_and_its_target_alone() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let victim = base.join("some-other-file");
        fs::write(&victim, b"not a wrapped key").unwrap();
        let link = base.join("wrapped.key");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let err = write_key(&link, b"payload", true).unwrap_err();
        assert!(err.contains("not a regular file"), "unexpected: {err}");
        assert_eq!(fs::read(&victim).unwrap(), b"not a wrapped key", "the link's target must be untouched");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "and the link is left for the operator");
        assert_only(dir.path(), &["some-other-file", "wrapped.key"]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes a FIFO, which Miri can't")]
    fn force_refuses_a_fifo_without_blocking() {
        let dir = private_tempdir();
        let fifo = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let c = CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: c is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || tx.send(write_key(&path, b"payload", true)).unwrap());
        let result = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the write blocked on a FIFO");
        assert!(result.unwrap_err().contains("not a regular file"));
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn force_refuses_a_file_far_larger_than_a_wrapped_key() {
        let dir = private_tempdir();
        let big = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let f = File::create(&big).unwrap();
        f.set_len(MAX_REPLACEABLE_KEY_FILE_LEN + 1).unwrap(); // sparse: no real disk use
        let err = write_key(&big, b"payload", true).unwrap_err();
        assert!(err.contains("far larger"), "unexpected: {err}");
        assert_eq!(fs::metadata(&big).unwrap().len(), MAX_REPLACEABLE_KEY_FILE_LEN + 1);
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn a_dangling_symlink_counts_as_taken() {
        let dir = private_tempdir();
        let link = dir.path().join("wrapped.key");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
        assert!(!link.exists(), "Path::exists follows the link");
        assert!(path_is_taken(&link));
    }

    #[test]
    fn force_refuses_a_hard_linked_file_and_leaves_both_names_intact() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let key = base.join("wrapped.key");
        fs::write(&key, b"payload").unwrap();
        let other = base.join("elsewhere.dat");
        fs::hard_link(&key, &other).unwrap();
        let err = write_key(&key, b"new payload", true).unwrap_err();
        assert!(err.contains("2 hard links"), "{err}");
        assert_eq!(fs::read(&other).unwrap(), b"payload", "the other name's contents are untouched");
        assert_eq!(fs::read(&key).unwrap(), b"payload", "the key file itself is left in place");
        assert_only(dir.path(), &["elsewhere.dat", "wrapped.key"]);
    }

    #[test]
    fn a_replaced_file_that_still_has_a_name_is_never_overwritten() {
        // As if someone moved the old key file aside between the check and
        // the rename: the descriptor's file is still named, so it is left
        // alone and the caller gets a warning, not destroyed data.
        let dir = private_tempdir();
        let moved = fs::canonicalize(dir.path()).unwrap().join("moved-aside.key");
        fs::write(&moved, b"still somebody's file").unwrap();
        let file = OpenOptions::new().write(true).open(&moved).unwrap();
        let err = shred_replaced(file, 21, &moved).unwrap_err();
        assert!(err.contains("still has 1 name"), "{err}");
        assert_eq!(fs::read(&moved).unwrap(), b"still somebody's file");
    }

    #[test]
    fn spelled_absolute_resolves_dots_lexically() {
        assert_eq!(spelled_absolute(Path::new("/a/./b/../c/key")).unwrap(), PathBuf::from("/a/c/key"));
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(spelled_absolute(Path::new("key")).unwrap(), cwd.join("key"));
    }

    #[test]
    fn require_real_folder_refuses_a_symlinked_folder_anywhere_above_the_file() {
        use std::os::unix::fs::symlink;
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        let link = base.join("link");
        symlink(&real, &link).unwrap();

        assert_eq!(require_real_folder(&real.join("k")).unwrap(), real.join("k"));
        assert!(require_real_folder(&real.join("sub/../k")).is_ok(), "`..` resolved lexically is fine");

        let err = require_real_folder(&link.join("k")).unwrap_err();
        assert!(err.contains("symbolic link") && err.contains(real.to_str().unwrap()), "{err}");
        let err = require_real_folder(&link.join("sub/k")).unwrap_err();
        assert!(err.contains("symbolic link"), "a link further up is refused too: {err}");
    }

    #[test]
    fn require_unshared_folder_refuses_group_other_or_sticky_writable_folders_at_any_level() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let outer = base.join("outer");
        let inner = outer.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let chmod = |p: &Path, mode: u32| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        chmod(&outer, 0o755);
        chmod(&inner, 0o700);
        let key = inner.join("wrapped.key");
        require_unshared_folder(&key, &key, &ModesOnly).expect("0700 under 0755 under a private root");
        chmod(&inner, 0o755);
        require_unshared_folder(&key, &key, &ModesOnly).expect("0755: others may read, not write");

        for mode in [0o775, 0o757, 0o777, 0o1777, 0o1770] {
            chmod(&inner, mode);
            let err = require_unshared_folder(&key, &key, &ModesOnly).unwrap_err();
            assert!(err.contains("the key file's folder") && err.contains(&format!("mode {mode:o}")), "{err}");
            assert!(err.contains("library would refuse"), "{err}");
            assert_eq!(err.contains("sticky"), mode & 0o1000 != 0, "{err}");
        }
        chmod(&inner, 0o700);
        for mode in [0o1777, 0o777, 0o770] {
            chmod(&outer, mode);
            let err = require_unshared_folder(&key, &key, &ModesOnly).unwrap_err();
            assert!(err.contains("a folder above the key file") && err.contains(outer.to_str().unwrap()), "{err}");
        }
        chmod(&outer, 0o755);
    }

    // Test trusts: who may own a folder, and which group may write it.
    struct ModesOnly;
    impl admin::PrincipalTrust for ModesOnly {
        fn trusts_owner(&self, _uid: u32) -> bool {
            true
        }
        fn trusts_group_writer(&self, _gid: u32) -> bool {
            false
        }
    }
    struct Rule {
        owners: Vec<u32>,
        any_owner: bool,
        group: Option<u32>,
    }
    impl admin::PrincipalTrust for Rule {
        fn trusts_owner(&self, uid: u32) -> bool {
            self.any_owner || uid == 0 || self.owners.contains(&uid)
        }
        fn trusts_group_writer(&self, gid: u32) -> bool {
            self.group == Some(gid)
        }
    }

    #[test]
    fn require_unshared_folder_under_production_asks_the_library_about_owners_and_groups() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let keys = base.join("keys");
        fs::create_dir(&keys).unwrap();
        let key = keys.join("wrapped.key");
        let meta = fs::metadata(&keys).unwrap();
        let chmod = |mode: u32| fs::set_permissions(&keys, fs::Permissions::from_mode(mode)).unwrap();

        // Every folder's owner trusted, and this folder's group a deployer group.
        let deployer = Rule { owners: vec![meta.uid()], any_owner: false, group: Some(meta.gid()) };
        // Every owner trusted, no group.
        let no_group = Rule { owners: vec![], any_owner: true, group: None };
        // Only root.
        let root_only = Rule { owners: vec![], any_owner: false, group: None };

        chmod(0o755);
        require_unshared_folder(&key, &key, &deployer).expect("0755, trusted owners");
        if meta.uid() != 0 {
            let err = require_unshared_folder(&key, &key, &root_only).unwrap_err();
            assert!(err.contains(&format!("owned by uid {}", meta.uid())) && err.contains("production"), "{err}");
        }
        for mode in [0o775, 0o2775, 0o770] {
            chmod(mode);
            require_unshared_folder(&key, &key, &deployer).unwrap_or_else(|e| panic!("mode {mode:o}: {e}"));
            let err = require_unshared_folder(&key, &key, &no_group).unwrap_err();
            assert!(err.contains("writable by group or others"), "mode {mode:o}: {err}");
        }
        for mode in [0o777, 0o1777, 0o757] {
            chmod(mode);
            let err = require_unshared_folder(&key, &key, &deployer).unwrap_err();
            assert!(err.contains("writable by group or others"), "mode {mode:o}: others may never write: {err}");
        }
        chmod(0o700);
    }

    #[test]
    fn require_unshared_folder_checks_mode_only_not_who_owns_the_folder() {
        // `/` is root's, and (as a non-root test run) not this user's: the
        // library running as the application's account would accept a key
        // file there, so wrap must not refuse it for its owner.
        require_unshared_folder(Path::new("/wrapped.key"), Path::new("/wrapped.key"), &ModesOnly).expect("root-owned 0755");

        // Owned by another non-root user: only root can arrange that.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let theirs = base.join("app-owned");
        fs::create_dir(&theirs).unwrap();
        std::os::unix::fs::chown(&theirs, Some(65534), Some(65534)).unwrap();
        for mode in [0o700, 0o755] {
            fs::set_permissions(&theirs, fs::Permissions::from_mode(mode)).unwrap();
            let key = theirs.join("wrapped.key");
            require_unshared_folder(&key, &key, &ModesOnly).unwrap_or_else(|e| panic!("mode {mode:o}: {e}"));
        }
    }

    #[test]
    #[serial]
    #[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
    fn wrap_refuses_a_shared_folder_before_reading_the_dek() {
        with_ephemeral_policy(wrap_refuses_a_shared_folder_before_reading_the_dek_under_the_developer_model);
    }

    fn wrap_refuses_a_shared_folder_before_reading_the_dek_under_the_developer_model() {
        // The --dek-file does not exist: reaching it would fail with a DEK
        // error, so the folder error proves the DEK was never read.
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let shared = base.join("shared");
        fs::create_dir(&shared).unwrap();
        let missing_dek = base.join("no-such-dek").to_str().unwrap().to_string();
        for mode in [0o1777, 0o770] {
            fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
            let key = shared.join("wrapped.key");
            let err = run_wrap(
                key.to_str().unwrap().to_string(),
                "com.hkdfguard.clitest.shared".to_string(),
                DekSource::File(missing_dek.clone()),
                false,
                None,
                None,
            )
            .unwrap_err();
            assert!(err.contains("writable by group or others") && !err.contains("--dek-file"), "{err}");
            assert!(!key.exists(), "nothing created");
        }
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();

        // A private folder gets past the check, to the DEK.
        let err = run_wrap(
            shared.join("wrapped.key").to_str().unwrap().to_string(),
            "com.hkdfguard.clitest.shared".to_string(),
            DekSource::File(missing_dek),
            false,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.contains("--dek-file"), "{err}");
    }

    #[test]
    fn force_refuses_a_file_reached_through_a_symlinked_folder() {
        use std::os::unix::fs::symlink;
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("victim.key"), b"not yours").unwrap();
        symlink(&real, base.join("link")).unwrap();
        let err = write_key(&base.join("link/victim.key"), b"payload", true).unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        assert_eq!(fs::read(real.join("victim.key")).unwrap(), b"not yours");
        assert_only(&real, &["victim.key"]);
    }

    #[test]
    fn read_dek_file_refuses_a_shared_folder_sticky_or_not_at_any_level() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let outer = base.join("outer");
        let inner = outer.join("inner");
        fs::create_dir_all(&inner).unwrap();
        for d in [&outer, &inner] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let dek = inner.join("dek.b64");
        fs::write(&dek, valid_b64()).unwrap();
        fs::set_permissions(&dek, fs::Permissions::from_mode(0o600)).unwrap();
        let mut buf = [0u8; MAX_DEK_INPUT_LEN + 1];
        assert!(read_dek_file(dek.to_str().unwrap(), &mut buf).is_ok(), "a private chain reads");

        // The folder itself, or one above it: a /tmp-style sticky folder is
        // refused like a plainly shared one, and the message says which.
        let cases = [(&inner, 0o1777, true), (&inner, 0o770, false), (&outer, 0o1777, true), (&outer, 0o777, false)];
        for (folder, mode, sticky) in cases {
            fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
            let err = read_dek_file(dek.to_str().unwrap(), &mut buf).unwrap_err();
            assert!(err.contains("writable by group or others") && err.contains(&folder.display().to_string()), "{err}");
            assert_eq!(err.contains("sticky, like /tmp"), sticky, "{err}");
            fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(read_dek_file(dek.to_str().unwrap(), &mut buf).is_ok());
    }

    #[test]
    fn read_dek_file_refuses_a_file_reached_through_a_symlinked_folder() {
        use std::os::unix::fs::symlink;
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        // 0700 whatever the umask: a 002 umask would leave `real` group-writable, and refused.
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
        fs::write(real.join("dek.b64"), valid_b64()).unwrap();
        fs::set_permissions(real.join("dek.b64"), fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, base.join("link")).unwrap();
        let mut buf = [0u8; MAX_DEK_INPUT_LEN + 1];
        let err = read_dek_file(base.join("link/dek.b64").to_str().unwrap(), &mut buf).unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        // The real path reads.
        assert!(read_dek_file(real.join("dek.b64").to_str().unwrap(), &mut buf).is_ok());
    }

    #[test]
    fn read_dek_file_reads_the_checked_file_not_one_beside_a_link_before_dotdot() {
        // keys/link -> elsewhere/deep, so to the kernel keys/link/.. is
        // `elsewhere`, while the folder check resolves it as text to `keys`.
        // The file read must be the one checked: keys/dek.b64, never
        // elsewhere/dek.b64.
        use std::os::unix::fs::symlink;
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let keys = base.join("keys");
        let elsewhere = base.join("elsewhere");
        // 0700 whatever the umask: a 002 umask would leave these group-writable, and refused.
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).recursive(true).create(elsewhere.join("deep")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        symlink(elsewhere.join("deep"), keys.join("link")).unwrap();
        let checked = STANDARD.encode([0x11u8; DEK_LEN]);
        let planted = STANDARD.encode([0x22u8; DEK_LEN]);
        for (folder, text) in [(&keys, &checked), (&elsewhere, &planted)] {
            fs::write(folder.join("dek.b64"), text).unwrap();
            fs::set_permissions(folder.join("dek.b64"), fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut buf = [0u8; MAX_DEK_INPUT_LEN + 1];
        let n = read_dek_file(keys.join("link/../dek.b64").to_str().unwrap(), &mut buf).unwrap();
        assert_eq!(&buf[..n], checked.as_bytes(), "read the file at the checked path, keys/dek.b64");
    }

    #[test]
    fn force_never_follows_a_link_before_dotdot_into_another_folder() {
        // keys/link -> elsewhere/deep, so to the kernel keys/link/.. is
        // `elsewhere`, while the folder check resolves it as text to `keys`.
        // Every step must act on the checked path, keys/victim.key, and
        // leave elsewhere/victim.key alone.
        use std::os::unix::fs::symlink;
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let keys = base.join("keys");
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(elsewhere.join("deep")).unwrap();
        fs::create_dir(&keys).unwrap();
        symlink(elsewhere.join("deep"), keys.join("link")).unwrap();
        let victim = elsewhere.join("victim.key");
        fs::write(&victim, b"someone else's file").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o400)).unwrap();

        write_key(&keys.join("link/../victim.key"), b"payload", true).unwrap();
        assert_eq!(fs::read(keys.join("victim.key")).unwrap(), b"payload", "written at the checked path");
        assert_eq!(fs::read(&victim).unwrap(), b"someone else's file", "the file in the other folder is untouched");
        assert_only(&elsewhere, &["deep", "victim.key"]);
    }

    #[test]
    fn remove_created_file_removes_only_the_file_it_created() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let key = base.join("wrapped.key");
        fs::write(&key, b"").unwrap();
        let file = File::open(&key).unwrap();

        // Renamed away and another file put at the name: that one stays.
        fs::rename(&key, base.join("moved.key")).unwrap();
        fs::write(&key, b"someone else's file").unwrap();
        remove_created_file(&key, &file);
        assert_eq!(fs::read(&key).unwrap(), b"someone else's file", "a file renamed into place is left alone");

        // Still the same file at the name: removed.
        let moved = base.join("moved.key");
        remove_created_file(&moved, &file);
        assert!(!moved.exists(), "the created file itself is removed");
    }

    // A second name shows what is left in the file once the first is gone.
    #[test]
    fn a_created_secret_file_is_zeroed_before_it_is_removed() {
        let dir = private_tempdir();
        let (path, other) = (dir.path().join("signer.key"), dir.path().join("other-name"));
        let file = write_new_file("--private-key-out", path.to_str().unwrap(), &[0x5a; 100], 0o600).unwrap();
        fs::hard_link(&path, &other).unwrap();
        destroy_created_file(&path, file);
        assert!(!path.exists());
        assert_eq!(fs::read(&other).unwrap(), [0u8; 100]);
    }

    #[test]
    fn a_signal_that_ends_the_run_takes_the_staged_file_with_it() {
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let staged = stage_key_file(&key, "wrapped.key", b"payload", None, KEY_FILE_MODE).unwrap();
        assert!(staged.temp.exists());

        // A child, so the signal ends something other than the test run.
        // It makes async-signal-safe calls only (other test threads may
        // hold locks the child would never get): raise, and the handler's
        // unlink.
        // SAFETY: fork has no preconditions; the child calls only raise
        // and _exit.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            // SAFETY: plain integers; _exit never returns.
            unsafe {
                libc::raise(libc::SIGTERM);
                libc::_exit(1); // not reached: the handler re-raises with the default action
            }
        }
        let mut status = 0;
        // SAFETY: `child` is this process's child; `status` is a valid out-parameter.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGTERM, "the signal still ends the process: {status:#x}");
        assert!(!staged.temp.exists(), "the temporary file went with it");
        assert_eq!(fs::read_dir(key.parent().unwrap()).unwrap().count(), 0, "nothing left in the key folder");

        // Once the staged file is dealt with, nothing is armed.
        drop(staged);
        assert!(STAGED_TEMP.load(std::sync::atomic::Ordering::SeqCst).is_null());
    }

    #[test]
    fn a_staged_key_file_takes_its_final_mode_before_it_is_named() {
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let staged = stage_key_file(&key, "wrapped.key", b"payload", None, KEY_FILE_GROUP_MODE).unwrap();
        assert!(!path_is_taken(&key), "not under its real name until published");
        assert_eq!(fs::read(&staged.temp).unwrap(), b"payload");
        assert_eq!(fs::metadata(&staged.temp).unwrap().permissions().mode() & 0o777, KEY_FILE_GROUP_MODE);
        assert!(staged.temp.file_name().unwrap().to_str().unwrap().starts_with(".wrapped.key.hkdfguard-"));
        publish_key_file(staged, &key, "wrapped.key", false).unwrap();
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, KEY_FILE_GROUP_MODE);
        assert_only(dir.path(), &["wrapped.key"]);
    }

    #[test]
    fn a_failed_stage_leaves_no_temporary_file() {
        // A group this user isn't in: fchown fails after the file exists, as
        // a full disk or an I/O error would fail the write.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // root may give any group
        }
        let dir = private_tempdir();
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        let root_group = (0, "root".to_string());
        let err = stage_key_file(&key, "wrapped.key", b"payload", Some(&root_group), KEY_FILE_GROUP_MODE).err().unwrap();
        assert!(err.contains("could not give wrapped.key to group \"root\""), "{err}");
        assert_only(dir.path(), &[]);
    }

    #[test]
    fn lookup_group_grows_its_buffer_until_the_entry_fits() {
        // Starting from a 1-byte buffer forces ERANGE on any real entry; the
        // retry must still find this process's own group, by gid and name.
        // SAFETY: no arguments, cannot fail.
        let gid = unsafe { libc::getegid() };
        let (found_gid, name) = lookup_group_from(&gid.to_string(), 1).unwrap().expect("own group by gid");
        assert_eq!(found_gid, gid);
        assert_eq!(lookup_group_from(&name, 1).unwrap(), Some((gid, name.clone())), "and by name");
        assert_eq!(lookup_group_from(&gid.to_string(), 1).unwrap(), lookup_group(&gid.to_string()).unwrap());
    }

    #[test]
    fn require_opened_at_accepts_the_file_at_its_spelled_path() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let key = base.join("k");
        fs::write(&key, b"x").unwrap();
        let file = File::open(&key).unwrap();
        assert!(require_opened_at(&file, &key, &key).is_ok());
        let other = base.join("other");
        fs::write(&other, b"y").unwrap();
        assert!(require_opened_at(&file, &key, &other).is_err(), "opened somewhere other than spelled");
    }

    #[test]
    fn validate_service_charset_accepts_alphanumerics_and_dots() {
        assert!(validate_service_charset("com.example.orders").is_ok());
        assert!(validate_service_charset("Service123.42").is_ok());
    }

    #[test]
    fn validate_service_charset_rejects_other_characters() {
        for bad in ["com_example", "com example", "com-example", "com/example"] {
            assert!(validate_service_charset(bad).is_err(), "should reject \"{bad}\"");
        }
    }

    #[test]
    fn validate_service_charset_rejects_leading_and_consecutive_dots() {
        for bad in [".", "..", "...", ".hidden", "..parent", "com..example", "com.example..", "a...b"] {
            assert!(validate_service_charset(bad).is_err(), "should reject \"{bad}\"");
        }
    }

    // ---- subcommand parsing ----

    #[test]
    fn parse_requires_a_subcommand() {
        let err = expect_parse_err(argv(&["prog"]));
        assert!(err.contains("provision") && err.contains("wrap"), "{err}");

        let err = expect_parse_err(argv(&["prog", "frobnicate", "-sn", "svc"]));
        assert!(err.contains("unknown subcommand"), "{err}");
    }

    #[test]
    fn parse_help_in_every_position() {
        for args in [
            vec!["prog", "--help"],
            vec!["prog", "-h"],
            vec!["prog", "help"],
            vec!["prog", "provision", "--help"],
            vec!["prog", "wrap", "-kf", "k", "-h"],
        ] {
            assert!(matches!(parse_args(argv(&args)), Ok(ParseOutcome::Help)), "{args:?}");
        }
    }

    #[test]
    fn parse_provision() {
        assert_eq!(
            expect_run(argv(&["prog", "provision", "--service-name", "svc"])),
            Command::Provision { service_name: "svc".to_string() }
        );
        assert_eq!(
            expect_run(argv(&["prog", "provision", "-sn", "svc"])),
            Command::Provision { service_name: "svc".to_string() }
        );

        let err = expect_parse_err(argv(&["prog", "provision"]));
        assert!(err.contains("--service-name"), "{err}");
        let err = expect_parse_err(argv(&["prog", "provision", "-sn", ""]));
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn provision_refuses_wrap_only_flags() {
        for flag in [
            vec!["--key-file-path", "k"],
            vec!["-kf", "k"],
            vec!["--dek-stdin"],
            vec!["--dek-file", "/x"],
            vec!["--force"],
            vec!["--group", "g"],
            vec!["-g", "g"],
        ] {
            let mut a = vec!["prog", "provision", "-sn", "svc"];
            a.extend(flag.iter());
            let err = expect_parse_err(argv(&a));
            assert!(err.contains("belongs to `wrap`"), "{flag:?}: {err}");
        }
    }

    #[test]
    fn parse_wrap_accepts_stdin_and_file_sources() {
        match expect_run(argv(&["prog", "wrap", "-kf", "key.bin", "-sn", "svc", "--dek-stdin"])) {
            Command::Wrap { key_file_path, service_name, dek_source, force, group, expected_fingerprint } => {
                assert_eq!(key_file_path, "key.bin");
                assert_eq!(service_name, "svc");
                assert_eq!(dek_source, DekSource::Stdin);
                assert!(!force);
                assert_eq!(group, None, "--group is optional: owner-only by default");
                assert_eq!(expected_fingerprint, None, "--fingerprint is optional");
            }
            other => panic!("expected Wrap, got {other:?}"),
        }

        let fp = "Ab".repeat(32);
        match expect_run(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-fp", &fp])) {
            Command::Wrap { expected_fingerprint, .. } => assert_eq!(expected_fingerprint, Some([0xab; 32])),
            other => panic!("expected Wrap, got {other:?}"),
        }
        for (parts, expected) in [
            (vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-fp", "abc"], "exactly 64 hex characters, got 3"),
            (vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-fp", fp.as_str(), "--fingerprint", fp.as_str()], "give --fingerprint at most once"),
            (vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--fingerprint", "-f"], "requires a value, but the next argument is"),
        ] {
            let err = expect_parse_err(argv(&parts));
            assert!(err.contains(expected), "{parts:?}: {err}");
        }

        match expect_run(argv(&[
            "prog", "wrap", "--key-file-path", "key.bin", "--service-name", "svc", "--dek-file", "/run/secrets/dek", "--force",
        ])) {
            Command::Wrap { dek_source, force, .. } => {
                assert_eq!(dek_source, DekSource::File("/run/secrets/dek".to_string()));
                assert!(force);
            }
            other => panic!("expected Wrap, got {other:?}"),
        }
    }

    #[test]
    fn parse_wrap_requires_key_file_service_and_exactly_one_dek_source() {
        let err = expect_parse_err(argv(&["prog", "wrap", "-sn", "svc", "--dek-stdin"]));
        assert!(err.contains("--key-file-path"), "{err}");

        let err = expect_parse_err(argv(&["prog", "wrap", "-kf", "k", "--dek-stdin"]));
        assert!(err.contains("--service-name"), "{err}");

        let err = expect_parse_err(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc"]));
        assert!(err.contains("--dek-stdin"), "a DEK source is mandatory: {err}");

        // Two sources -- rejected rather than last-one-wins, so an
        // ambiguous invocation can't quietly wrap the wrong key.
        assert!(parse_args(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--dek-file", "/x"])).is_err());
        assert!(parse_args(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-file", "/x", "--dek-file", "/y"])).is_err());
    }

    #[test]
    fn parse_protect_takes_exactly_one_output() {
        let to_file = parse_args(argv(&[
            "prog", "protect", "-sn", "svc", "-sid", "ssl.certificate", "--secret-stdin", "-kf", "cert.pass", "-g", "app", "-f",
        ]));
        let Ok(ParseOutcome::Run(Command::Protect { service_name, secret_name, source, base64, output, expected_fingerprint })) = to_file else { panic!("expected a protect command, got {:?}", to_file.err()) };
        assert_eq!((service_name.as_str(), secret_name.as_str()), ("svc", "ssl.certificate"));
        assert_eq!(source, DekSource::Stdin);
        assert!(!base64 && expected_fingerprint.is_none());
        assert_eq!(output, ProtectOutput::KeyFile { key_file_path: "cert.pass".into(), force: true, group: Some("app".into()) });
        let to_stdout = parse_args(argv(&[
            "prog", "protect", "--service-name", "svc", "--secret-name", "vault.password", "--secret-file", "/s", "--base64", "--stdout",
        ]));
        let Ok(ParseOutcome::Run(Command::Protect { source, base64, output, .. })) = to_stdout else { panic!("expected a protect command, got {:?}", to_stdout.err()) };
        assert_eq!(source, DekSource::File("/s".into()));
        assert!(base64);
        assert_eq!(output, ProtectOutput::Stdout);

        // --fingerprint (-fp) carries the KEK fingerprint to confirm.
        let fp = "ab".repeat(FINGERPRINT_LEN);
        let confirmed = parse_args(argv(&["prog", "protect", "-sn", "svc", "-sid", "a", "--secret-stdin", "--stdout", "-fp", &fp]));
        let Ok(ParseOutcome::Run(Command::Protect { expected_fingerprint, .. })) = confirmed else { panic!("expected a protect command, got {:?}", confirmed.err()) };
        assert_eq!(expected_fingerprint, Some([0xAB; FINGERPRINT_LEN]));
    }

    #[test]
    fn parse_protect_refuses_ambiguous_or_incomplete_commands() {
        static FP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "ab".repeat(FINGERPRINT_LEN));
        let base = ["prog", "protect", "-sn", "svc", "-sid", "vault.password", "--secret-stdin"];
        let with = |extra: &[&'static str]| -> Vec<&'static str> { base.iter().copied().chain(extra.iter().copied()).collect() };
        for (args, why) in [
            (with(&[]), "no output"),
            (with(&["-kf", "k", "--stdout"]), "two outputs"),
            (with(&["--stdout", "--stdout"]), "--stdout twice"),
            (with(&["--stdout", "--force"]), "--force without a key file"),
            (with(&["--stdout", "-g", "app"]), "--group without a key file"),
            (with(&["--stdout", "--secret-file", "/s"]), "two sources"),
            (with(&["--stdout", "--dek-stdin"]), "a DEK flag"),
            (with(&["--stdout", "--base64", "--base64"]), "--base64 twice"),
            (with(&["--stdout", "-sid", "other"]), "two secret names"),
            (with(&["--stdout", "--bogus"]), "an unknown argument"),
            (with(&["--stdout", "-sn", "other"]), "two services"),
            (with(&["--stdout", "--secret-stdin"]), "--secret-stdin twice"),
            (with(&["-kf", "k", "-kf", "k"]), "two key files"),
            (with(&["-kf", "k", "-f", "-f"]), "--force twice"),
            (with(&["-kf", "k", "-g", "a", "-g", "b"]), "two groups"),
            (with(&["--stdout", "-fp", FP.as_str(), "-fp", FP.as_str()]), "two fingerprints"),
            (with(&["--stdout", "-sn"]), "-sn without a value"),
            (with(&["--stdout", "-sid"]), "-sid without a value"),
            (with(&["--stdout", "-kf"]), "-kf without a value"),
            (with(&["--stdout", "--secret-file"]), "--secret-file without a value"),
            (with(&["--stdout", "-g"]), "-g without a value"),
            (with(&["--stdout", "-fp"]), "-fp without a value"),
            (with(&["--stdout", "-fp", "not-hex"]), "a malformed fingerprint"),
            (vec!["prog", "protect", "-sn", "svc", "--secret-stdin", "--stdout"], "no secret name"),
            (vec!["prog", "protect", "-sid", "n", "--secret-stdin", "--stdout"], "no service"),
            (vec!["prog", "protect", "-sn", "svc", "-sid", "n", "--stdout"], "no source"),
        ] {
            assert!(parse_args(argv(&args)).is_err(), "{why}: {args:?}");
        }
    }

    #[test]
    fn protect_help_is_help() {
        assert!(matches!(parse_args(argv(&["prog", "protect", "-sn", "svc", "--help"])), Ok(ParseOutcome::Help)));
    }

    #[test]
    fn run_protect_refuses_a_bad_command_before_reading_any_secret() {
        // Each is refused before the secret source is opened: the path below doesn't exist.
        let source = || DekSource::File("/nonexistent/hkdfguard/secret".into());
        let err = run_protect("svc".into(), "Vault".into(), source(), false, ProtectOutput::Stdout, None).unwrap_err();
        assert!(err.contains("--secret-name"), "{err}");
        let err = run_protect("bad service".into(), "vault.password".into(), source(), false, ProtectOutput::Stdout, None).unwrap_err();
        assert!(err.contains("service"), "{err}");
        let dir = private_tempdir();
        let existing = dir.path().join("cert.pass");
        fs::write(&existing, b"old").unwrap();
        let output = ProtectOutput::KeyFile { key_file_path: existing.to_str().unwrap().into(), force: false, group: None };
        let err = run_protect("svc".into(), "vault.password".into(), source(), false, output, None).unwrap_err();
        // An existing file without --force -- or, in a build that reads the
        // host's real policy (a package build: no policy file, or production,
        // run by an account that is neither root nor a deployer, or a
        // key_files.roots that doesn't include the test's temp folder), the
        // policy check just before it.
        assert!(
            err.contains("already exists")
                || err.contains("--force")
                || err.contains("not under a folder the policy allows key files in")
                || err.contains("hkdfguard_security_model")
                || err.contains("under the production security model this account"),
            "{err}"
        );
        assert_eq!(fs::read(&existing).unwrap(), b"old", "left as it was");
    }

    #[test]
    fn decode_secret_takes_the_input_as_is_or_as_base64() {
        let mut out = [0u8; MAX_SECRET_DECODED_LEN];
        assert_eq!(decode_secret(b"hunter2", false, &mut out).unwrap(), b"hunter2");
        assert_eq!(decode_secret(b"hunter2\n", false, &mut out).unwrap(), b"hunter2", "one newline is framing");
        assert_eq!(decode_secret(b"hunter2\r\n", false, &mut out).unwrap(), b"hunter2");
        assert_eq!(decode_secret(b"hunter2\n\n", false, &mut out).unwrap(), b"hunter2\n", "only one");
        assert_eq!(decode_secret(b"\xEF\xBB\xBFhunter2", false, &mut out).unwrap(), b"hunter2", "a UTF-8 BOM is skipped");
        assert_eq!(decode_secret(b" spaced out ", false, &mut out).unwrap(), b" spaced out ", "no other trimming");
        assert_eq!(decode_secret("pässwörd".as_bytes(), false, &mut out).unwrap(), "pässwörd".as_bytes());
        let longest = [b'x'; SECRET_MAX_LEN];
        assert_eq!(decode_secret(&longest, false, &mut out).unwrap(), &longest[..]);

        let binary = [0u8, 1, 2, b'\n', 0xFF];
        let b64 = STANDARD.encode(binary);
        assert_eq!(decode_secret(format!("{b64}\n").as_bytes(), true, &mut out).unwrap(), &binary[..]);
        let longest_b64 = STANDARD.encode([7u8; SECRET_MAX_LEN]);
        assert_eq!(decode_secret(longest_b64.as_bytes(), true, &mut out).unwrap(), &[7u8; SECRET_MAX_LEN][..]);
        assert!(MAX_SECRET_INPUT_LEN >= 3 + longest_b64.len() + 2, "the input limit fits the longest base64 secret");

        for (text, base64, why) in [
            (&b""[..], false, "empty"),
            (b"\n", false, "newline only"),
            (&[b'x'; SECRET_MAX_LEN + 1][..], false, "too long"),
            (b"\xFF\xFEh\0i\0", false, "UTF-16"),
            (b"not base64!", true, "not base64"),
            (b"aGk", true, "unpadded"),
            (b"", true, "empty base64"),
        ] {
            assert!(decode_secret(text, base64, &mut out).is_err(), "{why}");
        }
        let too_long_b64 = STANDARD.encode([7u8; SECRET_MAX_LEN + 1]);
        let err = decode_secret(too_long_b64.as_bytes(), true, &mut out).unwrap_err();
        assert!(err.contains("1 to 256 bytes"), "{err}");
        assert!(out.iter().all(|&b| b == 0), "a refused decode leaves nothing behind");
        let err = decode_secret(b"!!!!", true, &mut out).unwrap_err();
        assert!(!err.contains("!!!!"), "no input in messages: {err}");
        // Raw input past the decode buffer (which is sized for base64) is
        // refused before it is copied; within it but past 256, after.
        let err = decode_secret(&[b'x'; MAX_SECRET_DECODED_LEN + 1], false, &mut out).unwrap_err();
        assert_eq!(err, format!("the secret is longer than {SECRET_MAX_LEN} bytes"));
        let err = decode_secret(&[b'x'; MAX_SECRET_DECODED_LEN], false, &mut out).unwrap_err();
        assert!(err.contains(&format!("got {MAX_SECRET_DECODED_LEN}")), "{err}");
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn an_input_file_must_belong_to_root_or_this_user() {
        assert!(require_trusted_input_owner("--secret-file", "/s", 0, 1000).is_ok(), "root");
        assert!(require_trusted_input_owner("--secret-file", "/s", 1000, 1000).is_ok(), "this user");
        let err = require_trusted_input_owner("--secret-file", "/s", 1001, 1000).unwrap_err();
        assert_eq!(err, "--secret-file /s is owned by uid 1001, which is neither root nor this process's user");
    }

    #[test]
    fn every_input_folder_problem_names_the_flag_the_file_and_the_folder() {
        let dir = Path::new("/srv/in");
        let cases = [
            (admin::DirProblem::Owner(1001), "is owned by uid 1001"),
            (admin::DirProblem::Writable { mode: 0o1777 }, "(mode 1777) (sticky, like /tmp, which is not enough)"),
            (admin::DirProblem::Writable { mode: 0o775 }, "(mode 775), so"),
            (admin::DirProblem::NotADirectory, "folder /srv/in: not a directory"),
            (admin::DirProblem::Unexaminable("vanished".into()), "folder /srv/in: vanished"),
        ];
        for (problem, expected) in cases {
            let msg = describe_input_folder_problem("--secret-file", "the secret", "/srv/in/s", dir, problem);
            assert!(msg.contains("--secret-file /srv/in/s") && msg.contains("/srv/in"), "{msg}");
            assert!(msg.contains(expected), "expected {expected:?} in {msg}");
        }
    }

    #[test]
    fn secret_names_follow_the_library_rule() {
        for ok in ["vault.password", "ssl.certificate", "db_admin-2", &"a".repeat(SECRET_NAME_MAX_LEN)] {
            assert!(validate_secret_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "Vault.password", "vault password", "vault/password", "pässword", &"a".repeat(SECRET_NAME_MAX_LEN + 1)] {
            assert!(validate_secret_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rfc3339_utc_formats_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(rfc3339_utc(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn the_secret_and_payload_limits_mirror_the_header() {
        let header = include_str!("../../include/hkdfguard.h");
        for expected in [
            format!("#define HKDFGUARD_SECRET_MAX_LEN {SECRET_MAX_LEN}"),
            format!("#define HKDFGUARD_SECRET_NAME_MAX_LEN {SECRET_NAME_MAX_LEN}"),
            format!("#define HKDFGUARD_WRAPPED_MAX_LEN {MAX_PAYLOAD_LEN}"),
        ] {
            assert!(header.contains(&expected), "include/hkdfguard.h must contain `{expected}`");
        }
        let max_wrapped: usize = header
            .lines()
            .find_map(|l| l.strip_prefix("#define HKDFGUARD_SECRET_WRAPPED_MAX_LEN "))
            .and_then(|v| v.trim().parse().ok())
            .expect("HKDFGUARD_SECRET_WRAPPED_MAX_LEN");
        assert!(INITIAL_SECRET_WRAPPED_CAPACITY >= max_wrapped, "protect never needs to retry");
    }

    #[test]
    fn parse_wrap_takes_an_optional_group_once() {
        match expect_run(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--group", "orders"])) {
            Command::Wrap { group, .. } => assert_eq!(group.as_deref(), Some("orders")),
            other => panic!("expected Wrap, got {other:?}"),
        }
        match expect_run(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-g", "orders"])) {
            Command::Wrap { group, .. } => assert_eq!(group.as_deref(), Some("orders")),
            other => panic!("expected Wrap, got {other:?}"),
        }
        let err = expect_parse_err(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-g", "a", "-g", "b"]));
        assert!(err.contains("at most once"), "{err}");
        let err = expect_parse_err(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--group", ""]));
        assert!(err.contains("must not be empty"), "{err}");
        assert!(expect_parse_err(argv(&["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "--group"])).contains("requires a value"));
    }

    #[test]
    fn retire_parses_a_service_and_its_fingerprint() {
        let fp = "ab".repeat(32);
        match expect_run(argv(&["prog", "retire", "-sn", "svc", "-fp", &fp])) {
            Command::Retire { service_name, fingerprint } => {
                assert_eq!(service_name, "svc");
                assert_eq!(fingerprint, [0xab; 32]);
            }
            other => panic!("expected Retire, got {other:?}"),
        }
        match expect_run(argv(&["prog", "retire", "--fingerprint", &"AB".repeat(32), "--service-name", "svc"])) {
            Command::Retire { fingerprint, .. } => assert_eq!(fingerprint, [0xab; 32], "either case, either order"),
            other => panic!("expected Retire, got {other:?}"),
        }

        for (parts, expected) in [
            (vec!["prog", "retire", "-sn", "svc"], "missing required --fingerprint"),
            (vec!["prog", "retire", "-fp", fp.as_str()], "missing required --service-name"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", &fp[..63]], "exactly 64 hex characters, got 63"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", "0x1234"], "exactly 64 hex characters"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", fp.as_str(), "-fp", fp.as_str()], "give --fingerprint at most once"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", fp.as_str(), "-kf", "k"], "it belongs to `wrap`"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", fp.as_str(), "--corrupt"], "unrecognized argument for `retire`"),
            (vec!["prog", "retire", "-sn", "svc", "-fp", "--force"], "requires a value, but the next argument is"),
        ] {
            let err = expect_parse_err(argv(&parts));
            assert!(err.contains(expected), "{parts:?}: {err}");
        }
        let bad = format!("{}zz", "ab".repeat(31));
        assert!(expect_parse_err(argv(&["prog", "retire", "-sn", "svc", "-fp", &bad])).contains("only hex characters"));
        assert!(expect_parse_err(argv(&["prog", "frobnicate"])).contains("expected `provision`, `wrap`, `rewrap`, `protect`, `retire` or `decrypt`"));
    }

    #[test]
    fn a_flag_value_starting_with_a_dash_is_refused() {
        // A forgotten value must not swallow the next flag: `-kf --force`
        // would otherwise name a key file "--force" and drop --force.
        for parts in [
            vec!["prog", "wrap", "-kf", "--force", "-sn", "svc", "--dek-stdin"],
            vec!["prog", "wrap", "-kf", "k", "-sn", "-g", "--dek-stdin"],
            vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-g", "-f"],
            vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-file", "--force"],
            vec!["prog", "wrap", "-kf", "-", "-sn", "svc", "--dek-stdin"],
            vec!["prog", "provision", "--service-name", "-h"],
        ] {
            let err = expect_parse_err(argv(&parts));
            assert!(err.contains("requires a value, but the next argument is"), "{parts:?}: {err}");
        }
        // Flags themselves are unaffected, short or long; ./-name is the way
        // to give a path that starts with "-".
        match expect_run(argv(&["prog", "wrap", "-kf", "./-k", "-sn", "svc", "--dek-stdin", "-f"])) {
            Command::Wrap { key_file_path, force, .. } => {
                assert_eq!(key_file_path, "./-k");
                assert!(force);
            }
            other => panic!("expected Wrap, got {other:?}"),
        }
    }

    #[test]
    fn every_repeated_flag_is_refused_rather_than_the_last_winning() {
        for (parts, flag) in [
            (vec!["prog", "wrap", "-kf", "a", "-kf", "b", "-sn", "svc", "--dek-stdin"], "--key-file-path"),
            (vec!["prog", "wrap", "--key-file-path", "a", "-kf", "a", "-sn", "svc", "--dek-stdin"], "--key-file-path"),
            (vec!["prog", "wrap", "-kf", "k", "-sn", "a", "--service-name", "b", "--dek-stdin"], "--service-name"),
            (vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-f", "--force"], "--force"),
            (vec!["prog", "wrap", "-kf", "k", "-sn", "svc", "--dek-stdin", "-g", "a", "--group", "a"], "--group"),
            (vec!["prog", "provision", "-sn", "a", "-sn", "a"], "--service-name"),
        ] {
            let err = expect_parse_err(argv(&parts));
            assert_eq!(err, format!("give {flag} at most once"), "{parts:?}");
        }
    }

    #[test]
    fn a_non_utf8_argument_is_a_usage_error_not_a_panic() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let args = vec![
            OsString::from("prog"),
            OsString::from("wrap"),
            OsString::from("-kf"),
            OsString::from_vec(vec![b'k', 0xff, b'y']),
        ];
        assert_eq!(utf8_args(args.into_iter()).unwrap_err(), "argument 3 is not valid UTF-8");
        let ok = utf8_args(["prog", "provision"].into_iter().map(OsString::from)).unwrap();
        assert_eq!(ok, ["prog", "provision"]);
    }

    #[test]
    fn over_broad_and_unknown_groups_are_refused() {
        for spec in ["root", "0", "65534"] {
            let err = resolve_key_file_group(spec).unwrap_err();
            assert!(err.contains("over-broad") || err.contains("does not name a group"), "{spec}: {err}");
        }
        assert!(resolve_key_file_group("root").unwrap_err().contains("over-broad"));
        assert!(resolve_key_file_group("0").unwrap_err().contains("over-broad"), "by gid as well as by name");
        // Any of the listed names that exists on this host is refused, by
        // name and by its gid.
        for broad in OVER_BROAD_GROUPS {
            if let Ok(Some((gid, _))) = lookup_group(broad) {
                assert!(resolve_key_file_group(broad).unwrap_err().contains("over-broad"), "{broad}");
                assert!(resolve_key_file_group(&gid.to_string()).unwrap_err().contains("over-broad"), "{broad} as {gid}");
            }
        }
        let err = resolve_key_file_group("hkdfguard-no-such-group-xyz").unwrap_err();
        assert!(err.contains("does not name a group"), "{err}");
    }

    // ---- provision / wrap against the real library, in-process ----

    // Points the library at a policy that names Ephemeral (the only
    // provider that can *create* a KEK without external state) and at no
    // external-secret mount. Ephemeral keys are per-process, which is
    // exactly right for an in-process test of the provision flow.
    fn with_ephemeral_policy<F: FnOnce()>(f: F) {
        with_policy("security_model = \"developer\"\npreferred_order = [\"external-secret\", \"ephemeral\"]\n[selection]\nmode = \"prefer\"\n", f);
    }

    // Points the library at a policy file holding `doc` while `f` runs.
    fn with_policy<F: FnOnce()>(doc: &str, f: F) {
        let dir = private_tempdir();
        let policy = dir.path().join("policy.toml");
        fs::write(&policy, test_tmp::with_key_roots(doc)).unwrap(); // key files under the test root
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o644)).unwrap(); // not the umask: some distros default to 002 (group-writable), which the policy loader correctly refuses
        std::env::set_var("HKDFGUARD_POLICY_FILE", &policy);
        f();
        std::env::remove_var("HKDFGUARD_POLICY_FILE");
    }

    #[test]
    #[serial]
    #[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
    fn provision_creates_then_reports_already_provisioned() {
        // Pays the library's real setup-call floor (this binary links the
        // library without cfg(test)): kek_exists + create_kek, then
        // kek_exists again -- a few seconds, once.
        with_ephemeral_policy(|| {
            let service = "com.hkdfguard.clitest.provision".to_string();
            run_provision(service.clone()).expect("first provision must create the KEK");
            run_provision(service).expect("second provision must be a no-op success");
        });
    }

    #[test]
    #[serial]
    #[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
    fn wrap_without_a_provisioned_kek_fails_with_the_provision_hint_and_touches_nothing() {
        with_ephemeral_policy(|| {
            let dir = private_tempdir();
            let key_path = dir.path().join("wrapped.key");
            fs::write(&key_path, b"the key file that was already here").unwrap();

            let dek_path = dir.path().join("dek.b64");
            fs::write(&dek_path, STANDARD.encode([0x5au8; DEK_LEN])).unwrap();
            fs::set_permissions(&dek_path, fs::Permissions::from_mode(0o600)).unwrap();

            // --force is given, and the KEK is missing: the old file must
            // survive, because the wrap fails before it is ever touched.
            let err = run_wrap(
                key_path.to_str().unwrap().to_string(),
                "com.hkdfguard.clitest.neverprovisioned".to_string(),
                DekSource::File(dek_path.to_str().unwrap().to_string()),
                true,
                None,
                None,
            )
            .unwrap_err();
            assert!(err.contains("provision --service-name"), "must point at the fix: {err}");
            assert_eq!(fs::read(&key_path).unwrap(), b"the key file that was already here");
        });
    }

    #[test]
    #[serial]
    #[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
    fn provision_then_wrap_round_trip_in_process() {
        with_ephemeral_policy(|| {
            let service = "com.hkdfguard.clitest.roundtrip".to_string();
            run_provision(service.clone()).unwrap();

            let dir = private_tempdir();
            let key_path = dir.path().join("wrapped.key");
            let dek_path = dir.path().join("dek.b64");
            fs::write(&dek_path, STANDARD.encode([0x5au8; DEK_LEN])).unwrap();
            fs::set_permissions(&dek_path, fs::Permissions::from_mode(0o600)).unwrap();

            run_wrap(
                key_path.to_str().unwrap().to_string(),
                service.clone(),
                DekSource::File(dek_path.to_str().unwrap().to_string()),
                false,
                None,
                None,
            )
            .unwrap();
            assert!(key_path.exists());
            assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, KEY_FILE_MODE);

            // --fingerprint: the KEK the payload was sealed to must be the
            // one given, or nothing is written -- not even with --force.
            let recorded = read_kek_fingerprint(&CString::new(service.as_str()).unwrap()).unwrap();
            assert_eq!(admin::payload_fingerprint(&fs::read(&key_path).unwrap()), Some(recorded), "the file carries it");
            let wrap_pinned = |path: &Path, force: bool, fingerprint: [u8; FINGERPRINT_LEN]| {
                run_wrap(
                    path.to_str().unwrap().to_string(),
                    service.clone(),
                    DekSource::File(dek_path.to_str().unwrap().to_string()),
                    force,
                    None,
                    Some(fingerprint),
                )
            };
            let pinned = dir.path().join("pinned.key");
            wrap_pinned(&pinned, false, recorded).unwrap();
            assert_eq!(admin::payload_fingerprint(&fs::read(&pinned).unwrap()), Some(recorded));

            let mut wrong = recorded;
            wrong[0] ^= 1;
            let refused = dir.path().join("refused.key");
            let err = wrap_pinned(&refused, false, wrong).unwrap_err();
            assert!(err.contains("fingerprint mismatch") && err.contains("nothing was written"), "{err}");
            assert!(!refused.exists(), "nothing written on a mismatch");
            let before = fs::read(&pinned).unwrap();
            let err = wrap_pinned(&pinned, true, wrong).unwrap_err();
            assert!(err.contains("fingerprint mismatch"), "{err}");
            assert_eq!(fs::read(&pinned).unwrap(), before, "--force must not cost the existing file on a mismatch");

            // --group with a group this process may give (its own), unless
            // that group is itself one --group refuses (running as root).
            // SAFETY: no arguments, cannot fail.
            let gid = unsafe { libc::getegid() };
            if resolve_key_file_group(&gid.to_string()).is_ok() {
                let grouped = dir.path().join("grouped.key");
                run_wrap(
                    grouped.to_str().unwrap().to_string(),
                    "com.hkdfguard.clitest.roundtrip".to_string(),
                    DekSource::File(dek_path.to_str().unwrap().to_string()),
                    false,
                    Some(gid.to_string()),
                    None,
                )
                .unwrap();
                let meta = fs::metadata(&grouped).unwrap();
                assert_eq!(meta.permissions().mode() & 0o777, KEY_FILE_GROUP_MODE, "owner rw, group r");
                assert_eq!(meta.gid(), gid, "given to the --group group");
            } else {
                eprintln!("skipping the --group round trip: this process's own group is one --group refuses");
            }
        });
    }

    #[test]
    #[serial]
    #[cfg_attr(not(hkdfguard_test_paths), ignore = "needs a library that reads its own policy: RUSTFLAGS=\"--cfg hkdfguard_test_paths\" (the test scripts set it)")]
    fn production_refuses_provision_retire_and_wrap_to_an_ordinary_account() {
        // SAFETY: no arguments, cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // root holds every role: nothing to refuse
        }
        // An empty mount of its own, so a provider is present -- and the
        // refusal is the role check's, not "no provider" -- whether or not
        // this host has a conventional external-secret mount.
        let mount = private_tempdir();
        let policy = format!(
            "security_model = \"production\"\npreferred_order = [\"external-secret\"]\n[selection]\nmode = \"prefer\"\n\
             [external_secret]\ndir = \"{}\"\n",
            mount.path().display()
        );
        with_policy(&policy, || {
            let (mut model, mut may_write) = (-1, -1);
            assert_eq!(hkdfguard_security_model(&mut model, &mut may_write), status::OK);
            assert_eq!(model, SECURITY_MODEL_PRODUCTION);
            if may_write == 1 {
                eprintln!("skipping: this account is a deployer on this host");
                return;
            }
            let err = run_provision("com.hkdfguard.clitest.production".to_string()).unwrap_err();
            assert!(err.contains("only root creates or retires a KEK"), "{err}");
            let err = run_retire("com.hkdfguard.clitest.production".to_string(), [0x11; FINGERPRINT_LEN]).unwrap_err();
            assert!(err.contains("only root"), "{err}");

            // The --dek-file does not exist: reaching it would be a DEK
            // error, so this refusal comes before the DEK is read.
            let dir = private_tempdir();
            let key = dir.path().join("wrapped.key");
            let err = run_wrap(
                key.to_str().unwrap().to_string(),
                "com.hkdfguard.clitest.production".to_string(),
                DekSource::File(dir.path().join("no-such-dek").to_str().unwrap().to_string()),
                false,
                None,
                None,
            )
            .unwrap_err();
            assert!(err.contains("may not persist key files") && err.contains("Nothing was written"), "{err}");
            assert!(!key.exists());
        });
    }

    // ---- DEK decoding ----

    fn valid_b64() -> String {
        STANDARD.encode([0x5au8; DEK_LEN])
    }

    #[test]
    fn decode_dek_accepts_base64_with_an_optional_trailing_newline() {
        let b64 = valid_b64();
        let mut out = [0u8; MAX_DECODED_LEN];
        assert_eq!(decode_dek(b64.as_bytes(), &mut out).unwrap(), [0x5au8; DEK_LEN]);
        assert_eq!(decode_dek(format!("{b64}\n").as_bytes(), &mut out).unwrap(), [0x5au8; DEK_LEN]);
        assert_eq!(decode_dek(format!("{b64}\r\n").as_bytes(), &mut out).unwrap(), [0x5au8; DEK_LEN]);
    }

    #[test]
    fn decode_dek_rejects_bad_input() {
        let mut out = [0u8; MAX_DECODED_LEN];
        let mut decode_dek = |text: &[u8]| decode_dek(text, &mut out).map(<[u8]>::to_vec);
        assert!(decode_dek(b"").is_err(), "empty");
        assert!(decode_dek(b"\n").is_err(), "newline only");
        assert!(decode_dek(b"not base64!!").is_err(), "not base64");
        // Only one trailing newline is tolerated; a second is not base64.
        assert!(decode_dek(format!("{}\n\n", valid_b64()).as_bytes()).is_err());
        // Right encoding, wrong length.
        assert!(decode_dek(STANDARD.encode([0u8; 16]).as_bytes()).is_err(), "16 bytes");
        assert!(decode_dek(STANDARD.encode([0u8; 33]).as_bytes()).is_err(), "33 bytes");
        // Raw 32 bytes is not accepted as a silent alternative encoding.
        assert!(decode_dek(&[0x5au8; DEK_LEN]).is_err(), "raw bytes must not decode");
        // The Windows tool's rules, case for case (tests/test_cli.ps1 12b2).
        let b64 = valid_b64();
        assert!(decode_dek(format!(" {b64}").as_bytes()).is_err(), "a leading space");
        assert!(decode_dek(format!("{}\n{}", &b64[..20], &b64[20..]).as_bytes()).is_err(), "a line break inside");
        assert!(decode_dek(format!("{} {}", &b64[..20], &b64[20..]).as_bytes()).is_err(), "a space inside");
        assert!(decode_dek(b64.trim_end_matches('=').as_bytes()).is_err(), "missing padding");
        let zeros = STANDARD.encode([0u8; DEK_LEN]);
        assert!(decode_dek(format!("{}B=", &zeros[..42]).as_bytes()).is_err(), "non-zero bits before the padding");
        let mut mixed = vec![0xFBu8, 0xEF, 0xBE, 0xFF, 0xFF, 0xFF];
        mixed.extend(1..=26u8);
        let standard = STANDARD.encode(&mixed);
        assert!(standard.contains('+') && standard.contains('/'));
        assert_eq!(decode_dek(standard.as_bytes()).unwrap(), &mixed[..], "the '+' and '/' characters");
        assert!(decode_dek(standard.replace('+', "-").replace('/', "_").as_bytes()).is_err(), "the URL-safe alphabet");
    }

    #[test]
    fn decode_dek_reports_every_malformed_input_with_one_fixed_message() {
        // No character, offset or bit pattern of the input reaches the
        // message -- a mistyped DEK never puts part of itself into a log.
        let b64 = valid_b64();
        let zeros = STANDARD.encode([0u8; DEK_LEN]);
        let mut mixed = vec![0xFBu8, 0xEF, 0xBE, 0xFF, 0xFF, 0xFF];
        mixed.extend(1..=26u8);
        let url_safe = STANDARD.encode(&mixed).replace('+', "-").replace('/', "_");
        let cases = [
            format!(" {b64}"),
            format!("{} {}", &b64[..20], &b64[20..]),
            b64.trim_end_matches('=').to_string(),
            format!("{}B=", &zeros[..42]),
            format!("{b64}\n\n"),
            url_safe,
            "not base64!!".to_string(),
        ];
        let mut out = [0u8; MAX_DECODED_LEN];
        for case in cases {
            let err = decode_dek(case.as_bytes(), &mut out).unwrap_err();
            assert_eq!(err, INVALID_BASE64_DEK_MESSAGE, "for {case:?}");
        }
    }

    #[test]
    fn decode_dek_skips_a_utf8_bom_and_refuses_utf16() {
        let b64 = valid_b64();
        let mut out = [0u8; MAX_DECODED_LEN];
        let with_bom = [b"\xEF\xBB\xBF".as_slice(), b64.as_bytes(), b"\r\n"].concat();
        assert_eq!(decode_dek(&with_bom, &mut out).unwrap(), [0x5au8; DEK_LEN]);
        for bom in [b"\xFF\xFE".as_slice(), b"\xFE\xFF".as_slice()] {
            let utf16 = [bom, b64.as_bytes()].concat();
            let err = decode_dek(&utf16, &mut out).unwrap_err();
            assert!(err.contains("UTF-16"), "{err}");
        }
    }

    #[test]
    fn read_bounded_rejects_input_over_the_limit() {
        let too_long = vec![b'A'; MAX_DEK_INPUT_LEN + 1];
        let mut buf = [0u8; MAX_DEK_INPUT_LEN + 1];
        assert!(read_bounded(&mut too_long.as_slice(), "test", &mut buf).is_err());

        let at_limit = vec![b'A'; MAX_DEK_INPUT_LEN];
        assert_eq!(read_bounded(&mut at_limit.as_slice(), "test", &mut buf).unwrap(), MAX_DEK_INPUT_LEN);

        // UTF-16 base64 of a DEK is 90 bytes: over the limit, and named as
        // UTF-16 rather than as merely too long.
        let utf16: Vec<u8> = [0xFFu8, 0xFE].into_iter().chain(valid_b64().bytes().flat_map(|b| [b, 0])).collect();
        let err = read_bounded(&mut utf16.as_slice(), "stdin", &mut buf).unwrap_err();
        assert!(err.contains("UTF-16"), "{err}");
    }

    // ---- memory locking decision ----

    const INF: u64 = u64::MAX;

    #[test]
    fn cap_eff_is_parsed_from_proc_status() {
        let status = "Name:\tx\nCapInh:\t0000000000000000\nCapEff:\t000001ffffffffff\nCapBnd:\t0\n";
        assert_eq!(parse_cap_eff(status), Some(0x1ff_ffff_ffff));
        assert_eq!(parse_cap_eff("Name:\tx\n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnothex\n"), None);
    }

    #[test]
    fn memory_is_locked_only_when_no_limit_can_be_hit() {
        let ipc_lock = Some(1u64 << CAP_IPC_LOCK);
        let other_caps = Some(!(1u64 << CAP_IPC_LOCK));

        assert!(memory_lock_is_unbounded(ipc_lock, 65536, 65536, INF), "CAP_IPC_LOCK bypasses any limit");
        assert!(memory_lock_is_unbounded(Some(0), INF, INF, INF), "an unlimited RLIMIT_MEMLOCK is safe");
        assert!(memory_lock_is_unbounded(None, INF, INF, INF), "unlimited is safe even if caps are unreadable");

        // A finite limit without the capability: MCL_FUTURE could abort a
        // later allocation, so skip.
        assert!(!memory_lock_is_unbounded(other_caps, 8 << 20, 8 << 20, INF));
        assert!(!memory_lock_is_unbounded(Some(0), 1 << 30, INF, INF), "a finite soft limit still binds");
        assert!(!memory_lock_is_unbounded(None, 65536, 65536, INF));
    }

    // ---- --dek-file hardening ----

    fn write_mode(dir: &Path, name: &str, contents: &[u8], mode: u32) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn dek_file_accepts_an_owner_only_regular_file() {
        let dir = private_tempdir();
        let path = write_mode(dir.path(), "dek", valid_b64().as_bytes(), 0o600);
        let mut scratch = DekScratch::new();
        let len = read_dek_file(path.to_str().unwrap(), &mut scratch.text).unwrap();
        let text = scratch.text[..len].to_vec();
        assert_eq!(decode_dek(&text, &mut scratch.decoded).unwrap(), [0x5au8; DEK_LEN]);
    }

    #[test]
    fn dek_file_rejects_group_or_world_accessible_permissions() {
        let dir = private_tempdir();
        for mode in [0o640, 0o604, 0o644, 0o660] {
            let path = write_mode(dir.path(), &format!("dek{mode:o}"), valid_b64().as_bytes(), mode);
            assert!(
                read_dek_file(path.to_str().unwrap(), &mut [0u8; MAX_DEK_INPUT_LEN + 1]).is_err(),
                "mode {mode:o} must be rejected"
            );
        }
    }

    #[test]
    fn dek_file_rejects_a_symlink() {
        let dir = private_tempdir();
        let target = write_mode(dir.path(), "real-dek", valid_b64().as_bytes(), 0o600);
        let link = dir.path().join("link-dek");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = read_dek_file(link.to_str().unwrap(), &mut [0u8; MAX_DEK_INPUT_LEN + 1]).unwrap_err();
        assert!(err.contains("symlink"), "got: {err}");
    }

    #[test]
    fn dek_file_rejects_a_directory_and_a_missing_path() {
        let dir = private_tempdir();
        assert!(read_dek_file(dir.path().to_str().unwrap(), &mut [0u8; MAX_DEK_INPUT_LEN + 1]).is_err());
        assert!(read_dek_file("/nonexistent-hkdfguard-dek-for-tests", &mut [0u8; MAX_DEK_INPUT_LEN + 1]).is_err());
    }

    #[test]
    fn dek_file_rejects_an_oversized_file() {
        let dir = private_tempdir();
        let path = write_mode(dir.path(), "big", &[b'A'; MAX_DEK_INPUT_LEN + 1], 0o600);
        assert!(read_dek_file(path.to_str().unwrap(), &mut [0u8; MAX_DEK_INPUT_LEN + 1]).is_err());
    }

    #[test]
    fn load_dek_reads_from_a_file_end_to_end() {
        let dir = private_tempdir();
        let path = write_mode(dir.path(), "dek", format!("{}\n", valid_b64()).as_bytes(), 0o400);
        let mut scratch = DekScratch::new();
        let dek = load_dek(&DekSource::File(path.to_str().unwrap().to_string()), &mut scratch).unwrap();
        assert_eq!(dek, [0x5au8; DEK_LEN]);
        assert!(scratch.text.iter().all(|&b| b == 0), "the base64 text must be wiped once decoded");
    }

    #[test]
    fn the_dek_scratch_buffer_is_locked_into_memory() {
        // The default RLIMIT_MEMLOCK (64 KiB on older systems, 8 MiB on
        // current ones) is far more than this one or two pages; only a
        // limit set below that excuses it.
        let mut memlock = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes into a valid rlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut memlock) }, 0);
        if memlock.rlim_cur < 64 * 1024 {
            eprintln!("skipping: RLIMIT_MEMLOCK is {} bytes", memlock.rlim_cur);
            return;
        }
        let scratch = DekScratch::new();
        assert!(scratch.locked, "mlock of the DEK scratch buffer failed under a {}-byte limit", memlock.rlim_cur);
        let vm_lck_kb = fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .unwrap();
        assert!(vm_lck_kb > 0, "the kernel reports no locked memory while the scratch buffer is held");
    }

    fn parse_decrypt_ok(args: &[&str]) -> DecryptArgs {
        let mut full = vec!["prog", "decrypt", "-kf", "k", "-sn", "svc", "-alg", "chachapoly", "-v", "AAAA"];
        full.extend_from_slice(args);
        match parse_args(argv(&full)) {
            Ok(ParseOutcome::Run(Command::Decrypt(d))) => d,
            Ok(_) => panic!("{full:?}: not decrypt"),
            Err(e) => panic!("{full:?}: {e}"),
        }
    }

    #[test]
    fn parse_decrypt_builds_the_ports_aad() {
        let d = parse_decrypt_ok(&["-sid", "Db"]);
        assert_eq!(d.algorithm, 2);
        assert_eq!(d.value, ValueSource::Arg("AAAA".to_string()));
        assert_eq!(d.output, OutputMode::Text);
        assert_eq!(d.aad, DecryptAad::Purpose { prefix: "HkdfGuard.EncryptedConfiguration:", secret_name: "Db".to_string() });
        let d = parse_decrypt_ok(&["-sid", "Db", "--purpose", "cache", "--raw"]);
        assert_eq!(d.aad, DecryptAad::Purpose { prefix: "HkdfGuard.Cache:", secret_name: "Db".to_string() });
        assert_eq!(d.output, OutputMode::Raw);
        assert_eq!(parse_decrypt_ok(&["--purpose", "none", "--base64"]).aad, DecryptAad::Empty);
        assert_eq!(parse_decrypt_ok(&["--aad-hex", ""]).aad, DecryptAad::Hex(Vec::new()));
        assert_eq!(parse_decrypt_ok(&["--aad-hex", "0aFf"]).aad, DecryptAad::Hex(vec![0x0a, 0xff]));
    }

    #[test]
    fn parse_decrypt_refuses_ambiguity_and_other_commands_flags() {
        for extra in [
            &["-sid", "a", "-sid", "b"][..],
            &["--aad-hex", "00", "-sid", "a"],
            &["--aad-hex", "00", "--purpose", "none"],
            &["--aad-hex", "zz"],
            &["--aad-hex", "abc"],
            &["--purpose", "none", "-sid", "a"],
            &["--purpose", "other", "-sid", "a"],
            &["-sid", "a", "--raw", "--base64"],
            &["-sid", "a", "--value-stdin"],
            &["-sid", "a", "--dek-stdin"],
            &["-sid", "a", "--stdout"],
            &["-sid", "a", "-alg", "aesgcm256"],
            &[],
        ] {
            let mut full = vec!["prog", "decrypt", "-kf", "k", "-sn", "svc", "-alg", "chachapoly", "-v", "AAAA"];
            full.extend_from_slice(extra);
            assert!(parse_args(argv(&full)).is_err(), "{full:?}");
        }
        let err = expect_parse_err(argv(&["prog", "decrypt", "--group", "g"]));
        assert!(err.contains("`decrypt`"), "{err}");
        let err = expect_parse_err(argv(&["prog", "decrypt", "-kf", "k", "-sn", "svc", "-alg", "aes-256-gcm"]));
        assert!(err.contains("aesgcm256 or chachapoly"), "{err}");
    }

    #[test]
    fn decrypt_sizes_and_screens_without_echoing() {
        assert_eq!(plaintext_capacity(b""), 0);
        assert_eq!(plaintext_capacity(b"AAA"), 0);
        assert_eq!(plaintext_capacity(&[b'A'; 40]), 2); // 30 bytes decoded
        assert_eq!(plaintext_capacity(b"gIGCg4SFhoeIiYqLC4hfKXKjWwpwe8oRAVIoMnuYtQUo"), 5);
        assert_eq!(plaintext_capacity(b"kJGSk5SVlpeYmZqbgqWeYFn7nQFWOvyUIZZnrGgE6QgVmok="), 7);
        assert!(has_terminal_controls("a\x1b[2J"));
        assert!(has_terminal_controls("\u{7f}"));
        assert!(has_terminal_controls("\u{9b}"));
        assert!(has_terminal_controls("a\rb"));
        assert!(!has_terminal_controls("tab\tand\nnewline caf\u{e9} \u{a0}"));
        assert_eq!(parse_hex("0A"), Some(vec![10]));
        assert_eq!(parse_hex("+1"), None);
    }

    // ---- Envelope delivery (docs/specs/dek-delivery-v1.md §8) ----

    const FP: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn wrap_takes_exactly_one_of_its_four_dek_sources() {
        fn wrap<'a>(source: &[&'a str]) -> Vec<&'a str> {
            [&["prog", "wrap", "-kf", "k", "-sn", "svc"][..], source].concat()
        }
        for (source, expected) in [
            (&["--dek-envelope-stdin"][..], DekSource::EnvelopeStdin),
            (&["--dek-envelope-file", "e"], DekSource::EnvelopeFile("e".to_string())),
            (&["--dek-stdin"], DekSource::Stdin),
            (&["--dek-file", "d"], DekSource::File("d".to_string())),
        ] {
            let wrap_command = |dek_source| Command::Wrap {
                key_file_path: "k".into(),
                service_name: "svc".into(),
                dek_source,
                force: false,
                group: None,
                expected_fingerprint: None,
            };
            assert_eq!(expect_run(argv(&wrap(source))), wrap_command(expected));
        }
        // Two plaintext sources: the message it has always been.
        assert_eq!(expect_parse_err(argv(&wrap(&["--dek-stdin", "--dek-file", "d"]))), "give exactly one of --dek-stdin or --dek-file");
        // Any pair with an envelope source, in either order, and the same one twice.
        for pair in [
            &["--dek-stdin", "--dek-envelope-stdin"][..],
            &["--dek-envelope-stdin", "--dek-stdin"],
            &["--dek-envelope-file", "e", "--dek-file", "d"],
            &["--dek-envelope-stdin", "--dek-envelope-file", "e"],
            &["--dek-envelope-stdin", "--dek-envelope-stdin"],
        ] {
            let err = expect_parse_err(argv(&wrap(pair)));
            assert!(err.contains("--dek-envelope-stdin or --dek-envelope-file"), "{pair:?}: {err}");
        }
        // None at all still names the two it always named.
        assert!(expect_parse_err(argv(&wrap(&[]))).starts_with("wrap: missing required --dek-stdin or --dek-file <path>"));
        // The shared options mean the same with an envelope.
        assert_eq!(
            expect_run(argv(&wrap(&["--dek-envelope-file", "e", "--force", "-g", "grp", "-fp", FP]))),
            Command::Wrap {
                key_file_path: "k".into(),
                service_name: "svc".into(),
                dek_source: DekSource::EnvelopeFile("e".into()),
                force: true,
                group: Some("grp".into()),
                expected_fingerprint: Some(parse_fingerprint_hex(FP).unwrap()),
            }
        );
        // The envelope flags belong to `wrap`.
        for command in ["provision", "retire"] {
            let err = expect_parse_err(argv(&["prog", command, "-sn", "svc", "--dek-envelope-stdin"]));
            assert!(err.contains("belongs to `wrap`"), "{err}");
        }
    }

    #[test]
    fn delivery_key_commands_parse() {
        assert_eq!(
            expect_run(argv(&["prog", "delivery-key", "create", "-sn", "svc", "--public-key-out", "ek"])),
            Command::DeliveryKeyCreate { service_name: "svc".into(), public_key_out: "ek".into() }
        );
        assert_eq!(
            expect_run(argv(&["prog", "delivery-key", "rotate", "--service-name", "svc", "--public-key-out", "ek"])),
            Command::DeliveryKeyRotate { service_name: "svc".into(), public_key_out: "ek".into() }
        );
        assert_eq!(
            expect_run(argv(&["prog", "delivery-key", "retire", "-sn", "svc", "--fingerprint", FP])),
            Command::DeliveryKeyRetire { service_name: "svc".into(), fingerprint: parse_fingerprint_hex(FP).unwrap() }
        );
        for (args, needle) in [
            (&["prog", "delivery-key"][..], "missing action"),
            (&["prog", "delivery-key", "destroy"], "unknown action"),
            (&["prog", "delivery-key", "create", "-sn", "svc"], "missing required --public-key-out"),
            (&["prog", "delivery-key", "create", "--public-key-out", "ek"], "missing required --service-name"),
            (&["prog", "delivery-key", "create", "-sn", "a", "-sn", "b", "--public-key-out", "ek"], "at most once"),
            (&["prog", "delivery-key", "create", "-sn", "svc", "--public-key-out", "-ek"], "can't start with"),
            // retire takes a fingerprint and no output; create and rotate the reverse.
            (&["prog", "delivery-key", "create", "-sn", "svc", "--public-key-out", "ek", "-fp", FP], "not valid for `delivery-key create`"),
            (&["prog", "delivery-key", "retire", "-sn", "svc", "--public-key-out", "ek"], "not valid for `delivery-key retire`"),
            (&["prog", "delivery-key", "retire", "-sn", "svc"], "missing required --fingerprint"),
            (&["prog", "delivery-key", "retire", "-sn", "svc", "-fp", "abcd"], "exactly 64 hex characters"),
            (&["prog", "delivery-key", "rotate", "-sn", "svc", "--public-key-out", "ek", "--force"], "--force is not valid for `delivery-key rotate`"),
            (&["prog", "delivery-key", "rotate", "-sn", "svc", "--public-key-out", "ek", "--frobnicate"], "unrecognized argument for `delivery-key rotate`"),
        ] {
            let err = expect_parse_err(argv(args));
            assert!(err.contains(needle), "{args:?}: {err}");
        }
        // show: read-only, with exactly one place for the key to go.
        assert_eq!(
            expect_run(argv(&["prog", "delivery-key", "show", "-sn", "svc", "--public-key-out", "ek"])),
            Command::DeliveryKeyShow { service_name: "svc".into(), previous: false, public_key_out: Some("ek".into()) }
        );
        assert_eq!(
            expect_run(argv(&["prog", "delivery-key", "show", "-sn", "svc", "--stdout", "--previous"])),
            Command::DeliveryKeyShow { service_name: "svc".into(), previous: true, public_key_out: None }
        );
        for (args, needle) in [
            (&["prog", "delivery-key", "show", "-sn", "svc"][..], "missing required --public-key-out <path> or --stdout"),
            (&["prog", "delivery-key", "show", "-sn", "svc", "--stdout", "--public-key-out", "ek"], "exactly one of --public-key-out or --stdout"),
            (&["prog", "delivery-key", "show", "--stdout"], "missing required --service-name"),
            (&["prog", "delivery-key", "show", "-sn", "svc", "--stdout", "--stdout"], "give --stdout at most once"),
            (&["prog", "delivery-key", "show", "-sn", "svc", "--stdout", "-fp", FP], "not valid for `delivery-key show`"),
            // --stdout and --previous are show's alone.
            (&["prog", "delivery-key", "create", "-sn", "svc", "--stdout"], "--stdout is not valid for `delivery-key create`"),
            (&["prog", "delivery-key", "rotate", "-sn", "svc", "--public-key-out", "ek", "--previous"], "--previous is not valid for `delivery-key rotate`"),
        ] {
            let err = expect_parse_err(argv(args));
            assert!(err.contains(needle), "{args:?}: {err}");
        }
        assert!(matches!(parse_args(argv(&["prog", "delivery-key", "--help"])), Ok(ParseOutcome::Help)));
        assert!(matches!(parse_args(argv(&["prog", "delivery-key", "create", "-h"])), Ok(ParseOutcome::Help)));
    }

    #[test]
    fn signer_commands_parse() {
        assert_eq!(
            expect_run(argv(&["prog", "delivery-signer", "fingerprint", "--public-key", "pk"])),
            Command::DeliverySignerFingerprint { public_key: "pk".into(), service_name: None }
        );
        assert_eq!(
            expect_run(argv(&["prog", "delivery-signer", "fingerprint", "--public-key", "pk", "-sn", "svc"])),
            Command::DeliverySignerFingerprint { public_key: "pk".into(), service_name: Some("svc".into()) }
        );
        assert_eq!(
            expect_run(argv(&["prog", "signer-key", "create", "--private-key-out", "sk", "--public-key-out", "pk"])),
            Command::SignerKeyCreate { private_key_out: "sk".into(), public_key_out: "pk".into() }
        );
        assert_eq!(
            expect_run(argv(&["prog", "attach-signature", "--envelope", "e", "--signature", "s", "--out", "o"])),
            Command::AttachSignature { envelope: "e".into(), signature: "s".into(), out: "o".into() }
        );
        for (args, needle) in [
            (&["prog", "delivery-signer", "print"][..], "unknown action"),
            (&["prog", "delivery-signer", "fingerprint", "--public-key", "pk", "--force"], "--force is not valid for `delivery-signer fingerprint`"),
            (&["prog", "attach-signature", "--envelope", "e", "--signature", "s", "--out", "o", "--stdout"], "--stdout is not valid for `attach-signature`"),
            (&["prog", "attach-signature", "--bogus"], "unrecognized argument for `attach-signature`: --bogus"),
            (&["prog", "delivery-signer", "fingerprint"], "missing required --public-key"),
            (&["prog", "signer-key", "make"], "unknown action"),
            (&["prog", "signer-key", "create", "--public-key-out", "pk"], "missing required --private-key-out"),
            (&["prog", "signer-key", "create", "--private-key-out", "sk"], "missing required --public-key-out"),
            (&["prog", "signer-key", "create", "--private-key-out", "sk", "--public-key-out", "pk", "-sn", "svc"], "not valid for `signer-key create`"),
            (&["prog", "attach-signature", "--envelope", "e", "--signature", "s"], "missing required --out"),
            (&["prog", "attach-signature", "--envelope", "e", "--out", "o"], "missing required --signature"),
            (&["prog", "attach-signature", "--signature", "s", "--out", "o"], "missing required --envelope"),
            (&["prog", "attach-signature", "--envelope", "e", "--signature", "s", "--out", "o", "--out", "p"], "at most once"),
        ] {
            let err = expect_parse_err(argv(args));
            assert!(err.contains(needle), "{args:?}: {err}");
        }
    }

    #[test]
    fn expires_in_is_digits_and_a_unit_from_a_minute_to_a_day() {
        for (text, seconds) in [("60", 60), ("60s", 60), ("900", 900), ("15m", 900), ("1h", 3600), ("24h", 86_400), ("1440m", 86_400), ("86400s", 86_400), ("090", 90)] {
            assert_eq!(parse_lifetime(text), Ok(seconds), "{text}");
        }
        for text in ["", "s", "m", "59", "59s", "0", "0h", "25h", "1441m", "86401", "1d", "1 h", "+60", "-60", "6e1", "1.5h", "15M", "１５m", "99999999999999999999", "1000000000h"] {
            assert!(parse_lifetime(text).is_err(), "{text:?}");
        }
        assert!(parse_lifetime("59").unwrap_err().contains("59 seconds"));
        assert!(parse_lifetime("soon").unwrap_err().contains("is not a duration"));
    }

    #[test]
    fn seal_dek_parses_both_ways_of_signing_and_refuses_a_mixture() {
        fn with<'a>(more: &[&'a str]) -> Vec<&'a str> {
            let base = ["prog", "seal-dek", "-sn", "svc", "--to", "ek", "--to-fingerprint", FP, "--expires-in", "15m", "--out", "env"];
            [&base[..], more].concat()
        }
        let sealed = |dek_source, signing| {
            Command::SealDek(Box::new(SealDekArgs {
                service_name: "svc".into(),
                to: "ek".into(),
                to_fingerprint: parse_fingerprint_hex(FP).unwrap(),
                lifetime_seconds: 900,
                dek_source,
                out: "env".into(),
                signing,
            }))
        };
        assert_eq!(
            expect_run(argv(&with(&["--dek-stdin", "--sign-key", "sk"]))),
            sealed(DekSource::Stdin, SealSigning::Key("sk".into()))
        );
        let unsigned = ["--dek-file", "d", "--unsigned", "--signer-public-key", "pk", "--message-out", "m", "--mu-out", "mu"];
        assert_eq!(
            expect_run(argv(&with(&unsigned))),
            sealed(
                DekSource::File("d".into()),
                SealSigning::External { signer_public_key: "pk".into(), message_out: "m".into(), mu_out: "mu".into() }
            )
        );
        for (more, needle) in [
            (&["--dek-stdin"][..], "missing required --sign-key"),
            (&["--sign-key", "sk"], "missing required --dek-stdin or --dek-file"),
            (&["--dek-stdin", "--dek-file", "d", "--sign-key", "sk"], "exactly one of --dek-stdin or --dek-file"),
            (&["--dek-stdin", "--sign-key", "sk", "--unsigned"], "exactly one of --sign-key or --unsigned"),
            (&["--dek-stdin", "--sign-key", "sk", "--mu-out", "mu"], "--mu-out goes with --unsigned"),
            (&["--dek-stdin", "--sign-key", "sk", "--signer-public-key", "pk"], "--signer-public-key goes with --unsigned"),
            (&["--dek-stdin", "--unsigned", "--signer-public-key", "pk", "--message-out", "m"], "--unsigned requires --mu-out"),
            (&["--dek-stdin", "--unsigned", "--signer-public-key", "pk", "--mu-out", "mu"], "--unsigned requires --message-out"),
            (&["--dek-stdin", "--unsigned", "--message-out", "m", "--mu-out", "mu"], "--unsigned requires --signer-public-key"),
            (&["--dek-stdin", "--unsigned", "--unsigned"], "give --unsigned at most once"),
            // The envelope sources are `wrap`'s: a DEK is sealed from plaintext.
            (&["--dek-envelope-stdin", "--sign-key", "sk"], "--dek-envelope-stdin is not valid for `seal-dek`"),
            (&["--dek-stdin", "--sign-key", "sk", "--key-file-path", "k"], "--key-file-path is not valid for `seal-dek`"),
        ] {
            let err = expect_parse_err(argv(&with(more)));
            assert!(err.contains(needle), "{more:?}: {err}");
        }
        // Each required flag, left out.
        for missing in ["-sn", "--to", "--to-fingerprint", "--expires-in", "--out"] {
            let mut args: Vec<&str> = with(&["--dek-stdin", "--sign-key", "sk"]);
            let at = args.iter().position(|a| *a == missing).unwrap();
            args.drain(at..at + 2);
            assert!(expect_parse_err(argv(&args)).contains("missing required"), "{missing}");
        }
        let bad_fingerprint = ["prog", "seal-dek", "-sn", "svc", "--to", "ek", "--to-fingerprint", "xyz"];
        assert!(expect_parse_err(argv(&bad_fingerprint)).starts_with("--to-fingerprint must be exactly 64 hex characters"));
    }

    #[test]
    fn every_delivery_reason_code_has_a_name_and_a_description() {
        for (code, name) in [
            (status::DELIVERY_UNSUPPORTED, "DELIVERY_UNSUPPORTED"),
            (status::DELIVERY_KEY_NOT_FOUND, "DELIVERY_KEY_NOT_FOUND"),
            (status::ENVELOPE_MALFORMED, "ENVELOPE_MALFORMED"),
            (status::ENVELOPE_WRONG_SERVICE, "ENVELOPE_WRONG_SERVICE"),
            (status::ENVELOPE_WRONG_DELIVERY_KEY, "ENVELOPE_WRONG_DELIVERY_KEY"),
            (status::ENVELOPE_SIGNER_UNTRUSTED, "ENVELOPE_SIGNER_UNTRUSTED"),
            (status::ENVELOPE_SIGNATURE_INVALID, "ENVELOPE_SIGNATURE_INVALID"),
            (status::ENVELOPE_EXPIRED, "ENVELOPE_EXPIRED"),
            (status::ENVELOPE_REPLAYED, "ENVELOPE_REPLAYED"),
            (status::ENVELOPE_AUTH_FAILED, "ENVELOPE_AUTH_FAILED"),
            (status::SIGNED_DELIVERY_REQUIRED, "SIGNED_DELIVERY_REQUIRED"),
            (status::ENVELOPE_WRONG_SECRET, "ENVELOPE_WRONG_SECRET"),
        ] {
            assert_eq!(status_name(code), name);
            assert!(!describe_status(code).starts_with("unknown"), "{name} has no description");
        }
        // The band's reserved codes name nothing.
        for code in -143..=-140 {
            assert_eq!(status_name(code), "ERROR");
            assert!(describe_status(code).starts_with("unknown"));
        }
        let e = admin::AdminError { status: status::ENVELOPE_REPLAYED, message: "envelope 00 was refused".into() };
        assert_eq!(
            describe_admin_error(&e),
            "envelope 00 was refused (ENVELOPE_REPLAYED: it was accepted before, or is older than one that was)"
        );
    }

    #[test]
    fn public_input_files_are_bounded_regular_files_and_outputs_never_replace() {
        let dir = private_tempdir();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        std::fs::write(path("exact"), [7u8; 64]).unwrap();
        assert_eq!(read_public_file("--to", &path("exact"), 64).unwrap(), vec![7u8; 64]);
        assert!(read_public_file("--to", &path("exact"), 63).unwrap_err().contains("longer than 63 bytes"));
        assert!(read_public_file("--to", &path("missing"), 64).unwrap_err().contains("failed to open --to"));
        assert!(read_public_file("--to", dir.path().to_str().unwrap(), 64).unwrap_err().contains("not a regular file"));
        std::os::unix::fs::symlink(path("exact"), path("link")).unwrap();
        assert!(read_public_file("--to", &path("link"), 64).unwrap_err().contains("symlink"));

        write_new_file("--out", &path("out"), b"first", 0o600).unwrap();
        assert_eq!(std::fs::metadata(path("out")).unwrap().permissions().mode() & 0o7777, 0o600);
        let err = write_new_file("--out", &path("out"), b"second", 0o600).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read(path("out")).unwrap(), b"first");
        assert!(require_free_output("--out", &path("out")).is_err());
        assert!(require_free_output("--out", &path("free")).is_ok());
        // Never through a symlink, dangling or not.
        std::os::unix::fs::symlink(path("target"), path("dangling")).unwrap();
        assert!(write_new_file("--out", &path("dangling"), b"x", 0o644).is_err());
        assert!(!std::path::Path::new(&path("target")).exists());
        write_new_file("--public-key-out", &path("public"), b"pk", 0o644).unwrap();
        assert_eq!(std::fs::metadata(path("public")).unwrap().permissions().mode() & 0o7777, 0o644);
    }

    #[test]
    fn every_delivery_command_has_help_at_each_position() {
        for args in [
            &["prog", "delivery-signer", "--help"][..],
            &["prog", "delivery-signer", "fingerprint", "-h"],
            &["prog", "signer-key", "-h"],
            &["prog", "signer-key", "create", "--help"],
            &["prog", "seal-dek", "--help"],
            &["prog", "attach-signature", "-h"],
            &["prog", "delivery-key", "show", "--help"],
        ] {
            assert!(matches!(parse_args(argv(args)), Ok(ParseOutcome::Help)), "{args:?}");
        }
    }

    // An envelope is the library's to open: the two decoders refuse to be
    // handed one, whatever a later change to `run_wrap` might do.
    #[test]
    fn an_envelope_source_is_never_decoded_as_a_dek_or_a_secret() {
        for source in [DekSource::EnvelopeStdin, DekSource::EnvelopeFile("e".into())] {
            let mut dek = DekScratch::new();
            assert!(load_dek(&source, &mut dek).unwrap_err().contains("never decoded as a DEK"));
            let mut secret = SecretScratch::new();
            assert!(load_secret(&source, false, &mut secret).unwrap_err().contains("never read from an envelope"));
        }
    }

    #[test]
    #[cfg(feature = "delivery")]
    fn a_key_whose_file_cannot_be_written_is_reported_with_its_fingerprint() {
        let dir = private_tempdir();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        // A folder that isn't there: not "already exists".
        let err = write_new_file("--out", &path("no-such-folder/out"), b"x", 0o600).unwrap_err();
        assert!(err.starts_with("failed to create --out") && !err.contains("already exists"), "{err}");

        // The delivery key exists on the host, and its public key file
        // could not be written: the fingerprint is given all the same.
        let key = admin::DeliveryKey { encapsulation_key: Box::new([7u8; admin::ENCAPSULATION_KEY_LEN]), id: [0xab; 32], created: true };
        std::fs::write(path("taken"), b"").unwrap();
        let err = publish_delivery_key(&key, &path("taken"), "the delivery key exists").unwrap_err();
        assert!(err.starts_with("the delivery key exists, but its public key was not written"), "{err}");
        assert!(err.contains(&"ab".repeat(32)) && err.contains("delivery-key create --public-key-out"), "{err}");

        // signer-key create: a signing key with no public key beside it is
        // removed again.
        let err = run_signer_key_create(path("signer.key"), path("no-such-folder/signer.pub")).unwrap_err();
        assert!(err.contains("the signing key was removed again"), "{err}");
        assert!(!std::path::Path::new(&path("signer.key")).exists());
    }

    // F17: the staged file is published only if it is still the file this
    // run wrote. One replaced in between (the folder's owner can, in the
    // developer model) is refused, and its bytes are not published.
    #[test]
    fn a_staged_file_replaced_before_publishing_is_not_published() {
        for force in [false, true] {
            let dir = private_tempdir();
            let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
            if force {
                write_key(&key, b"the old key file", false).unwrap();
            }
            let staged = stage_key_file(&key, "wrapped.key", b"this run's payload", None, KEY_FILE_MODE).unwrap();
            test_hooks::set_before_publish(|temp| {
                fs::remove_file(temp).unwrap();
                fs::write(temp, b"someone else's bytes").unwrap();
                fs::set_permissions(temp, fs::Permissions::from_mode(0o600)).unwrap();
            });
            let err = publish_key_file(staged, &key, "wrapped.key", force).unwrap_err();
            assert!(err.contains("wrapped.key"), "{err}");
            if force {
                assert_eq!(fs::read(&key).unwrap(), b"the old key file", "force: the old file is still there");
            } else {
                assert!(!path_is_taken(&key), "nothing published");
            }
        }
    }

    // A re-wrapped key file replaces the one that was read and nothing
    // else: not a newer one, not the same file rewritten in place, and a
    // name that is gone is not brought back.
    #[test]
    fn a_rewrapped_key_file_replaces_only_the_file_it_was_made_from() {
        // What happens meanwhile, and what is at the path afterwards.
        type Case = (&'static str, Option<fn(&Path)>, Option<&'static [u8]>);
        let changes: [Case; 4] = [
            ("nothing", None, Some(b"re-wrapped old DEK")),
            ("replaced", Some(|key| rename_new_over(key, b"a newer DEK's file")), Some(b"a newer DEK's file")),
            ("rewritten", Some(|key| fs::write(key, b"THE OLD KEY FILE").unwrap()), Some(b"THE OLD KEY FILE")),
            ("removed", Some(|key| fs::remove_file(key).unwrap()), None),
        ];
        for (what, change, left) in changes {
            let dir = private_tempdir();
            let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
            write_key(&key, b"the old key file", false).unwrap();
            let meta = fs::metadata(&key).unwrap();
            let read = ReadKeyFile { dev: meta.dev(), ino: meta.ino(), bytes: b"the old key file" };
            let staged = stage_key_file(&key, "wrapped.key", b"re-wrapped old DEK", None, KEY_FILE_MODE).unwrap();
            if let Some(change) = change {
                let key = key.clone();
                test_hooks::set_before_publish(move |_| change(&key));
            }
            let mut published = false;
            let result = publish_key_file_reporting(staged, &key, "wrapped.key", true, Some(&read), &mut published);
            assert_eq!(result.is_ok(), change.is_none(), "{what}: {result:?}");
            assert_eq!(published, change.is_none(), "{what}: event 1016 is written only if published");
            assert_eq!(fs::read(&key).ok().as_deref(), left, "{what}");
            assert_only(dir.path(), if left.is_some() { &["wrapped.key"] } else { &[] });
        }
    }

    // Publishes `new` as `rewrap` would over the key file at `key`, which
    // it reads now.
    fn rewrap_over(key: &Path, new: &[u8], published: &mut bool) -> Result<Option<String>, String> {
        let bytes = fs::read(key).unwrap();
        let meta = fs::metadata(key).unwrap();
        let read = ReadKeyFile { dev: meta.dev(), ino: meta.ino(), bytes: &bytes };
        let staged = stage_key_file(key, "wrapped.key", new, None, KEY_FILE_MODE).unwrap();
        publish_key_file_reporting(staged, key, "wrapped.key", true, Some(&read), published)
    }

    fn old_key_file(dir: &tempfile::TempDir) -> PathBuf {
        let key = fs::canonicalize(dir.path()).unwrap().join("wrapped.key");
        write_key(&key, b"the old key file", false).unwrap();
        key
    }

    // L-2: a key file that lands after the comparison, when nothing but
    // the replacement itself is left to do, is not overwritten either.
    #[test]
    fn a_key_file_that_lands_after_the_comparison_is_put_back() {
        type Case = (&'static str, fn(&Path), Option<&'static [u8]>);
        let changes: [Case; 3] = [
            ("replaced", |key| rename_new_over(key, b"a newer DEK's file"), Some(b"a newer DEK's file")),
            ("rewritten", |key| fs::write(key, b"THE OLD KEY FILE").unwrap(), Some(b"THE OLD KEY FILE")),
            ("removed", |key| fs::remove_file(key).unwrap(), None),
        ];
        for (what, change, left) in changes {
            let dir = private_tempdir();
            let key = old_key_file(&dir);
            let at = key.clone();
            test_hooks::set_before_exchange(move |_| change(&at));
            let mut published = false;
            let err = rewrap_over(&key, b"re-wrapped old DEK", &mut published).unwrap_err();
            assert!(err.contains("while it was being re-wrapped"), "{what}: {err}");
            assert!(!published, "{what}");
            assert_eq!(fs::read(&key).ok().as_deref(), left, "{what}");
            assert_only(dir.path(), if left.is_some() { &["wrapped.key"] } else { &[] });
        }
    }

    // And one that lands while the first is being put back wins over both.
    #[test]
    fn the_newest_of_several_key_files_that_land_is_the_one_kept() {
        let dir = private_tempdir();
        let key = old_key_file(&dir);
        let (first, second) = (key.clone(), key.clone());
        test_hooks::set_before_exchange(move |_| rename_new_over(&first, b"newer"));
        test_hooks::set_after_exchange(move |_| rename_new_over(&second, b"newest"));
        let mut published = false;
        rewrap_over(&key, b"re-wrapped old DEK", &mut published).unwrap_err();
        assert!(!published);
        assert_eq!(fs::read(&key).unwrap(), b"newest");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    // A newer key file that can't be put back is kept, and the message
    // says where.
    #[test]
    fn a_newer_key_file_that_cannot_be_put_back_is_kept_and_named() {
        let dir = private_tempdir();
        let key = old_key_file(&dir);
        let at = key.clone();
        test_hooks::set_before_exchange(move |_| rename_new_over(&at, b"a newer DEK's file"));
        let kept: std::rc::Rc<std::cell::RefCell<PathBuf>> = Default::default();
        let temp = kept.clone();
        test_hooks::set_after_exchange(move |t| {
            *temp.borrow_mut() = t.to_path_buf();
            test_hooks::set_exchange_unsupported(true);
        });
        let mut published = false;
        let result = rewrap_over(&key, b"re-wrapped old DEK", &mut published);
        test_hooks::set_exchange_unsupported(false);
        let (err, kept) = (result.unwrap_err(), kept.borrow().clone());
        assert!(err.contains("could not be put back") && err.contains(kept.to_str().unwrap()), "{err}");
        assert!(published, "the re-wrapped file does have the name");
        assert_eq!(fs::read(&kept).unwrap(), b"a newer DEK's file");
        assert_eq!(fs::read(&key).unwrap(), b"re-wrapped old DEK");
    }

    // A signal while the names are exchanged must not remove the temporary
    // name, which may then be a newer key file's only one.
    #[test]
    fn nothing_is_removed_by_a_signal_once_the_names_are_exchanged() {
        let dir = private_tempdir();
        let key = old_key_file(&dir);
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = ran.clone();
        test_hooks::set_after_exchange(move |temp| {
            // SAFETY: valid storage, filled by the calls; a null set only
            // asks for the current mask.
            unsafe {
                let mut mask: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask);
                for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    assert_eq!(libc::sigismember(&mask, signal), 1);
                }
            }
            // Another test may have armed its own by now, but not this one.
            let armed = STAGED_TEMP.load(std::sync::atomic::Ordering::SeqCst);
            if !armed.is_null() {
                // SAFETY: a non-null STAGED_TEMP is never freed.
                let armed = unsafe { CStr::from_ptr(armed) };
                assert_ne!(armed.to_bytes(), temp.as_os_str().as_encoded_bytes());
            }
            seen.set(true);
        });
        assert_eq!(rewrap_over(&key, b"re-wrapped old DEK", &mut false).unwrap(), None, "and the old file was overwritten");
        assert!(ran.get());
        // SAFETY: as above.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask);
            assert_eq!(libc::sigismember(&mask, libc::SIGTERM), 0, "the mask is restored");
        }
    }

    // Where names can't be exchanged, the file is replaced all the same.
    #[test]
    fn without_an_exchange_the_key_file_is_replaced_by_a_rename() {
        let dir = private_tempdir();
        let key = old_key_file(&dir);
        test_hooks::set_exchange_unsupported(true);
        let mut published = false;
        let result = rewrap_over(&key, b"re-wrapped old DEK", &mut published);
        test_hooks::set_exchange_unsupported(false);
        assert_eq!(result.unwrap(), None);
        assert!(published);
        assert_eq!(fs::read(&key).unwrap(), b"re-wrapped old DEK");
        assert_only(dir.path(), &["wrapped.key"]);
    }

    // A new file renamed over `path`, as `wrap --force` in another process.
    fn rename_new_over(path: &Path, payload: &[u8]) {
        let new = path.with_extension("new");
        fs::write(&new, payload).unwrap();
        fs::rename(&new, path).unwrap();
    }

    // F17: publishing happens in the folder that was checked, through its
    // descriptor. A folder swapped for a link to another one after staging
    // gets nothing created in the other.
    #[test]
    fn a_key_folder_swapped_for_a_link_after_staging_gets_nothing_published_elsewhere() {
        let dir = private_tempdir();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (keys, elsewhere) = (base.join("keys"), base.join("elsewhere"));
        fs::create_dir(&keys).unwrap();
        fs::create_dir(&elsewhere).unwrap();
        let key = keys.join("wrapped.key");
        let staged = stage_key_file(&key, "wrapped.key", b"payload", None, KEY_FILE_MODE).unwrap();
        let (moved, target) = (base.join("keys.moved"), elsewhere.clone());
        test_hooks::set_before_publish(move |_| {
            let keys = moved.with_file_name("keys");
            fs::rename(&keys, &moved).unwrap();
            std::os::unix::fs::symlink(&target, &keys).unwrap();
        });
        assert!(publish_key_file(staged, &key, "wrapped.key", false).is_err());
        assert_only(&elsewhere, &[]);
        assert_only(&base.join("keys.moved"), &[]);
    }

    // N9: a signing key whose public key could not be written is
    // overwritten before it is removed, through the descriptor that wrote
    // it.
    #[test]
    #[cfg(feature = "delivery")]
    fn a_signing_key_removed_after_a_failure_is_overwritten_first() {
        let dir = private_tempdir();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let held: std::rc::Rc<std::cell::RefCell<Option<File>>> = Default::default();
        let keep = held.clone();
        test_hooks::set_signing_key_written(move |p| *keep.borrow_mut() = Some(File::open(p).unwrap()));
        let err = run_signer_key_create(path("signer.key"), path("no-such-folder/signer.pub")).unwrap_err();
        assert!(err.contains("the signing key was removed again"), "{err}");
        assert!(!Path::new(&path("signer.key")).exists());
        let mut file = held.borrow_mut().take().expect("the hook ran");
        let mut left = Vec::new();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_to_end(&mut left).unwrap();
        assert!(!left.is_empty() && left.iter().all(|&b| b == 0), "overwritten with zeros before removal: {} bytes", left.len());
    }

    // N5: never widened, narrowed to owner read/write and group read.
    #[test]
    fn a_rewrapped_key_file_keeps_its_mode_narrowed() {
        for (old, new) in [
            (0o400, 0o400),
            (0o440, 0o440),
            (0o600, 0o600),
            (0o640, 0o640),
            (0o644, 0o640),
            (0o660, 0o640),
            (0o666, 0o640),
            (0o000, 0o400),
            (0o200, 0o600),
            (0o100_440, 0o440), // the file-type bits of st_mode are dropped
            (0o4755, 0o640),
        ] {
            assert_eq!(rewrapped_mode(old), new, "from {old:o}");
        }
    }

    // F9: `rewrap` refuses up front what staging would fail at, after the
    // provider had been asked to unwrap and wrap.
    #[test]
    fn only_root_or_the_owner_in_the_group_may_rewrap_a_key_file() {
        assert!(may_give(1000, 1000, 0, 0, &[]), "root gives anything");
        assert!(may_give(1000, 1000, 1000, 1000, &[]), "the owner, in the group as its egid");
        assert!(may_give(1000, 50, 1000, 1000, &[4, 50]), "the owner, in the group as a supplementary group");
        assert!(!may_give(1000, 50, 1000, 1000, &[4]), "the owner outside the file's group");
        assert!(!may_give(0, 0, 1000, 1000, &[0]), "a root-owned file, to anyone else");
        assert!(!may_give(1001, 1000, 1000, 1000, &[1000]), "another account's file, even in its group");
        // SAFETY: no arguments, cannot fail.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            let err = require_may_give("k.key", euid.wrapping_add(1), 0).unwrap_err();
            assert!(err.contains("Run rewrap as root") && err.contains("k.key was not touched"), "{err}");
        }
    }

    #[test]
    fn rewrap_takes_one_optional_fingerprint() {
        let fp = "AB".repeat(32);
        match parse_args(argv(&["prog", "rewrap", "-kf", "k", "-sn", "svc", "--fingerprint", &fp])) {
            Ok(ParseOutcome::Run(Command::Rewrap { fingerprint, .. })) => assert_eq!(fingerprint, Some([0xAB; 32])),
            _ => panic!("expected a rewrap with a fingerprint"),
        }
        match parse_args(argv(&["prog", "rewrap", "-kf", "k", "-sn", "svc"])) {
            Ok(ParseOutcome::Run(Command::Rewrap { fingerprint, .. })) => assert_eq!(fingerprint, None),
            _ => panic!("expected a rewrap"),
        }
        assert!(expect_parse_err(argv(&["prog", "rewrap", "-kf", "k", "-sn", "svc", "-fp", &fp, "-fp", &fp])).contains("--fingerprint"));
    }
}
