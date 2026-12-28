/*
 * hkdfguard.h -- Stable C ABI for hkdfguard-native-linux.
 *
 * Wraps and unwraps 32-byte Data Encryption Keys (DEKs) under a persistent,
 * per-service Key Encryption Key (KEK), using the strongest available
 * provider on the host (TPM2 > PKCS#11 > external secret > ephemeral).
 * See the crate's provider/ module docs for the protocol
 * (an SP 800-108 HMAC-SHA-256 KDF keyed by the KEK -> AES-256-GCM) and
 * provider details. A wrapped payload can only be created, and only be
 * opened, on the host holding the KEK: it is not possible to pre-wrap a
 * DEK for a host from elsewhere.
 *
 * The wrapped payload is opaque: size buffers with HKDFGUARD_WRAPPED_MAX_LEN
 * (or a size probe) and never parse it. It opens only on the host whose KEK
 * wrapped it.
 *
 * No Rust type, TPM handle, OpenSSL structure, or PKCS#11 object ever
 * crosses this boundary. No exception/panic ever crosses this boundary --
 * every function below returns a plain status code. (That relies on the
 * library being built with panic = "unwind", as every packaged and
 * released build is. A Rust program that links the crate into a binary
 * built with panic = "abort" gets a process abort instead of
 * HKDFGUARD_ERR_INTERNAL_ERROR: still never undefined behavior, but not a
 * status code either.)
 */

#ifndef HKDFGUARD_H
#define HKDFGUARD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Required length of a DEK, in bytes. */
#define HKDFGUARD_DEK_LEN 32

/* Largest wrapped payload hkdfguard_wrap_dek / hkdfguard_generate_and_wrap_dek
 * can produce, for any provider and any valid service name. A buffer of this
 * size never needs a retry. */
#define HKDFGUARD_WRAPPED_MAX_LEN 284

/* Longest secret hkdfguard_wrap_secret takes, in bytes, and the capacity
 * hkdfguard_unwrap_secret requires of its `out` buffer. */
#define HKDFGUARD_SECRET_MAX_LEN 256

/* Longest secret name, in bytes (excluding the NUL). */
#define HKDFGUARD_SECRET_NAME_MAX_LEN 64

/* Largest wrapped payload hkdfguard_wrap_secret can produce, for any
 * provider, service name and secret. Every secret is padded to
 * HKDFGUARD_SECRET_MAX_LEN before encryption, so a payload's size never
 * depends on the secret's length. A buffer of this size never needs a
 * retry. */
#define HKDFGUARD_SECRET_WRAPPED_MAX_LEN 510

/*
 * Status codes returned by every hkdfguard_* function.
 *
 * This table is shared by all three platform implementations of this C ABI
 * (Linux, Windows, macOS): a name always has the same number everywhere, and
 * every platform's header defines every code, including ones that platform
 * never returns (marked below). Codes are grouped in bands:
 *
 *      0 ..   -8   general
 *     -9           policy
 *    -10 ..  -15   wrapped payload
 *    -16 ..  -31   KEK
 *    -32 ..  -63   key file (hkdfguard_open_file); -41..-63 reserved
 *    -64 ..  -79   Windows-specific
 *    -80 ..  -95   Linux-specific
 *    -96 .. -111   macOS-specific
 *   -112 .. -127   encrypt and decrypt (common to all platforms; -121..-127 reserved)
 *
 * Every code in a platform band refines one common code, named in its
 * comment: a caller that doesn't care about the detail can treat it as that
 * common code. Numbers not listed are reserved: a number is never reused
 * for a different meaning.
 */

/* General */
#define HKDFGUARD_OK 0
#define HKDFGUARD_ERR_INVALID_ARGUMENT (-1)     /* null pointer, wrong DEK length, negative capacity, etc. -- never a service-string problem, see HKDFGUARD_ERR_INVALID_SERVICE_NAME */
#define HKDFGUARD_ERR_BUFFER_TOO_SMALL (-2)     /* `out` is too small; *out_len says what to retry with */
#define HKDFGUARD_ERR_PROVIDER_UNAVAILABLE (-3) /* no KEK provider could be reached at all */
#define HKDFGUARD_ERR_PROVIDER_ERROR (-4)       /* a provider was reachable but failed to create, load, or use the KEK */
#define HKDFGUARD_ERR_CRYPTO_ERROR (-5)         /* a cryptographic operation failed for a reason other than authentication: RNG or encryption */
#define HKDFGUARD_ERR_INTERNAL_ERROR (-6)       /* an unexpected internal failure (a caught panic), or a wrap while the host's clock reads before 2026-01-01: nothing is wrapped; set the clock */
/* -7 is reserved and never returned. A `service` string that isn't valid
 * UTF-8 is one more way for it to be invalid, reported as
 * HKDFGUARD_ERR_INVALID_SERVICE_NAME below. */
#define HKDFGUARD_ERR_INVALID_SERVICE_NAME (-8) /* service is null, empty, not valid UTF-8, over 128 bytes, contains a character other than an ASCII letter, digit, or '.', starts with '.', or contains ".." */

/* Policy */
#define HKDFGUARD_ERR_POLICY_INVALID (-9)       /* the policy file can't be used: missing (one is required), unparsable, an invalid or contradictory setting, insecure ownership/permissions of it or of any directory above it (writable by group/others, sticky /tmp-style included), or it requires a provider this build lacks */

/* Wrapped payload */
#define HKDFGUARD_ERR_PAYLOAD_MALFORMED (-10)   /* structurally invalid: truncated, trailing bytes, unknown provider type, or a field length no wrap produces */
#define HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED (-11) /* AES-GCM authentication failed: tampered, wrong service, or wrong KEK */
#define HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED (-12) /* unknown payload version */
/* -13..-15 reserved. */

/* KEK */
#define HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH (-16) /* the payload was wrapped under a different KEK than `service` resolves to now */
#define HKDFGUARD_ERR_KEK_NOT_FOUND (-17)       /* no KEK exists yet for this service; call hkdfguard_create_kek first */
#define HKDFGUARD_ERR_KEK_ACCESS_DENIED (-18)   /* this process may not do this to the KEK: on Linux, under the production security model, create a KEK that doesn't exist yet (or retire one) without being root */
#define HKDFGUARD_ERR_KEK_INVALID (-19)         /* the KEK exists but is corrupt or has an invalid ACL -- not currently returned on Linux */
#define HKDFGUARD_ERR_PROCESS_HARDENING_FAILED (-20) /* hkdfguard_harden_process could not disable core dumps or ptrace access, or (with HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE) the process can still be debugged by its own user */
/* -21..-31 reserved. */

/* Key file: hkdfguard_open_file's refusals. */
#define HKDFGUARD_ERR_FILE_NOT_FOUND (-32)      /* key file, or a directory in its path, does not exist */
#define HKDFGUARD_ERR_FILE_ACCESS_DENIED (-33)  /* the OS refused to let this process open the key file (e.g. EACCES) */
#define HKDFGUARD_ERR_FILE_IO (-34)             /* key file is not a regular file, or reading it failed */
#define HKDFGUARD_ERR_FILE_TOO_SHORT (-35)      /* key file is shorter than a wrapped DEK, or than its own header declares */
#define HKDFGUARD_ERR_FILE_TOO_LONG (-36)       /* key file is longer than a wrapped DEK, or than its own header declares */
#define HKDFGUARD_ERR_FILE_PLAINTEXT_KEY (-37)  /* key file looks like an UNWRAPPED DEK (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its base64 or hex): treat as a key exposure */
#define HKDFGUARD_ERR_FILE_MALFORMED (-38)      /* key file is the right length but not a well-formed wrapped DEK */
#define HKDFGUARD_ERR_FILE_UNTRUSTED (-39)      /* key file, or a directory deciding what its path names, is owned by someone the security model doesn't trust, or writable by someone else (sticky, /tmp-style, included), or the file is on a FUSE filesystem served by someone it doesn't trust: someone else could have replaced it */
#define HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40) /* key file's real path (symlinks resolved) is not under a folder the policy allows key files in (key_files.roots; default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys): it was not opened */
/* -41..-63 reserved for future common codes. */

/* Windows-specific (-64..-79). Not returned on Linux. */
#define HKDFGUARD_ERR_WIN_GROUP_INVALID (-64)   /* refines HKDFGUARD_ERR_POLICY_INVALID; Windows only */

/* Linux-specific (-80..-95). */
#define HKDFGUARD_ERR_LINUX_GROUP_INVALID (-80) /* refines HKDFGUARD_ERR_POLICY_INVALID: a deployer group (policy deployer_groups, or hkdfguard-deployers) doesn't exist, is over-broad, or can't be looked up; Linux only */

/* macOS-specific (-96..-111). Each refines HKDFGUARD_ERR_PROVIDER_ERROR. Not returned on Linux. */
#define HKDFGUARD_ERR_MAC_ACCESS_CONTROL_CREATION_FAILED (-96) /* macOS only */
#define HKDFGUARD_ERR_MAC_KEY_GENERATION_FAILED (-97)          /* macOS only */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_WRITE_FAILED (-98)          /* macOS only */
#define HKDFGUARD_ERR_MAC_KEK_VERIFICATION_FAILED (-99)        /* macOS only */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_READ_FAILED (-100)          /* macOS only */

/* Encrypt and decrypt (-112..-127). Common to all platforms. See
 * hkdfguard_encrypt at the end of this header. */
#define HKDFGUARD_ERR_SESSION_SUSPENDED (-112)        /* the key file's cached keys are wiped: refreshes have failed; retry later */
#define HKDFGUARD_ERR_SESSION_LIMIT_REACHED (-113)    /* this process already holds the policy's maximum number of key files */
#define HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED (-114) /* this key has reached its encryption limit in this process and must be rotated; decryption still works */
#define HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED (-115)    /* `algorithm` is not an HKDFGUARD_AEAD_* value this build supports */
#define HKDFGUARD_ERR_CIPHERTEXT_MALFORMED (-116)     /* the value is not strict, padded, standard base64, or decodes to fewer than 28 bytes */
#define HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED (-117)   /* tag check failed: tampered, truncated, wrong AAD, wrong algorithm, or another DEK */
#define HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED (-118) /* key memory could not be locked, or put in isolated memory (secretmem / VBS enclave), and the policy requires it */
#define HKDFGUARD_ERR_KEY_ROTATION_REQUIRED (-119)    /* the DEK is older than the policy's encrypt_max_age_seconds: encrypt with a new DEK; decryption still works */
#define HKDFGUARD_ERR_PAYLOAD_EXPIRED (-120)          /* the DEK is older than the policy's max_age_seconds (or dated in the future while a limit is set) and can't be used */
/* -121..-127 reserved. */

/* ---- Envelope delivery (-128..-143), common to all platforms ----
 * Reason codes of the `hkdfguard` command-line tool's signed, ML-KEM-
 * encrypted DEK delivery (`wrap --dek-envelope-*`, `delivery-key`,
 * `seal-dek`; docs/specs/dek-delivery-v1.md) and of its delivery of
 * sealed secrets (`protect --secret-envelope-*`;
 * docs/specs/secret-delivery-v1.md). NO FUNCTION IN THIS HEADER
 * RETURNS ANY OF THEM: envelope delivery is a feature of the tool, not of
 * the C ABI. They are defined here so that the tool's messages and the
 * audit records (the `reason` of event 2012) use one name and one number
 * on every platform. */
#define HKDFGUARD_ERR_DELIVERY_UNSUPPORTED (-128)        /* CLI reason code: no function returns it. This build (on other platforms: this OS) cannot do envelope delivery */
#define HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND (-129)      /* CLI reason code: no function returns it. The service has no delivery key */
#define HKDFGUARD_ERR_ENVELOPE_MALFORMED (-130)          /* CLI reason code: no function returns it. Not an envelope this version understands */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE (-131)      /* CLI reason code: no function returns it. Sealed for another service */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY (-132) /* CLI reason code: no function returns it. Sealed to a key that is not this service's current or previous one */
#define HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED (-133)   /* CLI reason code: no function returns it. The signer is not pinned for this service */
#define HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID (-134)  /* CLI reason code: no function returns it. The signature does not verify */
#define HKDFGUARD_ERR_ENVELOPE_EXPIRED (-135)            /* CLI reason code: no function returns it. Past the sender's expiry, not yet valid, or older than the policy allows */
#define HKDFGUARD_ERR_ENVELOPE_REPLAYED (-136)           /* CLI reason code: no function returns it. Already accepted, or older than one already accepted */
#define HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED (-137)        /* CLI reason code: no function returns it. The DEK or secret failed AES-GCM authentication after decapsulation */
#define HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED (-138)    /* CLI reason code: no function returns it. A plaintext DEK or secret was refused by the policy's require_signed_delivery or require_signed_secrets */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET (-139)       /* CLI reason code: no function returns it. Sealed under another secret name */
/* -140..-143 reserved. */

/*
 * Opt-in hardening of the *calling process* against memory disclosure:
 * disables core dumps (RLIMIT_CORE = 0, soft and hard) and, on Linux,
 * calls prctl(PR_SET_DUMPABLE, 0), which also stops other non-root
 * processes of the same user from ptrace-attaching or reading
 * /proc/<pid>/mem. Keys and DEKs that pass through this library then
 * can't be recovered from a crash dump, or by a same-user process that
 * tries to attach from then on. It revokes nothing already held: a
 * debugger attached before the call, or a descriptor on /proc/<pid>/mem
 * opened before it, keeps its access -- so call it before the process
 * runs anything else of the user's.
 *
 * It changes process-wide state, so debuggers and crash reporters stop
 * working for the process -- hence opt-in. Call once, early in startup,
 * and after any privilege change (the kernel resets the dumpable flag
 * when credentials change). Root and CAP_SYS_PTRACE are unaffected; that
 * is host configuration. Idempotent. The library applies it itself before
 * creating an ephemeral KEK, whose only protection is process memory, and
 * again before using one if the process has become dumpable since.
 *
 * fork(): a child of a process holding ephemeral KEKs has none of them
 * (their memory is wiped in the child) and creates its own. In a process
 * with more than one thread, a forked child should exec rather than call
 * this library: fork copies the library's locks in whatever state another
 * thread left them, and a call in the child can then wait for ever -- as
 * with any library that takes locks.
 *
 * Same as hkdfguard_harden_process_with_flags(0).
 *
 * Returns HKDFGUARD_OK, or HKDFGUARD_ERR_PROCESS_HARDENING_FAILED.
 */
int hkdfguard_harden_process(void);

/*
 * Flags for hkdfguard_harden_process_with_flags. Shared by every platform:
 * a flag has the same bit everywhere, and every platform accepts every
 * flag defined here.
 *
 * HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: fail with
 *     HKDFGUARD_ERR_PROCESS_HARDENING_FAILED unless no other process of the
 *     same user can attach a debugger to, or inject code into, this
 *     process.
 *       macOS: that depends on the host executable's code signature --
 *         Hardened Runtime, without the get-task-allow entitlement (which
 *         Xcode adds to Debug builds) or ones that allow DYLD_* injection.
 *         The library can check the signature but not change it. Without
 *         this flag a weak signature is logged as a warning and the call
 *         still succeeds, so unsigned development hosts (python, dotnet,
 *         Xcode Debug builds) work; pass it in release builds of a signed
 *         app to make a weak signature a startup failure.
 *       Linux: PR_SET_DUMPABLE prevents attaching from then on,
 *         whatever the binary. With the flag, the call also fails -- before
 *         changing anything -- if a process is tracing this one already
 *         (TracerPid in /proc/self/status: a debugger, strace). A
 *         descriptor on /proc/<pid>/mem opened earlier can't be detected.
 */
#define HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE 0x1u

/*
 * hkdfguard_harden_process, with `flags` -- a bitwise OR of
 * HKDFGUARD_HARDEN_* flags, or 0 -- choosing how strict it is.
 *
 * Returns HKDFGUARD_OK; HKDFGUARD_ERR_INVALID_ARGUMENT if `flags` has a
 * bit this library doesn't know (checked before anything is changed, so a
 * newer flag is never silently ignored); or
 * HKDFGUARD_ERR_PROCESS_HARDENING_FAILED, with the process left as it was:
 * the dumpable flag is cleared first and restored if disabling core dumps
 * then fails, since a lowered RLIMIT_CORE hard limit can't be raised again.
 */
int hkdfguard_harden_process_with_flags(unsigned int flags);

/*
 * Ensures a persistent KEK exists for `service`, creating one (on the
 * strongest available, policy-allowed provider) if it does not already.
 * Idempotent: safe to call again for a `service` that already has one --
 * this just confirms it's still there, doesn't rotate or recreate it.
 * That holds wherever the KEK is: a service whose KEK is on a provider
 * later in the policy order keeps it, and no second KEK is made on an
 * earlier provider that holds none for it (which would move the service
 * there, and leave everything already wrapped unable to unwrap).
 *
 * This is the *only* way a KEK ever gets created: hkdfguard_wrap_dek and
 * hkdfguard_generate_and_wrap_dek both return HKDFGUARD_ERR_KEK_NOT_FOUND
 * if called before this for a given `service`.
 *
 * On TPM2 this creates the service's key file (see README.md, "The TPM
 * key and its key file"). With `tpm.require_pinned_names: true` in the
 * policy file, a service exists on the TPM only if policy also pins its
 * Name; for an unpinned service this call creates the key file, then fails
 * and logs (at error level) the policy entry to add, ready to paste.
 *
 * Under the production security model (the default; see
 * hkdfguard_security_model) only root creates a KEK: any other caller gets
 * the existing KEK -- so an application may still call this at startup --
 * or HKDFGUARD_ERR_KEK_ACCESS_DENIED if there is none. An ephemeral KEK is
 * the exception: it exists only in this process, so this process makes it.
 *
 * HKDFGUARD_OK does not say which provider holds the KEK. Where policy
 * names the ephemeral provider, the KEK created here may be one that ends
 * with this process, and everything wrapped under it is then unreadable
 * after a restart; nothing in this API reports that. The second byte of a
 * wrapped payload names the provider that wrapped it (5 is ephemeral), and
 * the library logs a warning when it creates an ephemeral KEK. A
 * deployment that must never use one leaves it out of its policy, which
 * is the default.
 *
 * That is a check this library makes on its own callers, in their process:
 * it keeps an application from provisioning by accident, and is not what
 * stops an account that means to. What does is the provider's own access
 * control -- the TPM key directory only root can write, the token's PIN,
 * the secret mount -- so an account that can read a PKCS#11 PIN file can
 * create and delete keys on that token with any PKCS#11 tool, whatever this
 * function answers (see docs/configuration.md, "What the PIN decides").
 *
 * Audited: creating a KEK, every wrap and unwrap, and the failures an
 * administrator needs to see are written to syslog (facility authpriv,
 * tag hkdfguard) with the Windows build's event IDs - see README.md,
 * "Audit trail".
 *
 * Deliberately slow: this, hkdfguard_kek_exists and hkdfguard_kek_fingerprint
 * are setup calls, meant to run once per application startup, and each takes at least
 * `startup_behavior.setup_min_delay_ms` (policy file; default 1000 ms)
 * of wall-clock time whatever its outcome, and they are serialized with
 * each other across threads. Do not call them per request; call once at
 * startup and then use hkdfguard_wrap_dek / hkdfguard_unwrap_dek.
 * Argument errors (bad pointer or service name) return immediately.
 *
 * service:  see hkdfguard_wrap_dek below.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_create_kek(const char* service);

/*
 * Reports whether a persistent KEK already exists for `service`, without
 * creating one. Subject to the same startup latency floor and
 * serialization as hkdfguard_create_kek above; "exists" and "doesn't
 * exist" take the same time.
 *
 * service:  see hkdfguard_wrap_dek below.
 * exists:   out-parameter; on HKDFGUARD_OK, set to 1 if a KEK exists for
 *           `service`, 0 otherwise (including "chain fully walked and
 *           nothing has one yet" -- call hkdfguard_create_kek to
 *           provision one). Untouched on any other return code.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code:
 * HKDFGUARD_ERR_PROVIDER_UNAVAILABLE, not a 0 answer, when no provider the
 * policy allows is present on this host at all -- there is then nothing
 * to provision on. hkdfguard_wrap_dek and hkdfguard_kek_fingerprint return
 * it in the same case, rather than HKDFGUARD_ERR_KEK_NOT_FOUND.
 */
int hkdfguard_kek_exists(const char* service, int* exists);

/*
 * Writes the 32-byte fingerprint of the KEK `service` currently resolves
 * to: a fixed HMAC-SHA-256 output under the KEK -- the same value every
 * payload wrapped under it carries, and that hkdfguard_unwrap_dek checks.
 * Public, not a secret: it reveals nothing about the KEK. Lets an
 * operator record which KEK a service uses after provisioning (the CLI's
 * `provision` prints it), and confirm it before retiring it (`retire`
 * requires it). Never creates a KEK: HKDFGUARD_ERR_KEK_NOT_FOUND if none
 * exists.
 *
 * A setup call, like hkdfguard_kek_exists: whether it finds a KEK answers
 * the same question, so it is subject to the same startup latency floor
 * and serialization as hkdfguard_create_kek above. Argument errors and the
 * size probe return immediately.
 *
 * service:  see hkdfguard_wrap_dek below.
 * out:      receives the 32 bytes on success. May be NULL only for a size
 *           probe (*out_len == 0).
 * out_len:  on input, the capacity of `out`. Set to 32 on success, and to
 *           32 on HKDFGUARD_ERR_BUFFER_TOO_SMALL (capacity under 32;
 *           nothing written). Untouched on any other return code, as is
 *           `out`.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_kek_fingerprint(const char* service, uint8_t* out, int* out_len);

/*
 * Wraps a 32-byte DEK under the persistent KEK identified by `service`.
 * The KEK must already exist -- see hkdfguard_create_kek above; this
 * never creates one itself.
 *
 * The wrapped payload embeds this KEK's 32-byte fingerprint, which
 * hkdfguard_unwrap_dek checks before decrypting -- see
 * its own doc comment below.
 *
 * service:  NUL-terminated UTF-8 string, 1..=128 bytes. The logical
 *           identity of the KEK (e.g. "com.company.orders").
 *           Only ASCII alphanumeric characters and '.' are allowed, and it
 *           may not start with '.' or contain two consecutive dots (".."),
 *           so it can never name ".", "..", or a hidden file. NULL, an
 *           empty string, a string over 128 bytes, non-UTF-8 bytes, a
 *           disallowed character, or a dot rule violation all return
 *           HKDFGUARD_ERR_INVALID_SERVICE_NAME. Case-insensitive: normalized
 *           to lowercase internally, so e.g. "Com.Example.Orders" and
 *           "com.example.orders" always resolve to the same KEK. Distinct
 *           (after normalization) service strings always resolve to
 *           different KEKs.
 * dek:      pointer to exactly `dek_len` bytes to wrap.
 * dek_len:  must be exactly HKDFGUARD_DEK_LEN (32); any other value
 *           returns HKDFGUARD_ERR_INVALID_ARGUMENT.
 * out:      buffer to receive the wrapped payload. May be NULL only if
 *           *out_len is 0 (to probe the required size); a NULL `out` with
 *           a positive *out_len returns HKDFGUARD_ERR_INVALID_ARGUMENT.
 * out_len:  in: capacity of `out` in bytes.
 *           out: on HKDFGUARD_OK, the number of bytes written to `out`.
 *                on HKDFGUARD_ERR_BUFFER_TOO_SMALL, a capacity to retry
 *                with; `out` is left untouched. A capacity too small for
 *                any payload (including the 0 of a size probe) is
 *                answered at once, without reaching a provider, with
 *                HKDFGUARD_WRAPPED_MAX_LEN; otherwise the exact length.
 *                A buffer of HKDFGUARD_WRAPPED_MAX_LEN bytes always fits.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_wrap_dek(
    const char* service,
    const uint8_t* dek,
    int dek_len,
    uint8_t* out,
    int* out_len);

/*
 * Unwraps a payload previously produced by hkdfguard_wrap_dek for the same
 * `service`, recovering the original 32-byte DEK.
 *
 * Before attempting any decryption, checks the wrapped payload's embedded
 * KEK fingerprint against the fingerprint of the KEK `service` currently
 * resolves to, failing fast with HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH
 * (-16) if they don't match -- this specifically means "wrong/rotated KEK,"
 * as opposed to HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, which means "right KEK,
 * but the payload itself is tampered or otherwise unauthenticated." A
 * payload that doesn't parse at all is HKDFGUARD_ERR_PAYLOAD_MALFORMED, and
 * one with a version this library doesn't know is
 * HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED; both are reported before any provider
 * is reached.
 *
 * service:      must match the value used when the payload was wrapped
 *                (case-insensitively -- see hkdfguard_wrap_dek); any other
 *                mismatch is indistinguishable from tampering and returns
 *                HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED. An invalid service string (see
 *                hkdfguard_wrap_dek) returns HKDFGUARD_ERR_INVALID_SERVICE_NAME.
 * wrapped:       pointer to the wrapped payload bytes.
 * wrapped_len:   length of `wrapped` in bytes. Above HKDFGUARD_WRAPPED_MAX_LEN,
 *                refused with HKDFGUARD_ERR_PAYLOAD_MALFORMED before any of
 *                it is parsed.
 * out:           buffer to receive the recovered 32-byte DEK. May be the
 *                same buffer as `wrapped` (or overlap it): `wrapped` is
 *                read in full before anything is written to `out`. Every
 *                failure zeroes `out`, so an in-place unwrap that fails --
 *                for a reason that will pass, too: a provider briefly
 *                unavailable -- has wiped the payload. Unwrap in place
 *                only from a copy, or where the payload can be read again.
 * out_len:       in: capacity of `out` in bytes.
 *                out: on HKDFGUARD_OK, always HKDFGUARD_DEK_LEN (32).
 *                     on HKDFGUARD_ERR_BUFFER_TOO_SMALL, the required
 *                     capacity (HKDFGUARD_DEK_LEN), reported before the
 *                     payload is even parsed -- no provider is reached.
 *
 * On ANY non-OK return -- including HKDFGUARD_ERR_INTERNAL_ERROR -- every
 * byte of the caller's originally-declared `out` capacity is zeroed before
 * returning, so no partial or stale key material is ever left in `out`.
 * The one exception is `out_len == NULL`: with no declared capacity there
 * is nothing that can safely be written, so `out` is left untouched.
 *
 * DEK age: when the policy's [payloads] table sets max_age_seconds, a DEK
 * whose payload says it was created (dek_created_at, set by the library on
 * the DEK's first wrap) longer ago than that returns
 * HKDFGUARD_ERR_PAYLOAD_EXPIRED, after the payload authenticates and
 * before anything is written to `out`. While either [payloads] limit is
 * set, so does a payload dated more than 300 seconds ahead of this host's
 * clock. encrypt_max_age_seconds can't apply here -- the library doesn't
 * know what the DEK will be used for -- so a caller that encrypts with an
 * unwrapped DEK must apply it itself. Secret payloads are never limited.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_unwrap_dek(
    const char* service,
    const uint8_t* wrapped,
    int wrapped_len,
    uint8_t* out,
    int* out_len);

/*
 * Re-wraps a DEK payload under the service's current KEK: for KEK
 * rotation and provider migration. The DEK never leaves the library: it is
 * unwrapped into protected memory (locked as the policy's
 * session.require_locked_memory requires, excluded from core dumps,
 * between guard pages), wrapped again there with a new salt and nonce, and
 * wiped before the call returns. The new payload opens to the same DEK and
 * keeps the original's dek_created_at: re-wrapping does not make a DEK
 * younger, and it is not DEK rotation. Re-wrapping under the KEK that
 * already wraps the payload is allowed, and pointless. After re-wrapping
 * every payload, retiring the old KEK makes the old payloads stop opening.
 *
 * service:      the service the payload was wrapped for, as for
 *                hkdfguard_unwrap_dek. The new payload is wrapped under the
 *                KEK this service resolves to now, chosen as
 *                hkdfguard_wrap_dek chooses one.
 * payload, payload_len:
 *                the payload, 1 .. HKDFGUARD_WRAPPED_MAX_LEN bytes.
 * out:           receives the new payload. Must not overlap `payload`.
 * out_len:       in: capacity of `out`, at least HKDFGUARD_WRAPPED_MAX_LEN.
 *                out: on HKDFGUARD_OK, the new payload's exact length; on
 *                HKDFGUARD_ERR_BUFFER_TOO_SMALL, HKDFGUARD_WRAPPED_MAX_LEN.
 *
 * Checks, in this order:
 *   1. payload NULL, payload_len < 1, out_len NULL, a negative capacity,
 *      out NULL with a positive capacity, or out overlapping payload:
 *      HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written.
 *   2. the service: HKDFGUARD_ERR_INVALID_SERVICE_NAME.
 *   3. capacity below HKDFGUARD_WRAPPED_MAX_LEN:
 *      HKDFGUARD_ERR_BUFFER_TOO_SMALL. Nothing is parsed and no provider
 *      is reached.
 *   4. payload_len over HKDFGUARD_WRAPPED_MAX_LEN, or a payload that fails
 *      hkdfguard_unwrap_dek's structural checks:
 *      HKDFGUARD_ERR_PAYLOAD_MALFORMED or HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED.
 *   5. the policy: HKDFGUARD_ERR_POLICY_INVALID.
 *   6. the unwrap, with every check hkdfguard_unwrap_dek makes; its codes
 *      unchanged. HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED when the memory
 *      can't be locked and the policy requires it.
 *   7. the policy's [payloads] max_age_seconds, and the future-date rule:
 *      HKDFGUARD_ERR_PAYLOAD_EXPIRED. encrypt_max_age_seconds does not
 *      apply: a DEK too old to encrypt can still be re-wrapped.
 *   8. the wrap, with hkdfguard_wrap_dek's provider selection and checks;
 *      its codes unchanged (HKDFGUARD_ERR_KEK_NOT_FOUND with no KEK).
 * On any failure after step 3, every byte of `out`'s capacity is zeroed.
 * Success is audited as event 1016; failures as the matching unwrap or
 * wrap failure, with op=hkdfguard_rewrap_dek.
 */
int hkdfguard_rewrap_dek(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    uint8_t* out,
    int* out_len);

/*
 * Generates a fresh, cryptographically random 32-byte DEK and immediately
 * wraps it under the persistent KEK identified by `service`, in one call --
 * for callers that want a brand new Ephemeral Data Protection Key without
 * having to source their own randomness.
 *
 * The newly generated plaintext DEK never crosses this ABI boundary: it is
 * zeroed internally the instant it has been wrapped, before this function
 * returns. To recover it later, unwrap the resulting payload via
 * hkdfguard_unwrap_dek, passing the same `service`.
 *
 * service:  see hkdfguard_wrap_dek.
 * out:      as for hkdfguard_wrap_dek.
 * out_len:  as for hkdfguard_wrap_dek. A DEK generated by a call that
 *           returns HKDFGUARD_ERR_BUFFER_TOO_SMALL is discarded; the retry
 *           generates a new one. Use a buffer of HKDFGUARD_WRAPPED_MAX_LEN
 *           bytes to never need a retry.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_generate_and_wrap_dek(
    const char* service,
    uint8_t* out,
    int* out_len);

/*
 * Wraps a secret -- a password, such as a certificate's or a vault's -- of
 * 1..=256 bytes under the persistent KEK identified by `service`, bound to
 * the secret name `secret_name`.
 *
 * The wrapping key is derived from the KEK under the SP 800-108 label
 * "hkdfguard-secret-v1/" followed by `secret_name`, instead of the DEK
 * functions' "hkdfguard-wrap-v1". So the payload opens only through
 * hkdfguard_unwrap_secret with the same `service` and the same
 * `secret_name`: never through hkdfguard_unwrap_dek, and never as a secret
 * of another name. The name is not stored in the payload; supply it again
 * to unwrap.
 *
 * service:      see hkdfguard_wrap_dek.
 * secret_name:  NUL-terminated, 1..=HKDFGUARD_SECRET_NAME_MAX_LEN bytes of
 *               lowercase ASCII letters, digits, '.', '_' and '-' -- e.g.
 *               "vault.password", "ssl.certificate". Not normalized:
 *               anything else, uppercase included, returns
 *               HKDFGUARD_ERR_INVALID_ARGUMENT.
 * secret:       pointer to `secret_len` bytes to wrap. Binary-safe; a
 *               password needs no NUL terminator.
 * secret_len:   1..=HKDFGUARD_SECRET_MAX_LEN; anything else returns
 *               HKDFGUARD_ERR_INVALID_ARGUMENT.
 * out, out_len: as for hkdfguard_wrap_dek, with
 *               HKDFGUARD_SECRET_WRAPPED_MAX_LEN as the capacity that
 *               always fits (and the one a too-small capacity is answered
 *               with, without reaching a provider).
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_wrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* secret,
    int secret_len,
    uint8_t* out,
    int* out_len);

/*
 * Unwraps a payload produced by hkdfguard_wrap_secret for the same
 * `service` and `secret_name`, recovering the secret.
 *
 * Errors are those of hkdfguard_unwrap_dek. A `secret_name` (or `service`)
 * other than the one used to wrap returns HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED,
 * indistinguishable from tampering; a payload from hkdfguard_wrap_dek
 * returns HKDFGUARD_ERR_PAYLOAD_MALFORMED.
 *
 * service, secret_name: as for hkdfguard_wrap_secret.
 * wrapped:       pointer to the wrapped payload bytes.
 * wrapped_len:   length of `wrapped` in bytes. Above
 *                HKDFGUARD_SECRET_WRAPPED_MAX_LEN, refused with
 *                HKDFGUARD_ERR_PAYLOAD_MALFORMED before any of it is parsed.
 * out:           buffer to receive the secret. NOT NUL-terminated: use
 *                *out_len. May be the same buffer as `wrapped`.
 * out_len:       in: capacity of `out`, which must be at least
 *                     HKDFGUARD_SECRET_MAX_LEN (256) -- the secret's length
 *                     isn't known until it is decrypted. A smaller capacity
 *                     returns HKDFGUARD_ERR_BUFFER_TOO_SMALL with *out_len
 *                     set to HKDFGUARD_SECRET_MAX_LEN, before any provider
 *                     is reached.
 *                out: on HKDFGUARD_OK, the secret's length.
 *
 * On ANY non-OK return, every byte of the caller's originally-declared
 * `out` capacity is zeroed, exactly as for hkdfguard_unwrap_dek. Zero the
 * secret yourself once you are done with it.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
int hkdfguard_unwrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* wrapped,
    int wrapped_len,
    uint8_t* out,
    int* out_len);

/* Values of hkdfguard_security_model's *out_model: the Windows build's. */
#define HKDFGUARD_SECURITY_MODEL_PRODUCTION 0
#define HKDFGUARD_SECURITY_MODEL_DEVELOPER  1

/*
 * Reports the security model in force and whether this process may persist
 * key files under it. The Windows build has the same function.
 *
 * The model is the top-level policy setting
 *
 *     security_model = "production"   # or "developer"
 *
 * in /etc/hkdfguard/policy.toml. A policy that doesn't set it means
 * HKDFGUARD_SECURITY_MODEL_PRODUCTION: this is a production install
 * unless an administrator says otherwise. Any other value makes the policy
 * invalid, and every call fails with HKDFGUARD_ERR_POLICY_INVALID -- as
 * every call does when there is no policy file at all: one is required,
 * so that a file that never arrived (an unmounted volume, an image built
 * without it) is an error and not a silent return to defaults. It
 * decides:
 *
 *   Who may create or retire a KEK. Production: root (see
 *     hkdfguard_create_kek). Developer: anyone who can reach the provider.
 *   Whose key files hkdfguard_open_file trusts. Production: root and the
 *     deployers -- direct members of the group hkdfguard-deployers (the
 *     packages create it) and of each group the policy lists in
 *     `deployer_groups = ["..."]` (none of them over-broad) -- and a
 *     deployer group may hold write access to a key file or its folders.
 *     The calling account is trusted only if it is a deployer itself, so an
 *     application that unwraps, and wraps ephemeral keys in memory, cannot
 *     persist a key file its own service would accept. Developer: root and
 *     the calling user, and no group (the rule before security models).
 *
 * Wrapping and unwrapping are the same in both models: any process the
 * provider lets use the KEK may do either, in memory.
 *
 * out_model               - receives HKDFGUARD_SECURITY_MODEL_*.
 * out_may_write_key_files - receives 1 if a key file written by this
 *                           process (owned by its effective uid) would be
 *                           trusted under that model, else 0.
 *
 * Returns HKDFGUARD_OK; HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL pointer;
 * HKDFGUARD_ERR_POLICY_INVALID if the policy can't be used; or
 * HKDFGUARD_ERR_LINUX_GROUP_INVALID for a deployer group that doesn't
 * exist, is over-broad (root, users, wheel, sudo, adm, staff, ...), or
 * can't be looked up. Both outputs are left unchanged on failure.
 */
int hkdfguard_security_model(
    int* out_model,
    int* out_may_write_key_files);

/*
 * Whether hkdfguard_open_file, under the security model in force (see
 * hkdfguard_security_model), trusts `principal` -- "uid:<n>" for a user,
 * "gid:<n>" for a group, <n> in decimal -- to own a key file or a folder
 * above one (a uid), or to hold write access to one through its group (a
 * gid). Lets a tool that prepares or writes key files check a folder
 * against the exact rule the library reads by. The Windows build's
 * function of the same name takes a SID string instead.
 *
 * Returns HKDFGUARD_OK with *out_trusted set to 1 or 0;
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL pointer or a string of any
 * other form; or HKDFGUARD_ERR_POLICY_INVALID /
 * HKDFGUARD_ERR_LINUX_GROUP_INVALID as hkdfguard_security_model.
 * *out_trusted is left unchanged on failure.
 */
int hkdfguard_key_file_principal_trusted(
    const char* principal,
    int* out_trusted);

/*
 * Reads a wrapped-key file -- one written by `hkdfguard wrap`,
 * or the output of hkdfguard_wrap_dek saved as-is -- into `out`, exactly as
 * stored, after checking that it is a complete, well-formed wrapped DEK.
 * Never unwraps: nothing is decrypted, no provider is reached and no KEK is
 * opened, so this needs only read access to the file. Pass the result to
 * hkdfguard_unwrap_dek.
 *
 * path:     NUL-terminated path, at most PATH_MAX (4096) bytes including the
 *           terminator. Symlinks are followed. Must name a regular file:
 *           directories, FIFOs and devices are refused before anything is
 *           read (a FIFO never blocks the call). The file must be owned by
 *           someone the security model trusts -- under the production
 *           model (the default), root or a deployer; under the developer
 *           model, root or the calling user (see hkdfguard_security_model)
 *           -- and must not be writable by anyone else: not by others, and
 *           by its group only if that is a deployer group (production
 *           only). HKDFGUARD_ERR_FILE_UNTRUSTED otherwise: a
 *           wrapped DEK is ciphertext, but someone who can replace the file
 *           and can wrap under the service's KEK could plant a DEK they
 *           know. The same goes for every directory that decides what
 *           `path` names -- each one it passes through, and each one a
 *           symlink along the way lives in, each up to `/`: owned by
 *           someone trusted, and not writable by anyone else
 *           -- sticky or not, at any level: a key file anywhere under
 *           /tmp, /var/tmp, /dev/shm or any other sticky, world-writable
 *           directory is refused, however private the directories beneath
 *           it; HKDFGUARD_ERR_FILE_UNTRUSTED otherwise. A sticky directory
 *           on a read-only mount counts as unwritable, so a Kubernetes
 *           Secret or projected volume (1777, read-only) passes; a plain
 *           ConfigMap volume (0777, not sticky) does not. The CLI writes
 *           key files 0600, and refuses to write one into a folder this
 *           check would refuse -- or at all, under
 *           the production model, unless it runs as root or a deployer.
 *           And the file's real path -- every symlink resolved -- must lie
 *           beneath a folder the policy allows key files in
 *           (key_files.roots; by default /etc/hkdfguard/keys and
 *           /var/lib/hkdfguard/keys), at any depth:
 *           HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS otherwise, decided before the
 *           file is opened. A symlink inside a root that leads out of
 *           every root is refused. The checks above come first: a file
 *           someone else could have replaced is HKDFGUARD_ERR_FILE_UNTRUSTED
 *           wherever it is.
 * out:      buffer to receive the wrapped payload. May be NULL only if
 *           *out_len is 0 (to probe the size).
 * out_len:  in: capacity of `out` in bytes.
 *           out: on HKDFGUARD_OK, the number of bytes read (the file's
 *                length, 140..=HKDFGUARD_WRAPPED_MAX_LEN).
 *                on HKDFGUARD_ERR_BUFFER_TOO_SMALL, a capacity to retry
 *                with: HKDFGUARD_WRAPPED_MAX_LEN for a capacity too small
 *                for any payload (answered without opening the file),
 *                otherwise the file's exact length.
 *                Left unchanged on every other failure, as with
 *                hkdfguard_wrap_dek and hkdfguard_unwrap_dek.
 *           A buffer of HKDFGUARD_WRAPPED_MAX_LEN bytes always fits.
 *
 * The file's length is checked against the payload's own header (the
 * header declares the payload's exact length):
 *   HKDFGUARD_ERR_FILE_PLAINTEXT_KEY - the file is 32 bytes (the size of an
 *       UNWRAPPED DEK), or is 32 raw bytes followed by one line ending (LF
 *       or CRLF: 33 bytes ending in LF, or 34 ending in CR LF), or is 32
 *       bytes written as text -- base64 (standard
 *       or URL-safe, padded or not; the CLI's DEK input is standard base64)
 *       or hex -- with any surrounding whitespace. Most likely the plaintext key
 *       saved where its wrapped form belongs: treat it as a key exposure. A
 *       32-byte file is refused from its size alone, normally without being
 *       read (one rewritten mid-call is read, then refused on its contents).
 *   HKDFGUARD_ERR_FILE_TOO_SHORT - shorter than the smallest wrapped DEK, or
 *       than its header declares (e.g. a truncated copy). Includes empty.
 *   HKDFGUARD_ERR_FILE_TOO_LONG - longer than HKDFGUARD_WRAPPED_MAX_LEN, or
 *       than its header declares (e.g. data appended).
 *   HKDFGUARD_ERR_FILE_MALFORMED - an unknown version or provider, or a
 *       key-id or ciphertext length no wrap produces.
 * HKDFGUARD_ERR_FILE_NOT_FOUND, HKDFGUARD_ERR_FILE_ACCESS_DENIED (the OS
 * refused the open, e.g. EACCES) and HKDFGUARD_ERR_FILE_IO report why the
 * file couldn't be opened or read; HKDFGUARD_ERR_FILE_UNTRUSTED, that it
 * could be, but failed the ownership/permission checks above;
 * HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, that it is not where the policy allows
 * key files (it was not opened).
 * HKDFGUARD_ERR_POLICY_INVALID and HKDFGUARD_ERR_LINUX_GROUP_INVALID, that
 * whose files to trust can't be decided (see hkdfguard_security_model).
 *
 * On any failure, every byte of the caller's declared `out` capacity is
 * zeroed (unless `out_len` is NULL: then nothing is written).
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code --
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL or empty `path`, a `path` with
 * no terminator within PATH_MAX bytes, a NULL `out_len`, a negative
 * capacity, or a NULL `out` with a positive capacity.
 */
int hkdfguard_open_file(
    const char* path,
    uint8_t* out,
    int* out_len);

/*
 * hkdfguard_open_file, for a file holding a payload from
 * hkdfguard_wrap_secret -- as `hkdfguard protect --key-file-path` writes.
 * Reading it never unwraps it: pass the bytes to hkdfguard_unwrap_secret.
 *
 * The same ownership, permission, directory and key_files.roots checks as
 * hkdfguard_open_file, and the same status codes, with these differences:
 *   - sizes: HKDFGUARD_SECRET_WRAPPED_MAX_LEN is the capacity that always
 *     fits, and the one a too-small capacity is answered with;
 *   - no HKDFGUARD_ERR_FILE_PLAINTEXT_KEY: a secret has no fixed form to
 *     recognise. A secret saved unwrapped is shorter than any secret
 *     payload, so it is HKDFGUARD_ERR_FILE_TOO_SHORT; if that is what the
 *     file holds, treat the secret as exposed;
 *   - a wrapped DEK file is HKDFGUARD_ERR_FILE_TOO_SHORT or
 *     HKDFGUARD_ERR_FILE_MALFORMED, as a secret file is for
 *     hkdfguard_open_file.
 */
int hkdfguard_open_secret_file(
    const char* path,
    uint8_t* out,
    int* out_len);

/* ======================================================================
 * Encrypt and decrypt (spec: docs/specs/aead-sessions-v1.md; ADR-0003)
 *
 * hkdfguard_encrypt and hkdfguard_decrypt encrypt and decrypt caller data
 * with the DEK in a key file. The first call for a (service, key file
 * path) pair reads the key file with every check hkdfguard_open_file
 * makes, reveals its DEK as hkdfguard_unwrap_dek would -- the same
 * provider walk, KEK fingerprint check and policy rules -- into locked,
 * dump-excluded, fork-wiped memory, and keeps it there. Later calls with
 * the same pair reuse it without reading the file or reaching a provider.
 * The DEK never crosses this ABI, and the KEK never leaves its provider.
 *
 * The library holds that cached DEK (a "session") on its own: there is no
 * handle, and nothing to open or close. Its behaviour is set by the
 * policy's [session] table:
 *   - every refresh_seconds (default 60) a background thread re-reads the
 *     key file and re-reveals the DEK, re-checking the KEK and the policy;
 *   - after max_refresh_failures (default 3) consecutive failures, the keys
 *     are wiped and calls return HKDFGUARD_ERR_SESSION_SUSPENDED until a
 *     refresh succeeds. Independently of that thread, a call finds a
 *     session whose last successful reveal is older than
 *     refresh_seconds * (max_refresh_failures + 1) on the boot clock
 *     (CLOCK_BOOTTIME, which counts suspend) suspended, so a starved thread
 *     or a sleeping machine never extends a key's life;
 *   - a key file whose contents change ends the session; the next call
 *     reveals the new DEK;
 *   - a session unused for idle_seconds (default 900) is wiped; the next
 *     call reveals it again;
 *   - a process holds at most max_sessions (default 8) of them.
 * A session is identified by the caller's identity (effective uid, effective
 * gid and supplementary groups), the service and the path exactly as passed:
 * two spellings of one file are two sessions, so use one spelling. A
 * relative path is one session per working directory: after chdir() the
 * same spelling names another file, and opens that file's own session. A call
 * made under other credentials never uses another identity's session: it
 * opens its own, with every check made for it. The refresher runs with the
 * process's credentials, so after a process changes them, the sessions it
 * opened before stop refreshing and are suspended within
 * refresh_seconds * (max_refresh_failures + 1). Per-thread credential
 * changes made with raw system calls (setfsuid, a per-thread setresuid)
 * are not supported with these calls.
 *
 * Once a process has encrypted or decrypted, the library's own threads run
 * its code, so the shared library is linked with -z nodelete: dlclose
 * never unmaps it. That flag is the shared library's own. A shared object
 * of yours that links libhkdfguard.a into itself, and may be dlclose()d,
 * must be linked with -Wl,-z,nodelete as well, or those threads are left
 * running unmapped code.
 *
 * Values are bare base64 (the standard alphabet, padded, as .NET's
 * Convert.ToBase64String writes it) of nonce(12) | ciphertext | tag(16),
 * the format the .NET, Go, Java, Node and Python ports write inside
 * "enc::v<n>::<base64>". The enc::v<n>:: prefix is the caller's: it is
 * never written, and never accepted. Nothing in a value records which
 * algorithm made it, so both calls name it:
 *   HKDFGUARD_AEAD_AES_256_GCM        keyed by the DEK itself: exactly the
 *                                     ports' format, both ways;
 *   HKDFGUARD_AEAD_CHACHA20_POLY1305  keyed by a subkey derived from the
 *                                     DEK.
 * A value decrypted under the wrong algorithm fails authentication.
 *
 * Buffer conventions, shared by both calls (as unwrap's):
 *   - `out_len` is in/out: in, the capacity of `out` (negative is
 *     HKDFGUARD_ERR_INVALID_ARGUMENT); on HKDFGUARD_ERR_BUFFER_TOO_SMALL,
 *     the exact capacity needed. Sizes depend only on the arguments, so a
 *     size probe (`out` NULL, capacity 0) never reads the key file.
 *   - `out` may be NULL only with a capacity of 0. Every other pointer may
 *     be NULL only when its length is 0; `service` and `key_file_path`
 *     never.
 *   - `out` must not overlap `aad`, `plaintext` or `value`: an overlap is
 *     HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written.
 *   - On any failure other than HKDFGUARD_ERR_BUFFER_TOO_SMALL, every byte
 *     of the declared capacity of `out` is zeroed (when `out` and `out_len`
 *     are non-NULL and the capacity is not negative). A failed tag check
 *     therefore never leaves plaintext in `out`.
 *   - Inputs are never modified. Wiping the caller's own plaintext is the
 *     caller's job.
 *
 * Both calls are safe from any thread, concurrently, with the same key
 * file or different ones. In a child created with fork(), the parent's
 * sessions are never used: the child's first call reveals its own.
 *
 * On the call that opens a session, either function can also return any
 * code hkdfguard_open_file returns for the key file, and any code
 * hkdfguard_unwrap_dek returns for its payload, with the same meaning;
 * HKDFGUARD_ERR_SESSION_LIMIT_REACHED; or
 * HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED when the keys can't be locked in
 * RAM (RLIMIT_MEMLOCK) and the policy's require_locked_memory is true (the
 * default), or use_secretmem is set and memfd_secret isn't available.
 *
 * DEK age. The policy's [payloads] table can limit how old a DEK may be,
 * from its payload's dek_created_at (when it was first wrapped), on the
 * host's wall clock. Past max_age_seconds, every call returns
 * HKDFGUARD_ERR_PAYLOAD_EXPIRED: an open session is ended (its keys wiped)
 * by the first call past the limit, and opening one is refused, so an
 * expired DEK is never cached. Past encrypt_max_age_seconds, encrypt
 * returns HKDFGUARD_ERR_KEY_ROTATION_REQUIRED and decrypt still works:
 * encrypt with a new DEK. While either limit is set, a payload dated more
 * than 300 seconds ahead is refused as expired. A policy change reaches an
 * open session at its next refresh. Refusals are audited as event 2014.
 * ====================================================================== */

/* hkdfguard_encrypt / hkdfguard_decrypt `algorithm`. */
#define HKDFGUARD_AEAD_AES_256_GCM         1  /* keyed by the DEK: the .NET ports' format */
#define HKDFGUARD_AEAD_CHACHA20_POLY1305   2  /* keyed by a subkey derived from the DEK */

/* nonce(12) + tag(16): a decoded value is this much longer than its plaintext. */
#define HKDFGUARD_AEAD_OVERHEAD            28

/* Largest plaintext hkdfguard_encrypt takes: its value, with the NUL, still fits an int. */
#define HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN   1610612705

/* Characters in the value of an n-byte plaintext, not counting the NUL.
 * hkdfguard_encrypt needs HKDFGUARD_AEAD_VALUE_LEN(n) + 1 bytes of `out`. */
#define HKDFGUARD_AEAD_VALUE_LEN(n)        (4 * (((n) + HKDFGUARD_AEAD_OVERHEAD + 2) / 3))

/*
 * Encrypts `plaintext` with the DEK in `key_file_path` under a fresh
 * random nonce, authenticating `aad` with it, and writes the value as
 * NUL-terminated base64.
 *
 * service:        as for hkdfguard_unwrap_dek: the service the key file's
 *                 DEK was wrapped for.
 * key_file_path:  NUL-terminated path of the key file. Read with
 *                 hkdfguard_open_file's checks on the first call only.
 * algorithm:      HKDFGUARD_AEAD_AES_256_GCM or
 *                 HKDFGUARD_AEAD_CHACHA20_POLY1305.
 * aad, aad_len:   associated data (may be empty); decrypt must be given
 *                 the same bytes. The ports bind
 *                 "HkdfGuard.EncryptedConfiguration:" + NAME.
 * plaintext, plaintext_len:
 *                 0 .. HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN bytes.
 * out, out_len:   receives HKDFGUARD_AEAD_VALUE_LEN(plaintext_len)
 *                 characters and a NUL, so needs that + 1 bytes. On
 *                 HKDFGUARD_OK, *out_len is the character count without
 *                 the NUL.
 *
 * Checks, in this order: arguments (HKDFGUARD_ERR_INVALID_ARGUMENT, which
 * includes plaintext_len over the maximum); the algorithm
 * (HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED); the service
 * (HKDFGUARD_ERR_INVALID_SERVICE_NAME); capacity
 * (HKDFGUARD_ERR_BUFFER_TOO_SMALL); the session (see above); suspension or
 * hard expiry (HKDFGUARD_ERR_SESSION_SUSPENDED); the DEK's age
 * (HKDFGUARD_ERR_PAYLOAD_EXPIRED, then HKDFGUARD_ERR_KEY_ROTATION_REQUIRED;
 * see above); the key's encryption
 * budget (HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED). The budget is 2^31
 * encryptions per key and algorithm per process. A count that has reached
 * 2^16 is kept until the process ends; a lower one ends with the key's last
 * session. Rotate the DEK to reset it. An RNG or cipher failure is
 * HKDFGUARD_ERR_CRYPTO_ERROR.
 */
int hkdfguard_encrypt(
    const char* service,
    const char* key_file_path,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const uint8_t* plaintext,
    int plaintext_len,
    char* out,
    int* out_len);

/*
 * Decrypts a value hkdfguard_encrypt wrote -- or a port wrote, without its
 * enc::v<n>:: prefix -- under the DEK in `key_file_path`.
 *
 * service, key_file_path, algorithm, aad, aad_len:  as for encrypt; the
 *                 same algorithm and AAD the value was encrypted with.
 * value, value_len:
 *                 value_len characters of base64; no NUL needed. Anything
 *                 but strict, padded, standard base64 -- whitespace, a line
 *                 ending, the URL-safe alphabet, a prefix -- or fewer than
 *                 28 decoded bytes is HKDFGUARD_ERR_CIPHERTEXT_MALFORMED,
 *                 reported before the key file is read.
 * out, out_len:   receives the plaintext: decoded length - 28 bytes.
 *
 * Checks, in this order: arguments; the algorithm; the service; the value
 * (HKDFGUARD_ERR_CIPHERTEXT_MALFORMED); capacity; the session; suspension
 * or hard expiry; the DEK's age (HKDFGUARD_ERR_PAYLOAD_EXPIRED); the tag (HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED: tampered,
 * wrong AAD, wrong algorithm, or another DEK). Authentication failures are
 * audited as event 2011, at most once a minute per key file after the
 * first. Never uses encryption budget.
 */
int hkdfguard_decrypt(
    const char* service,
    const char* key_file_path,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const char* value,
    int value_len,
    uint8_t* out,
    int* out_len);

/* ======================================================================
 * Encrypt and decrypt with a wrapped key (spec: docs/specs/aead-sessions-v1.md
 * section 16; ADR-0005). First in 0.9.4.
 *
 * hkdfguard_encrypt_wrapped and hkdfguard_decrypt_wrapped are
 * hkdfguard_encrypt and hkdfguard_decrypt with the key passed as a payload
 * -- a wrapped DEK, as hkdfguard_generate_and_wrap_dek or
 * hkdfguard_wrap_dek returned it -- in place of a key file path. Use them
 * for keys an application keeps in memory rather than on disk: generate a
 * payload, encrypt and decrypt with it, and make a new one to rotate.
 *
 * The payload is the key. It is not secret: it opens only through this
 * service's KEK, on this host, with every check hkdfguard_unwrap_dek
 * makes. But anyone on this host who can call the library as you, and has
 * a copy of the payload, can decrypt what it encrypted, for as long as the
 * KEK exists. Data encrypted under a payload kept only in memory is gone
 * when every copy of the payload is; a payload written anywhere keeps it
 * recoverable. For keys that must end with the process, use a service
 * whose KEK is the ephemeral provider's.
 *
 * Everything said above of hkdfguard_encrypt and hkdfguard_decrypt holds
 * -- the value format, the algorithms, the buffer conventions, sessions,
 * refresh, suspension, idle eviction, fork, the encryption budget -- with
 * these differences:
 *   - A session is identified by the caller's identity, the service and the
 *     payload's bytes, all of them. A copy of the payload in another buffer
 *     finds the same session. Two payloads of one DEK (re-wrapped, or
 *     wrapped under a rotated KEK) are two sessions, which share the DEK's
 *     encryption budget, as does a key file holding either.
 *   - A refresh reveals the stored payload again, re-checking the KEK and
 *     the policy: a revoked KEK suspends the session within
 *     refresh_seconds * (max_refresh_failures + 1). It reads no file, and
 *     the key never changes under a session.
 *   - A process holds at most max_wrapped_sessions (default 16, at most
 *     256) wrapped-key sessions, counted apart from max_sessions.
 *   - The library keeps its own copy of the payload: the caller may free
 *     or reuse its buffer as soon as a call returns. The caller's buffer is
 *     never written. `out` must not overlap `payload`
 *     (HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written).
 *   - A value encrypted here decrypts with hkdfguard_decrypt given a key
 *     file holding the same DEK, and the reverse.
 *   - The codes hkdfguard_open_file returns for a key file do not apply.
 *     In their place, on the call that opens a session, come the payload's
 *     codes from hkdfguard_unwrap_dek, with its meanings:
 *     HKDFGUARD_ERR_PAYLOAD_MALFORMED, HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED,
 *     HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH (a payload made under another
 *     KEK: the wrong service, or a KEK since rotated) and
 *     HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED (a tampered payload). A failed open
 *     caches nothing; the next call tries again.
 *
 * Ending a session is not destroying a key: release, idle eviction and
 * fork wipe the cached DEK, and the next call with the payload reveals it
 * again. Rotation is the caller's: make a new payload with
 * hkdfguard_generate_and_wrap_dek, encrypt with it, keep the old one for as
 * long as its values must decrypt, and release it when they needn't.
 * HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED and
 * HKDFGUARD_ERR_KEY_ROTATION_REQUIRED mean: make a new payload. The age
 * limits apply as they do to key files (see hkdfguard_encrypt above).
 * ====================================================================== */

/*
 * hkdfguard_encrypt with the DEK in `payload`.
 *
 * service:        the service the payload was wrapped for.
 * payload, payload_len:
 *                 the wrapped DEK, 1 .. HKDFGUARD_WRAPPED_MAX_LEN bytes;
 *                 never NULL. A longer one is HKDFGUARD_ERR_PAYLOAD_MALFORMED,
 *                 unread.
 * algorithm, aad, aad_len, plaintext, plaintext_len, out, out_len:
 *                 as for hkdfguard_encrypt.
 *
 * Checks, in this order: arguments (HKDFGUARD_ERR_INVALID_ARGUMENT); the
 * algorithm; the service; the payload's length
 * (HKDFGUARD_ERR_PAYLOAD_MALFORMED); capacity (a size probe opens no
 * session); the session; suspension or hard expiry; the DEK's age; the
 * encryption budget.
 */
int hkdfguard_encrypt_wrapped(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const uint8_t* plaintext,
    int plaintext_len,
    char* out,
    int* out_len);

/*
 * hkdfguard_decrypt with the DEK in `payload`.
 *
 * service, payload, payload_len:  as for hkdfguard_encrypt_wrapped.
 * algorithm, aad, aad_len, value, value_len, out, out_len:
 *                 as for hkdfguard_decrypt.
 *
 * Checks, in this order: arguments; the algorithm; the service; the
 * payload's length; the value (a malformed value opens no session);
 * capacity; the session; suspension or hard expiry; the DEK's age
 * (HKDFGUARD_ERR_PAYLOAD_EXPIRED); the tag
 * (HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED, audited as event 2011). Never
 * uses encryption budget.
 */
int hkdfguard_decrypt_wrapped(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const char* value,
    int value_len,
    uint8_t* out,
    int* out_len);

/*
 * Ends the calling identity's session for (service, payload), if there is
 * one: its keys are wiped now, after the encrypt and decrypt calls already
 * using it return, instead of at its idle timeout. Never waits for a
 * refresh, reads the policy or reaches a provider. The key is not
 * destroyed: a later call with the payload opens a new session.
 *
 * Returns HKDFGUARD_OK, also when there was no session (releasing twice,
 * or a payload never used); HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL
 * payload or payload_len < 1; HKDFGUARD_ERR_INVALID_SERVICE_NAME;
 * HKDFGUARD_ERR_PAYLOAD_MALFORMED for payload_len over
 * HKDFGUARD_WRAPPED_MAX_LEN. Another identity's session for the same
 * payload is never ended.
 */
int hkdfguard_wrapped_key_release(
    const char* service,
    const uint8_t* payload,
    int payload_len);

#ifdef __cplusplus
}
#endif

#endif /* HKDFGUARD_H */
