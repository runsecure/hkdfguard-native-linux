# Troubleshooting HKDFGuard

- [First: find out why](#first-find-out-why)
- [Every call fails: the policy is refused (-9)](#every-call-fails-the-policy-is-refused--9)
- [No provider is available (-3)](#no-provider-is-available--3)
- [A provider is failing (-4)](#a-provider-is-failing--4)
- [No KEK for the service (-17)](#no-kek-for-the-service--17)
- [Fingerprint mismatch (-16)](#fingerprint-mismatch--16)
- [Unwrap fails authentication (-11)](#unwrap-fails-authentication--11)
- [Unwrap says the payload is malformed or unsupported (-10, -12)](#unwrap-says-the-payload-is-malformed-or-unsupported--10--12)
- [The key file is refused as untrusted (-39)](#the-key-file-is-refused-as-untrusted--39)
- [The key file is outside the allowed folders (-40)](#the-key-file-is-outside-the-allowed-folders--40)
- [Envelope delivery (-128 to -139)](#envelope-delivery--128-to--139)
- [Other problems](#other-problems)

## First: find out why

The library returns only a status code to your application; it doesn't print
its reasons. The CLI does print them, so run it **as the service's user**, for the
same service name:

```sh
sudo -u orders hkdfguard provision -sn com.company.orders
```

`sudo -u` runs it with the groups that account belongs to, so it sees what
the application sees.

The output names the provider, the service and the exact reason.

Every failure worth an administrator's attention is also in the audit trail,
with the caller and service, whatever process hit it:
`journalctl -t hkdfguard` (or `grep hkdfguard /var/log/secure` or
`/var/log/auth.log`). Event IDs are listed in the README, "Audit trail".

The library re-reads `/etc/hkdfguard/policy.toml` on every call, so after
fixing the policy or a file, just try again. Nothing needs restarting.

## Every call fails: the policy is refused (-9)

`HKDFGUARD_ERR_POLICY_INVALID` means the policy file is missing, or can't
be trusted or parsed, and then **every** call fails. The library never
falls back to defaults.

| Message contains | Cause | Fix |
|---|---|---|
| `does not exist, and a policy file is required` | There is no `/etc/hkdfguard/policy.toml`: it was never installed, or the volume or ConfigMap that carries it isn't mounted in this container | Install one (`sudo install -m 0644 -o root -g root /usr/share/hkdfguard/policy.toml.example /etc/hkdfguard/policy.toml`), or fix the mount. The shortest valid policy is `[selection]` / `mode = "prefer"` |
| `it is on a FUSE filesystem served by uid ...` | The file (policy, secret, PIN, key file) is on a FUSE mount that a non-root user's process serves, which can report any owner, mode and contents | Put the file on a filesystem root controls. A FUSE mount made by root (`user_id=0` in `/proc/self/mountinfo`) and virtiofs are accepted |
| `the account databases can't be trusted (...)` (a warning), then deployers' key files are refused as `FILE_UNTRUSTED` | `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf` or `/etc` is not root's alone (often an image that makes `/etc/passwd` group-writable for an arbitrary uid), so whoever can write it could make themselves a deployer, and nobody counts as one | Make each `root:root` and not writable by group or others (`chmod go-w`), with no ACL entry granting write. If the image needs to add its runtime uid, do it at build time instead |
| `it is on a FUSE filesystem, and who serves it could not be read` | As above, and `/proc` isn't mounted, so the library can't tell who serves the mount | Mount `/proc`, or move the file off FUSE |
| `refusing to trust its location (directory ...: writable by group or others (mode 775) ...)` | `/etc/hkdfguard` or a directory above it can be changed by non-root users | `sudo chmod go-w <directory>`; every directory up to `/` must be root-owned and not group- or other-writable |
| `... (mode 1777; sticky, like /tmp, which is not enough) ...` | The file (policy, secret, PIN, module, key file) is somewhere under `/tmp`, `/var/tmp`, `/dev/shm` or another sticky, world-writable directory, even inside a private directory there | Move it to a directory only root (or, where allowed, the service) can write, all the way up to `/`. Sticky directories are never trusted; only a sticky directory on a read-only mount, such as a Kubernetes Secret volume, is exempt |
| `... (mode 777) ...` on a read-only Kubernetes volume | A plain `configMap:` volume or a disk-backed `emptyDir` is `0777` and not sticky, so being mounted read-only doesn't exempt it | Mount the ConfigMap through a `projected:` volume (`1777`); for an `emptyDir`, use `medium: Memory` or mount a private subdirectory |
| `a POSIX ACL entry gives user ... write access` (or `read access`) | An ACL on the file or a directory above it names someone the trust rules don't accept; `ls -l` shows only the ACL's mask | `getfacl <path>`, then remove the entry (`setfacl -x u:<user> <path>`) or the whole ACL (`setfacl -b <path>`); check directories for a default ACL (`setfacl -k`) too |
| `owned by uid ..., which is not an allowed owner` | The policy, or a directory above it, isn't owned by root | `sudo chown root:root /etc/hkdfguard/policy.toml` |
| `permissions too broad (mode ...)` | The policy is group- or other-writable | `sudo chmod 0644 /etc/hkdfguard/policy.toml` |
| `TOML parse error` | Invalid TOML. Most often a top-level key (`preferred_order`) below a `[section]`, or an unquoted service name in `[tpm.pinned_names]` | Move `preferred_order` above the first section; quote service names: `"com.company.orders" = ...` |
| `has an entry for "...", which is not a service name` | A key in `[tpm.pinned_names]`, `[tpm.auth_groups]` or a `pinned_keys` table has a character no service name can (an underscore, a hyphen, a space), so the entry could never apply | Correct the name: ASCII letters, digits and `.` only, as the application passes it |
| `unknown field` | A misspelled or misplaced setting | Check it against the [policy reference](configuration.md#policy-reference) |
| `selection.mode "require" needs a selection.provider` (or similar) | `provider` and `level` don't match the mode | `require` takes `provider`, `require-level` takes `level`, `prefer` takes neither |
| `unknown variant` ... `session_encryption` | `"auto"` or `"required"`, from before authValues | Use `"on"` (the default) or remove the line |
| `holds a key with an empty password (emptyAuth)` | A TPM key file from before authValues | Delete it and run `hkdfguard provision` again; re-wrap the DEKs |
| `pkcs11.module is set, but its PIN file ... does not exist` | PKCS#11 is configured, but the PIN file is missing, misnamed, or was removed during a rotation | Create the PIN file (root-owned, `0400`, or `root:<service-group> 0440`); or remove `pkcs11.module` to stop using PKCS#11 |
| `this service has a TPM key file (...), but this process could not open the TPM` | The service's KEK is on the TPM, but this process can't open `/dev/tpmrm0`: usually it lost `tss` membership, or the tpm2-tss device TCTI isn't installed | Restore the access (`usermod -aG tss <user>`, then restart the service); new KEKs are not created on a weaker provider meanwhile |
| `this service has a TPM key file (...), but there is no TPM device at /dev/tpmrm0` | The service's KEK is on the TPM, and the TPM device is gone: the kernel driver didn't load, the TPM or vTPM was disabled or detached, or the container was started without the device | Restore the TPM (`ls -l /dev/tpmrm0`; firmware or VM settings; pass the device into the container). If the service has moved off the TPM for good, delete its `.tpmkey` and `.tpmauth` files; DEKs wrapped under that key are then unrecoverable |
| `policy pins an external secret for this service ..., but none is mounted` | `external_secret.pinned_keys` names the service, so its KEK is an external secret, but no file for it is mounted (not yet, or no longer) | Mount the secret; or remove the service's pin if it no longer uses one |
| `the PKCS#11 session is not logged in as the user` | Something else in the process using the same PKCS#11 module logged out of the token (`C_Logout`, `C_CloseAllSessions`) during a call; the token then hides the service's key | Retry the call; stop the application logging out of a token this library is using |
| `the PKCS#11 login was interrupted during this call` | The same, but the other code logged in again before the check: the token may still have hidden the key during the search | As above |
| `could not create a private session object` (warning) | The PKCS#11 module refuses a private, non-token data object in a read-only session, which the library uses to detect a logout followed at once by a new login | Nothing to fix; on this token only that narrow case goes undetected. The plain logged-out check still applies |
| `C_Initialize failed: ... (re-initializing the module in a process forked from the one that loaded it)` | A child created with `fork()` must initialize a PKCS#11 module again, and this module refused | Use the module's own guidance for forked processes; or open PKCS#11 only after forking, or `exec` in the child |
| `TPM key file has no authValue file` | The `<service>.tpmauth` beside the key file is missing | Restore it from the backup taken with the key file. Without one the key can't be used or retired (retire confirms the fingerprint on the TPM, which needs the authValue): delete the `.tpmkey` file by hand and provision again; DEKs wrapped under the old key are lost |
| `refusing to provision a TPM key: this service has an authValue file (...) but no key file` | A `<service>.tpmauth` with no `<service>.tpmkey`: left by a key file deleted by hand or a retire that couldn't delete it, or the key file is only missing for now (a restore in progress, a directory not mounted). Provisioning never replaces an authValue file, since without it the key file opens nothing | If the key file should be there, put it back and the key works as before. If the key is gone for good, delete the `.tpmauth` file and provision again |
| `TPM authValue file ... can't be read by this process` | A service's `.tpmauth` file is readable only by root and the service's group from `tpm.auth_groups`; this service runs as an account in neither | Add `"<service>" = "<the service's group>"` under `[tpm.auth_groups]`, and `chgrp <group>` the file (or retire and provision again) |
| `tpm.auth_groups group "..." ...: an over-broad group can't be a tpm.auth_groups group` (-80) | `tpm.auth_groups` names `users`, `root`, `nogroup` or another group that covers essentially every account | Name a group only the service's accounts are in |

## No provider is available (-3)

`HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` means no provider that the policy allows is set
up on this host.

**TPM.**
- **No access to the device:** the account can't open `/dev/tpmrm0`. Add
  it to the `tss` group. Check with
  `ls -l /dev/tpmrm0` and `id <user>`.
- **No key file for the service:** a service with no key file in the key
  directory has no KEK on the TPM, so wrap and unwrap move on to the next
  provider, or fail with -17 when there is none. Run `sudo hkdfguard
  provision -sn <service>` ([configuration.md](configuration.md#tpm-20)).
  If this host has a TPM but is meant to use another provider, leave
  `"tpm2"` out of `preferred_order` in the policy (or use
  `selection.mode = "require"`), and the TPM is not opened at all.
- **tpm2-tss noise:** lines such as
  `ERROR:tcti:... Failed to open specified TCTI device file /dev/tpmrm0` come
  from tpm2-tss itself while the library checks for a TPM. On a host with
  no TPM they're expected, and harmless if another provider serves the call.

**PKCS#11.** It counts as absent when the policy names no `pkcs11.module`, or
when the PIN file (default `/etc/hkdfguard/pkcs11.pin`) doesn't exist.

**External secret.** It counts as absent when none of the
[conventional mounts](configuration.md#external-secret-file) exist and
`external_secret.dir` isn't set. A conventional mount this process isn't
allowed to look into is skipped, with a warning logged once; one that
can't be examined for any other reason (an I/O error, say) is an error. A
configured `dir` that's missing is an error instead (-4).

**Ephemeral.** It's never used unless the policy names it.

## A provider is failing (-4)

`HKDFGUARD_ERR_PROVIDER_ERROR` means a provider is set up, but something about it is
wrong. The library stops rather than quietly using a weaker provider.

**TPM**

| Symptom (CLI output) | Fix |
|---|---|
| `TPM key file ... is present but can't be trusted` | Make it `root:<group> 0440` or `root:root 0400`, a regular file (not a symlink), in directories only root can change up to `/` (never under `/tmp`) |
| `TPM key file ... is not a key this library creates`, or holds an unreadable part | The file isn't one `provision` wrote, or is damaged. Restore it from your backup. |
| `TPM key file ... holds an ECC key, from the ECDH format hkdfguard used before its first release` | The key file was made by a pre-release build. Delete it and run `provision` again; anything wrapped under it was in the old payload format, which this version refuses anyway, so deliver those DEKs again and wrap them anew. |
| `TPM key directory ... does not exist` | `provision` needs it: create it as the message says, with the group of the services that use TPM keys. |
| `TPM2_Load of this service's key file failed` | The key file was made by another TPM, or this TPM was cleared since (a firmware reset can do it). The key is gone for good; see [Fingerprint mismatch](#fingerprint-mismatch--16). |
| `TSS2_LOG enables debug/trace logging in tpm2-tss ...` | Unset `TSS2_LOG`, or lower it to `info` or below: at debug levels tpm2-tss logs secrets |
| `tpm.require_pinned_names is set and this service has no pinned TPM Name` | The service isn't in `[tpm.pinned_names]`. Add the line the message prints, then run `provision` again. |
| `refusing to provision a TPM key: policy pins no storage root key` | `provision` creates no TPM key until `tpm.pinned_session_salt_key_name` is set: the new key's authValue is sent encrypted to that key. Add the line the message prints to the `[tpm]` table, then run `provision` again. On a firmware or virtual TPM, `allow_unpinned_provisioning = true` there provisions without it. |
| `the TPM key directory's lock ... is still held after 30 seconds` | Another `provision` or `retire` is running, or one is stuck. Nothing was changed. Run it again once that process has finished. |
| A pinned Name mismatch | The service's key file holds a different key than the pinned one: it was replaced, or the service was retired and provisioned again. Restore the original key file from your backup, or re-learn the pin only once you're sure which key is right: see [Fingerprint mismatch](#fingerprint-mismatch--16). |
| A failed owner authorization | `owner_auth_file` and the TPM's owner password disagree. Set both in the same change. |
| `TPM owner authorization file ... holds N bytes; at least 16 are required` | The owner password is short enough to guess offline from recorded bus traffic. Write 32 random bytes to the file and set them as the password: `tpm2_changeauth -c o -p <current> file:<path>`. |
| `could not open the configured TCTI` | The `tcti` the policy names can't be opened. Check the path, or that `tpm2-abrmd` is running for `tabrmd:`. |
| `TPM_RC_LOCKOUT` | The TPM is in dictionary-attack lockout, often from another program's failed authorizations. Wait for the lockout interval, or reset it with the lockout password. |

**PKCS#11**

| Symptom | Fix |
|---|---|
| PIN file refused | Make it `root:<group> 0440` or `root:root 0400`, in directories only root can change up to `/` (never under `/tmp`) |
| Module refused, or won't load | The module and every directory above it must be root-owned and not group- or other-writable, sticky (`/tmp`) included. Check the path. |
| No token matches | Check `token_label` and `token_serial` against `pkcs11-tool --list-token-slots` (from OpenSC). Exactly one token must match. |
| `the PKCS#11 key for this service has fingerprint ..., which is not the one pinned in policy` | The key under the service's label was deleted and generated again since it was pinned; anyone holding the token's PIN can do that. DEKs wrapped under the old key can't be unwrapped with the new one. Find out who replaced it before pinning the new fingerprint. |
| `policy pins a PKCS#11 key for this service ..., but the token holds none` | The key was deleted, or this isn't the token it was provisioned on (check `token_label` and `token_serial`). If it was retired on purpose, remove the service's pin from `[pkcs11.pinned_keys]`, then run `provision` and pin the new fingerprint. |
| `pkcs11.require_pinned_keys is on and service ... has no pinned key` | The service isn't in `[pkcs11.pinned_keys]`, and the allowlist is on: the default under the production security model. Its key is now on the token: add the line the message prints, then run `provision` again. |
| `the PKCS#11 token reports failed user-PIN attempts` | The PIN file is probably wrong. Fix it **before** the token locks. After a rejected PIN, the process makes no further logins until the PIN file changes. Other processes still try once each unless `pkcs11.pin_state_dir` is set. |
| `PKCS#11 login disabled: the token rejected the PIN in ... for another process` | Another process recorded a rejected PIN in `pkcs11.pin_state_dir`. Correct the PIN file; any change to it re-enables login. If the PIN was right and the token was at fault, delete `pin-rejected` in that directory. |
| `pkcs11.pin_state_dir ...: is open to every account`, or `No such file or directory` | Create the directory (`root:<service-group> 2770`) with no access for other accounts, or remove the setting. Under `/run` it must be re-created at boot (`tmpfiles.d`, or the unit's `RuntimeDirectory=` with `RuntimeDirectoryMode=0750`). |
| `PKCS#11 login lock ... still held after 30 seconds` | Another process has been in its first login for that long, usually a hung module or unreachable HSM. The call can be retried; find the stuck process if it repeats. |

**External secret**

| Symptom | Fix |
|---|---|
| `permissions too broad (mode ...)` | The key file must be `0400` or `0600` with no group or other access, or `root:<group> 0440`. On Kubernetes, use `defaultMode: 0400` (never `0444`); a non-root pod also needs `fsGroup`. |
| `owned by uid ..., which is not an allowed owner` | The key file must be owned by root. One owned by the service's user is accepted under the developer model, or -- as the message says under production -- once `external_secret.pinned_keys` pins the service's key; the mount and every directory above it follow the same rule |
| `resolves to ..., outside the secret mount` | A symlink points out of the mount. Deliver the file inside it. |
| `directory ...: writable by group or others (mode ...)` | The mount, or a directory above it or above the resolved file, can be changed by others -- a sticky one (`/tmp`) included. Mount the secrets read-only (as Kubernetes does), or somewhere only root or the service can write, up to `/`. |
| `external secret is N bytes; it must be exactly 32 raw random bytes ...` | The file must hold exactly 32 raw bytes. Most often it's base64 or hex text (decode it to raw bytes where it is mounted), has a trailing newline (`echo` adds one), or is an old P-256 key in PEM or DER, which is no longer accepted. Generate a new key with `head -c 32 /dev/urandom` or `openssl rand -out <file> 32` and pin its new fingerprint. |
| `external secret is 32 characters of text, not 32 random bytes` | The file holds a typed passphrase, or the hex or base64 form of a shorter key: far fewer than 256 bits | Provision 32 raw random bytes (`head -c 32 /dev/urandom`) |
| `readable by group "..." (gid ...), which covers far more than one service's accounts` | The key file is `root:<group> 0440` and the group is `users`, `staff`, `wheel` or similar | `chgrp` it to the service's own group, or make it `0400` |
| `external secret is all zero bytes` | The file was filled from `/dev/zero` or truncated and extended. Provision 32 random bytes. |
| `the external secret for this service has fingerprint ..., which is not the one pinned in policy` | The mounted key isn't the one `external_secret.pinned_keys` names. Either something else wrote the mount (check every container that mounts the volume read-write), or the key was rotated without adding its fingerprint first. Pin the new fingerprint only once you've confirmed where the key came from. |
| `external_secret.require_pinned_keys is on and service ... has no pinned key` | The service isn't in `[external_secret.pinned_keys]`, and the allowlist is on: the default under the production security model. Compare the printed fingerprint with the one you computed when generating the key, then add the line. |
| A configured `external_secret.dir` is missing | The mount isn't there yet (a volume not attached, a sidecar not ready). Fix the mount; the library won't use another provider in the meantime. |

## No KEK for the service (-17)

`HKDFGUARD_ERR_KEK_NOT_FOUND` means the service hasn't been provisioned on this host.
`wrap` never creates a key. The CLI says:

```
no KEK is provisioned for service "com.company.orders"; run `hkdfguard provision --service-name com.company.orders` first
```

Run `provision`; from code, call `hkdfguard_create_kek` once at startup.
Check the service name for typos too: service names are case-insensitive,
but otherwise must match exactly.

## Fingerprint mismatch (-16)

`HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH` means the payload was wrapped under a **different
KEK** than the one the service resolves to now. Something changed the key:

- **TPM:** the service's key file was replaced, or retired and provisioned
  again. (A TPM cleared by a firmware reset or `tpm2_clear`, or replaced,
  fails earlier: its key files no longer load at all.)
- **External secret:** the key file was replaced or rotated.
- **PKCS#11:** the HMAC secret key was deleted and generated again, or a
  different token is now selected.
- **Any provider:** the payload came from another host. A payload only
  ever opens on the host whose KEK wrapped it.
- **A service that moved to a stronger provider:** the payload names a
  provider later in the policy order than one that holds a KEK for the
  service now (the log line says `refusing a payload wrapped under ...`).
  Every wrap since the move names the stronger provider, so the library
  can't tell such a payload from one made by someone holding only the
  weaker provider's key, and refuses it. If it is left over from before
  the move, set `allow_unwrap_from_lower_provider = true` under
  `[selection]`, re-wrap it, and remove the setting. While it is set, the
  first payload it lets through logs a warning, and each re-wrap that
  moves a payload between providers is a warning-level event 1016.

To recover:
- **The key file or secret was changed:** restore the original from your
  backup, byte for byte. The payload then unwraps again.
- **The TPM was cleared or replaced:** the old key is gone for good, and so
  is every DEK wrapped only under it. Deliver the DEK again from its source
  and wrap it anew.

This is why [backing up the key files](configuration.md#back-up-the-key-files)
matters.

## Unwrap fails authentication (-11)

`HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED` means the KEK is right but the payload
doesn't authenticate. Either:
- the **service name** differs from the one used when wrapping;
- the file is **corrupt**;
- or it was **tampered with**.

HKDFGuard can't tell these apart, by design.

## Unwrap says the payload is malformed or unsupported (-10, -12)

`HKDFGUARD_ERR_PAYLOAD_MALFORMED` means the bytes passed to unwrap aren't a
wrapped DEK at all: most often a **truncated** or **extended** copy (compare
its size with what `wrap` reported, at most 284 bytes), or the wrong file.
`HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED` means the payload's version byte isn't
one this library knows (it accepts version 1 only): a payload from a newer
HKDFGuard, or not a payload. A payload from a pre-release build (the ECDH
format, which also carried version 1) fails instead with
`HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH`, and is never decrypted.
Read key files with `hkdfguard_open_file`, which reports these problems
before unwrap is called.

**After upgrading to 0.9.4, every key file is malformed.** 0.9.4 added
`dek_created_at` to the payload's header, changing its layout without
changing its version number. A key file or stored payload wrapped by an
earlier version is the old layout, and fails as
`HKDFGUARD_ERR_PAYLOAD_MALFORMED` (`HKDFGUARD_ERR_FILE_MALFORMED` from
`hkdfguard_open_file`). Wrap the DEK again with this version's `hkdfguard
wrap` (or `protect`, for a secret); `rewrap` can't read the old layout
either.

`HKDFGUARD_ERR_CRYPTO_ERROR` (-5) is for a cryptographic step
failing for another reason, such as the OS random number generator; it never
means the payload itself is bad.

## The DEK is too old (-119, -120)

Both come from the policy's `[payloads]` age limits
([configuration.md](configuration.md#dek-age-limits)), measured from the
`dek_created_at` the library recorded when the DEK was first wrapped. Audit
event 2014 gives the payload's `dek_created_at` and which limit refused
it.

- `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` (-119): encrypt only. The DEK is
  older than `encrypt_max_age_seconds`. Decryption still works. Wrap a new
  DEK, encrypt with it, and keep the old one for as long as its values must
  be readable.
- `HKDFGUARD_ERR_PAYLOAD_EXPIRED` (-120): the DEK is older than
  `max_age_seconds`, and nothing (unwrap, encrypt, decrypt) uses it. Values
  still encrypted under it can't be read until the limit is raised.
  `future=true` in event 2014 means something else: the payload is dated
  more than 300 seconds ahead of this host's clock. The clock is wrong, on
  this host or on the one that wrapped the DEK.

A clock that jumped forward ages every DEK at once: check
`timedatectl` before raising a limit.

## Wrap fails: "the host's clock is not set" (-6)

A first wrap -- `hkdfguard_wrap_dek`, `hkdfguard_generate_and_wrap_dek`,
`hkdfguard_wrap_secret`, or the CLI's `wrap` and `protect` -- records the
time in the payload, and refuses to when the wall clock reads before
2026-01-01. It returns `HKDFGUARD_ERR_INTERNAL_ERROR` with the message
"the host's clock is not set", and nothing is wrapped. It is common early
in boot on machines without a battery-backed clock, and in containers or
VMs started from an old snapshot. Set the clock (`timedatectl`, or wait
for NTP: `timedatectl show -p NTPSynchronized`) and wrap again. Unwrap and
re-wrap don't read the clock this way, so existing payloads keep working.

## The key file is refused as untrusted (-39)

`HKDFGUARD_ERR_FILE_UNTRUSTED` from `hkdfguard_open_file` means someone
the security model doesn't trust could have replaced the key file: the
file, or a directory above it (or above a symlink to it), is owned by
someone untrusted or is writable by someone else. Under the production
model (the default) only root and deployers -- members of
`hkdfguard-deployers` or of a policy `deployer_groups` group -- are
trusted, and a directory may be group-writable only through a deployer
group; under the developer model, root and the reading process's user,
with no group write. Find which with `namei -l <path>` (and
`namei -l "$(readlink -f <path>)"`).

| Cause | Fix |
|---|---|
| Production: the file (or a directory above it) is owned by the service's own account -- for example `hkdfguard wrap` was run as the service user, or the file was written before upgrading to a version with the production default | Redeploy it as root or a deployer (`sudo hkdfguard wrap ... -g <service-group>`), or set `security_model = "developer"` in the policy until you have |
| Production: the file's owner was removed from the deployer group | Redeploy it as a current deployer or root. Membership is looked up on every call |
| The file is group- or other-writable | `chmod 0600` (or `0640`/`0644`: read access is fine, it is ciphertext) |
| The file, or a directory above it, is owned by another non-root user | Own it by root or a deployer (production), or by the service's user or root (developer) |
| A directory above it is group- or other-writable | `chmod go-w <directory>`, or move the key file |
| The key file is under `/tmp`, `/var/tmp`, `/dev/shm` or another **sticky**, world-writable directory, even inside a private `mktemp -d` directory there | Move it to a directory only the service or root can write, all the way up to `/`, and beneath one of the policy's `key_files.roots` (for example `/var/lib/hkdfguard/keys/<app>/`, `0700` or `0755`). Sticky directories are never trusted, for key files or anything else the library reads. |

`hkdfguard wrap` applies the same mode rule to its `--key-file-path` up
front, before the DEK is read, and stops with
`... is writable by group or others (mode ...); the library would refuse to read a key file at ...`
rather than write a key file the application could never open. Under the
developer model it checks modes only, not owners, since it often runs as
root into a folder the service's account owns. Under production it asks the
library about each folder's owner and group, and stops with
`... is owned by uid ..., whom the library does not trust with key files under the production security model ...`
for a folder owned by someone other than root or a deployer.

## The key file is outside the allowed folders (-40)

`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` from `hkdfguard_open_file`,
`hkdfguard_open_secret_file`, `hkdfguard_encrypt` or `hkdfguard_decrypt`
means the key file's real path is not beneath any folder the policy allows
key files in. Those are `key_files.roots`, or, when the policy doesn't set
it, `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`. The file was not
opened. Audit event 2003 names the path.

The comparison uses the real path, with every symbolic link resolved
(`readlink -f <path>`), and goes folder by folder: `/srv/keys` allows
`/srv/keys/a.key` and `/srv/keys/orders/a.key`, not `/srv/keys-old/a.key`.

| Cause | Fix |
|---|---|
| The key file is somewhere the deployment never listed, such as `/var/lib/<app>/` or the application's own folder | Move it beneath a root (`/var/lib/hkdfguard/keys/<app>/`, say, `root:root 0755` or `root:hkdfguard-deployers 2775`), or add its folder to `key_files.roots` |
| A symbolic link inside a root points at a file outside every root | Move the file itself under a root; the link alone doesn't count |
| A root is listed through a symbolic link, such as `/var/run/...` instead of `/run/...` | List the real folder: roots are compared as written, never resolved |
| The policy was edited and a root left out, while a session was open | A session re-reads its key file at every refresh: the refresh fails, and after `max_refresh_failures` the session is suspended. Put the folder back, or move the key file |

`hkdfguard wrap`, `rewrap` and `protect --key-file-path` check the same
rule before the DEK or secret is read, and stop with
`... is not under a folder the policy allows key files in (...)`, listing
the allowed folders. Nothing is written.

## `wrap` says this account "may not persist key files"

`under the production security model this account (uid ...) may not persist
key files ... Nothing was written`: the production model trusts only key
files root or a deployer wrote, so `wrap` refuses anyone else before reading
the DEK. Run it as root, or add the account to `hkdfguard-deployers`
(`sudo usermod -aG hkdfguard-deployers <user>`) or to a group listed in the
policy's `deployer_groups`. On a development machine, `security_model =
"developer"` lifts the rule.

## Creating or retiring a KEK is refused (-18)

`HKDFGUARD_ERR_KEK_ACCESS_DENIED` from `hkdfguard_create_kek` (the CLI:
`only root creates or retires a KEK`) means the production model is in
force, the caller isn't root, and the service has no KEK yet: only root
creates one. Run `sudo hkdfguard provision -sn <service>`; after that, the
application's own `hkdfguard_create_kek` at startup returns the existing
KEK. `hkdfguard retire` as non-root fails the same way. An ephemeral KEK is
not affected.

## A deployer group can't be used (-80)

`HKDFGUARD_ERR_LINUX_GROUP_INVALID` refines `-9`: every key-file read (and
`hkdfguard_security_model`, and `wrap`) fails because a group in the
policy's `deployer_groups` doesn't exist on this host, is over-broad
(`root`, `users`, `nogroup`, `nobody`, `wheel`, `sudo`, `adm`, `staff`, gid
0 or 65534), or can't be looked up -- or `hkdfguard-deployers` itself can't
be. The library's log names the group. Create it, choose a dedicated group,
or fix NSS (LDAP, sssd) if lookups are failing.

## Envelope delivery (-128 to -139)

These are the reason codes of `hkdfguard wrap --dek-envelope-stdin |
--dek-envelope-file` and the delivery commands
([usage.md](usage.md#delivering-a-dek-in-an-envelope)), and of `hkdfguard
protect --secret-envelope-stdin | --secret-envelope-file`, whose messages
say "the sealed secret" where these say "the envelope"
([usage.md](usage.md#delivering-a-sealed-secret)). No C function
returns them: they appear in the CLI's messages and in the audit trail.
When the host refuses an envelope, the CLI exits `1` and says why, then the
code's name and meaning in parentheses, and that nothing was written:

```
error: the envelope was not accepted: the envelope has expired: it expired at 1797350400, as its sender's --expires-in set, and this host's clock is 1797354010 (ENVELOPE_EXPIRED: it has expired, is not yet valid, or is older than the policy allows); nothing was written
```

Each refusal is also audit event 2012, with the reason and, when the
envelope parsed, its ID, its signer's fingerprint and the delivery key it
was sealed to. The checks
run in a fixed order (structure, service, delivery key, signer, signature,
time, replay, and only then decryption), so an envelope wrong in two ways
is refused for the earlier one. An envelope that was refused was not
recorded: once the cause is fixed, the same envelope can be delivered
again, until it expires.

| Code | Message contains | Cause | Fix |
|---|---|---|---|
| -128 `DELIVERY_UNSUPPORTED` | `this build of hkdfguard has no envelope delivery: it was built without the delivery feature` | The library and CLI were built with the `delivery` Cargo feature turned off. Every envelope command and both `--dek-envelope-*` flags fail this way; plaintext `wrap` works | Install the packages, which are all built with it, or rebuild with the default features. On such a build a policy that sets `require_signed_delivery` is invalid (-9) |
| -129 `DELIVERY_KEY_NOT_FOUND` | `service "..." has no delivery key on this host` | No delivery key was ever created for the service here, or the delivery directory was lost (a container restarted without a volume for it) and is empty | As root: `hkdfguard delivery-key create -sn <service> --public-key-out <path>`. Give the pipeline the new public key and fingerprint, and seal the envelope again to that key |
| -129 | `this service has no delivery key to rotate`, `no previous delivery key to retire`, `has no previous delivery key on this host` (`delivery-key show --previous`), or `previous delivery key is ..., not ...; nothing was removed` | `delivery-key rotate` before `create`, or `delivery-key retire` with a fingerprint that is not the previous key's | Create the key first; for `retire`, pass the previous key's fingerprint as `rotate` printed it (the message shows it) |
| -130 `ENVELOPE_MALFORMED` | `this is not a delivery envelope: it is N bytes, and an envelope is 8920 to 9047 bytes` | The file is not a whole envelope. Most often it was base64-encoded or had a newline added on the way (an envelope is raw binary), was truncated, is the *unsigned* envelope that `attach-signature` was never run on, or is another file altogether, such as a plaintext DEK | Deliver the file `seal-dek` (or `attach-signature`) wrote, byte for byte: compare its size and `sha256sum` at both ends. Decode it if your transport encoded it |
| -130 | `it does not start with "HKDE"`, `its version is ...`, `its suite is ...`, `its service name ...` | Not an envelope, a damaged one, or one from a newer HKDFGuard than this host has | As above; for a version or suite this library doesn't know, upgrade the host |
| -130 | `it starts as a sealed secret does: deliver it with protect --secret-envelope-file`, or `it starts as a DEK's envelope does: deliver it with wrap --dek-envelope-file` | The file was given to the other command | Use the command the message names |
| -130 | `this is not an unsigned delivery envelope` (from `attach-signature`) | `--envelope` is not the file `seal-dek --unsigned` wrote to `--out`: the message or `mu` file was passed instead, or an envelope that is already signed | Pass the unsigned envelope |
| -131 `ENVELOPE_WRONG_SERVICE` | `the envelope was sealed for service "...", not "..."` | The `--service-name` given to `wrap` is not the one given to `seal-dek`, or the envelope went to the wrong service's deployment | Deliver it to the service it names, or seal a new envelope with the right `--service-name` |
| -132 `ENVELOPE_WRONG_DELIVERY_KEY` | `the envelope was sealed to delivery key ..., which is not this service's current or previous delivery key (...)` | The pipeline sealed to another host's key or another service's, or to a key this host no longer has: rotated and then retired, or lost with the delivery directory and created anew | The message lists the fingerprints this host accepts. Read the current public key again with `sudo hkdfguard delivery-key create -sn <service> --public-key-out <path>` (it generates nothing when a key exists), give it and its fingerprint to the pipeline, and seal again |
| -133 `ENVELOPE_SIGNER_UNTRUSTED` | `the policy pins no signer for this service in [delivery.pinned_signers], so no envelope is accepted for it (this one was signed by ...)` | Envelope delivery is off for a service until a signer is pinned for it | Check that the fingerprint in the message is your pipeline's signer (`hkdfguard delivery-signer fingerprint --public-key <file> -sn <service>` prints the policy line), then add the line to the policy |
| -133 | `the envelope's signer, ..., is not pinned for this service in [delivery.pinned_signers]` | The envelope was signed by a key the policy does not pin for this service: a new or rotated pipeline key not yet pinned, a key pinned for another service only, a pin that was removed, or someone else's key | If the fingerprint is your pipeline's, add it to the service's list. If you don't recognise it, someone tried to deliver a DEK of their own: the audit record (2012, error) has the caller and the fingerprint |
| -134 `ENVELOPE_SIGNATURE_INVALID` | `the envelope's signature does not verify under its signer's key (...)` (from `wrap`) | The envelope was changed after it was signed, or damaged on the way | Deliver the original file again, or seal a new one. Unexplained, treat it as tampering |
| -134 | `the signature does not verify under the envelope's signer key (...); nothing was written` (from `attach-signature`) | The external signer used a non-empty context string, signed something other than the message or `mu` that `seal-dek` wrote, used a pre-hash (HashML-DSA) mode, or is not the key given to `seal-dek` as `--signer-public-key` | Sign `--message-out`, or `--mu-out` as an externally computed `mu`, with ML-DSA-87, pure, empty context, using the key whose public key `seal-dek` was given. A message `the signature is N bytes; an ML-DSA-87 signature is 4627 raw bytes` means the signature file is still encoded (base64 from a KMS, for example): decode it |
| -135 `ENVELOPE_EXPIRED` | `the envelope has expired: it expired at ..., as its sender's --expires-in set, and this host's clock is ...` | It reached the host after its `--expires-in` ran out, or one of the two clocks is wrong | Seal a new envelope, with a longer `--expires-in` if delivery takes that long (within the host's limit). Check both clocks |
| -135 | `the envelope is not yet valid: it was created at ..., more than N seconds after this host's clock (...)` | The pipeline's clock is ahead of the host's by more than `clock_skew_seconds` (default 300), or the host's is behind | Synchronise the clocks. `clock_skew_seconds` in `[delivery]` can be raised, to 3600 at most |
| -135 | `the envelope is too old: it was created N seconds ago, and this host accepts none of M seconds or more (delivery.max_envelope_lifetime_seconds)` | Its own expiry had not passed, but the host's limit (default 3600) had. The sender cannot see that limit | Seal it again and deliver it sooner, or raise `max_envelope_lifetime_seconds` on the host (86400 at most). Keep `--expires-in` below the host's limit so that both sides agree |
| -136 `ENVELOPE_REPLAYED` | `envelope ... was refused as a replay: it has already been accepted` | This envelope was delivered before, and its key file written. A deployment step that ran twice does this | Nothing, if the first delivery was yours: the key file is in place. To deliver the same DEK again (to another key file, say), seal a new envelope |
| -136 | `it was created at ..., before the last envelope accepted for this service (...); envelopes are delivered in the order they were sealed` | A newer envelope for the service was accepted first. The sequence is per service, not per key file, so two key files of one service share it; a sealing machine whose clock is behind does this too | Seal a new envelope and deliver it. Deliver a service's envelopes in the order they were sealed |
| -136 | `it was created at ..., before an envelope already accepted for this service, created at T; accepting it would replace that envelope's DEK with an older one ...` | The newer envelope was accepted first: delivered out of order, or sealed by a machine whose clock runs ahead (within `clock_skew_seconds`), so that envelopes sealed by correct clocks look older until the host's clock reaches T | If the newer envelope was meant to be delivered, nothing: its DEK is in place. If its sealing clock ran ahead, fix that clock; envelopes are accepted again once this host's clock reaches T, at most `clock_skew_seconds` later. Otherwise seal a new envelope |
| -136 | `255 envelopes created at or after that time are already remembered for this service, the most a host keeps` | More envelopes sealed in one second (or dated ahead of the host's clock), for one service, than the host remembers | Seal again a second later; check the sealing machines' clocks |
| -136 | any of the first three, when nobody delivered twice | Someone delivered a recorded envelope again, to put an older DEK back | Investigate: the audit record (2012, error) names the caller and the envelope |
| -137 `ENVELOPE_AUTH_FAILED` | `the envelope's DEK failed authentication after decapsulation: its ciphertext is damaged, or it was sealed with another key than the one it names` | The signature verified, so the envelope arrived as its signer made it, but what it holds does not decrypt under the delivery key it names: it was built wrongly, or damaged before it was signed | Seal a new envelope with `hkdfguard seal-dek` and deliver that |
| -138 `SIGNED_DELIVERY_REQUIRED` | `the policy requires signed delivery for service "..." (delivery.require_signed_delivery): a plaintext DEK is refused, and was not read` | `wrap --dek-stdin` or `--dek-file` for a service that `require_signed_delivery` covers. Exit status `1`, audit event 2013; the DEK was not read and the key file was not touched | Deliver the DEK in an envelope (`--dek-envelope-stdin` or `--dek-envelope-file`). If the service should still accept plaintext, take it out of `require_signed_delivery`. Applications calling `hkdfguard_wrap_dek` are never refused this way |
| -138 | `the policy requires signed secrets for service "..." (delivery.require_signed_secrets): a plaintext secret is refused, and was not read` | `protect --secret-stdin` or `--secret-file` for a service that `require_signed_secrets` covers | Deliver the secret sealed (`--secret-envelope-stdin` or `--secret-envelope-file`), or take the service out of the setting |
| -139 `ENVELOPE_WRONG_SECRET` | `the sealed secret was sealed under the name "...", not "..."` | The `--secret-name` given to `protect` is not the one given to `seal-secret` | Check which file goes with which name; seal it again if it was sealed under the wrong one |

The host can also fail before, or apart from, judging the envelope. These
use the codes the rest of the library uses:

| Message contains | Cause | Fix |
|---|---|---|
| `delivery directory ... does not exist. Create it and its state directory as root: install -d ...` (-4) | The delivery directory (`[delivery] key_dir`, default `/var/lib/hkdfguard/delivery`) is missing: installed without the packages, a `key_dir` that was never created, or a volume that isn't mounted | Run the two `install -d` commands the message prints (`root:hkdfguard-deployers`, `0750`, and `2770` for `state/`), or fix the mount. The library never creates it |
| `the delivery directory has no state directory (...). Create it as root: install -d -m 2770 ...` (-4) | `<key_dir>/state` is missing | Run the command the message prints |
| `delivery directory ... can't be trusted` (-39) | The directory, or one above it, is owned by someone other than root or can be changed by someone else | Make it `root:hkdfguard-deployers 0750`, in directories only root can change up to `/` (never under `/tmp`) |
| `delivery key file ... is present but can't be trusted` (-39) | A `<service>.dk` or `.dk-prev` file is not what `delivery-key create` leaves: wrong owner, accessible to others, or a symlink. It is never treated as missing | Make it `root:<directory's group> 0440`, a regular file. If you don't know how it got that way, treat it as replaced: delete it, create a new delivery key, and have the pipeline pin that |
| `delivery key file ... can't be read by this account ... Whoever delivers an envelope must be in the delivery directory's group` (-33) | The account running `wrap` is a deployer but not in the delivery directory's group | Add it to that group (`hkdfguard-deployers` with the packaged layout), or run `wrap` as root |
| `delivery key file ... is not one this library wrote: ...` (-38) | The file is damaged or is not a delivery key file | Restore it from a backup. Without one, delete it and run `delivery-key create` again; the pipeline must then pin the new key |
| `this service's delivery key file holds a seed that does not derive the encapsulation key beside it; nothing was decapsulated` (-38) | The file's public key and its sealed private half don't belong together: the file was altered or pieced together | Restore the file from a backup, or rotate the delivery key |
| `the replay state directory ... can't be trusted`, or `replay state file ... can't be trusted` (-39) | `state/` or a `<service>.state` file is owned by someone who is neither root nor a deployer (an account since removed from the deployer group, for example), or is writable by someone else | Give it to root (`sudo chown root <path>`), and make `state/` `root:hkdfguard-deployers 2770` |
| `replay state file ... is not one this library wrote: ...` (-38) | The state file is damaged | Deleting it lets deliveries continue, and resets the service's replay state: an envelope accepted earlier that has not yet expired (an hour at most by default) could then be delivered again |
| `the delivery directory's lock (...) is still held after 30 seconds, by another process creating, rotating or retiring a delivery key; nothing was changed` (-4) | Another `delivery-key` command is running on this host, or one is stuck. Only root can take this lock | Run it again once that process has finished; find the stuck process if it repeats |
| `the delivery lock of service "..." (...) is still held after 30 seconds, by another process delivering an envelope to it; nothing was changed` (-4) | Another delivery to the same service is running, or a process is holding `state/<service>.lock`. It stalls deliveries to that service only | Run it again once that process has finished; `fuser` or `lslocks` shows who holds the file |
| `this service's replay state says no envelope created before ... may be accepted, and this host's clock is ...` (-38) | The replay state names a time ahead of the clock by more than `clock_skew_seconds`: the clock was set back, or someone who can write the state directory planted the file. Nothing is accepted for the service until it is put right. Audited as event 2003 | Check the clock first. If it is right, have root delete `state/<service>.state`; envelopes that have not yet expired can then be delivered again, once, so treat it as a replay window of at most the envelope lifetime |
| `this service still has a previous delivery key (...), and a service keeps at most two. Retire it first: delivery-key retire ...` | `delivery-key rotate` while the key from the last rotation is still accepted | Once the pipeline no longer seals to the previous key, run the `retire` command the message prints, then `rotate` |
| `that is the fingerprint of this service's current delivery key, which is never retired by itself` | `delivery-key retire` was given the current key's fingerprint | Rotate first, then retire the key that becomes the previous one |
| `under the production security model only root manages delivery keys` (-18) | `delivery-key create`, `rotate` or `retire` run by an account other than root | Run it with `sudo` |
| `no KEK is provisioned for service "...", and a delivery key is sealed under it` (-17) | `delivery-key create` before `provision` | `sudo hkdfguard provision -sn <service>`, then create the delivery key |
| `could not lock the delivery key's memory into RAM (...); raise RLIMIT_MEMLOCK (one page is needed) or run with CAP_IPC_LOCK` (-118) | The memory the envelope is decrypted in, or a new delivery key generated in, could not be locked. There is no unlocked mode | Raise the memory-lock limit (`ulimit -l`, `LimitMEMLOCK=` in a systemd unit), or run with `CAP_IPC_LOCK` |
| `... already exists; this command never replaces a file` | `--public-key-out`, `--private-key-out`, `--out`, `--message-out` or `--mu-out` names a file that exists | Choose another path, or remove the old file yourself |
| `the wrapped key was written to ..., but the envelope was not recorded as accepted, so it could be delivered again until it expires: ...` | The key file was written and is good, but the service's replay state file could not be replaced afterwards (the rest of the message says why: permissions on `state/`, a full disk). Exit status `1` | Don't deliver again: the key file is in place. Fix the cause the message names. Until that envelope expires, nothing on the host stops it being delivered a second time, so keep it as carefully as you would before its first delivery |
| `the encapsulation key's fingerprint is ..., not the ... given: this is not the delivery key that was pinned for the host; nothing was sealed` (from `seal-dek`) | `--to` is not the key `--to-fingerprint` names: the wrong host's or service's file, a stale file from before a rotation, or a file replaced on the way to the pipeline | Fetch the host's current key and fingerprint again. Don't "fix" it by computing the fingerprint from the file you have: the fingerprint is the check on the file |

From `hkdfguard-pipeline seal-secret`, in the pipeline:

| Message contains | Cause | Fix |
|---|---|---|
| `the secret is over 256 bytes` | A sealed secret carries at most 256 | Encrypt larger data under the DEK with `hkdfguard-pipeline encrypt` |
| `warning: the secret ends in a newline, which was sealed as part of it` | The value was piped with `echo`, or read from a file that ends in one. It was sealed as it came | If the newline isn't part of the secret, seal it again from `printf '%s'` |
| `... already exists; nothing was sealed` | `--out` already holds a file for this secret and host. None is ever replaced | Use another `--out`, or remove the old file |
| `RLIMIT_MEMLOCK is ... KiB; seal-secret needs at least ...` | The secret can't be held in locked memory | Raise the limit (`ulimit -l`, `docker run --ulimit memlock=...`) |

A policy with a mistake in its `[delivery]` table fails every call with -9,
like any other invalid policy; the messages name the key and the service
(`delivery.require_signed_delivery names "...", which has no entry in
[delivery.pinned_signers]`, for example). So does a `[delivery]` table read
by a library older than envelope delivery, to which the table is unknown:
upgrade the library before the policy. See
[configuration.md](configuration.md#envelope-delivery).

## Other problems

**Startup takes about a second per service.** By design:
`hkdfguard_create_kek` and `hkdfguard_kek_exists` take at least
`setup_min_delay_ms` (default 1000 ms) each, and run one at a time. Call
them once at startup, not per request. Wrap and unwrap aren't slowed.

**`warning: memory not locked as a whole ...` from the CLI.** Harmless:
the CLI still locks the buffers it keeps key material or plaintext in. To lock everything, run it as
root, or raise the memory-lock limit first (`ulimit -l unlimited`).

**`could not disable core dumps / ptrace access for this process`.** The
CLI (or `hkdfguard_harden_process`) couldn't harden the process, so it
refuses to handle key material. Containers or sandboxes that block `prctl`
or `setrlimit` cause this; allow them.

**`libhkdfguard.so.1: cannot open shared object file`.** The library isn't
installed where the loader looks:
- install the `libhkdfguard1` (or `hkdfguard-libs`) package;
- after a manual install to `/usr/local/lib`, run `sudo ldconfig`;
- load it by the name `libhkdfguard.so.1`. Only the development package
  provides `libhkdfguard.so`.

**`version 'GLIBC_2.39' not found`.** The standalone tarball and container
overlay need glibc 2.39 or newer. Use the package built for your
distribution instead ([installation.md](installation.md#requirements)).
