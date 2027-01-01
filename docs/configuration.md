# Configuring HKDFGuard

HKDFGuard protects each service's Data Encryption Keys (DEKs) with a
persistent **Key Encryption Key (KEK)**. Configuration decides where that
KEK lives, and who and what may use it. Everything is set in one root-owned
file, `/etc/hkdfguard/policy.toml`, plus the secret files it names. Nothing
is read from environment variables.

- [How the provider is chosen](#how-the-provider-is-chosen)
- [The policy file](#the-policy-file)
- [Setting up each provider](#setting-up-each-provider): [TPM 2.0](#tpm-20), [PKCS#11](#pkcs11-hsm-or-smart-card), [external secret](#external-secret-file), [ephemeral](#ephemeral-development-only)
- [Example policies](#example-policies)
- [Security model: who may provision, wrap and unwrap](#security-model-who-may-provision-wrap-and-unwrap)
- [Who can use the keys](#who-can-use-the-keys)
- [Where key files may be](#where-key-files-may-be)
- [Envelope delivery](#envelope-delivery): [the delivery directory](#the-delivery-directory)
- [Policy reference](#policy-reference)

## How the provider is chosen

There are four providers, from strongest to weakest:

| Provider | Policy name | Protection level | Where the KEK lives |
|---|---|---|---|
| TPM 2.0 | `tpm2` | `hardware` | Generated inside the TPM; stored as a key file only this TPM can load |
| PKCS#11 | `pkcs11` | `hardware` | Generated and kept on an HSM or token |
| External secret | `external-secret` | `external` | A root-owned file delivered by your platform (Kubernetes, Vault, systemd credentials, ...) |
| Ephemeral | `ephemeral` | `ephemeral` | Process memory only; **lost when the process exits** |

Unless the policy says otherwise, the library tries `tpm2`, then `pkcs11`,
then `external-secret`, and uses the first one that is set up on the host.
It never uses `ephemeral` unless the policy names it.

The library only moves on to the next provider when one is **absent**: not
on this host or not set up, or holding no key for the service. A provider
that is present but **failing** (wrong file permissions, a wrong PIN, a TPM
that fails its self-test) ends the call with an error instead. Falling
through would quietly protect new DEKs with a weaker key.

So does a provider that has gone missing while still holding the service's
key: a TPM key file on a host whose TPM device has disappeared, or a
service with a key pinned in `external_secret.pinned_keys` and no secret
mounted. When a later provider does serve a service, audit event 1006
records it, once per process for each service.

There is one case the library can't tell apart. A process that can open
neither the TPM nor the TPM key directory (`/var/lib/hkdfguard/tpm`) looks
the same whether it never used the TPM or is a TPM-backed service that
lost its `tss` and `hkdfguard` group memberships. The library treats the
TPM as not that service's and moves on, since failing would break every
non-TPM service on a host that has a TPM. If the service also has a key in
a later provider, or the policy allows `ephemeral`, new DEKs are then
wrapped there. The signs are event 1006 and, when it was the key directory
that couldn't be read, a warning naming the directory (logged once per
process); 1006's `passed_over` then gives that reason for the TPM too.

To rule that out for a TPM-backed service, pin it in `[tpm.pinned_names]`
(see [Pin each service's key](#tpm-20), step 4). A service pinned to the
TPM is never served by another provider: if the TPM can't serve it, the
call fails.

Each wrapped DEK records which provider wrapped it, and is always unwrapped
by that same provider.

## The policy file

`/etc/hkdfguard/policy.toml` is a [TOML](https://toml.io) file. Start from the
annotated example the packages install:

```sh
sudo install -m 0644 -o root -g root /usr/share/hkdfguard/policy.toml.example \
    /etc/hkdfguard/policy.toml
```

**The file is required.** With no `/etc/hkdfguard/policy.toml`, every call
fails with `HKDFGUARD_ERR_POLICY_INVALID` (-9). A policy that never arrived
(a volume that didn't mount, a ConfigMap that wasn't projected, an image
built without it) looks the same as one that was deleted, and the defaults
have no pins and name no provider, so the library refuses to fall back to
them. The shortest valid policy is the defaults, spelled out:

```toml
[selection]
mode = "prefer"
```

Copied unedited, the example is exactly that: every other setting is
commented out at its default. Uncomment and change only what you need.
Under the production security model (the default), the PKCS#11 and
external-secret providers serve only services whose key is pinned in the
policy, so a service kept in either needs its pin before it works (see
[PKCS#11](#pkcs11-hsm-or-smart-card) and
[External secret](#external-secret-file)).

**The file must be trustworthy, or every call fails.**

- It must be **owned by root** and **not writable by group or others**
  (mode `0644` is right; the services using the library must be able to
  read it).
- So must `/etc/hkdfguard` and every directory above it, up to `/`. Sticky
  directories such as `/tmp` are not exempt: nothing the library reads --
  the policy, secrets, the PIN file, the PKCS#11 module, key files -- may
  live anywhere under `/tmp`, `/var/tmp` or `/dev/shm`, however private
  the directory inside them. The one exception is a sticky directory on a
  read-only mount, such as a Kubernetes Secret or projected volume (`1777`:
  nothing in the container can write to it, and the sticky bit stops
  whatever writes it elsewhere from renaming or deleting entries it doesn't
  own). A plain ConfigMap or disk-backed `emptyDir` volume is `0777`, not
  sticky, and is refused even read-only. Ship the policy from a ConfigMap
  through a `projected:` volume:

  ```yaml
  volumes:
    - name: hkdfguard-policy
      projected:
        sources:
          - configMap: { name: hkdfguard-policy }
  ```
- POSIX ACLs count. A named ACL entry that gives someone write access is
  refused like the mode's write bits, and, on a secret, one that gives
  anyone but root read access. With an ACL, `ls -l` shows its mask in the
  group bits, not who it names: check with `getfacl`.
- It must not be on a FUSE filesystem served by anyone but root. On a FUSE
  mount the owner, mode and contents of a file are whatever the process
  serving it reports, and `fusermount` lets any user serve one. The
  library reads who serves the mount (`user_id=` in
  `/proc/self/mountinfo`) and requires root; virtiofs, which only root can
  mount, passes. This applies to every file the library reads, and to
  every directory deciding what its path names, since such a directory's
  owner and mode are the server's to report as well. For key files under
  the developer security model, a mount served by the process's own user
  passes too.
- A file that is missing, wrongly owned, too broadly writable, unreadable
  or malformed makes every operation fail, rather than falling back to the
  defaults. Deleting or breaking the policy can never switch it off.

**Two TOML rules catch people out.**

- `preferred_order`, when present, must name at least one provider: an
  empty list is an invalid policy, not the default order. Leave the key out
  for the default order.
- Top-level keys (`preferred_order`) must come **before** the first
  `[section]` header. Written below one, they belong to that section, and
  the file is rejected.
- Service names in `[tpm.pinned_names]` must be **quoted**:
  `"com.company.orders" = ...`. Unquoted dots would mean nested sections,
  which is also rejected.

Unknown keys are rejected too, so a misspelled setting fails loudly instead
of being ignored.

**Changes take effect immediately.** The library re-reads the policy on every
call, so there is nothing to restart.

**Replace the file; don't edit it in place.** A running service can read
the policy while it is half-written. Write the new version beside the old
one and rename it over it, so every read sees one or the other whole:

```sh
sudo install -m 0644 -o root -g root policy.toml /etc/hkdfguard/policy.toml.new
sudo mv /etc/hkdfguard/policy.toml.new /etc/hkdfguard/policy.toml
```

The library notices a file that changes while it is being read, and reads
it again. A file that changes during each of three reads fails the call as
an invalid policy (`-9`).

## Setting up each provider

### TPM 2.0

Each service's KEK is a 256-bit HMAC-SHA-256 key the TPM generates and
never exports. It is stored as a **key file**, `/var/lib/hkdfguard/tpm/<service>.tpmkey`, whose
private half is encrypted by the TPM: the file is useless on any other
TPM. The key has a random 32-byte password, its **authValue**, kept beside
it in `<service>.tpmauth`. Each operation loads the key file into the TPM,
uses it, and flushes it, so nothing stays on the TPM.

**1. Give the service access to the TPM.** The library opens
`/dev/tpmrm0` (the kernel's resource manager). On most distributions it
belongs to the `tss` group:

```sh
ls -l /dev/tpmrm0                      # crw-rw---- tss tss ...
sudo usermod -aG tss <service-user>
```

**2. The key directory.** Anyone who can read a key file *and* its
authValue file, and open the TPM, can use that KEK. So reading the two
files is the access control, and the key directory's group decides who
may. The packages create `/var/lib/hkdfguard/tpm` as `root:hkdfguard 0750`,
so add each service that uses TPM keys to `hkdfguard`. Without the
packages, create it as root:

```sh
sudo install -d -m 0750 -o root -g hkdfguard /var/lib/hkdfguard/tpm
```

The packages set `root:hkdfguard 0750` only when they create the
directory. An owner or mode you give it afterwards survives upgrades and
reinstalls, `.deb` and `.rpm` alike.

**3. Each service's own group.** The authValue file is what lets an
account use one service's key, so it is never given the directory's group,
which every TPM-using service is in. Name the group of each service that
doesn't run as root:

```toml
[tpm.auth_groups]
"com.company.orders" = "orders"
```

`hkdfguard provision` then creates both files there, owned by root: the key
file with the directory's group, mode `0440`, and the authValue file with
the service's group from `tpm.auth_groups`, mode `0440` -- or, with no
entry, `root:root 0400`, which only a service running as root can use. A
group that covers essentially every account (`users`, `nogroup`, `root`,
`wheel` and the like) is refused. To change a provisioned service's group,
change its entry in `tpm.auth_groups` and `chgrp` its `.tpmauth` file to
match: a root-owned `.tpmauth` file a group can read is refused unless
that group is the one `tpm.auth_groups` names for the service. The library refuses either file, or a directory above it,
that anyone else could write to, so never put the directory under `/tmp`.
`tpm.key_dir` moves it.

Provisioning always creates a new authValue. An authValue file left with
no key file beside it (a retire that couldn't delete it, a key file
deleted by hand) is replaced, never reused.

#### Back up the key files

**A lost key file or authValue file is a lost KEK:** every DEK wrapped
under it becomes unrecoverable. Copy both files after `provision`, to
wherever you keep other root-of-trust material. A copy of the key file is
useless on any other TPM, but the authValue file is a secret; on this TPM
the pair can still be used, so give backups the same access control as
the directory.

A backup protects against losing the *file*, not the *TPM*. A motherboard
or TPM replacement, or a TPM clear (which a firmware reset can trigger),
changes the TPM's seed, and no key file made before it can be loaded
again. If DEKs must survive the hardware, keep a copy of each somewhere
other than this host, protected by a key not tied to it.

**4. Pin each service's key (recommended).** A key file is checked for
the attributes every key this library creates has, but a key file someone
with root put there is otherwise taken as is. With `require_pinned_names`,
only services listed in the policy have a key, and each one's key must
have the exact TPM Name recorded there:

```toml
[tpm]
require_pinned_names = true

[tpm.pinned_names]
"com.company.orders" = "000b<64 hex chars>"
```

You don't need to work out the Name yourself. With `require_pinned_names`
set, provisioning an unlisted service creates its key file, then fails and
prints the exact line to add:

```sh
sudo hkdfguard provision -sn com.company.orders
#   error: ... Its key file is created; to provision it, add this to the
#   policy file and run provision again:
#     [tpm.pinned_names]
#     "com.company.orders" = "000b..."
```

Add the line as printed, then run `provision` again; it reports "already
provisioned".

A pin also ties the service to the TPM, with or without
`require_pinned_names`: no other provider in the policy order serves a
pinned service, so one that loses its access to the TPM fails instead of
wrapping under a weaker key (see
[How the provider is chosen](#how-the-provider-is-chosen)).

**5. The TPM bus traffic is encrypted; pin the storage root key for
provisioning.** On a *discrete* TPM (a separate chip), the wrapping key
each wrap and unwrap computes (the output of `TPM2_HMAC`) crosses the
motherboard bus. It is always encrypted, and its response authenticated,
under keys derived from the service key's authValue. Nobody without the
authValue file can read a wrapping key off the bus or replace one. That
needs no trusted public key, and a quantum computer doesn't help against
it. The cipher is AES-256-CFB where the TPM has it and AES-128-CFB where
it doesn't (a warning is logged once when the TPM refuses AES-256).
`session_encryption = "off"` turns the encryption off, for test
harnesses only.

The one moment the authValue itself crosses the bus is `provision`, inside
a session salted to the TPM's storage root key. Pinning that key's Name
with `pinned_session_salt_key_name` stops an attacker who can rewrite bus
traffic at provisioning time from substituting their own, so `provision`
refuses to create a TPM key until the Name is pinned. The refusal prints
the Name this TPM reports, as the line to add to the policy:

```sh
sudo hkdfguard provision -sn com.company.orders
#   ... refusing to provision a TPM key: policy pins no storage root key ...
#     pinned_session_salt_key_name = "000b..."
```

Add that line to the `[tpm]` table and run `provision` again. The Name
stays the same until the TPM is cleared, so it is the same for every
service on the host; if it was recorded when the host was set up, check
the printed value against that record. Nothing is created by the refused
run.

On a TPM with no bus to tamper with (a firmware or virtual TPM),
`allow_unpinned_provisioning = true` in the `[tpm]` table provisions
without a pin instead. Each key provisioned that way is recorded as audit
event 1007. Using a key that already exists never needs the pin.

From a source checkout, `scripts/native-tpm-test.sh` also reports the
Name, with a full check of your TPM.

**6. Protect the TPM hierarchy (recommended on shared hosts).** Anyone who
can open the TPM can, with the default empty passwords, *clear* it, which
makes every key file unloadable. Set a lockout password and disable
clearing:

```sh
LOCKOUT_PW="$(head -c 32 /dev/urandom | base64)"   # store it with the key files' backup
tpm2_changeauth -c lockout "$LOCKOUT_PW"
tpm2_clearcontrol -C l -P "$LOCKOUT_PW" s
```

Optionally, also set an **owner** password and name a file holding it in
`tpm.owner_auth_file`. Then the storage root key every key file is loaded
under can't be re-created without that password either. It changes no
existing key. The file must hold at least 16 random bytes (the README's
steps write 32): a recorded use of the password lets guesses be tested
offline, so a passphrase is not enough, and a shorter file is refused. But other
software on the host that uses the owner hierarchy with an empty password
(for example `systemd-cryptenroll --tpm2-device`) stops working until it is
given the password. Every service using TPM keys must be able to read the
file, so each of them holds the Owner hierarchy's password, not only its
own key. See the README's "Protect the hierarchy the keys live under" for
the steps.

**Other TPM settings.**

- `tcti` chooses the TPM: `device:/dev/tpmrm0` (the default) or
  `tabrmd:...` for the `tpm2-abrmd` daemon. `mssim:` and `swtpm:` are for
  test simulators only.
- If tpm2-tss's own `TSS2_LOG` is set to `debug` or `trace`, the TPM
  provider refuses to run, because at those levels tpm2-tss logs secrets.

### PKCS#11 (HSM or smart card)

PKCS#11 is used only when the policy names a module. There is no automatic
search.

```toml
[pkcs11]
module = "/usr/lib/vendor/libvendor-pkcs11.so"   # your HSM vendor's PKCS#11 library
pin_file = "/etc/hkdfguard/pkcs11.pin"           # the default
token_label = "hkdfguard-prod"                   # and/or token_serial
```

- **The module**, its directory and every directory above it must be owned
  by root and not writable by group or others, sticky or not (so never under
  `/tmp`), and no POSIX ACL entry may give anyone else write access. Nothing
  on that path can then be swapped for another library. A sticky directory
  on a read-only mount passes whatever its write bits, so if the module is
  bind-mounted read-only from somewhere writable, make sure the original
  directories are root-owned and unwritable as well: the module is code
  this process runs.
- **The module's own configuration** is not checked. Most modules find
  their token through an environment variable (`SOFTHSM2_CONF`,
  `YUBIHSM_PKCS11_CONF`, `ChrystokiConfigurationPath`, `OPENSC_CONF`,
  `CKNFAST_*`). For a network HSM that names the host the PIN is sent to:
  whoever controls the service's environment (a unit's `Environment=` or
  `EnvironmentFile=`, a pod spec) can point the module at a token they run
  and receive the root-only PIN. Fix the module's configuration in a
  root-owned file, and don't let lower-trust configuration set those
  variables for the service. Several modules also read a file in the
  calling user's home directory, with no variable set at all: SoftHSM2
  reads `~/.config/softhsm2/softhsm2.conf`, OpenSC `~/.config/opensc`, and
  the p11-kit proxy module loads whatever modules
  `~/.config/pkcs11/modules/` lists, which is more code in this process.
  Anything that can write the service account's home directory can
  redirect the module the same way. Give the service account a home
  directory it can't write (or none), and prefer a vendor module loaded
  directly over `p11-kit-proxy.so`.
- **The PIN file** holds the token's user PIN (one trailing newline is
  ignored). It must be root-owned, mode `0400`, or `0440` with the service's
  group, in directories only root can change, up to `/`. A group every
  account is in (`users`, `nogroup` and the like) is refused as that group,
  as it is for an external secret. Setting
  `module` is what turns PKCS#11 on, so with it set, a missing PIN file
  fails the call like any other problem: it is never a reason to try the
  next provider. The one exception is the developer security model, where
  a missing PIN file skips PKCS#11 with a warning (the dev overlay image's
  "SoftHSM2, else ephemeral").
- **Choose the token** by `token_label` and/or `token_serial`. Exactly one
  token must match. With neither set, exactly one initialized token must be
  present.
- **A rejected PIN stops further logins** from that process until the PIN
  file changes, so one process can't run the token's retry counter down to
  a lockout. Only the file's current PIN is ever tried: a call that read
  the file just before it was replaced reads it again before it logs in. That is per process: each worker of a prefork server, and each
  start of a service in a restart loop, spends one attempt of its own on a
  stale PIN file, and a token that allows three is locked by three of them.
  Set `pin_state_dir` to close that:

  ```toml
  [pkcs11]
  pin_state_dir = "/run/hkdfguard/pkcs11"
  ```

  ```sh
  install -d -m 0755 /run/hkdfguard
  install -d -m 2770 -o root -g <service-group> /run/hkdfguard/pkcs11   # the group that reads the PIN file
  ```

  The directory must name nobody but its owner and that one group: a
  POSIX ACL entry for any other account is refused (`setfacl -b` removes
  it), and so is a directory above it that someone other than root can
  write.

  A rejection is then recorded there (`pin-rejected`), and every process
  using this policy reads it before logging in, so a wrong PIN costs one
  attempt in total. Processes that haven't yet seen the PIN accepted also
  log in one at a time (`login.lock`), so workers starting together don't
  each try it. The record names the PIN file's version, and stops applying
  when the file changes; deleting it also lets one login retry. The
  directory must exist, be owned by root or the service's account, and
  give accounts outside its owner and group no access at all (no read,
  write or search bit for others); otherwise PKCS#11 is refused. Give
  access only to the accounts that read the PIN file: whoever can write
  there, or merely open `login.lock` and hold a lock on it, can stop
  PKCS#11 logins, though nothing more. `/run` is emptied at boot, so
  create the directory from a `tmpfiles.d` entry
  (`d /run/hkdfguard/pkcs11 2770 root <service-group>`) or the unit's
  `RuntimeDirectory=` with `RuntimeDirectoryMode=0750` (systemd's default,
  `0755`, is refused). One case is not covered: if the PIN is changed on
  the token while several processes are already logged in and working,
  those in the middle of a login at that moment each spend an attempt
  before the first record is written. Every login reads the record just
  before it is made, so no later one does.

`provision` generates one secret key on the token (`CKO_SECRET_KEY`,
`CKK_GENERIC_SECRET`, 32 bytes, with `CKM_GENERIC_SECRET_KEY_GEN`),
labelled `hkdfguard:<service>`, with `CKA_ID` set to the SHA-256 of the
service name. It is a token object, private (`CKA_PRIVATE`), sensitive and
non-extractable, usable only to sign (`CKA_SIGN`; no verify, derive,
encrypt, decrypt, wrap or unwrap), and neither modifiable nor copyable, so
none of that can be relaxed later. Only private objects are ever looked up,
so nothing someone creates on the token without the PIN is ever used. A key
found under a service's label is used only if it still has all of these
protections (the uses other than signing are checked wherever the token
reports them), and also `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE` and
`CKA_LOCAL`, which a token sets only on a key it generated itself: an
imported key, whose value someone may know, or one derived from another
key, is refused. `CKA_KEY_GEN_MECHANISM` must also name
`CKM_GENERIC_SECRET_KEY_GEN`: a token can also generate a key from a
password, whose value whoever chose the password can compute. A token that
doesn't report the mechanism can't be used. Only secret keys are looked up, so an
EC key pair left under the same label by the pre-release ECDH format is
ignored, not used or refused; delete it from the token by hand.

#### What the PIN decides

A PKCS#11 token has one authority over these keys: its user PIN. Every
service that uses the token must be able to read the PIN file, so every
one of them can do, with `pkcs11-tool` or a few lines of code, whatever
the PIN allows -- whatever this library would have refused:

- delete a service's key, which makes every DEK wrapped under it
  unrecoverable;
- delete it and generate another under the same label. The new key
  passes every check above, being as token-generated as the first;
- use any other service's key on the same token. Services sharing a token
  are kept apart by labels only;
- generate a key under the label of a service that keeps its KEK somewhere
  else -- an external secret, say, later in the policy order. The token
  then holds a key for that service, comes first, and takes its wraps,
  under a key every PIN holder can use; what the real key wrapped is
  refused. A pin on the service's real key stops this (below).

None of this reveals the value of a key the library generated: it is not
extractable, and can't be made so. A key a PIN holder generates is another
matter where the token offers key-extraction or key-combining derive
mechanisms (`CKM_EXTRACT_KEY_FROM_KEY`, `CKM_XOR_BASE_AND_DATA`, ...): one
made loose, read out through them, then copied with the library's
attributes passes every check above, with a value its maker knows. Pinning
(below) is what refuses it; disable those mechanisms for the user role
where the HSM allows.

What to do about it:

- **Give each service its own token or HSM partition**, with its own PIN
  file, wherever one service must not be able to affect another's key.
- **Pin each service's key.** `provision` prints the key's fingerprint;
  record it in the policy, which only root writes:

  ```toml
  [pkcs11.pinned_keys]
  "com.company.orders" = "<64 hex chars>"    # or a list of them
  ```

  A key with any other fingerprint is then refused, so a replaced key
  can't be used. A pinned service whose key is gone fails every call,
  instead of being treated as having no key -- which would let the next
  provider in the policy order serve it. A pin also says which provider
  the service's KEK lives in: a service pinned in one provider
  (`pkcs11.pinned_keys`, `external_secret.pinned_keys`,
  `tpm.pinned_names`) is never served by PKCS#11, an external secret or
  an ephemeral key it has no pin for, whatever key turns up there under
  its name, and a payload naming such a provider is refused
  (`KEK_FINGERPRINT_MISMATCH`). A service that really keeps keys in two
  of them -- during a migration -- needs a pin in each. To provision a pinned service
  again (after `retire`, say), remove its pin first, then pin the new
  fingerprint.
- **`require_pinned_keys`** in `[pkcs11]` makes the pins an allowlist: a
  service with no pin has no KEK on the token. `provision` then generates
  the key and fails with the line to add to the policy; run it again once
  the pin is in place. It is **on unless you turn it off** under the
  production security model, and off unless you turn it on under the
  developer one. Without it, an unpinned service is served with whatever
  key the token holds under its label, and one whose key has gone missing
  is handed to the next provider in the order.

Pinning detects a deleted or replaced key; it cannot prevent one. Where
the HSM can make a key undeletable for the user role, do that as well.

**What the HSM must allow.** Each wrap and unwrap is a single-part
`C_Sign` with `CKM_SHA256_HMAC` on that key, which returns only the HMAC:
the key never leaves the token, and each wrapping key it returns covers
only one payload (see [Why an HMAC PRF](why-hmac-prf.md)). Any PKCS#11
v2.20 or later token supports `CKM_GENERIC_SECRET_KEY_GEN` and
`CKM_SHA256_HMAC`; SoftHSM2 needs HMAC keys of at least 32 bytes, which
these are. No token-side KDF and no extractable session object are needed.
Still, run the PKCS#11 test suite against your HSM before relying on it:
so far it has only been run against SoftHSM2.

### External secret (file)

The KEK is a file your platform delivers: a Kubernetes Secret, a Vault Agent
sink, a Docker Swarm secret, a CSI Secrets Store volume, or a systemd
credential. The library never creates these keys; it only loads them.

**Where it looks.** With `[external_secret] dir` set, only that directory.
Otherwise the first of these that exists:

```
/var/run/secrets/hkdfguard
/run/secrets/hkdfguard
/vault/secrets/hkdfguard
/mnt/secrets-store/hkdfguard
```

Each service's KEK is the file `<dir>/<service-name>`, e.g.
`/run/secrets/hkdfguard/com.company.orders`.

**The key file** holds exactly 32 random bytes, used directly as the
service's HMAC-SHA-256 key. Generate it with either:

```sh
# Generate the key, readable only by you:
( umask 077; head -c 32 /dev/urandom > com.company.orders )
# or
( umask 077; openssl rand -out com.company.orders 32 )

# Its fingerprint, to pin in policy (see "Pin each key's fingerprint" below):
printf '\0\0\0\001hkdfguard-kek-fingerprint-v1\0\0\0\001\0' \
    | openssl dgst -sha256 -mac HMAC \
        -macopt hexkey:$(od -An -v -tx1 com.company.orders | tr -d ' \n')
```

Run both on the machine where you create the key, then load the file into
your secret store (Vault, AWS Secrets Manager, Google Secret Manager, Azure
Key Vault, a Kubernetes Secret) and record the fingerprint in the policy.
Stores that hold text, such as a Kubernetes Secret's `data` or a Vault KV
entry, take the 32 bytes base64-encoded, as they require; the file mounted
on the host must be the 32 raw bytes again, not the base64.

The file is the raw bytes only: not base64 or hex text, no trailing
newline, not PEM or DER. A file of any other length is refused with an
error giving its length, and so is an all-zero file. `provision` reads and
checks the key, so a wrong format is reported when you provision, not
later.

**File rules.** The file must:
- be owned by root, with no group or other access
  (`0400` or `0600`), except that a root-owned file may also be readable by
  its group (`root:<group> 0440`), so a non-root service can read it. A
  file owned by the service's own user is accepted only under the developer
  security model, or when `external_secret.pinned_keys` pins the service's
  key: under the production model only root creates a KEK, and for this
  provider putting a file in the mount is creating one. The pin is root
  saying which key it is, whoever wrote the file;
- be a regular file;
- resolve to a path inside the mount (symlinks are followed only while they
  stay inside it).

The mount and every directory above it must be owned as the file must be
(root; or the service's user under the developer model or with a pinned
key) and not writable by anyone else -- sticky directories such as
`/tmp` included, so a mount anywhere under `/tmp`, `/var/tmp` or `/dev/shm`
is refused. A sticky directory on a read-only mount is the one exception:
a Kubernetes Secret volume, or a memory-backed `emptyDir`, is `1777`, and
mounted read-only is fine. A disk-backed `emptyDir` is `0777`, not sticky,
and is refused even read-only: use `medium: Memory`, or mount a private
subdirectory of it. Platform settings that meet
the mode rule:

| Mechanism | Setting |
|---|---|
| Kubernetes `Secret` volume | `defaultMode: 0400`; for a non-root pod, set `fsGroup` (the kubelet then makes it `root:<fsGroup> 0440`) |
| Vault Agent template or sink | `perms = "0400"` |
| Docker Swarm secret | `mode: 0400` (the default `0444` is refused) |
| CSI Secrets Store | `defaultMode` in the `SecretProviderClass` |
| systemd `LoadCredential=` | Already `0400` and root-owned |

A file that is present but breaks a rule is an **error**, never "not
provisioned".

**Pin each key's fingerprint.** The file rules limit who could have
written the key: root, the service's user, or anything else that mounts
the same volume read-write, such as a secrets sidecar or a shared
`emptyDir`. They can't tell whether the key is the one you generated. Any
of those writers can put a valid key of its own in the mount before the
real one arrives, and the library would use it. Pinning closes that gap:

```toml
[external_secret]
dir = "/vault/secrets/hkdfguard"
require_pinned_keys = true           # a service with no pin has no KEK here

[external_secret.pinned_keys]
"com.company.orders"   = "<64 hex chars>"
"com.company.payments" = ["<old 64 hex>", "<new 64 hex>"]   # a list while rotating
```

A key whose fingerprint isn't pinned for its service is refused, as an
error, so the library never moves on to another provider.
`require_pinned_keys` is on unless you turn it off under the production
security model, and off unless you turn it on under the developer one.
With `require_pinned_keys = false`, services you haven't pinned are served
with whatever key is mounted for them. Service names must be quoted, as in
`[tpm.pinned_names]`.

The fingerprint is one HMAC-SHA-256 output of the key over a fixed
input, `HMAC(KEK, [1]_32 || "hkdfguard-kek-fingerprint-v1" || 0x00 || [256]_32)`
(an NIST SP 800-108 counter-mode KDF block). It's the same value
`provision` prints, every wrapped payload carries, and
`retire --fingerprint` takes. It isn't secret and reveals nothing about the
key, so it can live in the policy file wherever that's kept. Compute it
where you generate the key, before the key goes into your secret store:

```sh
printf '\0\0\0\001hkdfguard-kek-fingerprint-v1\0\0\0\001\0' \
    | openssl dgst -sha256 -mac HMAC \
        -macopt hexkey:$(od -An -v -tx1 com.company.orders | tr -d ' \n')
```

`printf` writes that fixed input (the counter `00000001`, the label, a zero
byte and the output length `00000100`, 256 bits); `od` turns the key file
into hex for `-macopt hexkey:`. The 64 hex characters after `= ` are the
fingerprint, ready to paste into `pinned_keys`.

With `require_pinned_keys` on, `provision` also refuses an unpinned service
and prints the policy line for the key that is mounted. That tells you
which key is in the mount now, not which key you generated, so use it to
confirm the fingerprint you computed above, never in place of it.

To rotate: add the new fingerprint to the service's list, deliver the new
key, then remove the old fingerprint. DEKs wrapped under the old key need
re-wrapping before the old key is gone, as with any KEK change.

### Ephemeral (development only)

Keys live in process memory and vanish when the process exits, along with
the ability to unwrap anything wrapped under them. Ephemeral is never used
unless a policy names it, in `preferred_order` or as the `require`
provider. Use it only for development and tests.

Because the process's memory is the key's only protection, the library
hardens the process before it creates the first ephemeral key: core dumps
are disabled and the process is marked non-dumpable, as
`hkdfguard_harden_process` does, and creating the key fails if that isn't
possible. Debuggers and crash reporters stop working for that process. It
is checked again each time a key is used: a process that has become
dumpable since (the kernel resets the flag when credentials change, and a
crash reporter may set it) is hardened again first, with a warning, or the
call fails.

The keys themselves sit in pages excluded from core dumps and wiped in a
forked child; a kernel that can't do both (before Linux 4.14) can't hold
an ephemeral key, and creating one fails. The pages are also locked into
RAM where `RLIMIT_MEMLOCK` allows (a warning is logged once if it
doesn't). A forked child has none of its parent's keys and creates its
own. While a call runs, the key is also in that call's ordinary memory,
which those protections don't cover: a trace of it can reach swap, or a
child forked at that moment by another thread.

The `hkdfguard` CLI refuses ephemeral keys for `provision` and `wrap`: a
key it created would be gone when it exits. Wrap DEKs from the application
itself, for example with `hkdfguard_generate_and_wrap_dek`.

## Example policies

Each example is a complete `policy.toml`. Replace the placeholder Names
(`000b<64 hex chars>`) with the values your TPM gives you (see
[step 4](#tpm-20)).

**Strongest: TPM only, everything pinned.** For a host with a TPM, where no
weaker fallback is acceptable:

```toml
[selection]
mode = "require"                     # the TPM and nothing else
provider = "tpm2"

[key_requirements]
minimum_protection = "hardware"

[tpm]
tcti = "device:/dev/tpmrm0"
key_dir = "/var/lib/hkdfguard/tpm"
require_pinned_names = true          # only the services below have a key
pinned_session_salt_key_name = "000b<64 hex chars>"  # the storage root key provisioning is salted to

[tpm.pinned_names]
"com.company.orders" = "000b<64 hex chars>"

[tpm.auth_groups]
"com.company.orders" = "orders"      # only the orders service's group reads its authValue
```

**Any hardware, TPM preferred.** For a fleet where some hosts have a TPM and
others an HSM:

```toml
[selection]
mode = "require-level"
level = "hardware"                   # tpm2 or pkcs11, in the default order

[pkcs11]
module = "/usr/lib/vendor/libvendor-pkcs11.so"
token_label = "hkdfguard-prod"

[pkcs11.pinned_keys]                 # on the HSM hosts, only these services have a key
"com.company.orders" = "<64 hex chars>"
```

**Containers: external secrets only.** For pods or containers that receive
their KEK as a mounted secret:

```toml
[selection]
mode = "require"
provider = "external-secret"

[external_secret]
dir = "/run/secrets/hkdfguard"
require_pinned_keys = true

[external_secret.pinned_keys]
"com.company.orders" = "<64 hex chars>"
```

**Development: SoftHSM2, else ephemeral.** The policy in the `hkdfguard-overlay-dev` container
overlay image. Never use it in production:

```toml
security_model = "developer"         # anyone provisions; no pins needed
preferred_order = ["pkcs11", "ephemeral"]

[selection]
mode = "prefer"

[pkcs11]
module = "/usr/lib/softhsm/libsofthsm2.so"
pin_file = "/etc/hkdfguard/pkcs11.pin"
token_label = "hkdfguard"
```

## Security model: who may provision, wrap and unwrap

The top-level policy setting `security_model` splits the duties, as the
Windows build's `SecurityModel` policy value and the macOS build's
production mode do:

```toml
security_model = "production"            # the default; or "developer"
deployer_groups = ["payments-deployers"] # optional; besides hkdfguard-deployers
```

Both keys go above the first `[table]`. Production applies when they are
absent: a host is a production install unless an administrator says
otherwise. Any other value of
`security_model` (`"development"` included) makes the policy invalid, and
every call fails with `HKDFGUARD_ERR_POLICY_INVALID` (-9).

Under **production**:

| Role | Who | May |
|---|---|---|
| Security admin | root | `hkdfguard provision`, `hkdfguard retire` |
| Deployment admin | root, or a *deployer* | `hkdfguard wrap`: write key files `hkdfguard_open_file` will trust |
| Application | any other account the provider lets use the KEK | unwrap (and wrap in memory); it cannot persist a key file its own service would accept |

- **Creating a KEK takes root.** `hkdfguard_create_kek` from anyone else
  returns the existing KEK -- so an application may still call it at
  startup -- or `HKDFGUARD_ERR_KEK_ACCESS_DENIED` (-18) when there is none
  to return. An ephemeral KEK is the exception: it lives only in the
  process that makes it. Retiring a KEK takes root too. On TPM2 the
  filesystem enforces it: only root can create or delete a key file.
  On PKCS#11 it is the library's rule, not the token's: the token's one
  authority is its user PIN, which every service using it can read, and
  a PIN holder can delete or regenerate a key with the token's own
  tools (see [What the PIN decides](#what-the-pin-decides)). Pin each
  service's key with `pkcs11.pinned_keys` so that is detected.
  External-secret never creates a KEK
  (the delivered file is the provisioning). With
  `tpm.require_pinned_names = true`, a TPM service also needs its key's
  Name in the root-owned policy: `provision` prints it.
- **A deployer** is a direct member of the group `hkdfguard-deployers`
  (the packages create it) or of a group listed in `deployer_groups`:
  named in the group's member list, or having it as their primary group.
  `deployer_groups` takes names, not gids (an all-digit entry is rejected),
  each once. A group that doesn't exist, can't be looked up, or is
  over-broad -- `root`, `users`, `nogroup`, `nobody`, `wheel`, `sudo`,
  `adm`, `staff`, or gid 0 or 65534 -- fails every key-file read with
  `HKDFGUARD_ERR_LINUX_GROUP_INVALID` (-80), which refines -9.
- **Deployers count only while the account databases are root's.**
  Membership comes from `/etc/passwd` and `/etc/group`, and
  `/etc/nsswitch.conf` decides where else it is looked up; whoever can
  write them can make themselves a deployer. So each, and `/etc` and `/`,
  must pass the policy file's rule: owned by root and writable by nobody
  else, with no ACL entry granting write. If one doesn't (a container image
  that makes `/etc/passwd` group-writable so an arbitrary uid can add
  itself, say), nobody is a deployer: only root's key files are trusted,
  and the library logs one warning naming the file. A directory service
  `nsswitch.conf` names (LDAP, sssd) is trusted as the administrator's
  choice: this check says nothing about it.
- **Whose key files are trusted.** `hkdfguard_open_file` accepts a key
  file only if it, and every directory deciding what its path names, is
  owned by root or a deployer, and writable by nobody else: never by
  others, and by its group only if that group is a deployer group.
  Otherwise `HKDFGUARD_ERR_FILE_UNTRUSTED` (-39). The calling account is
  trusted only if it is a deployer, so a key file the application wrote --
  or copied into a folder of its own -- is refused.

Under **developer**, anyone who can reach the provider may create a KEK,
and key files owned by root or by the calling user are trusted, with no
group write allowed: the rule before security models existed. The first
key file read under it in each process is audited as event 1005
(Warning), as a reminder that the host is not running production.

Wrapping and unwrapping are the same in both models. Who may use a KEK at
all is still the provider's own access control (TPM access and the key
file's mode, the PIN file, the secret file's mode): wrap and unwrap
are the same HMAC operation on the KEK, so nothing can grant one without
the other. What the model decides is whose key files are believed.

A deployment, as root:

```sh
# Deployers: the accounts (or CI runner) that run `hkdfguard wrap`.
sudo usermod -aG hkdfguard-deployers alice

# A folder the deployers share; setgid, so new files keep the group.
sudo install -d -o root -g hkdfguard-deployers -m 2775 /etc/hkdfguard/keys/orders

# Security admin: provision the KEK, once. Record the fingerprint.
sudo hkdfguard provision -sn com.company.orders

# Deployment admin (alice, or root): wrap, readable by the service's group.
printf '%s' "$DEK_B64" | hkdfguard wrap -kf /etc/hkdfguard/keys/orders/orders.key \
    -sn com.company.orders --dek-stdin -g orders -fp <fingerprint>

# The service (user orders, not a deployer) only opens and unwraps it.
```

Things to know:

- **Upgrading changes the default.** On a host with no `security_model`,
  key files owned by the application's own account -- `hkdfguard wrap` run
  as the service user, say -- become `FILE_UNTRUSTED` (-39). Redeploy them
  as root or a deployer, or set `security_model = "developer"` until you
  have.
- **Membership is looked up on every `hkdfguard_open_file` call**, through
  NSS, so LDAP and sssd groups count, and a slow directory slows the call.
  Removing a deployer makes every key file they own untrusted at once:
  redeploy those files first.
- **Removing a deployer from the group does not end what they can do.** A
  session they already have open keeps the group in its kernel credentials
  until it ends, and with it write access to every group-writable folder
  the deployers share. The library stops trusting files they *own*, so
  anything they write or replace from then on is refused -- but they can
  still delete or rename the other deployers' key files there. End their
  sessions when you remove them (`loginctl terminate-user <name>`, or
  `pkill -KILL -u <name>`), and check the shared folders afterwards.
- **The packages use a group that already exists.** `hkdfguard` and
  `hkdfguard-deployers` are looked up through NSS, at install and by the
  library, so a directory (LDAP, sssd) group of the same name *is* the
  deployer group, with whatever members it has. Installing warns when
  either group is already there from a directory or with members; check
  `getent group hkdfguard-deployers` before relying on the production
  model on a directory-joined host.
- Tools can ask the library the same questions: `hkdfguard_security_model`
  (the model, and whether a key file this process writes would be trusted)
  and `hkdfguard_key_file_principal_trusted("uid:<n>"` or `"gid:<n>")`.
- `scripts/verify-roles.sh` checks the whole split end to end, as root,
  against a release build.

## Who can use the keys

On Linux, anything that can reach a service's provider **and** read its
wrapped key file can recover that DEK. For the TPM, reaching the provider
means TPM access plus read access to the service's TPM key file. Arrange
permissions so that only the service's own account can do both.

| File | Owner and mode | Why |
|---|---|---|
| `/etc/hkdfguard/` | `root:root 0755` | Only root may change what's inside |
| `/etc/hkdfguard/policy.toml` | `root:root 0644` | Readable by services; changeable only by root |
| `/var/lib/hkdfguard/tpm/` | `root:<key-users> 0750` | Only root may add or replace a key; its group is the group of each key file in it |
| `/var/lib/hkdfguard/tpm/<service>.tpmkey` | `root:<key-users> 0440` (`provision` sets it) | Readable by the services allowed to use TPM keys |
| `/var/lib/hkdfguard/tpm/.lock` | `root:root 0600` (`provision` creates it) | Empty; held while a key is provisioned or retired. Only root can open it, so no service can hold up either |
| `/var/lib/hkdfguard/tpm/<service>.tpmauth` | `root:<service-group> 0440`, the group from `tpm.auth_groups`; `root:root 0400` with none (`provision` sets it) | The key's authValue: only that service may read it |
| `/etc/hkdfguard/tpm.owner-auth` (if used) | `root:<key-users> 0440` | Every TPM-using service must read it, and so holds the Owner hierarchy's password |
| `/etc/hkdfguard/pkcs11.pin` | `root:<key-users> 0440` | As above |
| External secret `<dir>/<service>` | root, `0400`; or `root:<group> 0440`; the service's user only under the developer model or with a pinned key | Only that service (or the pod's `fsGroup`) |
| Wrapped key files (CLI output) | root or a deployer, `:<service-group> 0640` | Only that service can read its wrapped DEK; under the production model, only root's and deployers' are trusted |
| Folder holding key files | root or a deployer; `root:hkdfguard-deployers 2775` to share it; beneath a [key file root](#where-key-files-may-be) | Nobody untrusted can replace a key file |
| `/etc/hkdfguard/keys/`, `/var/lib/hkdfguard/keys/` (the default key file roots; the packages create them, and leave existing ones as they are) | `root:root 0755`; a folder per service inside, `root:root 0755` or `root:hkdfguard-deployers 2775` for deployers to share | Key files anywhere else are refused unless the policy lists their folder in `key_files.roots` |
| `/var/lib/hkdfguard/delivery/` | `root:hkdfguard-deployers 0750` (the packages create it) | Envelope delivery: only root may add or replace a delivery key; its group is whoever delivers envelopes. See [The delivery directory](#the-delivery-directory) |
| `/var/lib/hkdfguard/delivery/<service>.dk`, `<service>.dk-prev` | `root:<directory's group> 0440` (`delivery-key create` and `rotate` set it) | The service's current and previous delivery keys: the public key, and the private half sealed under the service's KEK |
| `/var/lib/hkdfguard/delivery/.lock` | `root:root 0600` (created with the first delivery key) | Empty; held while a delivery key is created, rotated or retired. Only root can open it, so no deployer can hold up key management |
| `/var/lib/hkdfguard/delivery/state/<service>.lock` | `<who ran wrap>:<directory's group> 0640` (created by the service's first delivery) | Empty; held while an envelope is delivered to that service |
| `/var/lib/hkdfguard/delivery/state/` | `root:hkdfguard-deployers 2770` (the packages create it) | Deployers record accepted envelopes here |
| `/var/lib/hkdfguard/delivery/state/<service>.state` | whoever ran `wrap`, `:<directory's group> 0640` | The service's replay state |
| `/var/lib/hkdfguard/delivery/state/<service>@<secret name>.state` | whoever ran `protect`, `:<directory's group> 0640` | The replay state of one sealed secret |

The packages create two groups, from `packaging/hkdfguard.sysusers`
(`/usr/lib/sysusers.d/hkdfguard.conf`), and never remove them, on
uninstall or purge, since a group created again could get another gid:
`hkdfguard`, for the accounts that may use the keys (nothing in the library
names it), and `hkdfguard-deployers` (see
[Security model](#security-model-who-may-provision-wrap-and-unwrap)).

A practical layout for several services on one host:

```sh
# hkdfguard and /var/lib/hkdfguard/tpm exist if the packages are installed; otherwise:
sudo groupadd --system hkdfguard        # may use the keys at all
sudo install -d -m 0750 -o root -g hkdfguard /var/lib/hkdfguard/tpm
# Each service runs as its own user, in the tss and hkdfguard groups,
# and its wrapped key files are group-owned by that service's own group.
```

Every member of `hkdfguard` can read every service's key file, but only a
service's own group (from `tpm.auth_groups`) its authValue file, and
without its authValue another service's key file is useless. List each
service's group in `tpm.auth_groups` before provisioning it; the services
still need the directory's group to reach their files.

The same holds for any file above that a group can read: every member of
that group holds the key it protects, not just read access to a file. An
external secret *is* the KEK's private key, so whoever can read it can
unwrap the service's payloads and wrap new ones, from any host and
indefinitely. A `root:<group> 0440` external secret makes every account in
that group (or every container in the pod's `fsGroup`) a holder of that
service's KEK. Give each service its own group, or deliver the secret
uid-scoped (`0400`, for example through systemd `LoadCredential=`).

## Where key files may be

The library opens a key file only if its real path is beneath a folder the
policy allows. "Real" means every symbolic link is resolved first. This
applies to `hkdfguard_open_file`, `hkdfguard_open_secret_file` and the
encrypt and decrypt sessions. The CLI's `wrap`, `rewrap` and
`protect --key-file-path` won't write a key file anywhere else either.

The `[key_files]` table sets the folders:

```toml
[key_files]
roots = ["/etc/hkdfguard/keys", "/var/lib/hkdfguard/keys"]   # the default
```

- **Default.** Without `roots`, the two folders above. The packages
  create both, `root:root 0755`, and leave existing ones as they are.
  Inside them, make a folder per service: `root:root 0755`, or
  `root:hkdfguard-deployers 2775` for deployers to share. Installed some
  other way, create the roots yourself, the same way.
- **Listing roots replaces the defaults.** To keep them, list them too.
- **Any depth.** `/var/lib/hkdfguard/keys` allows
  `/var/lib/hkdfguard/keys/orders/dek.wrapped`. A root itself is not a key
  file.
- **Compared folder by folder**, not as text: `/srv/keys` does not allow
  `/srv/keys-old/a.key`.
- **Symbolic links are judged by where they lead.** A link inside a root
  that points outside every root is refused. A link elsewhere that points
  into a root is accepted.
- **Roots are compared as written, never resolved.** Name each folder by
  its real path (`/run/...`, not `/var/run/...`), or nothing will ever be
  found inside it.
- **Invalid policies.** An empty list, a relative path, a path with `..`,
  `/` itself, a duplicate, or more than 64 roots makes the whole policy
  invalid (`POLICY_INVALID`, `-9`). An allow list that allows nothing, or
  everything, is almost certainly a mistake.

A key file outside every root gets `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`
(`-40`). It is never opened, not even to see what it is, and audit event
2003 records the refusal with the path.

The roots are an allow list **on top of** the ownership and permission
checks in [Who can use the keys](#who-can-use-the-keys), never instead of
them. A file someone else could have replaced is refused as `-39` wherever
it is, so a root listed by mistake (`/tmp`, say) still admits nothing
untrusted.

A session re-reads its key file at every refresh (`refresh_seconds`),
with the policy as it is then. A key file whose folder is removed from the
roots fails each refresh, and after `max_refresh_failures` its session is
suspended, as for any key file that stops passing its checks.

## Encrypt and decrypt sessions

`hkdfguard_encrypt` and `hkdfguard_decrypt` keep each key file's DEK in
memory between calls: a *session* per service and key file path. The
`[session]` table governs them. Every setting is optional; a value of the
wrong type or out of range makes the whole policy invalid
(`HKDFGUARD_ERR_POLICY_INVALID`), so a typo fails closed rather than
loosening anything. Settings are read when a session opens and again by
each refresh, so a change reaches an open session within one refresh
interval.

| Setting | Default | Range | What it does |
|---|---|---|---|
| `refresh_seconds` | 60 | 1–300 | How often a background thread re-reads the key file and reveals the DEK again through the provider. This is how long a revoked KEK, a removed key file or a tightened policy can go unnoticed by a running process. |
| `max_refresh_failures` | 3 | 0–100 | Refreshes that may fail in a row before the keys are wiped and calls return `HKDFGUARD_ERR_SESSION_SUSPENDED` (event 2009). A session also counts as suspended once its last successful reveal is older than `refresh_seconds × (max_refresh_failures + 1)`, however the refresher is doing. `0` keeps the keys however many refreshes fail. |
| `allow_fail_open` | false | bool | Must be `true` for `max_refresh_failures = 0`: fail-open has to be asked for twice. Every session then opened writes event 1010. |
| `idle_seconds` | 900 | 1–86400 | A session unused this long is wiped; the next call reveals it again (one provider round trip). |
| `max_sessions` | 8 | 1–64 | Most key files with a session in one process, counted per caller identity: a process that changes its credentials holds one session per identity for each key file. A process normally uses a few. Lowering it ends no open session; new ones are refused (`HKDFGUARD_ERR_SESSION_LIMIT_REACHED`) until enough end. |
| `max_wrapped_sessions` | 16 | 1–256 | Most wrapped-key sessions in one process (`hkdfguard_encrypt_wrapped` / `hkdfguard_decrypt_wrapped`: a payload the application holds in memory, in place of a key file), counted per caller identity and apart from `max_sessions`, so neither kind takes the other's places. Two payloads of one DEK are two sessions. Lowering it ends no open session; new ones are refused (`HKDFGUARD_ERR_SESSION_LIMIT_REACHED`) until enough end, including by `hkdfguard_wrapped_key_release`. |
| `require_locked_memory` | true | bool | Refuse to open a session whose keys can't be locked in RAM (`HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`). `false` opens it unlocked and writes event 1012 once per process. It governs the 2 MiB stack that envelope delivery's key operations run on in the same way: `false` lets them run on an unlocked stack, with a warning logged once. The delivery key's own mapping is always locked. |
| `use_secretmem` | false | bool | Keep the keys in `memfd_secret(2)` memory, unmapped from the kernel's direct map; refuse to open a session if it isn't available. It prevents hibernation while mapped, and kernels before 6.5 need the `secretmem.enable` boot parameter. |

The keys need 24 KiB of locked memory plus two guard pages, once per
process. Wrapped-key sessions add their own, only once one is opened: one
4 KiB page (plus two guard pages) for each 20 sessions open at once, and
at most twice that while sessions that ended still have a refresh in
flight -- 104 KiB at the ceiling of 256. Under systemd, give the service
enough, for example:

```ini
[Service]
LimitMEMLOCK=1M
```

The library never raises the limit itself.

**Examples.** A service that must notice a revoked KEK within ten
seconds, and stop using its keys after half a minute without a successful
refresh:

```toml
[session]
refresh_seconds = 10
max_refresh_failures = 2      # suspended after 2 failures, and in any case 30 s after the last reveal
```

A host with `memfd_secret` that should keep keys out of the kernel's
direct map, with few key files per process:

```toml
[session]
use_secretmem = true
max_sessions = 4
idle_seconds = 300
```

A short-lived batch job that would rather keep its keys through a provider
outage than stop halfway (understand what this gives up: a revoked KEK is
not honoured until the process exits):

```toml
[session]
max_refresh_failures = 0
allow_fail_open = true
```

## DEK age limits

Every DEK payload records when its DEK was first wrapped
(`dek_created_at`, seconds since the epoch, UTC). The library sets it from
the host's clock on the first wrap, from any DEK source; nothing a caller
or an administrator passes sets or changes it, and it is authenticated
with the rest of the payload, so altering it makes the payload fail to
unwrap. The `[payloads]` table limits how old a DEK may be:

| Setting | Default | Range | What it does |
|---|---|---|---|
| `encrypt_max_age_seconds` | none | 60–315360000 | A DEK older than this no longer encrypts: `hkdfguard_encrypt` and `hkdfguard_encrypt_wrapped` return `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED`. Decrypt, and unwrap, still work, so values already written stay readable while the application moves to a new DEK. |
| `max_age_seconds` | none | 60–315360000 | A DEK older than this can't be used at all: `hkdfguard_unwrap_dek`, opening a session, and every encrypt and decrypt return `HKDFGUARD_ERR_PAYLOAD_EXPIRED`. An open session is ended, its keys wiped, by the first call past the limit, not at its next refresh. |

`encrypt_max_age_seconds` greater than `max_age_seconds`, a value out of
range, a value of the wrong type, or an unknown key makes the whole policy
invalid (`HKDFGUARD_ERR_POLICY_INVALID`).

- **Wall clock.** Age is the host's wall clock (`CLOCK_REALTIME`) minus
  `dek_created_at`. Setting the clock forward ages every DEK with it, and
  setting it back makes them younger. `dek_created_at` is the claim of the
  host that wrapped the DEK, made with that host's clock. It is not a
  trusted timestamp.
- **Future dates.** While either limit is set, a payload dated more than
  300 seconds after the host's clock is refused with
  `HKDFGUARD_ERR_PAYLOAD_EXPIRED`, so that a payload dated ahead can't
  escape the limits. With no limit set, the date is recorded and never
  checked.
- **What they apply to.** DEK payloads only: key files, wrapped-key
  sessions and `hkdfguard_unwrap_dek`. Secret payloads
  (`hkdfguard_unwrap_secret`) are never limited. `hkdfguard_unwrap_dek`
  applies only `max_age_seconds`: the library doesn't know what the
  caller will do with the DEK, so an application that encrypts with an
  unwrapped DEK must apply its own encrypt limit.
- **Policy changes.** These settings are read on every unwrap and every
  session open. They reach an already open session at its next refresh
  attempt (within `refresh_seconds`), as every `[session]` setting does,
  whether or not the attempt succeeds. An attempt that reads the policy but
  can't reach the provider still applies the new limits, and ends a
  session whose DEK is past the new `max_age_seconds`. This matters most
  for a fail-open session (`max_refresh_failures = 0`), which is never
  suspended however long its provider is down. Only an attempt that can't
  read the policy keeps the old limits.
- **Audit.** Each refusal, and each session ended by a limit, writes event
  2014 (warning) with the payload's `dek_created_at` and the limit
  (`limit=encrypt` or `limit=max`, with `future=true` for a future-dated
  payload). It is written once per payload and limit per process.

**Example.** Encrypt with a DEK for at most 90 days, and keep
values readable for two years:

```toml
[payloads]
encrypt_max_age_seconds = 7776000    # 90 days
max_age_seconds = 63072000           # 2 years
```

Choose `max_age_seconds` longer than any value written with the DEK must
stay readable: past it, those values can't be decrypted until the limit is
raised.

## Envelope delivery

`hkdfguard wrap` can take a DEK in a signed, ML-KEM-encrypted *envelope*
instead of as plaintext ([usage.md](usage.md#delivering-a-dek-in-an-envelope)
has the workflow and the commands). The `[delivery]` table governs it.
Every setting is optional, and with no `[delivery]` table at all plaintext
delivery works exactly as before and every envelope is refused, because no
signer is pinned.

```toml
[delivery]
require_signed_delivery = ["com.company.orders"]

[delivery.pinned_signers]
"com.company.orders" = ["<64 hex>", "<64 hex>"]
```

| Setting | Default | Range | What it does |
|---|---|---|---|
| `key_dir` | `/var/lib/hkdfguard/delivery` | an absolute path | The delivery directory: each service's delivery keys and replay state (below). It is not the TPM key directory: a PKCS#11 or external-secret host has one too. |
| `max_envelope_lifetime_seconds` | 3600 | 60–86400 | The age, counted from when it was created, at which an envelope or sealed secret is refused, whatever expiry its sender gave it. One setting for the host, not per service. The sender's own `--expires-in` applies as well, and the earlier of the two ends it. A longer `--expires-in` is no reason to refuse while the delivery is young, but the sender cannot see this limit, so keep the pipeline's value below it. |
| `clock_skew_seconds` | 300 | 0–3600 | How far in the future, by this host's clock, an envelope's creation time may be. |
| `require_signed_delivery` | nobody | `true`, `false`, or a list of service names | The services for which `hkdfguard wrap` refuses a plaintext DEK (`--dek-stdin`, `--dek-file`) with `SIGNED_DELIVERY_REQUIRED` and audit event 2013. `true` covers every service. |
| `require_signed_secrets` | nobody | `true`, `false`, or a list of service names | The services for which `hkdfguard protect` refuses a plaintext secret (`--secret-stdin`, `--secret-file`), with the same code and event. Separate from the setting above: neither implies the other. |
| `[delivery.pinned_signers]` | empty | per service: a list of 1 to 16 fingerprints, each exactly 64 hex characters | Who may sign envelopes and sealed secrets for the service: the SHA-256 fingerprint of each allowed ML-DSA-87 public key. A service with no entry accepts no envelope (`ENVELOPE_SIGNER_UNTRUSTED`). |

**Pinning a signer.** The library never writes the policy.
`hkdfguard delivery-signer fingerprint --public-key <file> --service-name
<service>` prints the line to add under `[delivery.pinned_signers]`; put it
there as you put any other setting. A pin is a list so that a signer can be
rotated with an overlap: add the new fingerprint, move the pipeline to the
new key, remove the old one. Removing a fingerprint revokes that signer at
the next `wrap`. Service names are quoted and compared case-insensitively,
as in the `pinned_keys` tables.

**A signer key signs delivery envelopes and nothing else.** Do not pin a
key that has any other use. What tells an envelope's signature from any
other signature by the same key is a label at the front of the signed
bytes, which holds only while the key signs no other kind of message.

**What makes the policy invalid.** As everywhere in the policy, a mistake
here fails closed: every call fails with `HKDFGUARD_ERR_POLICY_INVALID`
(-9), for every service, until it is corrected. The message names the key
and the service.

- An unknown key in `[delivery]`, a value of the wrong type, or one out of
  range (`delivery.max_envelope_lifetime_seconds is ..., outside
  60..=86400`).
- A service name, in either place, that is not a valid service name, or
  listed twice (two spellings that differ only in case are the same
  service).
- A fingerprint that is not exactly 64 hex characters, an empty list, a
  list of more than 16, or the same fingerprint twice for one service. To
  stop accepting envelopes for a service, remove its entry: an empty list
  is refused.
- `require_signed_delivery` naming a service with no entry in
  `[delivery.pinned_signers]` (`... names "com.company.orders", which has no
  entry in [delivery.pinned_signers], so nothing could be delivered to
  it`). Plaintext would be refused by the setting and every envelope for
  want of a signer.
- `require_signed_delivery = true` with no signer pinned for any service.
  With at least one pinned, `true` is valid, and a service with no pin of
  its own can then receive nothing, plaintext or envelope, which is found
  only when something is delivered to it.
- `require_signed_delivery` set to `true` or to a non-empty list on a
  build of the library without the `delivery` feature, which could never
  accept an envelope. Every package is built with the feature.
- The same mistakes in `require_signed_secrets`, which is held to the same
  three rules.

**Upgrade the library, then the policy.** A library from before envelope
delivery refuses unknown tables like unknown keys, so it treats a policy
containing `[delivery]` as invalid and fails every call. On each host,
install the new library first and add the table afterwards. Rolling the
library back means removing the table first. The same goes for
`require_signed_secrets`, which libraries up to 0.9.4 don't know.

**`require_signed_delivery` is not a security boundary against local
processes.** It is a rule of the CLI's `wrap`: the refusal is made from the
command line and the policy alone, before the DEK is read. The C API never
consults it. An application allowed to call the library can still call
`hkdfguard_wrap_dek` with a DEK of its own for any service, as it always
could. The setting governs the deployment workflow: it makes sure that what
deployers deliver arrives signed. `require_signed_secrets` is the same kind
of rule, for `protect`: `hkdfguard_wrap_secret` never consults it.

### The delivery directory

```text
<key_dir>/                       root:hkdfguard-deployers 0750
<key_dir>/.lock                  root:root 0600                  root's key-management lock
<key_dir>/<service>.dk           root:<directory's group> 0440   current delivery key
<key_dir>/<service>.dk-prev      root:<directory's group> 0440   previous delivery key, after a rotation
<key_dir>/state/                 root:hkdfguard-deployers 2770
<key_dir>/state/<service>.state  <who ran wrap>:<directory's group> 0640   replay state
<key_dir>/state/<service>@<secret name>.state  likewise                    replay state of one sealed secret
<key_dir>/state/<service>.lock   <who ran wrap>:<directory's group> 0640   the service's delivery lock
```

The packages create `/var/lib/hkdfguard/delivery` and its `state/` with
these owners and modes, and leave existing ones as they are. The library
never creates either. If you set another `key_dir`, or installed without
the packages, create them as root; the error for a missing directory gives
the same commands:

```sh
sudo install -d -m 0750 -o root -g hkdfguard-deployers /var/lib/hkdfguard/delivery
sudo install -d -m 2770 -o root -g hkdfguard-deployers /var/lib/hkdfguard/delivery/state
```

- **The directory and the key files** are held to the TPM key directory's
  rules: the directory and every directory above it must be owned by
  whoever may create KEKs (root, under the production security model) and
  changeable by nobody else; a key file must be a regular file, never a
  symlink, with no access for others, and group-readable only when root
  owns it. `delivery-key create` and `rotate` write the key files and the
  lock file; nothing else should.
- **`state/` and the state files** are held to the key-file rule instead,
  because whoever runs `wrap` writes them: owned by root or a deployer, and
  group-writable only through a deployer group. `state/` is setgid so that
  a state file keeps the directory's group.
- Under the developer security model both rules relax as they do for TPM
  key files and wrapped key files.
- **Whoever delivers an envelope must be in the directory's group**, to
  read the delivery key, hold the lock and write the state. With the
  packaged layout that is `hkdfguard-deployers`. Reading a `.dk` file
  grants nothing by itself: the private half inside it is sealed under the
  service's KEK.
- A file that is present but untrusted or malformed is an error
  (`FILE_UNTRUSTED`, `FILE_MALFORMED`), never treated as missing, so a
  planted or damaged file can't pass for "no delivery key" or "nothing
  delivered yet".
- Two locks. `.lock`, which only root can open, serializes
  `delivery-key create`, `rotate` and `retire`. `state/<service>.lock`
  serializes the deliveries to one service, so that an envelope delivered
  twice at once is accepted once. A command waits up to 30 seconds for
  its lock. A deployer can hold a service's delivery lock, which stalls
  deliveries to that service only; nobody but root can hold up key
  management.

**Keep it on persistent storage.** The delivery directory is state, not
configuration. A host that loses it (a container without a volume for it,
on restart) loses its delivery keys, so envelopes sealed to them can no
longer be opened, and its replay state. The pipeline must then be given,
and pin, a new delivery key.

**Replay state, and who can reset it.** After each accepted envelope the
host records, per service, the creation time of the latest envelope
accepted and the IDs of the envelopes accepted with that time. An envelope
that was accepted before, or is older than the last one accepted, is
refused (`ENVELOPE_REPLAYED`), which is what stops a recorded envelope
being delivered again to put a retired DEK back. Three consequences:

- Envelopes for a service must be delivered in the order they were sealed.
  Those sealed in the same second may arrive in any order.
- The state is per service, not per key file: a service with several key
  files shares one sequence. Each sealed secret has a sequence of its own,
  by its name, apart from the DEK's.
- A deployer can delete or rewrite a state file, since deployers write
  them, and restoring one from a backup has the same effect. The protection
  then falls back to the time limits: only an envelope that has
  not yet expired can be replayed, one hour at most with the default
  `max_envelope_lifetime_seconds`. A shorter limit narrows that window.
  Someone who is neither root nor a deployer cannot change the file.

`hkdfguard retire`, which deletes a service's KEK, also removes its `.dk`,
`.dk-prev` and `.state` files, its secrets' included. It removes the `.state` files only if it can
take the service's delivery lock at once; while a delivery holds it, they
are left and reported, so a deployer can't stall the retirement. The
`.lock` file stays: a delivery could be holding a lock on it.

## Policy reference

Every setting, with its default. Only `[selection]` is required.

```toml
security_model = "production"   # production | developer. Must come before any [section].
deployer_groups = []            # production only: groups whose direct members deploy key files,
                                # besides hkdfguard-deployers. Names, not gids.
preferred_order = ["tpm2", "pkcs11", "external-secret"]
                         # with mode = "prefer": the order to try; providers left out are never used.
                         # The only way to allow "ephemeral" (besides `require`). Must come before any [section].

[selection]
mode = "prefer"          # prefer | require | require-level
provider = "tpm2"        # with "require": tpm2 | pkcs11 | external-secret | ephemeral
level = "hardware"       # with "require-level": ephemeral | software | external | hardware
allow_unwrap_from_lower_provider = false   # true: unwrap payloads wrapped under a provider later in the order than
                                           # one holding the service's KEK now. Only while those are re-wrapped:
                                           # it logs a warning the first time it lets one through.

[key_requirements]
minimum_protection = "external"   # exclude providers below this level, whatever the mode (default: no minimum)

[startup_behavior]
setup_min_delay_ms = 1000         # minimum duration of create_kek / kek_exists calls; 0 disables, max 60000

[audit]
unwrap_success = true             # false: no audit record for a successful unwrap (README "Audit trail")

[session]                         # hkdfguard_encrypt / hkdfguard_decrypt; see "Encrypt and decrypt sessions"
refresh_seconds = 60              # 1..300
max_refresh_failures = 3          # 0..100; 0 = fail open, which needs allow_fail_open
allow_fail_open = false
idle_seconds = 900                # 1..86400
max_sessions = 8                  # 1..64
max_wrapped_sessions = 16         # 1..256
require_locked_memory = true
use_secretmem = false

[key_files]                       # where key files may be; see "Where key files may be"
roots = ["/etc/hkdfguard/keys", "/var/lib/hkdfguard/keys"]   # 1..64 absolute real paths, not "/"; listing any replaces these

[payloads]                        # DEK age limits; see "DEK age limits". Default: none
encrypt_max_age_seconds = 7776000 # 60..315360000; at most max_age_seconds
max_age_seconds = 63072000        # 60..315360000

[tpm]
tcti = "device:/dev/tpmrm0"
key_dir = "/var/lib/hkdfguard/tpm"                    # one <service>.tpmkey per service
owner_auth_file = "/etc/hkdfguard/tpm.owner-auth"     # default: unset (empty owner password)
require_pinned_names = false
session_encryption = "on"                             # on | off (off: test harnesses only)
pinned_session_salt_key_name = "000b<64 hex chars>"   # default: unset; provision refuses until it is set, and prints the Name
allow_unpinned_provisioning = false                   # true: provision without the pin (firmware or virtual TPMs, test harnesses)

[tpm.auth_groups]                                     # default: none (every .tpmauth file root:root 0400)
"com.company.orders" = "orders"                       # its .tpmauth file root:orders 0440

[tpm.pinned_names]
"com.company.orders" = "000b<64 hex chars>"

[external_secret]
dir = "/run/secrets/hkdfguard"    # default: the first existing conventional mount
require_pinned_keys = true        # only services in pinned_keys have a KEK here; default: true under production, false under developer

[external_secret.pinned_keys]
"com.company.orders" = "<64 hex chars>"           # or a list of them, while rotating

[pkcs11]
module = "/usr/lib/vendor/libvendor-pkcs11.so"   # default: unset (PKCS#11 not used)
pin_file = "/etc/hkdfguard/pkcs11.pin"
pin_state_dir = "/run/hkdfguard/pkcs11"          # default: unset (a rejected PIN is remembered per process only)
token_label = "hkdfguard-prod"                   # 1 to 32 bytes
token_serial = "0123456789abcdef"                # 1 to 16 bytes
require_pinned_keys = true                       # only the services below have a key on the token; default: true under production, false under developer

[pkcs11.pinned_keys]                             # default: none
"com.company.orders" = "<64 hex chars>"          # the fingerprint provision prints; or a list of them

[delivery]                                       # envelope delivery; see "Envelope delivery"
key_dir = "/var/lib/hkdfguard/delivery"          # delivery keys and replay state
max_envelope_lifetime_seconds = 3600             # 60..86400: the age from which a delivery is refused
clock_skew_seconds = 300                         # 0..3600
require_signed_delivery = false                  # true | false | ["com.company.orders", ...]; default: nobody.
                                                 # Every service it covers needs a pinned signer below
require_signed_secrets = false                   # the same, for `protect` and plaintext secrets

[delivery.pinned_signers]                        # default: none (no envelope is accepted)
"com.company.orders" = ["<64 hex chars>"]        # 1 to 16 fingerprints; the line delivery-signer fingerprint prints
```

Notes:

- Set `provider` only with `mode = "require"`, and `level` only with
  `mode = "require-level"`. Any other combination is rejected.
- All paths must be absolute.
- A library older than envelope delivery refuses a policy containing
  `[delivery]`. Upgrade the library on a host before adding the table.
- Settings are checked whenever the policy is read, whichever provider ends
  up being used. For example, a `session_encryption` value other than
  `on` or `off` makes every call fail, even on a host that never uses its
  TPM.
