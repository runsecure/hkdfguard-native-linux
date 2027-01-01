# Using HKDFGuard

This page covers the day-to-day workflow: provisioning a service's key,
wrapping a Data Encryption Key (DEK) with the CLI, and unwrapping it from your
application. It assumes HKDFGuard is installed ([installation.md](installation.md))
and the host is configured ([configuration.md](configuration.md)).

- [Concepts](#concepts)
- [The deployment workflow](#the-deployment-workflow)
- [The CLI: `hkdfguard`](#the-cli-hkdfguard)
- [Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope)
- [Delivering a sealed secret](#delivering-a-sealed-secret)
- [The C API](#the-c-api)
- [Building and linking](#building-and-linking)
- [The application's account](#the-applications-account)

## Concepts

| Term | Meaning |
|---|---|
| **DEK** (data encryption key) | Exactly 32 bytes that your application uses to encrypt its own data. HKDFGuard protects it; it doesn't use it. |
| **KEK** (key encryption key) | A per-service 256-bit HMAC-SHA-256 key held by the provider (TPM, HSM or secret file). It never leaves the provider. Each payload is encrypted with its own AES-256-GCM key, which the provider derives from the KEK. |
| **Service name** | Names the KEK, e.g. `com.company.orders`. |
| **Wrapped DEK** | The DEK encrypted under the service's KEK: up to 284 bytes, safe to store on disk. |

**Service names** are 1 to 128 bytes of ASCII letters, digits and dots, must
not start with a dot or contain `..`, and are case-insensitive
(`Com.Company.Orders` and `com.company.orders` are the same KEK). Treat them
as public identifiers, not secrets.

**A DEK can only be wrapped on the host that holds the KEK.** You can't
pre-wrap a DEK on a build server for a target host. The plaintext DEK is
delivered to the host, and wrapped there.

There are two ways to deliver it, both supported: as plaintext, on
`wrap`'s standard input or in a file, or sealed in an *envelope* that only
the host can open and that a signer the host's policy pins has signed. See
[Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope).

## The deployment workflow

```
deployment (once per host and DEK)                application (every start)
---------------------------------------           ---------------------------
1. provision the service's KEK          ──┐
2. wrap the DEK into a key file           ├──>     read the key file
   (the plaintext DEK is then discarded)  │        hkdfguard_unwrap_dek -> DEK
                                          │        use the DEK, wipe it
```

```sh
# 1. Once per host, as root (the security admin): make sure the service has a KEK.
sudo hkdfguard provision -sn com.company.orders

# 2. As root or a deployer (the deployment admin): wrap the DEK, delivered
#    by your secrets pipeline, into a key file the service's group may read.
#    Under production the key file's folder, and every folder above it, must
#    be owned by root or a deployer -- not a StateDirectory= the service owns.
sudo install -d -m 0755 -o root -g root /var/lib/hkdfguard/keys/orders
printf '%s' "$DEK_B64" | sudo hkdfguard wrap \
    -kf /var/lib/hkdfguard/keys/orders/dek.wrapped -sn com.company.orders --dek-stdin -g orders

# 3. The service (the application) only reads the key file and unwraps it.
```

These are the production security model's three roles, the default: only
root provisions and retires, only root or a deployer (a member of
`hkdfguard-deployers`) writes key files the library will trust, and the
application unwraps. Under `security_model = "developer"` anyone who can
reach the provider may do all three. See
[configuration.md](configuration.md#security-model-who-may-provision-wrap-and-unwrap).

What `provision` does depends on the provider:

| Provider | What `provision` does |
|---|---|
| TPM | Has the TPM generate the key and saves it as the service's key file, once; later runs load it into the TPM, check any pinned Name, and report "already provisioned". With `require_pinned_names`, it creates the key file for an unlisted service, then fails and prints the policy line to add. **Back up the key file**: a lost key file is a lost KEK. |
| PKCS#11 | Generates the HMAC secret key on the token, once; later runs find it there and report "already provisioned". With `require_pinned_keys` (on by default under the production security model), it generates the key for an unpinned service, then fails and prints the policy line to add. |
| External secret | Checks the delivered file, that it holds a valid key, and that its fingerprint matches any pin: the file itself is the provisioning. With `require_pinned_keys` (on by default under the production security model), it fails for an unpinned service and prints the policy line for the mounted key. |
| Ephemeral | Refused by the CLI, for `provision` and `wrap` alike: an ephemeral key lives only in the process that creates it, so the application must wrap its own DEKs. |

`provision` also prints the KEK's fingerprint. Record it: `retire` asks
for it, and a later `provision` prints it again so you can confirm the
service still has the same KEK.

## The CLI: `hkdfguard`

```
hkdfguard provision --service-name|-sn <name>
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name> \
               (--dek-stdin | --dek-file <path> | --dek-envelope-stdin | --dek-envelope-file <path>) \
               [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]
hkdfguard rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <64 hex chars>]
hkdfguard retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>
hkdfguard decrypt --key-file-path|-kf <path> --service-name|-sn <name> \
                  --algorithm|-alg <aesgcm256|chachapoly> \
                  (--value|-v <base64> | --value-stdin | --value-file <path>) \
                  (--secret-name|-sid <name> [--purpose configuration|cache] | --purpose none | --aad-hex <hex>) \
                  [--raw | --base64]
```

| Option | Meaning |
|---|---|
| `--service-name`, `-sn` | The service whose KEK is used |
| `--key-file-path`, `-kf` | Where `wrap` writes the wrapped DEK (mode `0600`, owned by whoever runs the command). No symbolic link may be in the path above the file, and no folder above it, up to `/`, may be writable by group or others -- sticky folders such as `/tmp` included, since `hkdfguard_open_file` refuses a key file there (`-39`). Checked before the DEK is read. Under the developer model only the folders' modes are checked, not who owns them; under production each folder must be owned by root or a deployer, and may be group-writable only through a deployer group (a `root:hkdfguard-deployers 2775` folder), exactly as the library will check it. The file must also be beneath a folder the policy allows key files in (`key_files.roots`; by default `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`), or `hkdfguard_open_file` refuses it (`-40`); that is checked before the DEK is read too. |
| `--dek-stdin` | Read the DEK, base64 of exactly 32 bytes, from standard input |
| `--dek-file <path>` | Read the DEK from a file: a regular file, not a symlink and not reached through one, owned by root or you, mode `0400` or `0600`, in a folder that -- with every folder above it, up to `/` -- is owned by root or you and not writable by group or others, sticky folders such as `/tmp` included (a sticky folder on a read-only mount is exempt), and no POSIX ACL entry giving anyone else access |
| `--dek-envelope-stdin`, `--dek-envelope-file <path>` | Read the DEK from a signed envelope instead: see [Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope). `wrap` takes exactly one of the four DEK sources; two, or none, is an invalid command line |
| `--group`, `-g` | Also let this group read the key file (mode `0640`). For a service running as another user. Over-broad groups (`root`, `users`, `nogroup`, `nobody`, `wheel`, `sudo`, `adm`, `staff`) are refused. |
| `--fingerprint`, `-fp` | The KEK's fingerprint, as `provision` printed it (64 hex characters). For `wrap`: nothing is written unless the DEK was wrapped under that KEK. For `retire`: required; nothing is deleted unless it matches. |
| `--force`, `-f` | Replace an existing key file. The new payload is written to a temporary file in the same folder first and renamed over the old one, so a failed wrap or write never touches the old file; the replaced file is then overwritten. Refused for a symlink, a non-regular file, or a file with more than one hard link. |

| `--algorithm`, `-alg` | `decrypt`: `aesgcm256` (the .NET, Go, Java, Node and Python ports' format) or `chachapoly`. Nothing in a value says which; the wrong one fails authentication |
| `--value`, `-v`; `--value-stdin`; `--value-file <path>` | `decrypt`: the encrypted value, exactly one source. Bare base64: strip a port's `enc::v<n>::` prefix first (`"${VALUE#enc::v*::}"`). One trailing newline on stdin or in the file is ignored; at most 1 MiB. A `--value-file` must be a regular file and is not opened through a symlink; its owner and mode don't matter (it is ciphertext) |
| `--secret-name`, `-sid` | `decrypt`: the name the value was encrypted under, bound as AAD |
| `--purpose` | `decrypt`: `configuration` (default): AAD `"HkdfGuard.EncryptedConfiguration:" + NAME`; `cache`: `"HkdfGuard.Cache:" + NAME`; `none`: no AAD, and no `--secret-name`. NAME is the secret name with ASCII letters upper-cased, as the ports do |
| `--aad-hex` | `decrypt`: the AAD outright, as hex (`""` for none); excludes `--secret-name` and `--purpose` |
| `--raw`, `--base64` | `decrypt`: print the exact plaintext bytes, or their base64 and a newline, instead of the text and a newline |

Exit status: `0` success, `1` the operation failed, `2` invalid command line.

The commands for envelope delivery (`delivery-key`, `delivery-signer`,
`signer-key`, `seal-dek`, `attach-signature`) are listed under
[Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope).

Each flag may be given once, and a flag's value may not start with `-`:
`wrap -kf --force ...` is an invalid command line, not a key file named
`--force`. Write a path that starts with `-` as `./-name`.

**Keep the DEK out of command lines and environment variables.** Other
processes running as the same user can read both through `/proc`, so the CLI
doesn't accept the DEK either way.
- Pipe it with `printf`, which is a shell builtin and never appears in a
  process list. Don't use an external `echo`.
- Or pass a file, such as a systemd credential:
  `--dek-file "$CREDENTIALS_DIRECTORY/dek"`.

To generate a new random DEK as base64:
`head -c 32 /dev/urandom | base64 -w0`.

`wrap` never creates a KEK. If the service isn't provisioned, it fails and
tells you to run `provision`.

Under the production security model (the default), `provision` of a KEK
that doesn't exist yet, and `retire`, need root: anyone else gets "only root
creates or retires a KEK" (`provision` of an existing KEK only verifies it,
which anyone may). `wrap` needs root or a deployer -- a member of
`hkdfguard-deployers`, or of a group the policy lists in `deployer_groups`
-- since the library trusts only their key files; anyone else is refused
before the DEK is read ("may not persist key files ... Nothing was
written").

`wrap` prints the fingerprint of the KEK it actually wrapped under, read
from the payload it is about to write. Pass `--fingerprint` with the value
`provision` printed and it checks this for you: if the service's KEK is not
that one (replaced, re-provisioned, or on a different provider than you
expected), nothing is written and the DEK is not committed to that key.
With `--force`, the existing key file is left as it was.

`decrypt` decrypts one value and prints the plaintext. It calls
`hkdfguard_decrypt` like the application would, so it needs exactly what
the application needs (read the key file, reach the provider; no deployer
role), and the library audits it the same way. Text output must be UTF-8
and, when stdout is a terminal, free of control characters other than tab
and newline (`plaintext is not printable text; use --raw or --base64`).
A failure writes nothing to stdout. Don't keep the result in a shell
variable, and never export it: every child process, and
`/proc/<pid>/environ`, would have it. Pipe `--raw` into the consumer
instead:

```sh
printf '%s' "${VALUE#enc::v*::}" | hkdfguard decrypt -kf /var/lib/hkdfguard/keys/orders/key.bin \
    -sn com.company.orders -alg aesgcm256 -sid ConnectionStrings:Db --value-stdin --raw | consumer
```

`rewrap` re-wraps a key file in place under the KEK the service resolves
to now: the same DEK, with the same `dek_created_at`, in a new payload
(new salt, nonce and ciphertext). It is for moving a service's key files
to a new KEK, and it is not DEK rotation. The DEK never leaves the
library, which unwraps and re-wraps it in protected memory
(`hkdfguard_rewrap_dek`).

A file already under the service's current KEK has nothing to re-wrap.
`rewrap` leaves it alone and exits 1, saying so: usually the new KEK was
never created, and the next step must not be deleting the old one. With
`--fingerprint` naming that KEK it exits 0 instead, so a loop over key
files can be run again safely. With `--fingerprint`, nothing is
re-wrapped unless the service's current KEK is the one given; the
provider isn't asked to unwrap anything.

The file is replaced atomically: the new payload is written to a
temporary file beside it, flushed, given the old file's owner and group,
swapped with it, and the folder flushed. If a newer key file has landed
there meanwhile (a `wrap --force`, say), that one is kept and `rewrap`
exits 1. On a filesystem that can't swap two names, the file is renamed
over the old one instead, and a newer file that lands in the instant
before that is lost, so don't run `wrap --force` on the same key file at
the same time there. The new file's mode is the old file's,
restricted to owner read/write and group read with owner read always set:
`0400` stays `0400`, `0440` stays `0440`, `0644` becomes `0640`. Only
root, or the file's owner while a member of its group, can do that; anyone
else is refused before any provider is reached. The old file is then
overwritten. A failure at any step leaves the original untouched and no
temporary file behind, except that if a newer file could not be put back,
both are kept and the error names them. Who may run it, and which folders it writes in,
follow `wrap --force`'s rules. It prints one line: the file, the old and
new KEK fingerprints, and `dek_created_at` in RFC 3339 UTC. Audit event
1016 records it, with the key file, once the file has been replaced; a
re-wrap whose file could not be written is recorded as event 2005 naming
the file instead. A process with a session on the file picks up the new
payload at its next refresh, to the same DEK. Its encryption budget
carries on (README, "Encryption budget"). The two fingerprints must differ before the old KEK is
deleted: deleting a KEK makes every payload still under it unrecoverable.
README, "Rotating or moving a KEK", gives the procedure.

```sh
hkdfguard rewrap -kf /etc/hkdfguard/keys/orders/key.bin -sn com.company.orders -fp <the new KEK's fingerprint>
```

`retire` permanently deletes the service's KEK, and with it every DEK
wrapped under it. It deletes nothing unless the KEK's fingerprint is the
one given. TPM and PKCS#11 keys can be retired. For a TPM key, `retire`
deletes the service's key file and then its authValue file: the TPM keeps
no copy, so a backup of both files is the only thing that could still load
the key. An external secret belongs to the platform that mounted it and is
removed there. See "Retiring a KEK" in the README.

The CLI hardens itself before touching key material (no core dumps, no
debugger attachment) and refuses to run if it can't. It also tries to lock
its memory out of swap: as root, or with an unlimited memory-lock limit
(`ulimit -l unlimited`), everything is locked. Otherwise it locks only the
buffers it keeps key material or plaintext in -- its copy of the DEK or
secret, and for `decrypt` the plaintext -- and prints a warning (`memory not
locked as a whole`). `decrypt` refuses to run if its plaintext buffers can't
be locked (a value larger than the memory-lock limit allows, for instance):
raise the limit.

## Delivering a DEK in an envelope

With `--dek-stdin` or `--dek-file`, the plaintext DEK travels from wherever
it is generated to the host, and anyone who can read the channel, or the
store or mount that carries it, can read the DEK. An **envelope** closes
that gap. The pipeline encrypts the DEK to an ML-KEM-1024 *delivery key*
the host holds for the service, and signs the result with an ML-DSA-87
*signer* key. The host accepts the envelope only if the policy pins that
signer for the service, verifies the signature before it touches any
private key, decrypts in locked memory, and wraps the DEK exactly as it
wraps a plaintext one. The key file is the same either way, and the
application never knows the difference.

Both ways are supported. Plaintext delivery works as before; a service
accepts envelopes once a signer is pinned for it; and a policy can require
envelopes for a service (`require_signed_delivery`,
[configuration.md](configuration.md#envelope-delivery)). Envelope delivery
is a feature of the `hkdfguard` command only: the C API has no function for
it.

| Term | Meaning |
|---|---|
| **Envelope** | One DEK, encrypted and signed for one service on one host: 8920 to 9047 raw bytes. Binary, never base64 |
| **Delivery key** | The service's ML-KEM-1024 key pair on the host. The public half (the *encapsulation key*, 1568 raw bytes) goes to the pipeline; the private half stays on the host, wrapped under the service's KEK |
| **Delivery key fingerprint** | SHA-256 of the encapsulation key, as 64 hex characters. The pipeline pins the host by it |
| **Signer** | An ML-DSA-87 key pair whose private half signs envelopes: a file made by `signer-key create`, or a key in a KMS or HSM |
| **Signer fingerprint** | SHA-256 of the signer's public key, as 64 hex characters. The host's policy pins signers by it, per service |

### The commands

```
hkdfguard wrap --key-file-path|-kf <path> --service-name|-sn <name> \
               (--dek-envelope-stdin | --dek-envelope-file <path>) \
               [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]
hkdfguard delivery-key create|rotate --service-name|-sn <name> --public-key-out <path>
hkdfguard delivery-key retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>
hkdfguard delivery-key show --service-name|-sn <name> (--public-key-out <path> | --stdout) [--previous]
hkdfguard delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]
hkdfguard signer-key create --private-key-out <path> --public-key-out <path>
hkdfguard seal-dek --service-name|-sn <name> --to <encapsulation-key-file> \
                   --to-fingerprint <64 hex chars> --expires-in <seconds | Ns | Nm | Nh> \
                   (--dek-stdin | --dek-file <path>) --out <path> \
                   (--sign-key <signing-key-file> \
                    | --unsigned --signer-public-key <path> --message-out <path> --mu-out <path>)
hkdfguard attach-signature --envelope <unsigned-envelope-file> --signature <path> --out <path>
```

| Command | Runs on | Needs a policy and a provider | Who may run it |
|---|---|---|---|
| `wrap --dek-envelope-*` | the host | yes | root or a deployer, as for any `wrap`; a deployer must be in the delivery directory's group |
| `delivery-key create`, `rotate`, `retire` | the host | yes | root, under the production security model |
| `delivery-key show` | the host | the policy only | root, or a member of the delivery directory's group |
| `delivery-signer fingerprint` | anywhere | no | anyone |
| `signer-key create` | the pipeline | no | anyone |
| `seal-dek` | the pipeline | no | anyone |
| `attach-signature` | the pipeline | no | anyone |

The last four work on a machine with no `/etc/hkdfguard/policy.toml`, no
provider, no KEK and no delivery directory, and read none of them.

The usual rules apply to every command: each flag at most once, a value
may not start with `-`, and another command's flag is refused. An invalid
command line exits `2`. Every other failure exits `1` with a message
starting `error: `. Nothing but a command's stated result goes to standard
output.

**`wrap --dek-envelope-stdin | --dek-envelope-file <path>`** reads an
envelope in place of a plaintext DEK. `wrap` takes exactly one of
`--dek-stdin`, `--dek-file`, `--dek-envelope-stdin` and
`--dek-envelope-file`.

- The envelope is raw bytes. It is not base64, and no trailing newline is
  stripped, so don't add one.
- Standard input may be a pipe or a file, never a terminal.
- `--dek-envelope-file` must be a regular file and not a symlink. Its owner
  and mode are not checked: it holds ciphertext, and the signature is what
  authenticates it.
- `--key-file-path`, `--group`, `--fingerprint` and `--force` mean exactly
  what they mean for a plaintext DEK, and on success the output is the
  same.
- A refusal says so, names the reason code in parentheses, and says that
  nothing was written:

  ```
  error: the envelope was not accepted: the envelope's signer, 5c0e...91ab, is not pinned for this service in [delivery.pinned_signers] (ENVELOPE_SIGNER_UNTRUSTED: the envelope's signer is not pinned for this service in the policy); nothing was written
  ```

  [troubleshooting.md](troubleshooting.md#envelope-delivery--128-to--138)
  has every reason code.

The host checks an envelope in a fixed order: its structure, the service,
the delivery key it was sealed to, the signer's pin, the signature, its
times, and whether it was delivered before. Only then does it unwrap the
delivery key and decrypt. None of the earlier checks uses a secret or
reaches the provider. The envelope is recorded as accepted only after the
key file is written, so a delivery that fails before that can be run again
with the same envelope. The README's "Delivering a DEK in an envelope" has
the table.

**`delivery-key create`** makes the service's delivery key, if it has none.
It writes the encapsulation key to `--public-key-out` (mode `0644`; an
existing file is never replaced) and prints its fingerprint, and nothing
else, on standard output: 64 hex characters and a newline. Explanatory text
goes to standard error. For a service that already has a delivery key it
generates nothing and returns the existing key. To read the public key
again without root, use `delivery-key show`. The file can be made in any
folder the caller can write to, so a `sudoers` rule that allows
`delivery-key` should fix the whole command line, the path included.

**`delivery-key rotate`** makes a new current key and keeps the old one as
the *previous* key, still accepted, so that envelopes already sealed to it
survive the rotation. It writes and prints the new key as `create` does,
and prints on standard error the previous key's fingerprint and the
`retire` command that removes it. A service keeps at most two delivery
keys: `rotate` is refused while a previous key exists.

**`delivery-key retire --fingerprint <64 hex>`** removes the previous key,
if that is its fingerprint. It refuses anything else, the current key's
fingerprint included: rotate first, then retire the key that became the
previous one.

**`delivery-key show`** reveals the public key the service already has,
and changes nothing: the current key, or with `--previous` the one a
rotation kept. With `--public-key-out <path>` it writes the key as `create`
does (1568 raw bytes, mode `0644`, never replacing a file) and prints the
fingerprint on standard output. With `--stdout` it prints the key as one
line of base64 on standard output and the fingerprint on standard error,
which suits fetching it over a remote shell:

```sh
ssh host hkdfguard delivery-key show -sn com.company.orders --stdout | base64 -d > orders.ek
```

It is not a setup call: it reaches no provider, needs no KEK, generates
nothing and writes no audit record, and it needs only read access to the
delivery directory, so root or a member of its group may run it. A service
with no such key is `DELIVERY_KEY_NOT_FOUND`. The key is public; what lets
a pipeline trust the copy it receives is the fingerprint, compared with one
that arrived by another channel.

`create`, `rotate` and `retire` are setup calls, like `provision`: under the production security
model only root may run them (`KEK_ACCESS_DENIED` otherwise), each is
deliberately slow, and the service's KEK must already exist
(`KEK_NOT_FOUND`), because the delivery key's private half is sealed under
it.

**`delivery-signer fingerprint --public-key <path>`** prints the
fingerprint of a signer's public key. With `--service-name` it prints the
complete line for the policy's `[delivery.pinned_signers]` table instead:

```
"com.company.orders" = ["<64 hex>"]
```

The library never writes the policy; your configuration management puts
the line there. A signer's public key is accepted in two forms, told apart
by length: 2592 raw bytes, as `signer-key create` writes it, or the
2614-byte DER `SubjectPublicKeyInfo`, which is what a KMS returns and what
`openssl pkey -pubout -outform DER` writes. Both give the same
fingerprint.

**`signer-key create`** makes an ML-DSA-87 key pair, for development and
for pipelines without a KMS or HSM. The signing key (the 32-byte FIPS 204
seed, raw) is written to `--private-key-out` with mode `0600`, and the
public key (2592 raw bytes) to `--public-key-out` with mode `0644`. Neither
replaces an existing file. It prints the signer's fingerprint.

**`seal-dek`** seals one DEK into an envelope for one service on one host.

| Option | Meaning |
|---|---|
| `--service-name`, `-sn` | The service the DEK is for. The host refuses the envelope for any other |
| `--to <file>` | The host's encapsulation key, as `delivery-key create` wrote it (1568 bytes) |
| `--to-fingerprint <64 hex>` | The fingerprint `delivery-key create` printed. Nothing is sealed unless `--to` is a valid key with exactly this fingerprint: this is how the pipeline pins the host |
| `--expires-in <duration>` | How long the envelope is valid: digits, then an optional `s`, `m` or `h` (seconds when absent), e.g. `900`, `15m`, `1h`. From 60 seconds to 24 hours |
| `--dek-stdin`, `--dek-file <path>` | The DEK, exactly one source, under the same rules as for `wrap`: base64 of exactly 32 bytes |
| `--out <path>` | Where the envelope is written |
| `--sign-key <file>` | Sign with this signing key file, as `signer-key create` wrote it. It is read under `--dek-file`'s rules (owner, mode, folder, no symlink) |
| `--unsigned` | Don't sign: write the unsigned envelope to `--out`, for a signer outside this tool. Requires the three options below |
| `--signer-public-key <path>` | With `--unsigned`: the public key of the signer that will sign (either form) |
| `--message-out <path>` | With `--unsigned`: where to write the message to sign |
| `--mu-out <path>` | With `--unsigned`: where to write `mu`, the message's 64-byte representative, for a signer that cannot take the message |

Give exactly one of `--sign-key` and `--unsigned`. Every output file is
created with mode `0600` and never replaces an existing file.

The host has a limit of its own, `max_envelope_lifetime_seconds` (one hour
by default), counted from when the envelope was sealed. The sender cannot
see it. Whichever limit passes first ends the envelope
(`ENVELOPE_EXPIRED`): one sealed with `--expires-in 24h` is accepted by a
default host for its first hour and refused after that. Keep the
pipeline's value below the host's, so that the expiry the pipeline states
is the one that applies.

**`attach-signature`** completes an unsigned envelope, or an unsigned
[sealed secret](#delivering-a-sealed-secret), with a signature made
elsewhere. `--signature` is the 4627 raw bytes of an ML-DSA-87 signature.
The command verifies it against the signer's public key in the envelope
before it writes anything, so a signature made over the wrong input is
caught in the pipeline and not on the host. `--out` is created with mode
`0600` and never replaces a file.

### On the host

Once per service:

```sh
# 1. As root. The service must already have a KEK (hkdfguard provision).
#    The delivery directory exists if the packages are installed.
sudo hkdfguard delivery-key create -sn com.company.orders --public-key-out orders.ek
# stdout: the delivery key's fingerprint, 64 hex characters

# 2. Print the policy line that pins the pipeline's signer for the service.
hkdfguard delivery-signer fingerprint --public-key signer.pub -sn com.company.orders
# "com.company.orders" = ["5c0e...91ab"]
```

Add that line to `/etc/hkdfguard/policy.toml`, as root:

```toml
[delivery.pinned_signers]
"com.company.orders" = ["5c0e...91ab"]
```

Give `orders.ek` to the pipeline, and send the fingerprint by a channel
other than the one that carries the file: the fingerprint is what the
pipeline pins, and someone who could replace both would have the DEK sealed
to a key of their own.

Then, for each DEK, as root or a deployer:

```sh
sudo hkdfguard wrap -kf /var/lib/hkdfguard/keys/orders/dek.wrapped -sn com.company.orders \
    --dek-envelope-file /run/deploy/dek.envelope -g orders
```

To rotate the delivery key without losing envelopes already sealed:

```sh
sudo hkdfguard delivery-key rotate -sn com.company.orders --public-key-out orders-2.ek
# stdout: the new fingerprint. stderr: the previous key's fingerprint, and
# the retire command below. Give the pipeline the new key and fingerprint.

# Once the pipeline seals to the new key:
sudo hkdfguard delivery-key retire -sn com.company.orders -fp <previous key's fingerprint>
```

To rotate a signer, pin the new one beside the old (the pin is a list of up
to 16), move the pipeline over, and remove the old fingerprint. To revoke a
signer, remove its fingerprint: the policy is read on every call, so the
next `wrap` refuses its envelopes. No host key changes.

`hkdfguard retire`, which deletes the service's KEK, also removes its
delivery keys and replay state.

### In the pipeline

With a signing key in a file:

```sh
# Once. Keep signer.key as you would any signing key; give signer.pub to
# whoever administers the host's policy.
hkdfguard signer-key create --private-key-out signer.key --public-key-out signer.pub

# For each DEK. orders.ek and its fingerprint came from the host.
printf '%s' "$DEK_B64" | hkdfguard seal-dek -sn com.company.orders \
    --to orders.ek --to-fingerprint <fingerprint from delivery-key create> \
    --expires-in 15m --dek-stdin --sign-key signer.key --out dek.envelope
```

Deliver `dek.envelope` to the host by whatever carries files there. It is
ciphertext, and signed: nobody on the way can read the DEK or change it.
Deliver it as it is, byte for byte.

### Signing with a KMS or HSM

A pipeline's signing key need not exist as a file. `seal-dek --unsigned`
writes the envelope without its signature, together with both forms of what
is to be signed:

- the **message** (`--message-out`), about 4.3 KB: a label and the whole
  unsigned envelope;
- **`mu`** (`--mu-out`), 64 bytes: the representative FIPS 204 itself
  derives from the message and the signer's public key before signing.

An external signer signs whichever it accepts, with ML-DSA-87, *pure* (not
HashML-DSA, the pre-hash variant), and an **empty context string**. A
signature over the message and a signature made from `mu` are the same kind
of signature, and the host verifies both the same way. `attach-signature`
then completes the envelope.

**A signer given `mu` signs blind.** Sixty-four bytes tell it nothing about
the service, the delivery key or the DEK inside. What gets signed is then
decided only by who may call the signer, so treat access to that signer as
you would the signing key itself.

AWS KMS is the worked example. Its raw message mode stops at 4096 bytes,
which the message exceeds, so it signs `mu` through its `EXTERNAL_MU`
message type. The key spec is `ML_DSA_87` and the signing algorithm
`ML_DSA_SHAKE_256`. Check the exact AWS CLI flags against the AWS
documentation for your CLI version.

```sh
# Once: the signer's public key. get-public-key returns the DER
# SubjectPublicKeyInfo, which hkdfguard accepts as it is.
aws kms get-public-key --key-id "$KMS_KEY_ID" \
    --query PublicKey --output text | base64 -d > signer.pub.der

# The line for the host's policy:
hkdfguard delivery-signer fingerprint --public-key signer.pub.der -sn com.company.orders

# For each DEK: seal it unsigned...
printf '%s' "$DEK_B64" | hkdfguard seal-dek -sn com.company.orders \
    --to orders.ek --to-fingerprint <fingerprint from delivery-key create> \
    --expires-in 15m --dek-stdin \
    --unsigned --signer-public-key signer.pub.der \
    --message-out dek.message --mu-out dek.mu --out dek.unsigned

# ...have KMS sign mu...
aws kms sign --key-id "$KMS_KEY_ID" \
    --message fileb://dek.mu --message-type EXTERNAL_MU \
    --signing-algorithm ML_DSA_SHAKE_256 \
    --query Signature --output text | base64 -d > dek.sig

# ...and complete the envelope. The signature is verified first.
hkdfguard attach-signature --envelope dek.unsigned --signature dek.sig --out dek.envelope
```

If the signature does not verify, `attach-signature` exits `1`, writes
nothing, and names the usual causes: the signer used a non-empty context
string, signed something other than the message or `mu` that `seal-dek`
wrote, or is not the key given to `seal-dek` as `--signer-public-key`.

### Limits

- **`require_signed_delivery` does not bind applications calling the C
  API.** It makes the CLI's `wrap` refuse a plaintext DEK, and nothing
  else consults it: `hkdfguard_wrap_dek` called by an application keeps
  working for every service. It governs the deployment workflow. It is not
  a security boundary against a local process allowed to call the library.
- **A deployer can reset the replay state.** The host remembers, per
  service, the last envelope it accepted, in a file that whoever runs
  `wrap` writes. A deployer can therefore delete or rewrite it, and
  restoring it from a backup has the same effect. What bounds the damage is
  the envelope's own expiry: only an envelope that has not yet expired can
  then be delivered again, one hour at most by default. Someone who is
  neither root nor a deployer cannot change the file.
- **Deliver a service's envelopes in the order they were sealed.** An
  envelope older than the newest one accepted is refused
  (`ENVELOPE_REPLAYED`): delivering it would replace a newer DEK with an
  older one. Those sealed in the same second may arrive in any order. The
  state is per service, not per key file: a service with several key files
  shares one sequence.
- **Keep the sealing machine's clock right.** An envelope dated ahead of
  the host's clock (by up to `clock_skew_seconds`) is accepted. Until the
  host's clock reaches that envelope's time, every envelope sealed by a
  correct clock is older than it, and is refused. The refusal names the
  time at which deliveries resume.
- **Use a signer key for delivery envelopes and nothing else**, and never
  pin a key that has any other use. An envelope's signature is told apart
  from any other by a label at the front of the signed bytes, which protects
  only a key that signs no other kind of message.
- **A signer given `mu` signs blind** (above): access to it is as sensitive
  as the key.
- **Keep the delivery directory on persistent storage.** A container
  without a volume for it loses its delivery keys and replay state on
  restart, and the pipeline must then pin a new key.

## Delivering a sealed secret

A secret of 1 to 256 bytes, such as a certificate's password, can travel
sealed as a DEK does: encrypted to the host's delivery key, signed by the
pinned signer, and accepted once, for a limited time. It uses the same
delivery key, `[delivery.pinned_signers]` list and time limits, so a host
set up for envelopes needs nothing more. Each secret is sealed on its own
and delivered on its own.

| | Command | Where |
|---|---|---|
| Seal | `hkdfguard-pipeline seal-secret` | the pipeline; no agent, policy, provider or KEK |
| Sign elsewhere (optional) | `hkdfguard attach-signature` | the pipeline |
| Open and wrap | `hkdfguard protect --secret-envelope-file` or `--secret-envelope-stdin` | the host, as root or a deployer in the delivery directory's group |

```
hkdfguard-pipeline seal-secret --service-name <name> --secret-name <name> \
                   --hosts <hosts.toml> --expires-in <duration> --out <dir> \
                   (--value-stdin | --value-file <path>) \
                   (--sign-key <path> | --unsigned --signer-public-key <path>)

hkdfguard protect --service-name|-sn <name> --secret-name|-sid <name> \
                  (--secret-envelope-stdin | --secret-envelope-file <path>) \
                  (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout) \
                  [--fingerprint|-fp <64 hex chars>]
```

**`seal-secret`** seals one secret to every host in `--hosts` and writes
`<out>/hosts/<host>/<secret name>.sealed` for each, mode `0600`.

- `--hosts` is the file `hkdfguard-pipeline start` takes: each host's name,
  encapsulation key and pinned fingerprint. A key that doesn't match its
  fingerprint stops the command.
- `--out` may exist: run the command once per secret, with the same `--out`
  as the DEK's `export`, which must run first because it needs a new
  folder. No file is ever replaced. If one host's file can't be written,
  the files this run wrote are removed.
- The secret comes from standard input, never a terminal, or from a file
  only you can read. It is held in locked memory; the command refuses to
  run where that isn't possible.
- **Every byte is kept, a trailing newline included.** The command warns
  when there is one. Use `printf '%s'`, not `echo`. (`protect
  --secret-stdin` differs: it strips one.)
- `--expires-in` is 60 seconds to 24 hours; see `seal-dek` above for how it
  combines with the host's own limit.
- With `--unsigned`, `.sealed.message` and `.sealed.mu` are written beside
  each file for an external signer, as `seal-dek --unsigned` does; then run
  `attach-signature` on each.

**`protect --secret-envelope-*`** makes the checks `wrap` makes for an
envelope, and that the secret was sealed under the `--secret-name` given.
The file is raw bytes, so `--base64` is refused with it. What it writes is
what `protect` writes for a plaintext secret, and every other option means
what it does there.

### From the pipeline to the application

```sh
# --- the pipeline ---
printf '%s' "$CERT_PASSWORD" | hkdfguard-pipeline seal-secret \
    --service-name com.company.orders --secret-name ssl.certificate \
    --hosts hosts.toml --expires-in 15m --out release \
    --value-stdin --sign-key signer.key
# Carry release/hosts/web-01/ to web-01, and so on.

# --- each host ---
set -e
hkdfguard protect -sn com.company.orders -sid ssl.certificate \
    --secret-envelope-file ssl.certificate.sealed \
    -kf /var/lib/hkdfguard/keys/orders/cert.pass -g orders --force
# Only when every install above has succeeded: restart the application.
```

```c
/* --- the application: the calls it makes for any protected secret --- */
uint8_t wrapped[HKDFGUARD_SECRET_WRAPPED_MAX_LEN], secret[HKDFGUARD_SECRET_MAX_LEN];
int wrapped_len = sizeof wrapped, len = sizeof secret;
int rc = hkdfguard_open_secret_file("/var/lib/hkdfguard/keys/orders/cert.pass", wrapped, &wrapped_len);
if (rc == HKDFGUARD_OK)
    rc = hkdfguard_unwrap_secret("com.company.orders", "ssl.certificate", wrapped, wrapped_len, secret, &len);
/* use secret[0..len], then wipe it */
```

### Limits of sealed secrets

- **The host cannot tell that something is missing.** Each file stands
  alone, so nothing notices a secret that never arrived. Check the exit
  status of every install before switching the application over.
- **Install the versions of one secret in the order they were sealed.** An
  older one after a newer one is refused (`ENVELOPE_REPLAYED`). Different
  secrets, and the DEK, don't affect each other.
- **Upgrade the hosts, then the policy, then the pipeline.** An older
  `hkdfguard` doesn't know the flags, and an older library refuses a policy
  that has `require_signed_secrets`.
- **The secret's name is not hidden.** Whoever carries the file can read
  the service's and the secret's names, but not the secret or its length.
- **The signer is trusted for both.** A stolen signing key can deliver
  secrets as well as DEKs to every host that pins it.
- **`require_signed_secrets` does not bind applications.** It governs
  `protect`; `hkdfguard_wrap_secret` keeps working for every service.
- For anything over 256 bytes, such as a private key, encrypt it under the
  DEK with `hkdfguard-pipeline encrypt` and deliver the DEK sealed.

## The C API

```c
#include <hkdfguard.h>
```

| Function | Purpose |
|---|---|
| `int hkdfguard_create_kek(const char* service)` | Ensure the service has a KEK (the only call that creates one). Idempotent. Under the production security model only root creates one; anyone else gets the existing KEK, or `HKDFGUARD_ERR_KEK_ACCESS_DENIED` |
| `int hkdfguard_kek_exists(const char* service, int* exists)` | Report whether a KEK exists, without creating one |
| `int hkdfguard_wrap_dek(const char* service, const uint8_t* dek, int dek_len, uint8_t* out, int* out_len)` | Wrap a 32-byte DEK |
| `int hkdfguard_unwrap_dek(const char* service, const uint8_t* wrapped, int wrapped_len, uint8_t* out, int* out_len)` | Recover the DEK from a wrapped payload |
| `int hkdfguard_generate_and_wrap_dek(const char* service, uint8_t* out, int* out_len)` | Generate a random DEK and return only its wrapped form |
| `int hkdfguard_open_file(const char* path, uint8_t* out, int* out_len)` | Read a wrapped-key file, checking its length and form; `*out_len` is the number of bytes read. Doesn't unwrap |
| `int hkdfguard_encrypt(const char* service, const char* key_file_path, int algorithm, const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len, char* out, int* out_len)` | Encrypt with the key file's DEK, which never leaves the library; writes NUL-terminated base64 (`HKDFGUARD_AEAD_VALUE_LEN(n)` characters). See "Encrypt and decrypt" below |
| `int hkdfguard_decrypt(const char* service, const char* key_file_path, int algorithm, const uint8_t* aad, int aad_len, const char* value, int value_len, uint8_t* out, int* out_len)` | Decrypt a value `hkdfguard_encrypt` or a port wrote (without its `enc::v<n>::` prefix) |
| `int hkdfguard_encrypt_wrapped(const char* service, const uint8_t* payload, int payload_len, int algorithm, const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len, char* out, int* out_len)` | `hkdfguard_encrypt` with the key passed as a wrapped payload the application holds, in place of a key file (0.9.4) |
| `int hkdfguard_decrypt_wrapped(const char* service, const uint8_t* payload, int payload_len, int algorithm, const uint8_t* aad, int aad_len, const char* value, int value_len, uint8_t* out, int* out_len)` | `hkdfguard_decrypt` with the key passed as a wrapped payload (0.9.4) |
| `int hkdfguard_wrapped_key_release(const char* service, const uint8_t* payload, int payload_len)` | Wipe the cached keys of the caller's session for that payload now; the key isn't destroyed (0.9.4) |
| `int hkdfguard_rewrap_dek(const char* service, const uint8_t* payload, int payload_len, uint8_t* out, int* out_len)` | Wrap a payload's DEK again under the service's current KEK, keeping its creation time; the DEK never leaves the library. For KEK rotation (0.9.4) |
| `int hkdfguard_security_model(int* out_model, int* out_may_write_key_files)` | The security model in force (`HKDFGUARD_SECURITY_MODEL_PRODUCTION` 0, `HKDFGUARD_SECURITY_MODEL_DEVELOPER` 1), and whether a key file this process writes would be trusted |
| `int hkdfguard_key_file_principal_trusted(const char* principal, int* out_trusted)` | Whether `"uid:<n>"` may own, or `"gid:<n>"` write through its group, a key file or a folder above one, under the model in force: for tools that prepare key folders |
| `int hkdfguard_harden_process(void)` | Opt in to process hardening: no core dumps, no same-user debugging |
| `int hkdfguard_harden_process_with_flags(unsigned int flags)` | The same, with options. `HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE` makes a debuggable process a failure on macOS (where it depends on code signing); on Linux, a process that is already being traced, or one whose `/proc/self/status` can't be read to tell |

**Rules that matter.**

- **`hkdfguard_create_kek` and `hkdfguard_kek_exists` are deliberately
  slow:** each takes at least one second, and they run one at a time.
  Call one of them once at startup, never per request. Wrap and unwrap
  aren't rate-limited.
- **Wrap never creates a KEK.** Before `hkdfguard_create_kek` has
  succeeded for a service, wrap returns `HKDFGUARD_ERR_KEK_NOT_FOUND`.
- **Buffer sizes:** a buffer of `HKDFGUARD_WRAPPED_MAX_LEN` (284) bytes
  always fits a wrapped DEK, and `HKDFGUARD_DEK_LEN` (32) always fits an
  unwrapped one. On `HKDFGUARD_ERR_BUFFER_TOO_SMALL`, `*out_len` holds a
  size to retry with.
- **Unwrap zeroes your whole output buffer on every failure**, so it never
  leaves partial key material behind.
- **Cache the unwrapped DEK** for as long as you need it, rather than
  unwrapping per request. Every call opens a fresh TPM or HSM session.
  Better still, let the library hold it: `hkdfguard_encrypt` and
  `hkdfguard_decrypt` keep it in locked memory and refresh it for you.

**Status codes.** Every function returns `HKDFGUARD_OK` (0) or one of these:

| Code | Name | Meaning |
|---|---|---|
| -1 | `HKDFGUARD_ERR_INVALID_ARGUMENT` | Null pointer, DEK length other than 32, negative capacity |
| -2 | `HKDFGUARD_ERR_BUFFER_TOO_SMALL` | `*out_len` now holds the size needed |
| -3 | `HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` | No allowed provider is available on this host (the TPM a `require` policy names, for example). Wrap and `hkdfguard_kek_exists` return this, not -17 or a 0 answer: there is nothing to provision on |
| -4 | `HKDFGUARD_ERR_PROVIDER_ERROR` | A provider is present but failing |
| -5 | `HKDFGUARD_ERR_CRYPTO_ERROR` | A cryptographic step failed for a reason other than authentication, such as the OS random number generator failing |
| -6 | `HKDFGUARD_ERR_INTERNAL_ERROR` | An internal failure: a bug in the library (a caught panic), or a wrap while the host's clock reads before 2026-01-01 (set the clock) |
| -8 | `HKDFGUARD_ERR_INVALID_SERVICE_NAME` | The service name breaks the naming rules |
| -9 | `HKDFGUARD_ERR_POLICY_INVALID` | The policy file can't be used: it doesn't parse, a setting is invalid, it or its directory has unsafe ownership or permissions, or it requires a provider this build lacks |
| -10 | `HKDFGUARD_ERR_PAYLOAD_MALFORMED` | The wrapped data isn't a well-formed payload: truncated, extra bytes, or a field no wrap produces |
| -11 | `HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED` | The wrapped data failed authentication: tampered with, or for a different service |
| -12 | `HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED` | The wrapped data has a payload version this library doesn't know |
| -16 | `HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH` | The payload was wrapped under a different KEK than the service has now |
| -17 | `HKDFGUARD_ERR_KEK_NOT_FOUND` | The service has no KEK yet: provision it first |
| -18 | `HKDFGUARD_ERR_KEK_ACCESS_DENIED` | Under the production security model, a non-root caller asked `hkdfguard_create_kek` for a KEK that doesn't exist yet (or the CLI's `retire`): only root creates or retires one |
| -20 | `HKDFGUARD_ERR_PROCESS_HARDENING_FAILED` | `hkdfguard_harden_process` couldn't apply its settings |
| -32 | `HKDFGUARD_ERR_FILE_NOT_FOUND` | `hkdfguard_open_file`: the file, or a directory in its path, doesn't exist |
| -33 | `HKDFGUARD_ERR_FILE_ACCESS_DENIED` | `hkdfguard_open_file`: the OS refused to let this process open the file (for example, no read permission) |
| -34 | `HKDFGUARD_ERR_FILE_IO` | `hkdfguard_open_file`: not a regular file, or the read failed |
| -35 | `HKDFGUARD_ERR_FILE_TOO_SHORT` | `hkdfguard_open_file`: the file is shorter than a wrapped DEK, or than its header says (a truncated copy) |
| -36 | `HKDFGUARD_ERR_FILE_TOO_LONG` | `hkdfguard_open_file`: the file is longer than a wrapped DEK, or than its header says (data appended) |
| -37 | `HKDFGUARD_ERR_FILE_PLAINTEXT_KEY` | `hkdfguard_open_file`: the file looks like an **unwrapped** DEK (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its base64 or hex). Treat it as a key exposure: delete the file and rotate the DEK |
| -38 | `HKDFGUARD_ERR_FILE_MALFORMED` | `hkdfguard_open_file`: the length is right but the contents aren't a wrapped DEK |
| -39 | `HKDFGUARD_ERR_FILE_UNTRUSTED` | `hkdfguard_open_file`: the file, or a directory above it (or above a symlink to it), is owned by someone the security model doesn't trust, or writable by someone else, so someone else could have replaced it. Under production (the default) key files and their directories must be owned by root or a deployer, and group-writable only through a deployer group: a key file the service's own account owns is refused. Under developer, owned by the service or by root, with no group write. Either way, all the way up to `/`. Sticky directories are **not** trusted -- for key files or anything else the library reads: a key file anywhere under `/tmp`, `/var/tmp`, `/dev/shm` or another sticky, world-writable directory is refused, however private the directories beneath it (a read-only mount, such as a Kubernetes Secret volume, is fine) |
| -40 | `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` | `hkdfguard_open_file` (and every function that reads a key file): the file's real path, every symlink resolved, is not beneath a folder the policy allows key files in -- `key_files.roots`, by default `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`. It was not opened. See [configuration](configuration.md#where-key-files-may-be) |

Encrypt and decrypt add a band shared by every platform:

| Code | Name | Meaning |
|---|---|---|
| -112 | `HKDFGUARD_ERR_SESSION_SUSPENDED` | The key file's cached keys were wiped because refreshing them failed `max_refresh_failures` times, or they went unrefreshed too long. Returned until a refresh succeeds: retry later, and see the audit log (event 2009) |
| -113 | `HKDFGUARD_ERR_SESSION_LIMIT_REACHED` | The process already holds `max_sessions` key files' sessions |
| -114 | `HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED` | This key has made 2^31 encryptions in this process: rotate the DEK. Decryption still works |
| -115 | `HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED` | `algorithm` is not `HKDFGUARD_AEAD_AES_256_GCM` (1) or `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2) |
| -116 | `HKDFGUARD_ERR_CIPHERTEXT_MALFORMED` | The value is not strict, padded, standard base64 (no whitespace, no prefix), or decodes to fewer than 28 bytes. Reported before the key file is read |
| -117 | `HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED` | The value failed authentication: altered, or encrypted under another DEK, AAD or algorithm. `out` is zeroed |
| -118 | `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED` | The session's keys couldn't be locked in RAM (`RLIMIT_MEMLOCK`) while `require_locked_memory` is on, or `use_secretmem` is on and `memfd_secret` isn't available |
| -119 | `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` | Encrypt only: the DEK is older than the policy's `[payloads] encrypt_max_age_seconds`. Encrypt with a new DEK; decryption still works |
| -120 | `HKDFGUARD_ERR_PAYLOAD_EXPIRED` | The DEK is older than the policy's `[payloads] max_age_seconds`, or dated more than 300 seconds ahead while an age limit is set, and can't be used. Also returned by `hkdfguard_unwrap_dek` and `hkdfguard_rewrap_dek`. An open session is ended (event 2014) |

The first call for a key file can also return anything
`hkdfguard_open_file` and `hkdfguard_unwrap_dek` return, with the same
meaning.

Envelope delivery adds a band of reason codes, also shared by every
platform. **No C function returns any of them**: they are what the CLI's
messages and the audit records (the `reason` of event 2012) name, and the
header defines them so that the names and numbers are the same everywhere.

| Code | Name | Meaning |
|---|---|---|
| -128 | `HKDFGUARD_ERR_DELIVERY_UNSUPPORTED` | This build cannot do envelope delivery (it was built without the `delivery` feature) |
| -129 | `HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND` | The service has no delivery key on this host |
| -130 | `HKDFGUARD_ERR_ENVELOPE_MALFORMED` | Not an envelope this version understands |
| -131 | `HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE` | The envelope was sealed for another service |
| -132 | `HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY` | The envelope was sealed to a key that is not this service's current or previous delivery key |
| -133 | `HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED` | The envelope's signer is not pinned for this service in the policy |
| -134 | `HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID` | The envelope's signature does not verify |
| -135 | `HKDFGUARD_ERR_ENVELOPE_EXPIRED` | The delivery is past the sender's expiry, not yet valid, or older than the policy allows |
| -136 | `HKDFGUARD_ERR_ENVELOPE_REPLAYED` | The envelope was accepted before, or is older than one that was |
| -137 | `HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED` | The DEK or secret delivered failed AES-GCM authentication after decapsulation |
| -138 | `HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED` | The CLI refused a plaintext DEK (`wrap`) or secret (`protect`) because the policy's `require_signed_delivery` or `require_signed_secrets` covers the service. No C function returns this: the settings do not bind the C API |
| -139 | `HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET` | The sealed secret was sealed under another secret name |

The numbers are the same in the Windows and macOS builds of this library,
which share one status table. `hkdfguard.h` also defines the codes only
those platforms return (`HKDFGUARD_ERR_KEK_INVALID` (-19), and the
platform-specific codes from -64 down, other than Linux's own); Linux never
returns them. Linux's own band starts at -80:

| Code | Name | Meaning |
|---|---|---|
| -80 | `HKDFGUARD_ERR_LINUX_GROUP_INVALID` | Refines -9: a deployer group (`deployer_groups`, or `hkdfguard-deployers`) doesn't exist, is over-broad, or can't be looked up. Every key-file read fails until it is fixed |
 A platform-specific code always refines a
common one (its comment in the header says which), so it is safe to handle
it as that code.

The library doesn't print its reasons for a failure. To see why a call
fails, run the CLI as the same user; see [troubleshooting.md](troubleshooting.md).

**Example: unwrapping a key file at startup.** This reads the file
`hkdfguard wrap` wrote, recovers the DEK, and wipes it after
use:

```c
#include <hkdfguard.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char* service = "com.company.orders";

    if (hkdfguard_harden_process() != HKDFGUARD_OK) {
        fprintf(stderr, "could not harden the process\n");
        return 1;
    }

    /* Read the wrapped DEK. It is ciphertext: safe to hold in normal memory.
     * hkdfguard_open_file checks it is a complete wrapped DEK, and refuses a
     * file that holds a plaintext key instead. */
    uint8_t wrapped[HKDFGUARD_WRAPPED_MAX_LEN];
    int wrapped_len = sizeof(wrapped);
    int rc = hkdfguard_open_file("/var/lib/hkdfguard/keys/orders/dek.wrapped", wrapped, &wrapped_len);
    if (rc == HKDFGUARD_ERR_FILE_PLAINTEXT_KEY) {
        fprintf(stderr, "the key file holds an UNWRAPPED key: delete it and rotate the DEK\n");
        return 1;
    }
    if (rc != HKDFGUARD_OK) {
        fprintf(stderr, "reading the key file failed: %d\n", rc);
        return 1;
    }

    /* Recover the DEK. */
    uint8_t dek[HKDFGUARD_DEK_LEN];
    int dek_len = sizeof(dek);
    rc = hkdfguard_unwrap_dek(service, wrapped, wrapped_len, dek, &dek_len);
    if (rc != HKDFGUARD_OK) {
        fprintf(stderr, "unwrap failed: %d\n", rc);
        return 1;
    }

    /* ... use dek[0..31] to decrypt or encrypt your data ... */
    printf("recovered a %d-byte DEK\n", dek_len);

    explicit_bzero(dek, sizeof(dek)); /* wipe it when you're done */
    return 0;
}
```

To create and wrap a new DEK entirely in your application, call
`hkdfguard_create_kek(service)` once at startup, then
`hkdfguard_generate_and_wrap_dek` (or `hkdfguard_wrap_dek` with a DEK you
generated) and store the result. [`examples/wrap_unwrap.c`](../examples/wrap_unwrap.c)
shows every call; [`include/hkdfguard.h`](../include/hkdfguard.h) documents
each one in full.

### Encrypt and decrypt

`hkdfguard_encrypt` and `hkdfguard_decrypt` take the key file's path
rather than a DEK. The first call for a (service, path) pair, from a given
caller identity (effective uid, gid and groups), reads and unwraps the file and keeps the DEK in locked, dump-excluded memory; later
calls reuse it, refreshed in the background (the README's "Encrypt and
decrypt" section has the full lifecycle, and
[configuration.md](configuration.md#encrypt-and-decrypt-sessions) its
settings). Rules:

- **Name the algorithm on both calls.** `HKDFGUARD_AEAD_AES_256_GCM` is
  the ports' format; `HKDFGUARD_AEAD_CHACHA20_POLY1305` is for values only
  native callers read.
- **Bind the AAD the ports bind** when sharing values with them:
  `"HkdfGuard.EncryptedConfiguration:" + NAME` (NAME upper-cased in ASCII).
- **Buffers:** encrypt needs `HKDFGUARD_AEAD_VALUE_LEN(n) + 1` bytes;
  decrypt needs the decoded length less 28. A size probe (`out` NULL,
  capacity 0) answers without reading the key file. `out` must not overlap
  an input.
- **On any failure but `BUFFER_TOO_SMALL`, `out` is zeroed** over its
  declared capacity, so a failed decrypt never leaves plaintext.
- **Use one spelling of each path**: two spellings are two sessions.
- **Sessions belong to the credentials that opened them.** After a
  process changes its effective uid, gid or groups, its calls open new
  sessions, and the old ones stop refreshing and are suspended. Don't
  change credentials per thread with raw system calls while using these
  calls.
- **The library stays loaded** once a process encrypts or decrypts: it is
  linked with `-z nodelete`, so `dlclose` doesn't unmap it. If you link the
  static library into a shared object of your own (a plugin) that can be
  unloaded, link that object with `-Wl,-z,nodelete` too: the library's
  refresher threads would otherwise be left running unmapped code.
- **Run with enough `RLIMIT_MEMLOCK`** (24 KiB plus two pages for the
  library's keys, on top of anything else the process locks), or the first
  call fails with `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`.

[`examples/encrypt_decrypt.c`](../examples/encrypt_decrypt.c) is a
complete program.

`hkdfguard_encrypt_wrapped` and `hkdfguard_decrypt_wrapped` take a wrapped
payload (from `hkdfguard_generate_and_wrap_dek`) in place of the path, for
keys the application makes and holds itself; the same rules apply, and
`hkdfguard_wrapped_key_release` wipes a payload's cached keys when the
application is done with it. Rotation is the application's: make a new
payload, encrypt with it, keep the old one while its values must decrypt.
The README's "Encrypt and decrypt with a wrapped key" has the rest;
[`examples/wrapped_key.c`](../examples/wrapped_key.c) is a complete
program.

## Building and linking

With the development package installed (`libhkdfguard-dev` or
`hkdfguard-devel`), pkg-config provides the flags.

**Dynamic linking** (recommended):

```sh
cc -o myapp myapp.c $(pkg-config --cflags --libs hkdfguard)
```

**Static linking.** Link `libhkdfguard.a` directly, along with the system
libraries it needs:

```sh
cc -o myapp myapp.c $(pkg-config --cflags hkdfguard) \
    "$(pkg-config --variable=libdir hkdfguard)/libhkdfguard.a" \
    $(pkg-config --static --libs hkdfguard | sed 's/-lhkdfguard\b//')
```

**Other languages.** Load the library by its SONAME, `libhkdfguard.so.1`,
which is the name every installation provides:

```csharp
// .NET
[DllImport("libhkdfguard.so.1")]
static extern int hkdfguard_unwrap_dek(string service, byte[] wrapped, int wrappedLen, byte[] dek, ref int dekLen);
```

```python
# Python
import ctypes
lib = ctypes.CDLL("libhkdfguard.so.1")
```

Don't load it as `hkdfguard` or `libhkdfguard.so`: only the development
package provides `libhkdfguard.so`. The `service` string must be UTF-8 and
NUL-terminated.

## The application's account

HkdfGuard runs no daemon: the library loads into your application's
process. The application's account needs the same provider access that
`provision` and `wrap` had -- but under the production security model it
is the application, not a deployer: it never writes its own key files.

| Provider | The application's account needs |
|---|---|
| TPM | `/dev/tpmrm0` (the `tss` group), and read access to its key file (the key directory's group) |
| PKCS#11 | Access to the token, and read access to the PIN file (its group) |
| External secret | Read access to its own file in the secret mount |

Plus read access to its wrapped key file. For an application using the TPM,
with the key directory group-owned by `hkdfguard`
([configuration.md](configuration.md#who-can-use-the-keys)):

```sh
sudo usermod -aG tss,hkdfguard orders
```

The account picks up new groups the next time it starts a session.

Call `hkdfguard_harden_process()` early in your program, so key material
stays out of core dumps and away from debuggers attached by other
processes of the same user.
