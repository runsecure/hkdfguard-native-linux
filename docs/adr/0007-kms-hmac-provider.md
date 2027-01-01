# ADR-0007: A provider whose KEK is a non-exportable HMAC key in a cloud KMS or Vault

**Status:** Proposed (draft)
**Date:** 2026-12-21
**Deciders:** HKDFGuard maintainers
**Amends:** the provider chain in `src/provider/mod.rs` (a new tag, 6, and a new priority
position); the README's statement of where a KEK may live
**Related:** [ADR-0001](0001-post-quantum-wrapping-suite.md) (the HMAC-PRF construction this
relies on), [ADR-0004](0004-signed-ml-kem-dek-delivery.md) (how a DEK reaches the workload),
[ADR-0006](0006-pipeline-sealing-package.md) (the Cargo workspace a second binary would live
in)

## Context

Every provider computes the same thing: `HMAC-SHA-256(KEK, block)` for one or two SP 800-108
blocks per wrap or unwrap (the KEK fingerprint and `K_wrap`; see `crypto.rs`). The providers
differ only in where the KEK lives and who computes the HMAC. TPM2 and PKCS#11 never release
the key. The external-secret provider reads it from a file.

On Kubernetes, and on most cloud VMs, the strong providers don't fit well:

- **TPM2 binds a KEK to one node.** A pod is rescheduled to another node, where its wrapped
  DEK cannot be opened. Replicas on different nodes cannot share a wrapped DEK. The thing a
  workload *is* on Kubernetes is its identity (its ServiceAccount, or a SPIFFE ID), not
  its host.
- **PKCS#11 needs an HSM the cluster can reach,** and a module and PIN in every pod.
- **The external-secret provider works but is weak there.** A KEK synced by External Secrets
  Operator into a Kubernetes Secret is in etcd (encrypted only if the cluster uses a KMS
  provider), readable through the API by anyone who can `get secrets` in the namespace, held
  by the operator, and on every node that runs the pod. The CSI Secrets Store driver keeps it
  out of etcd but still copies it into each pod's tmpfs. Either way the KEK is a bearer value
  that can be copied, which is the property the README says HKDFGuard does not have.

Several managed key services hold HMAC-SHA-256 keys that cannot be exported and compute
HMACs with them for a caller with the right identity:

| Service | Key | Operation |
|---|---|---|
| AWS KMS | key spec `HMAC_256` | `GenerateMac`, `MacAlgorithm = HMAC_SHA_256` |
| Google Cloud KMS | purpose `MAC`, algorithm `HMAC_SHA256` | `MacSign` |
| HashiCorp Vault Transit | key type `hmac` | `POST /transit/hmac/:name/sha2-256` |

Each of these does exactly what a `KekHandle` must do: return HMAC outputs and never the key.
Each authenticates workloads by the platform's identity (IRSA or EKS Pod Identity, GKE
Workload Identity, Vault's Kubernetes auth), and each logs every use. A KEK held there is
bound to the workload's identity wherever the workload runs.

## Decision

### 1. A new provider, `kms-hmac`, tag 6

`ProviderType::KmsHmac = 6`, policy name `kms-hmac`, behind a Cargo feature `kms-hmac`.
Tag 4 remains unassigned and rejected (see the note on `ProviderType`). The wire format,
the KDF, the AEAD and every C entry point are unchanged: a payload from this provider
differs from any other only in its provider tag and `key_id`.

### 2. The library never speaks a cloud API: it asks a local broker over a Unix socket

The provider in the library is a small client for a local socket. A separate binary,
`hkdfguard-kmsd`, holds the platform credentials and calls the key service.

The reasons:

- **Dependencies in every process.** The library is linked into applications through its C
  ABI. Talking to AWS, Google or Vault directly would bring an HTTP client, TLS, a cloud
  request-signing or OAuth library and, in practice, an async runtime into every one of those
  processes, and into `deny.toml`, the unsafe audit and the fuzzing scope. A socket client
  needs `libc` only, which the crate already has.
- **Credentials stay out of the application.** The workload-identity token, the Vault token,
  and any refresh logic live in the broker. The application process never holds anything that
  could be replayed against the key service.
- **The per-call posture holds.** As with TPM2 and PKCS#11 (see `construct_provider`), the
  library opens a connection per wrap or unwrap and keeps no standing session. The broker is
  long-running, but the ambient authority it holds is the platform's own, and the socket is
  its only interface.
- **One component to review.** Each backend's request shape, error handling and TLS settings
  are reviewed once, in the broker, not in every language binding.

The broker is a crate in the workspace ADR-0006 introduces (or introduces that workspace if
it lands first). It is not linked into the library, and the library does not depend on it.

### 3. The socket protocol

A versioned, length-prefixed binary protocol, specified in `docs/specs/kms-hmac-v1.md`:

- **Request:** protocol version, `service`, and one or two inputs, each at most
  `crypto::MAX_PRF_INPUT_LEN` bytes. Nothing else: no ciphertext, no DEK, no payload body.
- **Response:** a status code and, on success, exactly one 32-byte output per input.
- The library reads each output **directly into the caller's `outputs[i]`** (the `prf_into`
  contract, aead-sessions-v1 §7.4). No intermediate buffer is used; on any error the caller
  wipes `outputs`.
- Every request in which the library sends a wrap or unwrap carries both blocks, so a wrap or
  unwrap is one round trip to the broker.

### 4. Who may talk to whom

**The library trusts the socket the way it trusts a secret file.** The socket path comes from
the root-owned policy (`[kms_hmac] socket`). Its directory chain must pass the same check as
an external-secret mount (`secure_file::check_dir_chain`). After connecting, the library
checks the peer with `SO_PEERCRED`: the broker must run as root or as a UID the policy names.
A socket that is configured but fails any check makes the provider `Refused`, never `Absent`.

**The broker authorizes callers by `SO_PEERCRED` too.** Its own root-owned configuration maps
each `service` to one key version and to the UIDs (and optionally GIDs) allowed to use it.
That mirrors the TPM key directory's permissions: being able to reach the socket is not by
itself permission to use a service's KEK.

**The key service authorizes the broker** by the workload's identity. Under that identity's
policy, the broker may compute MACs with that one key and nothing else: no `Decrypt`, no key
management. Keeping that policy narrow is the deployment's job, and the docs give an example
for each backend.

### 5. A KEK is one exact key version, named in `key_id` and pinned by fingerprint

A KMS key can be rotated, and a new version is a new KEK under which no existing payload
opens. So:

- The broker's configuration names a **fully qualified key version**: an AWS key ARN (AWS
  does not rotate HMAC keys automatically), a Cloud KMS `cryptoKeyVersions/N` resource name,
  or a Vault Transit key with `key_version` fixed. A reference to "the latest version" is
  refused at start-up.
- The library records that name in the payload's `key_id`. It is not secret, but it reveals
  the account, project or Vault mount, which the docs point out.
- **`[kms_hmac] pinned_keys` and `require_pinned_keys` work as they do for the
  external-secret and PKCS#11 providers.** `require_pinned_keys` is on by default under the
  production security model. A broker misconfigured to answer with a different key is refused
  before any payload is opened. A pin does not defend against a *malicious* broker, which
  could replay the right fingerprint: the broker is inside the trust boundary (see
  Consequences).
- Because the fingerprint of a pinned key version never changes, the broker may cache it per
  key version. That halves the calls to the key service.

### 6. The provider never creates or retires a key

Like the external-secret provider, `kms-hmac` reads an existing key and creates nothing.
`load_kek(create_if_missing = true)` declines with `KeyNotProvisioned`, and `retire_kek`
refuses with a message that names the key service. Keys are made and destroyed by the
deployment's infrastructure code, where IAM policy is also written. `provision` reports the
key's fingerprint and the policy line that pins it, as it does for an external secret.

### 7. Chain position: priority 3, ahead of external-secret, present only when configured

The order becomes TPM2, PKCS#11, `kms-hmac`, external-secret, ephemeral. A key that cannot be
exported ranks above one that can.

`probe()` is true only when the policy has a `[kms_hmac]` section, so no existing host
changes behaviour. With the section present, a missing socket, a broker that is down, or a
broker that answers with an error makes the provider `Refused`. `claims_while_absent` fails
for a pinned service. A key-service outage must not turn into new DEKs wrapped under the
mounted external secret.

### 8. The broker's own hardening

The broker holds `K_wrap` values briefly, in transit back to the library. It:

- calls `prctl(PR_SET_DUMPABLE, 0)` and `mlockall`, and wipes response buffers after
  sending;
- uses TLS with a hybrid post-quantum key exchange (`X25519MLKEM768`) wherever the backend
  endpoint offers it, and states the key exchange each backend actually negotiated in its
  start-up log (see Consequences, "Post-quantum");
- logs each request's service, caller UID, key version and outcome to the audit sink, using
  the library's event numbering, and never logs inputs or outputs.

### 9. Kubernetes deployment shape

The supported shape is **the broker as a native sidecar**: an init container with
`restartPolicy: Always`, sharing a memory-backed `emptyDir` with the application for the
socket, and running under the pod's ServiceAccount. One broker serves one pod, so the
ServiceAccount, the key-service identity and the socket's callers all describe the same
workload.

A node-level DaemonSet broker serving many pods would need to tell pods apart (by
`SO_PEERCRED` plus the kubelet's pod resources, or SPIFFE), and is not in this decision.

## Consequences

**What stays true.** The KEK is never in this process, on disk, in etcd or in a Kubernetes
object. Producing or opening a payload requires the KEK. A captured `K_wrap` opens exactly
one payload. The wire format and every API are unchanged, and the README's construction is
untouched.

**What changes.**

- **"Host" becomes "workload identity".** A payload opens wherever the workload's identity can
  reach the key service, not only on the host that wrapped it. That is the point of the
  provider on Kubernetes, but it is a different promise from the README's "a wrapped payload
  pertains only to the host that wrapped it". The README and the security model docs say so
  per provider.
- **`K_wrap` crosses a network.** With TPM2 it crosses a local bus. Here it crosses the key
  service's TLS connection and the broker's memory. The ciphertext never travels with it, so
  an observer needs both the channel and the payload.
- **Post-quantum.** The HMAC construction is unchanged, so it is no weaker. But a recorded TLS
  session with a classical key exchange is open to a future quantum attacker, and inside it
  are `K_wrap` values. That attacker still needs the matching payloads, and each `K_wrap`
  opens only one payload. That is the reason for decision 8's hybrid key exchange, and the
  docs list which backends negotiate it.
- **The trust boundary grows.** It now includes the key service's operator, everyone who can
  edit the key's IAM or Vault policy, whatever issues the workload's identity token (the
  cluster's API server for ServiceAccount tokens), and the broker. A compromised broker is
  equivalent to holding the KEK while it runs.
- **Availability.** An unwrap needs the key service. Applications already cache the unwrapped
  DEK in an AEAD session (ADR-0003, ADR-0005), so an outage stops new sessions and refreshes,
  not decrypts in sessions already open. The docs say how session refresh behaves during an
  outage.
- **Audit gains.** The key service logs every MAC computation against the key, outside the
  host. That is a record an attacker on the host cannot erase.
- **FIPS.** The KEK operation runs in the key service's HSMs, which AWS and Google state are
  FIPS 140 validated. The library's own AES-256-GCM and KDF are still RustCrypto, so the
  README's "not FIPS 140 validated" statement stands unchanged for the library.
- **A second binary to ship and patch,** with network dependencies the library does not have.

## Alternatives considered

**A vendor PKCS#11 module, through the existing provider.** AWS CloudHSM, and possibly other
services, ship PKCS#11 modules, and the PKCS#11 provider already uses `CKM_SHA256_HMAC`. That
needs no new code, so a deployment that can use it should. But it doesn't cover AWS KMS
itself, which has no PKCS#11 module, or Vault Transit. It also puts the vendor's module,
its network stack and its credentials into the application process, which decision 2 exists
to avoid. Which modules support HMAC with non-exportable keys is open question 1.

**Call the key services from the library.** This is rejected for the reasons in decision 2.
It would also mean three backends times every language binding's packaging.

**Envelope encryption with the key service's `Encrypt`/`Decrypt` instead of HMAC.** The
DEK would be wrapped by the KMS directly. That is a different wire format and a different
construction from every other provider. It would lose the per-payload `K_wrap`, give the KMS
the wrapped DEK itself, and fork the security argument in `docs/why-hmac-prf.md`. Its one
advantage, that IAM can let a pipeline wrap without letting it unwrap, matters for a
controller design, not for this provider.

**Keep the external-secret provider, fed by External Secrets Operator or CSI.** That remains
the answer where no key service is available, but the KEK can still be copied, which is the
gap this provider closes.

## Not in this decision

- An in-cluster controller and CRDs that open ADR-0004 envelopes and publish wrapped DEKs for
  workloads (a Kubernetes counterpart to `wrap --dek-envelope-*`).
- A node-level DaemonSet broker serving many pods.
- Attestation-gated access to the key (SPIRE with TPM node attestation, confidential
  containers).
- Azure Key Vault and Managed HSM, pending open question 2.

## Open questions

1. **PKCS#11 coverage.** Which cloud PKCS#11 modules (CloudHSM, Google's `kmsp11`, others)
   support `CKM_SHA256_HMAC` with non-exportable keys? The answer decides which backends the
   broker needs at first.
2. **Azure.** Does Managed HSM offer an HMAC operation on a non-exportable key that the broker
   could use? If not, Azure deployments use the PKCS#11 or external-secret providers.
3. **Default feature.** The library side is pure Rust with no new dependency. Should
   `kms-hmac` join `default`, as external-secret did, or stay opt-in like the hardware
   providers?
4. **Vault Transit's HMAC.** Confirm that, for a key of type `hmac` at a fixed
   `key_version`, Transit computes plain HMAC-SHA-256 under the stored key, with no derived
   key or context, and that its output encoding (`vault:vN:<base64>`) decodes to exactly 32
   bytes.
5. **Fingerprint caching.** Is caching the fingerprint in the broker (decision 5) worth the
   loss of a per-call check that the key version still answers, or should every unwrap make
   both calls?

## Next step

If accepted:

1. A spec, `docs/specs/kms-hmac-v1.md`, fixing the socket protocol, the policy keys
   (`[kms_hmac] socket`, `broker_uids`, `pinned_keys`, `require_pinned_keys`), the broker's
   configuration and each backend's exact request, with tests:
   - a payload wrapped through the broker against a test key with a known value matches a
     software-PRF payload byte for byte, except for the provider tag and `key_id`;
   - a broker answering with a different key is refused by the pin;
   - a broker that is down, or a socket with the wrong owner or permissions, is `Refused` and
     never falls through to external-secret;
   - the reveal-path probe sees `K_wrap` only in the caller's output buffers;
   - the protocol parser on both sides is fuzzed.
2. The work, in order, each step leaving the tree green:
   1. `ProviderType::KmsHmac`, the policy section and the socket client, tested against an
      in-process fake broker;
   2. `hkdfguard-kmsd` with a Vault Transit backend, which can run in CI;
   3. the AWS KMS and Cloud KMS backends, tested against real keys in a gated job;
   4. the sidecar image, an example pod spec with IAM policies, and docs.
