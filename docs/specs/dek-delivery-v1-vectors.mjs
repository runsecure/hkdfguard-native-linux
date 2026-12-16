#!/usr/bin/env node
// Generates docs/specs/dek-delivery-v1-vectors.json: known-answer vectors
// for the delivery envelope of docs/specs/dek-delivery-v1.md (§4, §12.2).
//
// Deliberately independent of every HKDFGuard implementation: OpenSSL is
// the reference for ML-KEM-1024 and ML-DSA-87, and Node's OpenSSL-backed
// `crypto` for SHA-256, HMAC, SHAKE256 and AES-256-GCM, so no platform's
// own code is the oracle for its own tests.
//
// Needs Node 24.7 or later (ML-KEM and ML-DSA in node:crypto, used to
// cross-check every vector) and an `openssl` 3.5 or later on PATH: Node
// offers no way to fix the encapsulation randomness or to sign
// deterministically, and the openssl command does (`-pkeyopt hexikme:`,
// `-pkeyopt deterministic:1`). Set OPENSSL to use another binary.
//
// Deterministic: fixed seeds, randomness, IDs, nonces and times, and
// deterministic signatures, so a re-run produces byte-identical output.
// Re-run only when the spec changes:
//
//   node docs/specs/dek-delivery-v1-vectors.mjs > docs/specs/dek-delivery-v1-vectors.json
import { execFileSync } from "node:child_process";
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, decapsulate, verify,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const OPENSSL = process.env.OPENSSL || "openssl";
const version = execFileSync(OPENSSL, ["version"]).toString().trim();
const [major, minor] = version.split(" ")[1].split(".").map(Number);
if (major < 3 || (major === 3 && minor < 5)) throw new Error(`needs OpenSSL 3.5 or later, found: ${version}`);

const work = mkdtempSync(join(tmpdir(), "dek-delivery-vectors-"));
process.on("exit", () => rmSync(work, { recursive: true, force: true }));
let fileCounter = 0;
const tmp = (bytes) => { const p = join(work, `f${fileCounter++}`); if (bytes) writeFileSync(p, bytes); return p; };
const openssl = (...args) => execFileSync(OPENSSL, args, { stdio: ["ignore", "pipe", "pipe"] });

const hex = (b) => Buffer.from(b).toString("hex");
const sha256 = (b) => createHash("sha256").update(b).digest();
const shake256 = (b, len) => createHash("shake256", { outputLength: len }).update(b).digest();
const u16le = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const seq = (len, start) => Buffer.from(Array.from({ length: len }, (_, i) => (start + i) & 0xff));

// ---- Sizes (spec §4.1) ----
const EK_LEN = 1568, SIGNER_PK_LEN = 2592, KEM_CT_LEN = 1568, SIG_LEN = 4627, SPKI_PREFIX_LEN = 22;
// The DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (RFC 9881; spec §8.5).
const ML_DSA_87_SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");

// ---- Keys, from seeds, by OpenSSL ----
function kemKey(seed) {
  const pem = tmp();
  openssl("genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", `hexseed:${hex(seed)}`, "-out", pem);
  const pubPem = tmp();
  openssl("pkey", "-in", pem, "-pubout", "-out", pubPem);
  const der = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER");
  if (der.length !== SPKI_PREFIX_LEN + EK_LEN) throw new Error("unexpected ML-KEM-1024 SPKI length");
  return { pem, pubPem, ek: der.subarray(SPKI_PREFIX_LEN), node: createPrivateKey(readFileSync(pem)) };
}
function dsaKey(seed) {
  const pem = tmp();
  openssl("genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", `hexseed:${hex(seed)}`, "-out", pem);
  const der = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER");
  if (der.length !== SPKI_PREFIX_LEN + SIGNER_PK_LEN) throw new Error("unexpected ML-DSA-87 SPKI length");
  if (!der.subarray(0, SPKI_PREFIX_LEN).equals(ML_DSA_87_SPKI_PREFIX)) throw new Error("unexpected ML-DSA-87 SPKI prefix");
  return { pem, der, pk: der.subarray(SPKI_PREFIX_LEN), node: createPublicKey({ key: der, format: "der", type: "spki" }) };
}

// ML-KEM-1024.Encaps(ek) with the randomness m fixed (FIPS 203 Algorithm 17's m).
function encapsulate(kem, m) {
  const ct = tmp(), ss = tmp();
  openssl("pkeyutl", "-encap", "-pubin", "-inkey", kem.pubPem, "-out", ct, "-secret", ss, "-pkeyopt", `hexikme:${hex(m)}`);
  const out = { ct: readFileSync(ct), ss: readFileSync(ss) };
  // Cross-check with Node's own decapsulation.
  if (!decapsulate(kem.node, out.ct).equals(out.ss)) throw new Error("decapsulation disagrees");
  return out;
}

// ML-DSA-87.Sign, deterministic variant (rnd = 0^32), pure, with `ctx`.
function sign(signer, message, ctx = Buffer.alloc(0)) {
  const args = ["pkeyutl", "-sign", "-inkey", signer.pem, "-in", tmp(message), "-rawin", "-pkeyopt", "deterministic:1"];
  if (ctx.length) args.push("-pkeyopt", `hexcontext-string:${hex(ctx)}`);
  return openssl(...args);
}
// The same, given only the 64-byte message representative mu.
function signMu(signer, mu) {
  return openssl("pkeyutl", "-sign", "-inkey", signer.pem, "-in", tmp(mu), "-rawin", "-pkeyopt", "deterministic:1", "-pkeyopt", "mu:1");
}

// ---- The envelope (spec §4) ----
const SIGN_LABEL = Buffer.concat([Buffer.from("hkdfguard-dek-delivery-v1", "ascii"), Buffer.from([0])]);
const KDF_LABEL = Buffer.from("hkdfguard-delivery-v1", "ascii");

function build({ kem, signer, service, envelopeId, createdAt, expiresAt, m, nonce, dek }) {
  const svc = Buffer.from(service, "ascii");
  const { ct: kemCiphertext, ss } = encapsulate(kem, m);
  const header = Buffer.concat([
    Buffer.from("HKDE", "ascii"), Buffer.from([1, 1]), u16le(svc.length), svc,
    sha256(kem.ek), signer.pk, envelopeId, u64le(createdAt), u64le(expiresAt), kemCiphertext,
  ]);
  // SP 800-108 counter mode, one block, the wrapping suite's framing:
  // [1]_32 || label || 0x00 || SHA-256(header) || [256]_32, integers big-endian.
  const kdfInput = Buffer.concat([u32be(1), KDF_LABEL, Buffer.from([0]), sha256(header), u32be(256)]);
  const key = createHmac("sha256", ss).update(kdfInput).digest();
  const aad = Buffer.concat([header, nonce]);
  const c = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  const encryptedDek = Buffer.concat([c.update(dek), c.final(), c.getAuthTag()]);
  const unsigned = Buffer.concat([aad, encryptedDek]);
  const message = Buffer.concat([SIGN_LABEL, unsigned]);
  // mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) = 0x00 || M, 64): FIPS 204 Algorithm 2 with an empty context.
  const mu = shake256(Buffer.concat([shake256(signer.pk, 64), Buffer.from([0, 0]), message]), 64);
  return { svc, ss, header, kdfInput, key, aad, encryptedDek, unsigned, message, mu, kemCiphertext };
}

function open(kem, envelope) {
  // The reference opener, for the generator's own self-check.
  const n = envelope.readUInt16LE(6);
  const headerLen = 8 + n + 32 + SIGNER_PK_LEN + 16 + 8 + 8 + KEM_CT_LEN;
  const header = envelope.subarray(0, headerLen);
  const nonce = envelope.subarray(headerLen, headerLen + 12);
  const ct = envelope.subarray(headerLen + 12, headerLen + 44), tag = envelope.subarray(headerLen + 44, headerLen + 60);
  const ss = decapsulate(kem.node, header.subarray(headerLen - KEM_CT_LEN));
  const key = createHmac("sha256", ss).update(Buffer.concat([u32be(1), KDF_LABEL, Buffer.from([0]), sha256(header), u32be(256)])).digest();
  const d = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  d.setAAD(envelope.subarray(0, headerLen + 12));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

// ---- Fixed inputs ----
const dek = seq(32, 0); // 00 01 .. 1f
const deliverySeed = seq(64, 0x40);
const signerSeed = seq(32, 0xa0);
const otherSignerSeed = seq(32, 0x10);
const kem = kemKey(deliverySeed);
const signer = dsaKey(signerSeed);
const otherSigner = dsaKey(otherSignerSeed);

const CREATED_AT = 1797000000; // 2026-12-11T10:40:00Z
const EXPIRES_AT = CREATED_AT + 1800;
const NOW = CREATED_AT + 60;

const longService = (() => {
  let s = "svc0123456789abcdef.".repeat(7).slice(0, 128);
  if (s.endsWith(".")) s = s.slice(0, -1) + "x";
  return s;
})();

const out = {
  spec: "docs/specs/dek-delivery-v1.md",
  generator: `docs/specs/dek-delivery-v1-vectors.mjs (Node ${process.versions.node} crypto / ${version.split(" ").slice(0, 2).join(" ")})`,
  dek: hex(dek),
  delivery_key: { seed: hex(deliverySeed), ek: hex(kem.ek), id: hex(sha256(kem.ek)) },
  signer: {
    seed: hex(signerSeed),
    public_key: hex(signer.pk),
    public_key_der: hex(signer.der),
    fingerprint: hex(sha256(signer.pk)),
  },
  other_signer: { seed: hex(otherSignerSeed), public_key: hex(otherSigner.pk), fingerprint: hex(sha256(otherSigner.pk)) },
  // What the host is given when it checks every envelope below.
  host: { now: NOW, max_envelope_lifetime_seconds: 3600, clock_skew_seconds: 300 },
  valid: [],
  invalid: [],
};

function valid(name, service, seedByte, signedFrom) {
  const inputs = {
    kem, signer, service, dek,
    envelopeId: seq(16, seedByte), createdAt: CREATED_AT, expiresAt: EXPIRES_AT,
    m: seq(32, seedByte + 0x20), nonce: seq(12, seedByte + 0x50),
  };
  const b = build(inputs);
  const signature = signedFrom === "mu" ? signMu(signer, b.mu) : sign(signer, b.message);
  if (signature.length !== SIG_LEN) throw new Error("unexpected signature length");
  // A signer given M and a signer given mu produce the same deterministic signature.
  if (!sign(signer, b.message).equals(signMu(signer, b.mu))) throw new Error("M and mu signatures differ");
  if (!verify(null, b.message, signer.node, signature)) throw new Error("Node refuses the signature");
  const envelope = Buffer.concat([b.unsigned, signature]);
  if (envelope.length !== 8919 + b.svc.length) throw new Error("unexpected envelope length");
  if (!open(kem, envelope).equals(dek)) throw new Error("the envelope does not open to the DEK");
  out.valid.push({
    name, service, signed_from: signedFrom,
    envelope_id: hex(inputs.envelopeId), created_at: CREATED_AT, expires_at: EXPIRES_AT,
    encapsulation_randomness: hex(inputs.m), nonce: hex(inputs.nonce),
    shared_secret: hex(b.ss), header: hex(b.header), kdf_input: hex(b.kdfInput), key: hex(b.key), aad: hex(b.aad),
    message: hex(b.message), mu: hex(b.mu), signature: hex(signature),
    unsigned_envelope: hex(b.unsigned), envelope: hex(envelope),
  });
  return { inputs, b, signature, envelope };
}

valid("one-character-service", "a", 0x01, "message");
valid("128-character-service", longService, 0x02, "message");
const base = valid("signed-from-mu", "com.company.orders", 0x03, "mu");

// ---- Invalid envelopes ----
// Each is checked for `service` at the host's `now`, with the vector
// delivery key and `signer` pinned; `reason` is the refusal it must get.
const BASE_SERVICE = "com.company.orders";
function invalid(name, reason, envelope, service = BASE_SERVICE) {
  out.invalid.push({ name, reason, service, envelope: hex(envelope) });
}
const flip = (buf, offset, mask = 0x01) => { const b = Buffer.from(buf); b[offset] ^= mask; return b; };
// A base-envelope variant, re-encrypted and re-signed by `signerFor`/`signWith`.
function resigned(overrides, signWith = (b) => sign(signer, b.message)) {
  const b = build({ ...base.inputs, ...overrides });
  return Buffer.concat([b.unsigned, signWith(b)]);
}
// Raw edits of the base envelope's bytes, with a fresh valid signature over the result.
function edited(edit) {
  const unsigned = edit(Buffer.from(base.b.unsigned));
  return Buffer.concat([unsigned, sign(signer, Buffer.concat([SIGN_LABEL, unsigned]))]);
}

const n = base.b.svc.length;
const OFF = {
  magic: 0, version: 4, suite: 5, service_len: 6, service: 8,
  delivery_key_id: 8 + n, signer_pubkey: 8 + n + 32, envelope_id: 8 + n + 32 + SIGNER_PK_LEN,
  created_at: 8 + n + 32 + SIGNER_PK_LEN + 16, expires_at: 8 + n + 32 + SIGNER_PK_LEN + 24,
  kem_ciphertext: 8 + n + 32 + SIGNER_PK_LEN + 32, nonce: 8 + n + 32 + SIGNER_PK_LEN + 32 + KEM_CT_LEN,
  encrypted_dek: 8 + n + 32 + SIGNER_PK_LEN + 32 + KEM_CT_LEN + 12, signature: 8 + n + 32 + SIGNER_PK_LEN + 32 + KEM_CT_LEN + 60,
};

// §4.4 rule 1: the length.
invalid("truncated-by-one-byte", "ENVELOPE_MALFORMED", base.envelope.subarray(0, base.envelope.length - 1));
invalid("one-byte-too-long", "ENVELOPE_MALFORMED", Buffer.concat([base.envelope, Buffer.from([0])]));
invalid("shorter-than-any-envelope", "ENVELOPE_MALFORMED", base.envelope.subarray(0, 8919));
invalid("longer-than-any-envelope", "ENVELOPE_MALFORMED", Buffer.concat([base.envelope, Buffer.alloc(9048 - base.envelope.length)]));
invalid("empty", "ENVELOPE_MALFORMED", Buffer.alloc(0));
// Rule 2: magic, version, suite.
invalid("wrong-magic", "ENVELOPE_MALFORMED", edited((u) => { u.write("HKDF", 0, "ascii"); return u; }));
invalid("version-2", "ENVELOPE_MALFORMED", edited((u) => { u[OFF.version] = 2; return u; }));
invalid("suite-2", "ENVELOPE_MALFORMED", edited((u) => { u[OFF.suite] = 2; return u; }));
// Rule 3: service_len and the total length.
invalid("service-len-zero", "ENVELOPE_MALFORMED", edited((u) => { u.writeUInt16LE(0, OFF.service_len); return u; }));
invalid("service-len-129", "ENVELOPE_MALFORMED", edited((u) => { u.writeUInt16LE(129, OFF.service_len); return u; }));
invalid("service-len-one-less-than-the-bytes", "ENVELOPE_MALFORMED", edited((u) => { u.writeUInt16LE(n - 1, OFF.service_len); return u; }));
invalid("service-len-one-more-than-the-bytes", "ENVELOPE_MALFORMED", edited((u) => { u.writeUInt16LE(n + 1, OFF.service_len); return u; }));
// Rule 4: the service name, valid and already normalized.
invalid("service-with-an-invalid-character", "ENVELOPE_MALFORMED", resigned({ service: "com.company_orders" }));
invalid("service-starting-with-a-dot", "ENVELOPE_MALFORMED", resigned({ service: ".om.company.orders" }));
invalid("service-with-consecutive-dots", "ENVELOPE_MALFORMED", resigned({ service: "com..ompany.orders" }));
invalid("service-not-normalized", "ENVELOPE_MALFORMED", resigned({ service: "Com.Company.Orders" }));
// Rule 5: the times.
invalid("created-at-over-i64-max", "ENVELOPE_MALFORMED", edited((u) => { u.writeBigUInt64LE(1n << 63n, OFF.created_at); u.writeBigUInt64LE((1n << 63n) + 1n, OFF.expires_at); return u; }));
invalid("expires-at-over-i64-max", "ENVELOPE_MALFORMED", edited((u) => { u.writeBigUInt64LE(1n << 63n, OFF.expires_at); return u; }));
invalid("expires-at-equal-to-created-at", "ENVELOPE_MALFORMED", resigned({ expiresAt: CREATED_AT }));
invalid("expires-at-before-created-at", "ENVELOPE_MALFORMED", resigned({ expiresAt: CREATED_AT - 1 }));

// A flipped bit in each field in turn, the signature left as it was.
invalid("flipped-bit-in-magic", "ENVELOPE_MALFORMED", flip(base.envelope, OFF.magic));
invalid("flipped-bit-in-version", "ENVELOPE_MALFORMED", flip(base.envelope, OFF.version));
invalid("flipped-bit-in-suite", "ENVELOPE_MALFORMED", flip(base.envelope, OFF.suite));
invalid("flipped-bit-in-service-len", "ENVELOPE_MALFORMED", flip(base.envelope, OFF.service_len));
invalid("flipped-bit-in-service", "ENVELOPE_WRONG_SERVICE", flip(base.envelope, OFF.service)); // "bom.company.orders": a valid name, not the one asked for
invalid("flipped-bit-in-delivery-key-id", "ENVELOPE_WRONG_DELIVERY_KEY", flip(base.envelope, OFF.delivery_key_id));
invalid("flipped-bit-in-signer-pubkey", "ENVELOPE_SIGNER_UNTRUSTED", flip(base.envelope, OFF.signer_pubkey + 100));
invalid("flipped-bit-in-envelope-id", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.envelope_id));
invalid("flipped-bit-in-created-at", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.created_at));
invalid("flipped-bit-in-expires-at", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.expires_at));
invalid("flipped-bit-in-kem-ciphertext", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.kem_ciphertext + 7));
invalid("flipped-bit-in-nonce", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.nonce));
invalid("flipped-bit-in-encrypted-dek", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.encrypted_dek));
invalid("flipped-bit-in-the-tag", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.encrypted_dek + 47));
invalid("flipped-bit-in-signature", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, OFF.signature + 9));
invalid("flipped-bit-in-the-last-signature-byte", "ENVELOPE_SIGNATURE_INVALID", flip(base.envelope, base.envelope.length - 1, 0x80));

// Signatures that are genuine ML-DSA-87 signatures, but not of this envelope's M under an empty context.
invalid("signature-with-a-non-empty-context", "ENVELOPE_SIGNATURE_INVALID",
  Buffer.concat([base.b.unsigned, sign(signer, base.b.message, Buffer.from("hkdfguard-dek-delivery-v1", "ascii"))]));
invalid("signature-over-the-envelope-without-its-label", "ENVELOPE_SIGNATURE_INVALID",
  Buffer.concat([base.b.unsigned, sign(signer, base.b.unsigned)]));
invalid("signature-by-another-key", "ENVELOPE_SIGNATURE_INVALID",
  Buffer.concat([base.b.unsigned, sign(otherSigner, base.b.message)]));
// The other key's own, correctly signed envelope: genuine, and not pinned.
invalid("signed-by-a-signer-that-is-not-pinned", "ENVELOPE_SIGNER_UNTRUSTED",
  resigned({ signer: otherSigner }, (b) => sign(otherSigner, b.message)));
// Sealed for another service, correctly signed.
invalid("sealed-for-another-service", "ENVELOPE_WRONG_SERVICE", resigned({ service: "com.company.billing" }));

// Correctly signed, and wrong in time (the host's now, T and S are in `host`).
invalid("expired", "ENVELOPE_EXPIRED", resigned({ createdAt: NOW - 1800, expiresAt: NOW }));
invalid("not-yet-valid", "ENVELOPE_EXPIRED", resigned({ createdAt: NOW + 301, expiresAt: NOW + 900 }));
invalid("lifetime-longer-than-the-policy-allows", "ENVELOPE_EXPIRED", resigned({ createdAt: NOW - 10, expiresAt: NOW - 10 + 3601 }));

// Correctly signed over damaged ciphertext: only decryption can tell.
// ML-KEM rejects implicitly, so the damaged KEM ciphertext yields another
// shared secret and the DEK fails AES-GCM authentication.
invalid("damaged-kem-ciphertext-under-a-valid-signature", "ENVELOPE_AUTH_FAILED", edited((u) => { u[OFF.kem_ciphertext + 7] ^= 1; return u; }));
invalid("damaged-encrypted-dek-under-a-valid-signature", "ENVELOPE_AUTH_FAILED", edited((u) => { u[OFF.encrypted_dek] ^= 1; return u; }));
invalid("damaged-nonce-under-a-valid-signature", "ENVELOPE_AUTH_FAILED", edited((u) => { u[OFF.nonce] ^= 1; return u; }));

process.stdout.write(JSON.stringify(out, null, 2) + "\n");
