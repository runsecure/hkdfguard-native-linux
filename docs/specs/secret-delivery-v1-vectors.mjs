#!/usr/bin/env node
// Generates docs/specs/secret-delivery-v1-vectors.json: known-answer
// vectors for the sealed secret of docs/specs/secret-delivery-v1.md (§4,
// §12.1).
//
// Deliberately independent of every HKDFGuard implementation, exactly as
// dek-delivery-v1-vectors.mjs is: OpenSSL is the reference for ML-KEM-1024
// and ML-DSA-87, and Node's OpenSSL-backed `crypto` for SHA-256, HMAC,
// SHAKE256 and AES-256-GCM.
//
// Needs Node 24.7 or later and an `openssl` 3.5 or later on PATH (set
// OPENSSL to use another binary). Deterministic: a re-run produces
// byte-identical output. Re-run only when the spec changes:
//
//   node docs/specs/secret-delivery-v1-vectors.mjs > docs/specs/secret-delivery-v1-vectors.json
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

const work = mkdtempSync(join(tmpdir(), "secret-delivery-vectors-"));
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
// The DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (RFC 9881; dek-delivery-v1 §8.5).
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

// ---- The sealed secret (spec §4) ----
const ascii = (s) => Buffer.from(s, "ascii");
const label = (s) => Buffer.concat([ascii(s), Buffer.from([0])]);
const SIGN_LABEL = label("hkdfguard-secret-delivery-v1");
const KDF_LABEL = ascii("hkdfguard-sealed-secret-v1");
// dek-delivery-v1's labels, for the vectors that show the two formats never mix.
const DEK_SIGN_LABEL = label("hkdfguard-dek-delivery-v1");
const DEK_KDF_LABEL = ascii("hkdfguard-delivery-v1");
const BLOCK_LEN = 258, TAG_LEN = 16, MIN_LEN = 9148, MAX_LEN = 9338;
const kdfInputOf = (kdfLabel, header) => Buffer.concat([u32be(1), kdfLabel, Buffer.from([0]), sha256(header), u32be(256)]);

// The secret's length, its bytes, zeros up to 256 (spec §4.2).
function block(value) {
  const b = Buffer.alloc(BLOCK_LEN);
  b.writeUInt16LE(value.length, 0);
  value.copy(b, 2);
  return b;
}

function build({ kem, signer, service, secretName, envelopeId, createdAt, expiresAt, m, nonce, secret, plaintext, kdfLabel = KDF_LABEL }) {
  const svc = ascii(service), name = Buffer.from(secretName, "latin1");
  const { ct: kemCiphertext, ss } = encapsulate(kem, m);
  const header = Buffer.concat([
    ascii("HKSE"), Buffer.from([1, 1]), u16le(svc.length), svc, Buffer.from([name.length]), name,
    sha256(kem.ek), signer.pk, envelopeId, u64le(createdAt), u64le(expiresAt), kemCiphertext,
  ]);
  const kdfInput = kdfInputOf(kdfLabel, header);
  const key = createHmac("sha256", ss).update(kdfInput).digest();
  const aad = Buffer.concat([header, nonce]);
  const padded = plaintext ?? block(secret);
  const c = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  c.setAAD(aad);
  const encryptedSecret = Buffer.concat([c.update(padded), c.final(), c.getAuthTag()]);
  const unsigned = Buffer.concat([aad, encryptedSecret]);
  const message = Buffer.concat([SIGN_LABEL, unsigned]);
  const mu = shake256(Buffer.concat([shake256(signer.pk, 64), Buffer.from([0, 0]), message]), 64);
  return { svc, name, ss, header, kdfInput, key, aad, block: padded, encryptedSecret, unsigned, message, mu };
}

// The reference opener, for the generator's own self-check: walks the
// finished bytes as a parser does, sharing no offsets with `build`.
function open(kem, signer, sealed) {
  let at = 6;
  const take = (n) => { const b = sealed.subarray(at, at + n); if (b.length !== n) throw new Error("too short"); at += n; return b; };
  const service = take(take(2).readUInt16LE()).toString("ascii");
  const secretName = take(take(1)[0]).toString("ascii");
  if (!take(32).equals(sha256(kem.ek))) throw new Error("wrong delivery key");
  if (!take(SIGNER_PK_LEN).equals(signer.pk)) throw new Error("wrong signer");
  take(16);
  const createdAt = Number(take(8).readBigUInt64LE()), expiresAt = Number(take(8).readBigUInt64LE());
  const kemCiphertext = take(KEM_CT_LEN);
  const header = sealed.subarray(0, at);
  const nonce = take(12);
  const aad = sealed.subarray(0, at);
  const ct = take(BLOCK_LEN), tag = take(TAG_LEN);
  const message = Buffer.concat([SIGN_LABEL, sealed.subarray(0, at)]);
  if (!verify(null, message, signer.node, take(SIG_LEN))) throw new Error("the signature does not verify");
  if (at !== sealed.length) throw new Error("trailing bytes");
  const key = createHmac("sha256", decapsulate(kem.node, kemCiphertext)).update(kdfInputOf(KDF_LABEL, header)).digest();
  const d = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  d.setAAD(aad);
  d.setAuthTag(tag);
  const b = Buffer.concat([d.update(ct), d.final()]);
  const len = b.readUInt16LE(0);
  if (len < 1 || len > 256 || b.subarray(2 + len).some((x) => x !== 0)) throw new Error("bad block");
  return { service, secretName, createdAt, expiresAt, secret: b.subarray(2, 2 + len) };
}

// ---- Fixed inputs: the keys are dek-delivery-v1-vectors.json's ----
const deliverySeed = seq(64, 0x40);
const signerSeed = seq(32, 0xa0);
const otherSignerSeed = seq(32, 0x10);
const kem = kemKey(deliverySeed);
const signer = dsaKey(signerSeed);
const otherSigner = dsaKey(otherSignerSeed);

const CREATED_AT = 1797000000;
const NOW = CREATED_AT + 60;
const HOST_MAX = 3600, SKEW = 300;
const SERVICE = "com.company.orders", SECRET_NAME = "ssl.certificate";
const PASSWORD = ascii("correct horse battery staple");
const longService = (() => {
  let s = "svc0123456789abcdef.".repeat(7).slice(0, 128);
  if (s.endsWith(".")) s = s.slice(0, -1) + "x";
  return s;
})();
const longName = "a-secret_name.0123456789".repeat(3).slice(0, 64);

const out = {
  spec: "docs/specs/secret-delivery-v1.md",
  generator: `docs/specs/secret-delivery-v1-vectors.mjs (Node ${process.versions.node} crypto / ${version.split(" ").slice(0, 2).join(" ")})`,
  delivery_key: { seed: hex(deliverySeed), ek: hex(kem.ek), id: hex(sha256(kem.ek)) },
  signer: { seed: hex(signerSeed), public_key: hex(signer.pk), fingerprint: hex(sha256(signer.pk)) },
  other_signer: { seed: hex(otherSignerSeed), public_key: hex(otherSigner.pk), fingerprint: hex(sha256(otherSigner.pk)) },
  // What the host is given when it checks every sealed secret below.
  host: { now: NOW, max_envelope_lifetime_seconds: HOST_MAX, clock_skew_seconds: SKEW },
  valid: [],
  invalid: [],
};

function valid(name, seedByte, overrides = {}, signedFrom = "message") {
  const inputs = {
    kem, signer, service: SERVICE, secretName: SECRET_NAME, secret: PASSWORD, createdAt: CREATED_AT, expiresAt: CREATED_AT + 1800,
    envelopeId: seq(16, seedByte), m: seq(32, seedByte + 0x20), nonce: seq(12, seedByte + 0x50), ...overrides,
  };
  const b = build(inputs);
  const signature = signedFrom === "mu" ? signMu(signer, b.mu) : sign(signer, b.message);
  if (!sign(signer, b.message).equals(signMu(signer, b.mu))) throw new Error("M and mu signatures differ");
  const sealed = Buffer.concat([b.unsigned, signature]);
  if (sealed.length !== 9146 + b.svc.length + b.name.length) throw new Error(`${name}: not the length the spec's formula gives`);
  const o = open(kem, signer, sealed);
  if (o.service !== inputs.service || o.secretName !== inputs.secretName || o.createdAt !== inputs.createdAt
    || o.expiresAt !== inputs.expiresAt || !o.secret.equals(inputs.secret)) throw new Error(`${name}: does not round-trip`);
  out.valid.push({
    name, service: inputs.service, secret_name: inputs.secretName, secret: hex(inputs.secret), signed_from: signedFrom,
    envelope_id: hex(inputs.envelopeId), created_at: inputs.createdAt, expires_at: inputs.expiresAt,
    encapsulation_randomness: hex(inputs.m), nonce: hex(inputs.nonce),
    shared_secret: hex(b.ss), header: hex(b.header), kdf_input: hex(b.kdfInput), key: hex(b.key), aad: hex(b.aad),
    block: hex(b.block), message: hex(b.message), mu: hex(b.mu), signature: hex(signature),
    unsigned_envelope: hex(b.unsigned), envelope: hex(sealed),
  });
  return { inputs, b, sealed };
}

const smallest = valid("shortest-names-and-secret", 0x01, { service: "a", secretName: "b", secret: Buffer.from([0]) });
const largest = valid("longest-names-and-secret", 0x02, { service: longService, secretName: longName, secret: seq(256, 0) });
if (smallest.sealed.length !== MIN_LEN || largest.sealed.length !== MAX_LEN) throw new Error("the spec's size limits are wrong");
const base = valid("signed-from-mu", 0x03, {}, "mu");
// The time rule (§6): the last accepted second of each condition.
valid("created-at-the-clock-skew-limit", 0x04, { createdAt: NOW + SKEW, expiresAt: NOW + SKEW + 1800 });
valid("one-second-before-the-senders-expiry", 0x05, { createdAt: NOW - 1800, expiresAt: NOW + 1 });
valid("one-second-before-the-hosts-maximum", 0x06, { createdAt: NOW - HOST_MAX + 1, expiresAt: NOW + 86400 });
// A sender's lifetime longer than the host's maximum is not refused for that alone.
valid("young-with-a-24-hour-lifetime", 0x07, { expiresAt: CREATED_AT + 86400 });

// ---- Invalid ----
// Each is checked for `service` and `secret_name` at the host's `now`, with
// the vector delivery key and `signer` pinned; `reason` is the refusal it
// must get. `after_decryption` marks the ones the parser cannot refuse.
function invalid(name, reason, sealed, { service = SERVICE, secretName = SECRET_NAME, afterDecryption = false } = {}) {
  out.invalid.push({ name, reason, service, secret_name: secretName, after_decryption: afterDecryption, envelope: hex(sealed) });
}
const flip = (offset, mask = 0x01) => { const b = Buffer.from(base.sealed); b[offset] ^= mask; return b; };
function resigned(overrides, signWith = (b) => sign(signer, b.message)) {
  const b = build({ ...base.inputs, ...overrides });
  return Buffer.concat([b.unsigned, signWith(b)]);
}
function edited(edit) {
  const unsigned = edit(Buffer.from(base.b.unsigned));
  return Buffer.concat([unsigned, sign(signer, Buffer.concat([SIGN_LABEL, unsigned]))]);
}
const OFF = {};
{
  let at = 0;
  for (const [field, len] of [
    ["magic", 4], ["version", 1], ["suite", 1], ["service_len", 2], ["service", base.b.svc.length], ["name_len", 1],
    ["secret_name", base.b.name.length], ["delivery_key_id", 32], ["signer_pubkey", SIGNER_PK_LEN], ["envelope_id", 16],
    ["created_at", 8], ["expires_at", 8], ["kem_ciphertext", KEM_CT_LEN], ["nonce", 12], ["encrypted_secret", BLOCK_LEN],
    ["tag", TAG_LEN], ["signature", SIG_LEN],
  ]) { OFF[field] = at; at += len; }
  if (at !== base.sealed.length) throw new Error("the offsets do not cover the sealed secret");
}
const n = base.b.svc.length, MALFORMED = "ENVELOPE_MALFORMED";

// §4.5 rule 1: the length.
invalid("empty", MALFORMED, Buffer.alloc(0));
invalid("shorter-than-any", MALFORMED, smallest.sealed.subarray(0, MIN_LEN - 1), { service: "a", secretName: "b" });
invalid("longer-than-any", MALFORMED, Buffer.concat([largest.sealed, Buffer.from([0])]), { service: longService, secretName: longName });
// Rule 2: magic, version, suite.
invalid("dek-envelope-magic", MALFORMED, edited((u) => { u.write("HKDE", 0, "ascii"); return u; }));
invalid("version-2", MALFORMED, edited((u) => { u[OFF.version] = 2; return u; }));
invalid("suite-2", MALFORMED, edited((u) => { u[OFF.suite] = 2; return u; }));
// Rule 3: the service name.
invalid("service-len-zero", MALFORMED, edited((u) => { u.writeUInt16LE(0, OFF.service_len); return u; }));
invalid("service-len-129", MALFORMED, edited((u) => { u.writeUInt16LE(129, OFF.service_len); return u; }));
invalid("service-len-one-less-than-the-bytes", MALFORMED, edited((u) => { u.writeUInt16LE(n - 1, OFF.service_len); return u; }));
invalid("service-not-normalized", MALFORMED, resigned({ service: "Com.Company.Orders" }));
invalid("service-with-an-invalid-character", MALFORMED, resigned({ service: "com.company_orders" }));
// Rule 4: the secret name.
const named = (secretName) => resigned({ secretName });
invalid("secret-name-empty", MALFORMED, named(""));
invalid("secret-name-65-characters", MALFORMED, named("x".repeat(65)));
invalid("secret-name-uppercase", MALFORMED, named("Ssl.Certificate"));
invalid("secret-name-with-a-slash", MALFORMED, named("ssl/certificate"));
invalid("secret-name-with-a-nul", MALFORMED, named("ssl\0certificate"));
// Rule 5: the times.
invalid("created-at-over-i64-max", MALFORMED, edited((u) => { u.writeBigUInt64LE(1n << 63n, OFF.created_at); u.writeBigUInt64LE((1n << 63n) + 1n, OFF.expires_at); return u; }));
invalid("expires-at-over-i64-max", MALFORMED, edited((u) => { u.writeBigUInt64LE(1n << 63n, OFF.expires_at); return u; }));
invalid("expires-at-equal-to-created-at", MALFORMED, resigned({ expiresAt: CREATED_AT }));
// Rule 6: the total length.
invalid("truncated-by-one-byte", MALFORMED, base.sealed.subarray(0, base.sealed.length - 1));
invalid("one-byte-too-long", MALFORMED, Buffer.concat([base.sealed, Buffer.from([0])]));

// A flipped bit in each field in turn, the signature left as it was.
const BAD_SIGNATURE = "ENVELOPE_SIGNATURE_INVALID";
invalid("flipped-bit-in-magic", MALFORMED, flip(OFF.magic));
invalid("flipped-bit-in-service", "ENVELOPE_WRONG_SERVICE", flip(OFF.service));
invalid("flipped-bit-in-secret-name", "ENVELOPE_WRONG_SECRET", flip(OFF.secret_name)); // "rsl.certificate"
invalid("flipped-bit-in-delivery-key-id", "ENVELOPE_WRONG_DELIVERY_KEY", flip(OFF.delivery_key_id));
invalid("flipped-bit-in-signer-pubkey", "ENVELOPE_SIGNER_UNTRUSTED", flip(OFF.signer_pubkey + 100));
invalid("flipped-bit-in-envelope-id", BAD_SIGNATURE, flip(OFF.envelope_id));
invalid("flipped-bit-in-created-at", BAD_SIGNATURE, flip(OFF.created_at));
invalid("flipped-bit-in-expires-at", BAD_SIGNATURE, flip(OFF.expires_at));
invalid("flipped-bit-in-kem-ciphertext", BAD_SIGNATURE, flip(OFF.kem_ciphertext + 7));
invalid("flipped-bit-in-nonce", BAD_SIGNATURE, flip(OFF.nonce));
invalid("flipped-bit-in-encrypted-secret", BAD_SIGNATURE, flip(OFF.encrypted_secret + 5));
invalid("flipped-bit-in-the-tag", BAD_SIGNATURE, flip(OFF.tag));
invalid("flipped-bit-in-signature", BAD_SIGNATURE, flip(OFF.signature + 9));

// Genuine ML-DSA-87 signatures, but not of this M under an empty context.
invalid("signature-with-a-non-empty-context", BAD_SIGNATURE,
  Buffer.concat([base.b.unsigned, sign(signer, base.b.message, ascii("hkdfguard-secret-delivery-v1"))]));
invalid("signature-without-its-label", BAD_SIGNATURE, Buffer.concat([base.b.unsigned, sign(signer, base.b.unsigned)]));
invalid("signature-under-the-dek-envelope-label", BAD_SIGNATURE,
  Buffer.concat([base.b.unsigned, sign(signer, Buffer.concat([DEK_SIGN_LABEL, base.b.unsigned]))]));
invalid("signature-by-another-key", BAD_SIGNATURE, Buffer.concat([base.b.unsigned, sign(otherSigner, base.b.message)]));
invalid("signed-by-a-signer-that-is-not-pinned", "ENVELOPE_SIGNER_UNTRUSTED",
  resigned({ signer: otherSigner }, (b) => sign(otherSigner, b.message)));
invalid("sealed-for-another-service", "ENVELOPE_WRONG_SERVICE", resigned({ service: "com.company.billing" }));
invalid("sealed-under-another-secret-name", "ENVELOPE_WRONG_SECRET", resigned({ secretName: "vault.password" }));

// Correctly signed, and wrong in time: the first refused second of each condition.
const EXPIRED = "ENVELOPE_EXPIRED";
invalid("not-yet-valid", EXPIRED, resigned({ createdAt: NOW + SKEW + 1, expiresAt: NOW + 1800 }));
invalid("past-the-senders-expiry", EXPIRED, resigned({ createdAt: NOW - 1800, expiresAt: NOW }));
invalid("past-the-hosts-maximum", EXPIRED, resigned({ createdAt: NOW - HOST_MAX, expiresAt: NOW + 86400 }));

// Correctly signed over ciphertext that does not open.
const late = { afterDecryption: true }, AUTH_FAILED = "ENVELOPE_AUTH_FAILED";
invalid("damaged-kem-ciphertext-under-a-valid-signature", AUTH_FAILED, edited((u) => { u[OFF.kem_ciphertext + 7] ^= 1; return u; }), late);
invalid("damaged-secret-under-a-valid-signature", AUTH_FAILED, edited((u) => { u[OFF.encrypted_secret + 5] ^= 1; return u; }), late);
invalid("renamed-under-a-valid-signature", AUTH_FAILED, edited((u) => { u[OFF.secret_name] ^= 1; return u; }), { ...late, secretName: "rsl.certificate" });
invalid("key-derived-under-the-dek-envelope-label", AUTH_FAILED, resigned({ kdfLabel: DEK_KDF_LABEL }), late);

// Correctly signed and encrypted, with a block no sealer writes (§4.2).
function withBlock(edit) {
  const plaintext = Buffer.from(base.b.block);
  edit(plaintext);
  return resigned({ plaintext });
}
invalid("secret-length-zero", MALFORMED, withBlock((b) => b.fill(0)), late);
invalid("secret-length-257", MALFORMED, withBlock((b) => b.writeUInt16LE(257, 0)), late);
invalid("secret-padding-not-zero", MALFORMED, withBlock((b) => { b[BLOCK_LEN - 1] = 1; }), late);

process.stdout.write(JSON.stringify(out, null, 2) + "\n");
