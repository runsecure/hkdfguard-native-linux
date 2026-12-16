#!/usr/bin/env node
// Generates docs/specs/aead-sessions-v1-vectors.json: known-answer vectors
// for hkdfguard_encrypt / hkdfguard_decrypt and `hkdfguard decrypt`
// (docs/specs/aead-sessions-v1.md).
//
// Deliberately independent of every HKDFGuard implementation: Node's
// OpenSSL-backed `crypto` is the reference, so no platform's own code is
// the oracle for its own tests. Deterministic: fixed DEK and nonces, so a
// re-run produces byte-identical output. Re-run only when the spec changes:
//
//   node docs/specs/aead-sessions-v1-vectors.mjs > docs/specs/aead-sessions-v1-vectors.json
import { createCipheriv, createHmac } from "node:crypto";

const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (b) => Buffer.from(b).toString("base64"); // standard alphabet, padded: .NET's Convert.ToBase64String
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

// HKDFGUARD_AEAD_* values and the CLI's --algorithm names.
const ALG = {
  aesgcm256: { id: 1, openssl: "aes-256-gcm" },
  chachapoly: { id: 2, openssl: "chacha20-poly1305" },
};
const LABEL = Buffer.from("hkdfguard-aead-v1", "ascii");

// ChaCha20-Poly1305's key: SP 800-108 counter-mode KDF, one block,
// HMAC-SHA-256 PRF, the wrapping suite's framing:
// [1]_32 || "hkdfguard-aead-v1" || 0x00 || 0x02 || [256]_32.
// AES-256-GCM uses the DEK itself: the .NET format, unchanged.
function chachaKey(dek) {
  const input = Buffer.concat([u32be(1), LABEL, Buffer.from([0x00]), Buffer.from([ALG.chachapoly.id]), u32be(256)]);
  return { input, key: createHmac("sha256", dek).update(input).digest() };
}
const keyFor = (dek, alg) => (alg === "aesgcm256" ? dek : chachaKey(dek).key);

// nonce(12) || ciphertext || tag(16), AAD = the caller's AAD.
function seal(dek, alg, nonce, plaintext, aad) {
  const c = createCipheriv(ALG[alg].openssl, keyFor(dek, alg), nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: plaintext.length });
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]);
}

const dek = Buffer.from(Array.from({ length: 32 }, (_, i) => i)); // 00 01 .. 1f
const nonceFor = (seed) => Buffer.from(Array.from({ length: 12 }, (_, i) => (seed * 16 + i) & 0xff));
const kib = Buffer.from(Array.from({ length: 1024 }, (_, i) => (i * 7 + 3) & 0xff));

const plaintexts = [
  { name: "empty", pt: Buffer.alloc(0), aad: Buffer.alloc(0) },
  { name: "short-with-aad", pt: Buffer.from("hkdfguard session test", "ascii"), aad: Buffer.from("orders/v1", "ascii") },
  { name: "1KiB-no-aad", pt: kib, aad: Buffer.alloc(0) },
];

const { input: kdfInput, key: chachaSubkey } = chachaKey(dek);
const out = {
  spec: "docs/specs/aead-sessions-v1.md",
  generator: "docs/specs/aead-sessions-v1-vectors.mjs (Node crypto / OpenSSL)",
  dek: hex(dek),
  chachapoly_key: { kdf_input: hex(kdfInput), key: hex(chachaSubkey) },
  valid: [],
  invalid: [],
};

let seed = 1;
for (const [alg, { id }] of Object.entries(ALG)) {
  for (const p of plaintexts) {
    const nonce = nonceFor(seed++);
    out.valid.push({
      id: `${alg}-${p.name}`,
      algorithm: id,
      algorithm_name: alg,
      nonce: hex(nonce),
      aad: hex(p.aad),
      plaintext: hex(p.pt),
      value: b64(seal(dek, alg, nonce, p.pt, p.aad)),
    });
  }
}

// Negative cases. `value` is what is passed to hkdfguard_decrypt; `expect`
// names the HKDFGUARD_ERR_* code (without the prefix) every platform must
// return, with `out` zeroed across its whole capacity.
const base = out.valid.find((v) => v.id === "aesgcm256-short-with-aad");
const raw = Buffer.from(base.value, "base64");
const mutate = (fn) => { const b = Buffer.from(raw); fn(b); return b64(b); };
// `algorithm` is the HKDFGUARD_AEAD_* value passed (1 = aesgcm256, 2 = chachapoly).
const neg = (id, value, aad, expect, why, algorithm = ALG.aesgcm256.id) => out.invalid.push({ id, algorithm, value, aad, expect, why });
neg("tag-bit-flip", mutate((b) => { b[b.length - 1] ^= 0x01; }), base.aad, "CIPHERTEXT_AUTH_FAILED", "last tag byte flipped");
neg("ciphertext-bit-flip", mutate((b) => { b[12] ^= 0x80; }), base.aad, "CIPHERTEXT_AUTH_FAILED", "first ciphertext byte flipped");
neg("nonce-bit-flip", mutate((b) => { b[0] ^= 0x01; }), base.aad, "CIPHERTEXT_AUTH_FAILED", "first nonce byte flipped");
neg("wrong-aad", base.value, hex(Buffer.from("orders/v2", "ascii")), "CIPHERTEXT_AUTH_FAILED", "AAD differs from the one sealed with");
neg("missing-aad", base.value, "", "CIPHERTEXT_AUTH_FAILED", "AAD omitted");
neg("wrong-algorithm", base.value, base.aad, "CIPHERTEXT_AUTH_FAILED", "an aesgcm256 value decrypted as chachapoly: different cipher and key", ALG.chachapoly.id);
neg("truncated-by-one", b64(raw.subarray(0, raw.length - 1)), base.aad, "CIPHERTEXT_AUTH_FAILED", "one byte short: still parses, tag no longer verifies");
neg("too-short", b64(raw.subarray(0, 27)), base.aad, "CIPHERTEXT_MALFORMED", "27 bytes decoded: shorter than the 28-byte minimum");
neg("empty", "", base.aad, "CIPHERTEXT_MALFORMED", "zero-length input");
neg("enc-prefix", `enc::v3::${base.value}`, base.aad, "CIPHERTEXT_MALFORMED", "the enc::v<n>:: prefix is the caller's to strip");
neg("unpadded", base.value.replace(/=+$/, ""), base.aad, "CIPHERTEXT_MALFORMED", "base64 must be padded");
neg("url-safe-alphabet", mutate((b) => { b[0] = 0xfb; b[1] = 0xff; }).replace(/\+/g, "-").replace(/\//g, "_"), base.aad, "CIPHERTEXT_MALFORMED", "'-' and '_' are not in the standard alphabet");
neg("embedded-newline", base.value.slice(0, 8) + "\n" + base.value.slice(8), base.aad, "CIPHERTEXT_MALFORMED", "no whitespace is accepted");
neg("trailing-newline", base.value + "\n", base.aad, "CIPHERTEXT_MALFORMED", "the library accepts no whitespace; the CLI strips one line ending from stdin or a file");
neg("unknown-algorithm-0", base.value, base.aad, "ALGORITHM_UNSUPPORTED", "algorithm 0 is not assigned", 0);
neg("unknown-algorithm-3", base.value, base.aad, "ALGORITHM_UNSUPPORTED", "algorithm 3 is not assigned", 3);
// Sanity: the unpadded case really is unpadded (14 + 22 + 16 = 50 bytes is not a multiple of 3).
if (!base.value.endsWith("=")) throw new Error("base vector needs padding for the 'unpadded' case");

// ---- CLI vectors (spec §15): whole `decrypt` invocations ----
// AAD as the .NET ports build it (ProtectedConfigurationPurpose / ProtectedCacheBase):
// UTF-8 of prefix + name, with ASCII a-z upper-cased and everything else unchanged.
const PURPOSE_PREFIX = { configuration: "HkdfGuard.EncryptedConfiguration:", cache: "HkdfGuard.Cache:" };
const asciiUpper = (s) => s.replace(/[a-z]/g, (c) => c.toUpperCase());
const purposeAad = (purpose, name) => Buffer.from(PURPOSE_PREFIX[purpose] + asciiUpper(name), "utf8");
const isText = (b) => { try { new TextDecoder("utf-8", { fatal: true }).decode(b); return true; } catch { return false; } };

function cliCase(id, { algorithm, purpose, secretName, plaintext }) {
  const nonce = nonceFor(seed++);
  const aad = purposeAad(purpose, secretName);
  return {
    id, algorithm, purpose, secret_name: secretName,
    aad: hex(aad),
    value: b64(seal(dek, algorithm, nonce, plaintext, aad)),
    plaintext: hex(plaintext),
    plaintext_is_text: isText(plaintext),
  };
}

const conn = Buffer.from("Server=db.internal;Password=correct horse battery staple", "utf8");
out.cli = {
  note: "Each case: wrap `dek` into a key file with `hkdfguard wrap`, then run `decrypt` with these values. Expected output is `plaintext`.",
  valid: [
    cliCase("aesgcm256-configuration", { algorithm: "aesgcm256", purpose: "configuration", secretName: "ConnectionStrings:Db", plaintext: conn }),
    cliCase("aesgcm256-short", { algorithm: "aesgcm256", purpose: "configuration", secretName: "Api:Key", plaintext: Buffer.from("k-123", "utf8") }),
    cliCase("aesgcm256-cache", { algorithm: "aesgcm256", purpose: "cache", secretName: "session-token", plaintext: Buffer.from("tok_abc", "utf8") }),
    cliCase("chachapoly-configuration", { algorithm: "chachapoly", purpose: "configuration", secretName: "ConnectionStrings:Db", plaintext: conn }),
    cliCase("aesgcm256-non-ascii-name", { algorithm: "aesgcm256", purpose: "configuration", secretName: "Café", plaintext: Buffer.from("crème", "utf8") }),
    cliCase("aesgcm256-binary-plaintext", { algorithm: "aesgcm256", purpose: "configuration", secretName: "Blob", plaintext: Buffer.from([0x00, 0xff, 0x1b, 0x5b, 0x32, 0x4a, 0x80]) }),
  ],
};
const byId = (id) => out.cli.valid.find((c) => c.id === id);
out.cli.equivalent_names = [
  { id: "ascii-case-folds", of: "aesgcm256-configuration", secret_name: "connectionstrings:db", why: "only ASCII a-z is upper-cased, so this is the same AAD" },
];
out.cli.invalid = [
  { id: "wrong-secret-name", of: "aesgcm256-configuration", secret_name: "ConnectionStrings:Other", expect: "CIPHERTEXT_AUTH_FAILED" },
  { id: "non-ascii-case-differs", of: "aesgcm256-non-ascii-name", secret_name: "CAFÉ", expect: "CIPHERTEXT_AUTH_FAILED", why: "É is not ASCII, so it is not folded: different AAD" },
  { id: "wrong-purpose", of: "aesgcm256-cache", purpose: "configuration", expect: "CIPHERTEXT_AUTH_FAILED" },
  { id: "wrong-algorithm", of: "chachapoly-configuration", algorithm: "aesgcm256", expect: "CIPHERTEXT_AUTH_FAILED", why: "nothing in the value names its algorithm, so a wrong one fails authentication" },
  { id: "binary-as-text", of: "aesgcm256-binary-plaintext", output: "text", expect: "PLAINTEXT_NOT_TEXT", why: "not valid UTF-8: text mode refuses and prints nothing; --raw or --base64 succeed" },
  { id: "enc-prefix", of: "aesgcm256-configuration", value_prefix: "enc::v3::", expect: "VALUE_MALFORMED", why: "the value is bare base64; strip the enc::v<n>:: prefix first" },
  { id: "bad-base64", value: "not*base64", expect: "VALUE_MALFORMED" },
];
// Sanity: every `of` refers to a real case.
for (const c of [...out.cli.equivalent_names, ...out.cli.invalid]) if (c.of && !byId(c.of)) throw new Error(`unknown case ${c.of}`);

process.stdout.write(JSON.stringify(out, null, 2) + "\n");
