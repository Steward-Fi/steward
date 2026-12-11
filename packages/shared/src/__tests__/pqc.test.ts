import { expect, test } from "bun:test";
import {
  generateHybridKemKeypair,
  generatePqSigningKeypair,
  KEM768,
  KEM1024,
  openHybridEnvelope,
  rewrapHybridEnvelope,
  sealHybridEnvelope,
  signPq,
  verifyPq,
} from "../pqc/index.js";

const msg = Uint8Array.of(12),
  aad = Uint8Array.of(5);
test("authenticated envelope transcript and irreversible suite upgrade", () => {
  const a = generateHybridKemKeypair(KEM768),
    b = generateHybridKemKeypair(KEM1024),
    env = sealHybridEnvelope(KEM768, a.publicKey, msg, aad);
  for (const field of ["ephemeral", "encapsulation", "nonce", "ciphertext"] as const) {
    const changed = env[field].slice();
    changed[0] ^= 1;
    expect(() => openHybridEnvelope({ ...env, [field]: changed }, a.secretKey, aad)).toThrow();
  }
  for (const changed of [{ keyId: "" }, { version: 2 as 1 }, { suite: KEM1024 }])
    expect(() => openHybridEnvelope({ ...env, ...changed }, a.secretKey, aad)).toThrow();
  expect(() => openHybridEnvelope(env, a.secretKey)).toThrow();
  expect(() => openHybridEnvelope(env, a.secretKey, aad, { allowedSuites: [KEM1024] })).toThrow();
  const next = rewrapHybridEnvelope(env, a.secretKey, KEM1024, b.publicKey, aad);
  expect(openHybridEnvelope(next, b.secretKey, aad)).toEqual(msg);
  expect(() => rewrapHybridEnvelope(next, b.secretKey, KEM768, a.publicKey, aad)).toThrow();
});
for (const s of [
  "ed25519-mldsa65-v1",
  "ed25519-mldsa87-v1",
  "ml-dsa-65",
  "ml-dsa-87",
  "slh-dsa-sha2-128s",
] as const)
  test(s, () => {
    const k = generatePqSigningKeypair(s),
      sig = signPq(s, k.secretKey, msg, aad);
    expect(verifyPq(s, k.publicKey, msg, sig, aad)).toBe(true);
    expect(verifyPq(s, k.publicKey, msg, sig)).toBe(false);
    expect(verifyPq(s, k.publicKey, msg, sig, aad, { allowedSuites: [] })).toBe(false);
    for (const pos of [0, sig.length - 1]) {
      const bad = sig.slice();
      bad[pos] ^= 1;
      expect(verifyPq(s, k.publicKey, msg, bad, aad)).toBe(false);
    }
    expect(verifyPq(s, k.publicKey, msg, sig.subarray(64), aad)).toBe(false);
  });
