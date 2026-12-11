import { expect, test } from "bun:test";
import {
  describeSuite,
  generateHybridKemKeypair,
  generatePqSigningKeypair,
  KEM768,
  KEM1024,
  openHybridEnvelope,
  type PqSuite,
  RETIRED_KEM_EXAMPLE,
  requireSuite,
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
  expect(() =>
    sealHybridEnvelope(RETIRED_KEM_EXAMPLE, b.publicKey, msg, aad, {
      allowedSuites: [RETIRED_KEM_EXAMPLE],
    }),
  ).toThrow("lifecycle");
  expect(() =>
    sealHybridEnvelope(KEM768, a.publicKey, msg, aad, { allowedSuites: [KEM1024] }),
  ).toThrow("policy");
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

  // Accessor-backed envelope cannot present different suites to downgrade check vs open.
  let suiteReads = 0;
  const flippingEnv = {
    ...next,
    get suite() {
      suiteReads += 1;
      return suiteReads === 1 ? KEM768 : KEM1024;
    },
  };
  expect(() => rewrapHybridEnvelope(flippingEnv, b.secretKey, KEM768, a.publicKey, aad)).toThrow();
  expect(suiteReads).toBe(1);
});

test("suite registry distinguishes unregistered, wrong kind, retired lifecycle, and policy", () => {
  expect(describeSuite(KEM1024)).toMatchObject({
    id: KEM1024,
    kind: "kem",
    lifecycle: "active",
    parameterSet: "ml-kem-1024",
  });
  expect(describeSuite(RETIRED_KEM_EXAMPLE)).toMatchObject({
    id: RETIRED_KEM_EXAMPLE,
    kind: "kem",
    lifecycle: "retired",
    parameterSet: "ml-kem-1024",
  });
  expect(describeSuite("constructor")).toBeUndefined();
  expect(describeSuite("toString")).toBeUndefined();

  expect(() => requireSuite("unknown-suite" as PqSuite, "kem")).toThrow("Suite not registered");
  expect(() => requireSuite("aes-256-gcm@scrypt" as PqSuite, "kem")).toThrow(
    "Suite kind not permitted",
  );
  expect(() => requireSuite("ml-dsa-65", "kem")).toThrow("Suite kind not permitted");
  expect(() => requireSuite(RETIRED_KEM_EXAMPLE, "kem")).toThrow("Suite lifecycle not active");
  expect(() => requireSuite(KEM768, "kem", { allowedSuites: [KEM1024] })).toThrow(
    "Suite not permitted by policy",
  );

  // Retired KEM suite fails strictly on lifecycle even with a valid ML-KEM-1024 key.
  const k1024 = generateHybridKemKeypair(KEM1024);
  expect(() => sealHybridEnvelope(RETIRED_KEM_EXAMPLE, k1024.publicKey, msg, aad)).toThrow(
    "Suite lifecycle not active",
  );

  // Policy is enforced at creation time on sealHybridEnvelope as well as openHybridEnvelope.
  const k768 = generateHybridKemKeypair(KEM768);
  expect(() =>
    sealHybridEnvelope(KEM768, k768.publicKey, msg, aad, { allowedSuites: [KEM1024] }),
  ).toThrow("Suite not permitted by policy");
  const allowedEnv = sealHybridEnvelope(KEM768, k768.publicKey, msg, aad, {
    allowedSuites: [KEM768],
  });
  expect(openHybridEnvelope(allowedEnv, k768.secretKey, aad, { allowedSuites: [KEM768] })).toEqual(
    msg,
  );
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
      sig = signPq(s, k.secretKey, msg, aad, { allowedSuites: [s] });
    expect(() => signPq(s, k.secretKey, msg, aad, { allowedSuites: [] })).toThrow(
      "Suite not permitted by policy",
    );
    expect(verifyPq(s, k.publicKey, msg, sig, aad)).toBe(true);
    expect(() => signPq(s, k.secretKey, msg, aad, { allowedSuites: [] })).toThrow("policy");
    expect(verifyPq(s, k.publicKey, msg, sig)).toBe(false);
    expect(verifyPq(s, k.publicKey, msg, sig, aad, { allowedSuites: [] })).toBe(false);
    for (const pos of [0, sig.length - 1]) {
      const bad = sig.slice();
      bad[pos] ^= 1;
      expect(verifyPq(s, k.publicKey, msg, bad, aad)).toBe(false);
    }
    expect(verifyPq(s, k.publicKey, msg, sig.subarray(64), aad)).toBe(false);
  });
