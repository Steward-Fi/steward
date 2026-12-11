import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { bounded, EMPTY, frame, MAX_BYTES } from "./bytes.js";
import {
  type CryptoAgilityPolicy,
  describeSuite,
  type KemParameterSet,
  type KemSuite,
  type KemSuiteId,
  requireSuite,
} from "./suites.js";
export interface HybridEnvelope {
  version: 1;
  suite: KemSuite;
  keyId: string;
  ephemeral: Uint8Array;
  encapsulation: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}
/** Resolves the ML-KEM parameter set only after registry, lifecycle and policy checks pass. */
function kem(s: KemSuiteId, policy?: CryptoAgilityPolicy) {
  return requireSuite(s, "kem", policy).parameterSet === "ml-kem-768" ? ml_kem768 : ml_kem1024;
}
/** Returns the NIST security category for a registered ML-KEM parameter set. */
function kemCategory(parameterSet: KemParameterSet | undefined): number {
  if (parameterSet === "ml-kem-1024") return 5;
  if (parameterSet === "ml-kem-768") return 3;
  throw new Error("Suite not registered");
}
export function generateHybridKemKeypair(suite: KemSuite) {
  const k = kem(suite).keygen();
  let x: ReturnType<typeof x25519.keygen> | undefined;
  try {
    x = x25519.keygen();
    return {
      publicKey: concatBytes(x.publicKey, k.publicKey),
      secretKey: concatBytes(x.secretKey, k.secretKey),
    };
  } finally {
    x?.secretKey.fill(0);
    k.secretKey.fill(0);
  }
}
function kid(s: KemSuiteId, pk: Uint8Array) {
  return bytesToHex(sha384(frame("stwd/recipient/v1", utf8ToBytes(s), pk)));
}
/** Derives the AES key. Callers own and zero the shared secrets `x` and `p`. */
function key(
  s: KemSuiteId,
  pk: Uint8Array,
  e: Uint8Array,
  c: Uint8Array,
  x: Uint8Array,
  p: Uint8Array,
) {
  const ikm = concatBytes(x, p);
  try {
    return hkdf(
      sha384,
      ikm,
      undefined,
      frame("stwd/kem/v1", utf8ToBytes(s), pk.subarray(0, 32), pk.subarray(32), e, c),
      32,
    );
  } finally {
    ikm.fill(0);
  }
}
function header(s: KemSuiteId, id: string, aad: Uint8Array) {
  return frame(
    "stwd/envelope",
    Uint8Array.of(1),
    utf8ToBytes(s),
    utf8ToBytes(id),
    bounded(aad, 0, 65536),
  );
}
/**
 * Seals `plaintext` to a hybrid X25519 + ML-KEM recipient. The optional
 * `policy` lets callers enforce a local suite allowlist at creation time, not
 * only when opening.
 */
export function sealHybridEnvelope(
  suite: KemSuiteId,
  pk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
): HybridEnvelope {
  const k = kem(suite, policy);
  bounded(pk, 32 + Number(k.lengths.publicKey));
  bounded(plaintext, 0, MAX_BYTES);
  const keyId = kid(suite, pk),
    ad = header(suite, keyId, aad);
  const x = x25519.keygen();
  let xs: Uint8Array | undefined;
  let ps: Uint8Array | undefined;
  let aes: Uint8Array | undefined;
  try {
    const { cipherText, sharedSecret } = k.encapsulate(pk.subarray(32));
    ps = sharedSecret;
    xs = x25519.getSharedSecret(x.secretKey, pk.subarray(0, 32));
    aes = key(suite, pk, x.publicKey, cipherText, xs, ps);
    const nonce = randomBytes(12);
    return {
      version: 1,
      suite: suite as KemSuite,
      keyId,
      ephemeral: x.publicKey,
      encapsulation: cipherText,
      nonce,
      ciphertext: gcm(aes, nonce, ad).encrypt(plaintext),
    };
  } finally {
    xs?.fill(0);
    ps?.fill(0);
    aes?.fill(0);
    x.secretKey.fill(0);
  }
}
/** Reads each envelope field once as an own property into a null-prototype snapshot. */
function snapshotEnvelope(env: HybridEnvelope): HybridEnvelope {
  if (!env || typeof env !== "object" || Array.isArray(env)) throw new Error("Envelope rejected");
  const raw = env as unknown as Record<string, unknown>;
  const own = (k: string): unknown => (Object.hasOwn(raw, k) ? raw[k] : undefined);
  const snap = Object.create(null) as Record<string, unknown>;
  snap.version = own("version");
  snap.suite = own("suite");
  snap.keyId = own("keyId");
  snap.ephemeral = own("ephemeral");
  snap.encapsulation = own("encapsulation");
  snap.nonce = own("nonce");
  snap.ciphertext = own("ciphertext");
  return snap as unknown as HybridEnvelope;
}
export function openHybridEnvelope(
  env: HybridEnvelope,
  sk: Uint8Array,
  aad: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  let xs: Uint8Array | undefined;
  let ps: Uint8Array | undefined;
  let aes: Uint8Array | undefined;
  try {
    const { version, suite, keyId, ephemeral, encapsulation, nonce, ciphertext } =
      snapshotEnvelope(env);
    const k = kem(suite, policy);
    if (version !== 1) throw new Error();
    bounded(sk, 32 + Number(k.lengths.secretKey));
    bounded(ephemeral, 32);
    bounded(encapsulation, Number(k.lengths.cipherText));
    bounded(nonce, 12);
    bounded(ciphertext, 16, MAX_BYTES + 16);
    const x = sk.subarray(0, 32),
      p = sk.subarray(32),
      pk = concatBytes(x25519.getPublicKey(x), k.getPublicKey(p));
    if (keyId !== kid(suite, pk)) throw new Error();
    const ad = header(suite, keyId, aad);
    xs = x25519.getSharedSecret(x, ephemeral);
    ps = k.decapsulate(encapsulation, p);
    aes = key(suite, pk, ephemeral, encapsulation, xs, ps);
    return gcm(aes, nonce, ad).decrypt(ciphertext);
  } catch {
    throw new Error("Envelope rejected");
  } finally {
    xs?.fill(0);
    ps?.fill(0);
    aes?.fill(0);
  }
}
/**
 * Re-seals an envelope to `target` without allowing security-category
 * downgrades. When `policy` is supplied, it applies to both the source and
 * target suites (include both suites in `policy.allowedSuites` during
 * migration).
 */
export function rewrapHybridEnvelope(
  env: HybridEnvelope,
  sk: Uint8Array,
  target: KemSuiteId,
  pk: Uint8Array,
  aad: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  const targetDesc = requireSuite(target, "kem", policy);
  const snap = snapshotEnvelope(env);
  const sourceDesc = describeSuite(snap.suite);
  if (
    sourceDesc?.kind === "kem" &&
    kemCategory(targetDesc.parameterSet) < kemCategory(sourceDesc.parameterSet)
  ) {
    throw new Error("Suite downgrade rejected");
  }
  const data = openHybridEnvelope(snap, sk, aad, policy);
  try {
    return sealHybridEnvelope(target, pk, data, aad, policy);
  } finally {
    data.fill(0);
  }
}
