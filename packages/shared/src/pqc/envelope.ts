import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { bounded, EMPTY, frame, MAX_BYTES } from "./bytes.js";
import {
  type CryptoAgilityPolicy,
  KEM768,
  KEM1024,
  type KemSuite,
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
function kem(s: KemSuite) {
  requireSuite(s, "kem");
  return s === KEM768 ? ml_kem768 : ml_kem1024;
}
export function generateHybridKemKeypair(suite: KemSuite) {
  const k = kem(suite).keygen(),
    x = x25519.keygen();
  try {
    return {
      publicKey: concatBytes(x.publicKey, k.publicKey),
      secretKey: concatBytes(x.secretKey, k.secretKey),
    };
  } finally {
    x.secretKey.fill(0);
    k.secretKey.fill(0);
  }
}
function kid(s: KemSuite, pk: Uint8Array) {
  return bytesToHex(sha384(frame("stwd/recipient/v1", utf8ToBytes(s), pk)));
}
function key(
  s: KemSuite,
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
    x.fill(0);
    p.fill(0);
  }
}
function header(s: KemSuite, id: string, aad: Uint8Array) {
  return frame(
    "stwd/envelope",
    Uint8Array.of(1),
    utf8ToBytes(s),
    utf8ToBytes(id),
    bounded(aad, 0, 65536),
  );
}
export function sealHybridEnvelope(
  suite: KemSuite,
  pk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = EMPTY,
): HybridEnvelope {
  const k = kem(suite);
  bounded(pk, 32 + Number(k.lengths.publicKey));
  bounded(plaintext, 0, MAX_BYTES);
  const keyId = kid(suite, pk),
    ad = header(suite, keyId, aad);
  const x = x25519.keygen();
  try {
    const { cipherText, sharedSecret } = k.encapsulate(pk.subarray(32));
    const aes = key(
      suite,
      pk,
      x.publicKey,
      cipherText,
      x25519.getSharedSecret(x.secretKey, pk.subarray(0, 32)),
      sharedSecret,
    );
    try {
      const nonce = randomBytes(12);
      return {
        version: 1,
        suite,
        keyId,
        ephemeral: x.publicKey,
        encapsulation: cipherText,
        nonce,
        ciphertext: gcm(aes, nonce, ad).encrypt(plaintext),
      };
    } finally {
      aes.fill(0);
    }
  } finally {
    x.secretKey.fill(0);
  }
}
export function openHybridEnvelope(
  env: HybridEnvelope,
  sk: Uint8Array,
  aad: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  try {
    const { version, suite, keyId, ephemeral, encapsulation, nonce, ciphertext } = env;
    requireSuite(suite, "kem", policy);
    const k = kem(suite);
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
    const ad = header(suite, keyId, aad),
      aes = key(
        suite,
        pk,
        ephemeral,
        encapsulation,
        x25519.getSharedSecret(x, ephemeral),
        k.decapsulate(encapsulation, p),
      );
    try {
      return gcm(aes, nonce, ad).decrypt(ciphertext);
    } finally {
      aes.fill(0);
    }
  } catch {
    throw new Error("Envelope rejected");
  }
}
export function rewrapHybridEnvelope(
  env: HybridEnvelope,
  sk: Uint8Array,
  target: KemSuite,
  pk: Uint8Array,
  aad: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  requireSuite(target, "kem", policy);
  if (env.suite === KEM1024 && target !== KEM1024) throw new Error("Suite downgrade rejected");
  const data = openHybridEnvelope(env, sk, aad, policy);
  try {
    return sealHybridEnvelope(target, pk, data, aad);
  } finally {
    data.fill(0);
  }
}
