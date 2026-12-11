import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { bounded, EMPTY, frame, MAX_BYTES } from "./bytes.js";
import { type CryptoAgilityPolicy, requireSuite, type SignatureSuite } from "./suites.js";

function params(s: SignatureSuite, policy?: CryptoAgilityPolicy) {
  requireSuite(s, "signature", policy);
  switch (s) {
    case "ed25519-mldsa65-v1":
    case "ml-dsa-65":
      return ml_dsa65;
    case "ed25519-mldsa87-v1":
    case "ml-dsa-87":
      return ml_dsa87;
    case "slh-dsa-sha2-128s":
      return slh_dsa_sha2_128s;
  }
}
function message(s: SignatureSuite, m: Uint8Array, d: Uint8Array) {
  return frame("stwd/signature/v1", utf8ToBytes(s), bounded(d, 0, 255), bounded(m, 0, MAX_BYTES));
}
export function generatePqSigningKeypair(s: SignatureSuite) {
  const p = params(s).keygen();
  if (!s.startsWith("ed25519-")) return p;
  let e: ReturnType<typeof ed25519.keygen> | undefined;
  try {
    e = ed25519.keygen();
    return {
      publicKey: concatBytes(e.publicKey, p.publicKey),
      secretKey: concatBytes(e.secretKey, p.secretKey),
    };
  } finally {
    e?.secretKey.fill(0);
    p.secretKey.fill(0);
  }
}
export function signPq(
  s: SignatureSuite,
  sk: Uint8Array,
  m: Uint8Array,
  domain: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  const p = params(s, policy),
    offset = s.startsWith("ed25519-") ? 32 : 0;
  bounded(sk, offset + Number(p.lengths.secretKey));
  const msg = message(s, m, domain);
  const sig = p.sign(msg, sk.subarray(offset));
  return offset ? concatBytes(ed25519.sign(msg, sk.subarray(0, offset)), sig) : sig;
}
export function verifyPq(
  s: SignatureSuite,
  pk: Uint8Array,
  m: Uint8Array,
  sig: Uint8Array,
  domain: Uint8Array = EMPTY,
  policy?: CryptoAgilityPolicy,
) {
  try {
    const p = params(s, policy),
      hybrid = s.startsWith("ed25519-");
    bounded(pk, (hybrid ? 32 : 0) + Number(p.lengths.publicKey));
    bounded(sig, (hybrid ? 64 : 0) + Number(p.lengths.signature));
    const msg = message(s, m, domain);
    return (
      (!hybrid ||
        ed25519.verify(sig.subarray(0, 64), msg, pk.subarray(0, 32), { zip215: false })) &&
      p.verify(sig.subarray(hybrid ? 64 : 0), msg, pk.subarray(hybrid ? 32 : 0))
    );
  } catch {
    return false;
  }
}
