/**
 * receipt-verifier.ts — sign and OFFLINE-verify `steward.receipt.v1` receipts.
 *
 * Verification performs ZERO network I/O: keys come only from the caller (a
 * JWK, an array of JWKs, a JWKS document, or PEM SPKI entries with a pinned
 * `kid`). There is deliberately no remote-JWKS / URL code path.
 *
 * Proof format: a detached compact JWS (`<protected>..<signature>`) over the
 * canonical payload bytes (`canonicalizeReceiptPayload`). The protected header
 * is exactly `{ alg, kid, typ: "steward.receipt+jws", steward_payload_digest }`
 * — any other member (e.g. `b64`, `crit`, `jku`, `x5u`) fails closed.
 *
 * Results never contain key material or raw thrown messages; every error
 * string is a fixed, bounded description.
 */

import {
  base64url,
  CompactSign,
  type CryptoKey,
  compactVerify,
  decodeProtectedHeader,
  importJWK,
  importPKCS8,
  importSPKI,
  type JWK,
  type KeyObject,
} from "jose";
import {
  buildReceiptProtectedHeader,
  canonicalizeReceiptPayload,
  checkStewardReceiptSemantics,
  computeReceiptPayloadDigest,
  isReceiptSha256Hex,
  type ReceiptBundleVerificationResult,
  type ReceiptVerificationResult,
  STEWARD_RECEIPT_ALGS,
  STEWARD_RECEIPT_BUNDLE_SCHEMA_VERSION,
  STEWARD_RECEIPT_DIGEST_HEADER,
  STEWARD_RECEIPT_JWS_TYP,
  STEWARD_RECEIPT_SCHEMA_VERSION,
  type StewardReceiptAlg,
  type StewardReceiptBundle,
  StewardReceiptError,
  type StewardReceiptPayload,
  type StewardSignedReceipt,
  toDetachedReceiptJws,
  validateStewardReceiptPayload,
} from "./receipt-format.ts";

export * from "./receipt-format.ts";

/** A PEM SPKI public key pinned to a key id. */
export interface ReceiptPemKey {
  kid: string;
  pem: string;
  alg?: StewardReceiptAlg;
  /** ISO time; key is not valid before this instant (checked with verifyAt). */
  notBefore?: string;
  /** ISO time; key is not valid after this instant (checked with verifyAt). */
  notAfter?: string;
}

/**
 * Trusted verification keys. JWKs may carry the non-standard `nbf` / `exp`
 * members (seconds since epoch) to bound the key's validity window.
 */
export type ReceiptTrustedKeys =
  | { keys: JWK[] }
  | JWK
  | JWK[]
  | ReceiptPemKey
  | ReceiptPemKey[]
  | Array<JWK | ReceiptPemKey>;

export interface VerifyReceiptOptions {
  /** Instant at which signing keys must be valid. Expired/not-yet-valid keys fail closed. */
  verifyAt?: Date | string;
  /** Minimum number of DISTINCT approvers (officer quorum). */
  minApprovals?: number;
  /** Restrict accepted algorithms (default: EdDSA and ES256). */
  allowedAlgs?: readonly StewardReceiptAlg[];
  /** Treat warnings (e.g. outcome_unknown, unverified TSA token) as failures. */
  failOnWarnings?: boolean;
}

export interface SignReceiptOptions {
  kid: string;
  alg: StewardReceiptAlg;
}

export type ReceiptSigningKey = CryptoKey | KeyObject | JWK | string | Uint8Array;

const EXPECTED_HEADER_KEYS = ["alg", "kid", "typ", STEWARD_RECEIPT_DIGEST_HEADER].sort();

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function importSigningKey(
  key: ReceiptSigningKey,
  alg: StewardReceiptAlg,
): Promise<CryptoKey | KeyObject | Uint8Array> {
  if (typeof key === "string") {
    if (!key.includes("-----BEGIN PRIVATE KEY-----")) {
      throw new StewardReceiptError("string signing keys must be PKCS#8 PEM");
    }
    return importPKCS8(key, alg);
  }
  if (key instanceof Uint8Array) {
    throw new StewardReceiptError(
      "raw byte signing keys are not supported; use JWK, PEM, or a key object",
    );
  }
  if (isRecord(key) && typeof (key as JWK).kty === "string") {
    if (typeof (key as JWK).d !== "string") {
      throw new StewardReceiptError("JWK signing key must be a private key");
    }
    return importJWK(key as JWK, alg);
  }
  return key as CryptoKey | KeyObject;
}

/**
 * Sign a receipt payload. The payload is strictly validated first, so a
 * malformed receipt can never be issued.
 */
export async function signStewardReceipt(
  payload: StewardReceiptPayload,
  privateKey: ReceiptSigningKey,
  options: SignReceiptOptions,
): Promise<StewardSignedReceipt> {
  if (!STEWARD_RECEIPT_ALGS.includes(options.alg)) {
    throw new StewardReceiptError("unsupported receipt signing algorithm");
  }
  if (typeof options.kid !== "string" || options.kid.length === 0 || options.kid.length > 256) {
    throw new StewardReceiptError("receipt signing kid must be a non-empty string");
  }
  const errors = validateStewardReceiptPayload(payload);
  if (errors.length > 0) {
    throw new StewardReceiptError(
      `refusing to sign invalid receipt: ${errors.slice(0, 5).join("; ")}`,
    );
  }
  const payloadDigest = await computeReceiptPayloadDigest(payload);
  if (
    payload.rfc3161Checkpoint &&
    payload.rfc3161Checkpoint.messageImprintSha256 !== payloadDigest
  ) {
    throw new StewardReceiptError("rfc3161Checkpoint imprint does not match the payload digest");
  }
  const key = await importSigningKey(privateKey, options.alg);
  const bytes = new TextEncoder().encode(canonicalizeReceiptPayload(payload));
  const compact = await new CompactSign(bytes)
    .setProtectedHeader(buildReceiptProtectedHeader(options.alg, options.kid, payloadDigest))
    .sign(key);
  return {
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    payload,
    payloadDigest,
    proof: {
      type: "jws-detached",
      alg: options.alg,
      kid: options.kid,
      jws: toDetachedReceiptJws(compact),
    },
  };
}

/**
 * Attach an RFC 3161 checkpoint to an already-signed receipt. The checkpoint
 * is outside the signed bytes, so the existing proof stays valid; the imprint
 * MUST equal the payload digest.
 */
export function attachRfc3161Checkpoint(
  receipt: StewardSignedReceipt,
  checkpoint: NonNullable<StewardReceiptPayload["rfc3161Checkpoint"]>,
): StewardSignedReceipt {
  if (checkpoint.messageImprintSha256 !== receipt.payloadDigest) {
    throw new StewardReceiptError("rfc3161Checkpoint imprint does not match the payload digest");
  }
  return { ...receipt, payload: { ...receipt.payload, rfc3161Checkpoint: { ...checkpoint } } };
}

interface CandidateKey {
  kid: string;
  alg?: string;
  jwk?: JWK;
  pem?: string;
  notBefore?: number;
  notAfter?: number;
}

function normalizeTrustedKeys(trusted: ReceiptTrustedKeys): CandidateKey[] | null {
  let entries: unknown[];
  if (Array.isArray(trusted)) entries = trusted;
  else if (isRecord(trusted) && Array.isArray((trusted as { keys?: unknown }).keys)) {
    entries = (trusted as { keys: unknown[] }).keys;
  } else entries = [trusted];
  if (entries.length === 0 || entries.length > 256) return null;
  const out: CandidateKey[] = [];
  for (const entry of entries) {
    if (!isRecord(entry) || typeof entry.kid !== "string" || entry.kid.length === 0) continue;
    if (typeof entry.pem === "string") {
      const nbf = typeof entry.notBefore === "string" ? Date.parse(entry.notBefore) : undefined;
      const exp = typeof entry.notAfter === "string" ? Date.parse(entry.notAfter) : undefined;
      out.push({
        kid: entry.kid,
        alg: typeof entry.alg === "string" ? entry.alg : undefined,
        pem: entry.pem,
        notBefore: nbf,
        notAfter: exp,
      });
    } else if (typeof entry.kty === "string") {
      if (typeof entry.d === "string") continue; // never accept private material as a trust anchor
      out.push({
        kid: entry.kid,
        alg: typeof entry.alg === "string" ? entry.alg : undefined,
        jwk: entry as JWK,
        notBefore: typeof entry.nbf === "number" ? entry.nbf * 1000 : undefined,
        notAfter: typeof entry.exp === "number" ? entry.exp * 1000 : undefined,
      });
    }
  }
  return out;
}

function fail(
  errors: string[],
  warnings: string[],
  payloadDigest: string,
  extra: Partial<ReceiptVerificationResult> = {},
): ReceiptVerificationResult {
  return { valid: false, payloadDigest, errors, warnings, ...extra };
}

/**
 * Verify a signed receipt entirely offline. Fails closed on: unknown schema
 * version, any structural or tampered field, digest mismatch, unknown or
 * unpinned `kid`, wrong key, disallowed algorithm, unexpected JWS header
 * members, key outside its validity window at `verifyAt`, duplicate approvers,
 * approvals bound to a different request digest, unmet quorum, cyclic
 * authority chains, and mismatched RFC 3161 imprints.
 */
export async function verifyStewardReceipt(
  signedReceipt: unknown,
  trustedPublicKeysOrJwks: ReceiptTrustedKeys,
  options: VerifyReceiptOptions = {},
): Promise<ReceiptVerificationResult> {
  const errors: string[] = [];
  const warnings: string[] = [];
  try {
    if (!isRecord(signedReceipt)) return fail(["receipt: must be an object"], warnings, "");
    const allowedTop = ["schemaVersion", "payload", "payloadDigest", "proof"];
    for (const key of Object.keys(signedReceipt)) {
      if (!allowedTop.includes(key)) errors.push(`receipt.${key}: unknown field`);
    }
    if (signedReceipt.schemaVersion !== STEWARD_RECEIPT_SCHEMA_VERSION) {
      return fail(["receipt.schemaVersion: unsupported schema version"], warnings, "");
    }
    const payloadErrors = validateStewardReceiptPayload(signedReceipt.payload);
    if (payloadErrors.length > 0) {
      return fail([...errors, ...payloadErrors.slice(0, 20)], warnings, "");
    }
    const payload = signedReceipt.payload as StewardReceiptPayload;
    const kind = payload.kind;
    const payloadDigest = await computeReceiptPayloadDigest(payload);
    if (
      !isReceiptSha256Hex(signedReceipt.payloadDigest) ||
      signedReceipt.payloadDigest !== payloadDigest
    ) {
      errors.push("payloadDigest: does not match the canonical payload digest");
    }

    const proof = signedReceipt.proof;
    if (!isRecord(proof) || proof.type !== "jws-detached" || typeof proof.jws !== "string") {
      return fail([...errors, "proof: must be a detached JWS proof"], warnings, payloadDigest, {
        kind,
      });
    }
    const allowedAlgs = options.allowedAlgs ?? STEWARD_RECEIPT_ALGS;
    const parts = proof.jws.split(".");
    if (
      parts.length !== 3 ||
      parts[1] !== "" ||
      !parts[0] ||
      !parts[2] ||
      proof.jws.length > 8192
    ) {
      return fail(
        [...errors, "proof.jws: must be a detached compact JWS"],
        warnings,
        payloadDigest,
        { kind },
      );
    }
    let header: Record<string, unknown>;
    try {
      header = decodeProtectedHeader(proof.jws) as Record<string, unknown>;
    } catch {
      return fail(
        [...errors, "proof.jws: protected header is not decodable"],
        warnings,
        payloadDigest,
        {
          kind,
        },
      );
    }
    const headerKeys = Object.keys(header).sort();
    if (headerKeys.join(",") !== EXPECTED_HEADER_KEYS.join(",")) {
      errors.push("proof.jws: protected header has unexpected or missing members");
    }
    const alg = header.alg;
    const kid = typeof header.kid === "string" ? header.kid : undefined;
    if (typeof alg !== "string" || !(allowedAlgs as readonly string[]).includes(alg)) {
      return fail([...errors, "proof: algorithm not allowed"], warnings, payloadDigest, {
        kind,
        keyId: kid,
      });
    }
    if (proof.alg !== alg || proof.kid !== kid || kid === undefined) {
      errors.push("proof: alg/kid do not match the protected header");
    }
    if (header.typ !== STEWARD_RECEIPT_JWS_TYP) errors.push("proof.jws: unexpected typ");
    if (header[STEWARD_RECEIPT_DIGEST_HEADER] !== payloadDigest) {
      errors.push("proof.jws: signed payload digest does not match the canonical payload");
    }

    const candidates = normalizeTrustedKeys(trustedPublicKeysOrJwks);
    if (!candidates) {
      return fail([...errors, "keys: no trusted keys supplied"], warnings, payloadDigest, {
        kind,
        keyId: kid,
      });
    }
    const matches = candidates.filter((candidate) => candidate.kid === kid);
    if (matches.length === 0) {
      return fail([...errors, "proof: unknown signing key id"], warnings, payloadDigest, {
        kind,
        keyId: kid,
      });
    }
    if (matches.length > 1) {
      return fail([...errors, "keys: ambiguous trusted key id"], warnings, payloadDigest, {
        kind,
        keyId: kid,
      });
    }
    const match = matches[0];
    if (match.alg !== undefined && match.alg !== alg) {
      return fail([...errors, "proof: key algorithm does not match"], warnings, payloadDigest, {
        kind,
        keyId: kid,
      });
    }
    if (options.verifyAt !== undefined) {
      const at = new Date(options.verifyAt).getTime();
      if (Number.isNaN(at)) {
        errors.push("options.verifyAt: invalid time");
      } else {
        if (
          match.notBefore !== undefined &&
          (Number.isNaN(match.notBefore) || at < match.notBefore)
        ) {
          errors.push("proof: signing key not yet valid at verifyAt");
        }
        if (match.notAfter !== undefined && (Number.isNaN(match.notAfter) || at > match.notAfter)) {
          errors.push("proof: signing key expired at verifyAt");
        }
      }
    }

    let key: CryptoKey | Uint8Array;
    try {
      key = match.pem
        ? await importSPKI(match.pem, alg)
        : ((await importJWK(match.jwk as JWK, alg)) as CryptoKey | Uint8Array);
    } catch {
      return fail(
        [...errors, "keys: trusted key could not be imported for algorithm"],
        warnings,
        payloadDigest,
        {
          kind,
          keyId: kid,
        },
      );
    }
    const signedBytes = new TextEncoder().encode(canonicalizeReceiptPayload(payload));
    const attached = `${parts[0]}.${base64url.encode(signedBytes)}.${parts[2]}`;
    try {
      await compactVerify(attached, key, { algorithms: [alg] });
    } catch {
      errors.push("proof: signature verification failed");
    }

    const semantic = checkStewardReceiptSemantics(payload, payloadDigest, {
      minApprovals: options.minApprovals,
    });
    errors.push(...semantic.errors);
    warnings.push(...semantic.warnings);
    if (options.failOnWarnings && warnings.length > 0) {
      errors.push("warnings present and failOnWarnings is set");
    }
    return { valid: errors.length === 0, payloadDigest, keyId: kid, kind, errors, warnings };
  } catch {
    return fail([...errors, "receipt: verification failed closed"], warnings, "");
  }
}

/**
 * Verify every receipt in a bundle. The bundle is valid only when every
 * receipt verifies, receipt ids are unique, and (if set) every receipt belongs
 * to the bundle's tenant.
 */
export async function verifyStewardReceiptBundle(
  bundle: unknown,
  jwks: ReceiptTrustedKeys,
  options: VerifyReceiptOptions = {},
): Promise<ReceiptBundleVerificationResult> {
  const errors: string[] = [];
  if (!isRecord(bundle) || bundle.schemaVersion !== STEWARD_RECEIPT_BUNDLE_SCHEMA_VERSION) {
    return { valid: false, results: [], errors: ["bundle: unsupported schema version"] };
  }
  const receipts = bundle.receipts;
  if (!Array.isArray(receipts) || receipts.length === 0 || receipts.length > 10_000) {
    return {
      valid: false,
      results: [],
      errors: ["bundle.receipts: must be a non-empty bounded array"],
    };
  }
  const results: ReceiptVerificationResult[] = [];
  const ids = new Set<string>();
  for (const [index, receipt] of receipts.entries()) {
    const result = await verifyStewardReceipt(receipt, jwks, options);
    results.push(result);
    if (!result.valid) errors.push(`bundle.receipts[${index}]: invalid`);
    const payload = isRecord(receipt) && isRecord(receipt.payload) ? receipt.payload : null;
    const id = payload && typeof payload.receiptId === "string" ? payload.receiptId : null;
    if (id !== null) {
      if (ids.has(id)) errors.push(`bundle.receipts[${index}]: duplicate receiptId`);
      ids.add(id);
    }
    if (typeof bundle.tenantId === "string" && payload && payload.tenantId !== bundle.tenantId) {
      errors.push(`bundle.receipts[${index}]: tenant does not match bundle tenant`);
    }
  }
  return { valid: errors.length === 0, results, errors };
}

/** Assemble a receipt bundle (no signing; each receipt carries its own proof). */
export function buildStewardReceiptBundle(
  receipts: StewardSignedReceipt[],
  options: { tenantId?: string; generatedAt?: string } = {},
): StewardReceiptBundle {
  return {
    schemaVersion: STEWARD_RECEIPT_BUNDLE_SCHEMA_VERSION,
    ...(options.tenantId ? { tenantId: options.tenantId } : {}),
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    receipts,
  };
}
