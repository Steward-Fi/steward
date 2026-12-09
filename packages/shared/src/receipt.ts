/**
 * receipt.ts — the unified offline-verifiable Steward receipt format
 * (`steward.receipt.v1`).
 *
 * A receipt is a signed, self-contained statement about one governed execution
 * across any of Steward's three execution boundaries:
 *
 *   - `wallet_sign`      an agent/vault wallet signature or broadcast,
 *   - `safe_multisig`    a Safe-style multi-officer execution,
 *   - `provider_action`  a governed provider (OAuth/API) action.
 *
 * TRUST MODEL
 * -----------
 * The receipt payload is serialized with a deterministic canonical JSON
 * encoding (sorted keys, no insignificant whitespace, finite numbers only) and
 * committed to with SHA-256 (`payloadDigest`). The issuer signs those exact
 * canonical bytes with a detached JWS (EdDSA/Ed25519 or ES256/P-256). A
 * verifier needs only the receipt and the issuer's published public key(s):
 * verification performs no network I/O.
 *
 * `rfc3161Checkpoint` is the one payload field excluded from the canonical
 * bytes: an RFC 3161 timestamp token attests the payload digest, so it cannot
 * be part of the bytes it attests. Its binding is checked instead by requiring
 * `messageImprintSha256 === payloadDigest`. The TSA token's own CMS signature
 * is not verified by this module.
 *
 * PORTABILITY
 * -----------
 * This module has NO imports and uses only WebCrypto (`globalThis.crypto`) so
 * it runs in Node 20+, Bun, browsers, and Workers. `@stwd/sdk` ships a
 * byte-identical copy (`packages/sdk/src/receipt-format.ts`) because the SDK
 * is published without a dependency on `@stwd/shared`; a parity test fails the
 * build if the two copies drift. Edit both together.
 */

// ─── Constants ───────────────────────────────────────────────────────────────

export const STEWARD_RECEIPT_SCHEMA_VERSION = "steward.receipt.v1" as const;
export const STEWARD_RECEIPT_BUNDLE_SCHEMA_VERSION = "steward.receipt-bundle.v1" as const;
/** JWS `typ` header for receipt proofs. */
export const STEWARD_RECEIPT_JWS_TYP = "steward.receipt+jws" as const;
/** Protected-header member carrying the canonical payload digest. */
export const STEWARD_RECEIPT_DIGEST_HEADER = "steward_payload_digest" as const;
export const STEWARD_RECEIPT_KINDS = ["wallet_sign", "safe_multisig", "provider_action"] as const;
export const STEWARD_RECEIPT_ALGS = ["EdDSA", "ES256"] as const;
export const STEWARD_RECEIPT_OUTCOME_STATUSES = [
  "confirmed",
  "failed",
  "rejected",
  "outcome_unknown",
] as const;
export const STEWARD_RECEIPT_POLICY_DECISIONS = ["allow", "deny", "require_approval"] as const;

/** Upper bounds keep verification of attacker-supplied receipts bounded. */
const MAX_ID_LENGTH = 256;
const MAX_LIST_ENTRIES = 256;
const MAX_CANONICAL_REQUEST_BYTES = 64 * 1024;
const MAX_TOKEN_BASE64_LENGTH = 64 * 1024;
const MAX_JSON_DEPTH = 32;

// ─── Types ───────────────────────────────────────────────────────────────────

export type StewardReceiptKind = (typeof STEWARD_RECEIPT_KINDS)[number];
export type StewardReceiptAlg = (typeof STEWARD_RECEIPT_ALGS)[number];
export type StewardReceiptOutcomeStatus = (typeof STEWARD_RECEIPT_OUTCOME_STATUSES)[number];
export type StewardReceiptPolicyDecisionValue = (typeof STEWARD_RECEIPT_POLICY_DECISIONS)[number];

export type ReceiptJsonValue =
  | string
  | number
  | boolean
  | null
  | ReceiptJsonValue[]
  | { [key: string]: ReceiptJsonValue };

export interface StewardReceiptParty {
  id: string;
  type: string;
}

export interface StewardReceiptAuthorityRef {
  grantId: string;
  parentGrantId?: string;
  policyRevision?: string;
  /** sha256 hex of the grant/delegation scope. */
  scopeHash: string;
}

export interface StewardReceiptPolicyDecision {
  decision: StewardReceiptPolicyDecisionValue;
  evaluatedAt: string;
  policyVersion?: string;
  ruleIds: string[];
}

export interface StewardReceiptApproval {
  approverId: string;
  /** MUST equal the receipt's `requestDigest`. */
  requestDigest: string;
  policyRevision: string;
  approvedAt: string;
  signature?: string;
}

export interface StewardReceiptExecutionClaim {
  executionRef?: string;
  nonce?: string;
  chainId?: number;
  signerBackend?: string;
  broadcastCheckpointHash?: string;
}

export interface StewardReceiptOutcome {
  status: StewardReceiptOutcomeStatus;
  txHash?: string;
  providerCorrelationId?: string;
  observedAt: string;
}

export interface StewardReceiptRfc3161Checkpoint {
  tsaPolicyOid?: string;
  messageImprintSha256: string;
  genTime: string;
  tokenBase64: string;
}

export interface StewardReceiptOriginalProof {
  alg: StewardReceiptAlg;
  kid: string;
  jws: string;
}

/** Provenance attached to an audit-redacted, re-signed receipt. */
export interface StewardReceiptRedaction {
  originalPayloadDigest: string;
  redactedPaths: string[];
  redactedAt: string;
  originalProof?: StewardReceiptOriginalProof;
  originalRfc3161Checkpoint?: StewardReceiptRfc3161Checkpoint;
}

export interface StewardReceiptPayload {
  receiptId: string;
  schemaVersion: typeof STEWARD_RECEIPT_SCHEMA_VERSION;
  kind: StewardReceiptKind;
  tenantId: string;
  issuedAt: string;
  /** sha256 hex of the full (unredacted) canonical request. */
  requestDigest: string;
  /** Redacted structured summary of the request. Never carries credentials. */
  canonicalRequest: { [key: string]: ReceiptJsonValue };
  actor: StewardReceiptParty;
  beneficiary?: StewardReceiptParty;
  authorityChain: StewardReceiptAuthorityRef[];
  policyDecision: StewardReceiptPolicyDecision;
  approvals: StewardReceiptApproval[];
  executionClaim: StewardReceiptExecutionClaim;
  outcome: StewardReceiptOutcome;
  /** Excluded from the canonical bytes; bound by imprint === payloadDigest. */
  rfc3161Checkpoint?: StewardReceiptRfc3161Checkpoint;
  redaction?: StewardReceiptRedaction;
}

export interface StewardReceiptProof {
  type: "jws-detached";
  alg: StewardReceiptAlg;
  kid: string;
  /** Detached compact JWS: `<protected>..<signature>`. */
  jws: string;
}

export interface StewardSignedReceipt {
  schemaVersion: typeof STEWARD_RECEIPT_SCHEMA_VERSION;
  payload: StewardReceiptPayload;
  payloadDigest: string;
  proof: StewardReceiptProof;
}

export interface StewardReceiptBundle {
  schemaVersion: typeof STEWARD_RECEIPT_BUNDLE_SCHEMA_VERSION;
  tenantId?: string;
  generatedAt: string;
  receipts: StewardSignedReceipt[];
}

export interface ReceiptVerificationResult {
  valid: boolean;
  payloadDigest: string;
  keyId?: string;
  kind?: string;
  errors: string[];
  warnings: string[];
}

export interface ReceiptBundleVerificationResult {
  valid: boolean;
  results: ReceiptVerificationResult[];
  errors: string[];
}

export class StewardReceiptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StewardReceiptError";
  }
}

// ─── Canonical JSON ──────────────────────────────────────────────────────────

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalJson(value: unknown, depth: number): string {
  if (depth > MAX_JSON_DEPTH) throw new StewardReceiptError("canonical JSON nesting too deep");
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new StewardReceiptError("canonical JSON rejects non-finite numbers");
      }
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return `[${value
          .map((item) => {
            if (item === undefined) {
              throw new StewardReceiptError("canonical JSON rejects undefined array items");
            }
            return canonicalJson(item, depth + 1);
          })
          .join(",")}]`;
      }
      if (!isPlainObject(value)) {
        throw new StewardReceiptError("canonical JSON accepts only plain objects");
      }
      const parts: string[] = [];
      for (const key of Object.keys(value).sort()) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !("value" in descriptor)) {
          throw new StewardReceiptError("canonical JSON rejects accessor properties");
        }
        if (descriptor.value === undefined) continue;
        parts.push(`${JSON.stringify(key)}:${canonicalJson(descriptor.value, depth + 1)}`);
      }
      return `{${parts.join(",")}}`;
    }
    default:
      throw new StewardReceiptError(`canonical JSON rejects ${typeof value} values`);
  }
}

/** Deterministic canonical JSON (sorted keys, compact, finite numbers only). */
export function canonicalizeReceiptJson(value: unknown): string {
  return canonicalJson(value, 0);
}

/**
 * Canonical signing bytes (as a string) for a receipt payload. Excludes
 * `rfc3161Checkpoint`, which attests these bytes from outside.
 */
export function canonicalizeReceiptPayload(payload: StewardReceiptPayload): string {
  const { rfc3161Checkpoint: _excluded, ...signed } = payload;
  return canonicalJson(signed, 0);
}

async function sha256HexOfString(text: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new StewardReceiptError("WebCrypto SHA-256 is unavailable");
  const digest = await subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Lowercase sha256 hex of the canonical payload bytes. */
export async function computeReceiptPayloadDigest(payload: StewardReceiptPayload): Promise<string> {
  return sha256HexOfString(canonicalizeReceiptPayload(payload));
}

/** Lowercase sha256 hex of the canonical JSON of an arbitrary request. */
export async function computeStewardRequestDigest(request: unknown): Promise<string> {
  return sha256HexOfString(canonicalJson(request, 0));
}

/** The protected header every receipt JWS carries (same for all issuers). */
export function buildReceiptProtectedHeader(
  alg: StewardReceiptAlg,
  kid: string,
  payloadDigest: string,
): { alg: StewardReceiptAlg; kid: string; typ: string; steward_payload_digest: string } {
  return { alg, kid, typ: STEWARD_RECEIPT_JWS_TYP, [STEWARD_RECEIPT_DIGEST_HEADER]: payloadDigest };
}

/** Convert a full compact JWS (`h.p.s`) into the detached form (`h..s`). */
export function toDetachedReceiptJws(compactJws: string): string {
  const parts = compactJws.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[2]) {
    throw new StewardReceiptError("expected a compact JWS with three segments");
  }
  return `${parts[0]}..${parts[2]}`;
}

// ─── Validation ──────────────────────────────────────────────────────────────

const HEX64 = /^[0-9a-f]{64}$/;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const PARTY_TYPE = /^[a-z][a-z0-9_]{0,31}$/;
const OID = /^\d+(?:\.\d+){1,63}$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const DETACHED_JWS = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/;

export function isReceiptSha256Hex(value: unknown): value is string {
  return typeof value === "string" && HEX64.test(value);
}

function isIsoTime(value: unknown): value is string {
  return typeof value === "string" && ISO_TIME.test(value) && !Number.isNaN(Date.parse(value));
}

function isBoundedString(value: unknown, max = MAX_ID_LENGTH): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

class Checker {
  readonly errors: string[] = [];

  object(value: unknown, path: string, allowed: readonly string[]): Record<string, unknown> | null {
    if (!isPlainObject(value)) {
      this.errors.push(`${path}: must be an object`);
      return null;
    }
    for (const key of Object.keys(value)) {
      if (!allowed.includes(key)) this.errors.push(`${path}.${key}: unknown field`);
    }
    return value;
  }

  string(obj: Record<string, unknown>, key: string, path: string, optional = false, max?: number) {
    const value = obj[key];
    if (value === undefined && optional) return;
    if (!isBoundedString(value, max))
      this.errors.push(`${path}.${key}: must be a non-empty string`);
  }

  hex(obj: Record<string, unknown>, key: string, path: string, optional = false) {
    const value = obj[key];
    if (value === undefined && optional) return;
    if (!isReceiptSha256Hex(value))
      this.errors.push(`${path}.${key}: must be lowercase sha256 hex`);
  }

  time(obj: Record<string, unknown>, key: string, path: string) {
    if (!isIsoTime(obj[key])) this.errors.push(`${path}.${key}: must be an ISO-8601 timestamp`);
  }

  oneOf(obj: Record<string, unknown>, key: string, path: string, values: readonly string[]) {
    const value = obj[key];
    if (typeof value !== "string" || !values.includes(value)) {
      this.errors.push(`${path}.${key}: must be one of ${values.join("|")}`);
    }
  }

  list(obj: Record<string, unknown>, key: string, path: string): unknown[] | null {
    const value = obj[key];
    if (!Array.isArray(value)) {
      this.errors.push(`${path}.${key}: must be an array`);
      return null;
    }
    if (value.length > MAX_LIST_ENTRIES) {
      this.errors.push(`${path}.${key}: too many entries`);
      return null;
    }
    return value;
  }

  party(value: unknown, path: string) {
    const obj = this.object(value, path, ["id", "type"]);
    if (!obj) return;
    this.string(obj, "id", path);
    if (typeof obj.type !== "string" || !PARTY_TYPE.test(obj.type)) {
      this.errors.push(`${path}.type: must be a lowercase identifier`);
    }
  }

  checkpoint(value: unknown, path: string) {
    const obj = this.object(value, path, [
      "tsaPolicyOid",
      "messageImprintSha256",
      "genTime",
      "tokenBase64",
    ]);
    if (!obj) return;
    if (
      obj.tsaPolicyOid !== undefined &&
      (typeof obj.tsaPolicyOid !== "string" || !OID.test(obj.tsaPolicyOid))
    ) {
      this.errors.push(`${path}.tsaPolicyOid: must be a dotted OID`);
    }
    this.hex(obj, "messageImprintSha256", path);
    this.time(obj, "genTime", path);
    const token = obj.tokenBase64;
    if (
      typeof token !== "string" ||
      token.length > MAX_TOKEN_BASE64_LENGTH ||
      !BASE64.test(token)
    ) {
      this.errors.push(`${path}.tokenBase64: must be bounded base64`);
    }
  }
}

const PAYLOAD_FIELDS = [
  "receiptId",
  "schemaVersion",
  "kind",
  "tenantId",
  "issuedAt",
  "requestDigest",
  "canonicalRequest",
  "actor",
  "beneficiary",
  "authorityChain",
  "policyDecision",
  "approvals",
  "executionClaim",
  "outcome",
  "rfc3161Checkpoint",
  "redaction",
] as const;

/**
 * Strict structural validation. Returns a list of bounded, secret-free error
 * strings (empty when valid). Unknown fields anywhere in the fixed schema are
 * rejected; only `canonicalRequest` is free-form (JSON values only).
 */
export function validateStewardReceiptPayload(value: unknown): string[] {
  const c = new Checker();
  const p = c.object(value, "payload", PAYLOAD_FIELDS);
  if (!p) return c.errors;
  if (p.schemaVersion !== STEWARD_RECEIPT_SCHEMA_VERSION) {
    c.errors.push(`payload.schemaVersion: unsupported schema version`);
    return c.errors;
  }
  c.string(p, "receiptId", "payload");
  c.oneOf(p, "kind", "payload", STEWARD_RECEIPT_KINDS);
  c.string(p, "tenantId", "payload");
  c.time(p, "issuedAt", "payload");
  c.hex(p, "requestDigest", "payload");

  if (!isPlainObject(p.canonicalRequest)) {
    c.errors.push("payload.canonicalRequest: must be an object");
  } else {
    try {
      const encoded = canonicalJson(p.canonicalRequest, 0);
      if (new TextEncoder().encode(encoded).length > MAX_CANONICAL_REQUEST_BYTES) {
        c.errors.push("payload.canonicalRequest: exceeds size cap");
      }
    } catch {
      c.errors.push("payload.canonicalRequest: must contain only canonical JSON values");
    }
  }

  c.party(p.actor, "payload.actor");
  if (p.beneficiary !== undefined) c.party(p.beneficiary, "payload.beneficiary");

  const chain = c.list(p, "authorityChain", "payload");
  chain?.forEach((entry, i) => {
    const path = `payload.authorityChain[${i}]`;
    const obj = c.object(entry, path, ["grantId", "parentGrantId", "policyRevision", "scopeHash"]);
    if (!obj) return;
    c.string(obj, "grantId", path);
    c.string(obj, "parentGrantId", path, true);
    c.string(obj, "policyRevision", path, true);
    c.hex(obj, "scopeHash", path);
  });

  const decisionPath = "payload.policyDecision";
  const decision = c.object(p.policyDecision, decisionPath, [
    "decision",
    "evaluatedAt",
    "policyVersion",
    "ruleIds",
  ]);
  if (decision) {
    c.oneOf(decision, "decision", decisionPath, STEWARD_RECEIPT_POLICY_DECISIONS);
    c.time(decision, "evaluatedAt", decisionPath);
    c.string(decision, "policyVersion", decisionPath, true);
    const ruleIds = c.list(decision, "ruleIds", decisionPath);
    ruleIds?.forEach((rule, i) => {
      if (!isBoundedString(rule)) c.errors.push(`${decisionPath}.ruleIds[${i}]: must be a string`);
    });
  }

  const approvals = c.list(p, "approvals", "payload");
  approvals?.forEach((entry, i) => {
    const path = `payload.approvals[${i}]`;
    const obj = c.object(entry, path, [
      "approverId",
      "requestDigest",
      "policyRevision",
      "approvedAt",
      "signature",
    ]);
    if (!obj) return;
    c.string(obj, "approverId", path);
    c.hex(obj, "requestDigest", path);
    c.string(obj, "policyRevision", path);
    c.time(obj, "approvedAt", path);
    c.string(obj, "signature", path, true, 8192);
  });

  const claimPath = "payload.executionClaim";
  const claim = c.object(p.executionClaim, claimPath, [
    "executionRef",
    "nonce",
    "chainId",
    "signerBackend",
    "broadcastCheckpointHash",
  ]);
  if (claim) {
    c.string(claim, "executionRef", claimPath, true);
    c.string(claim, "nonce", claimPath, true, 128);
    if (
      claim.chainId !== undefined &&
      (typeof claim.chainId !== "number" ||
        !Number.isSafeInteger(claim.chainId) ||
        claim.chainId <= 0)
    ) {
      c.errors.push(`${claimPath}.chainId: must be a positive safe integer`);
    }
    c.string(claim, "signerBackend", claimPath, true, 64);
    c.hex(claim, "broadcastCheckpointHash", claimPath, true);
  }

  const outcomePath = "payload.outcome";
  const outcome = c.object(p.outcome, outcomePath, [
    "status",
    "txHash",
    "providerCorrelationId",
    "observedAt",
  ]);
  if (outcome) {
    c.oneOf(outcome, "status", outcomePath, STEWARD_RECEIPT_OUTCOME_STATUSES);
    c.string(outcome, "txHash", outcomePath, true);
    c.string(outcome, "providerCorrelationId", outcomePath, true);
    c.time(outcome, "observedAt", outcomePath);
  }

  if (p.rfc3161Checkpoint !== undefined) {
    c.checkpoint(p.rfc3161Checkpoint, "payload.rfc3161Checkpoint");
  }

  if (p.redaction !== undefined) {
    const path = "payload.redaction";
    const red = c.object(p.redaction, path, [
      "originalPayloadDigest",
      "redactedPaths",
      "redactedAt",
      "originalProof",
      "originalRfc3161Checkpoint",
    ]);
    if (red) {
      c.hex(red, "originalPayloadDigest", path);
      const paths = c.list(red, "redactedPaths", path);
      paths?.forEach((entry, i) => {
        if (!isBoundedString(entry, 1024))
          c.errors.push(`${path}.redactedPaths[${i}]: must be a string`);
      });
      c.time(red, "redactedAt", path);
      if (red.originalProof !== undefined) {
        const proofPath = `${path}.originalProof`;
        const proof = c.object(red.originalProof, proofPath, ["alg", "kid", "jws"]);
        if (proof) {
          c.oneOf(proof, "alg", proofPath, STEWARD_RECEIPT_ALGS);
          c.string(proof, "kid", proofPath);
          if (
            typeof proof.jws !== "string" ||
            proof.jws.length > 8192 ||
            !DETACHED_JWS.test(proof.jws)
          ) {
            c.errors.push(`${proofPath}.jws: must be a detached compact JWS`);
          }
        }
      }
      if (red.originalRfc3161Checkpoint !== undefined) {
        c.checkpoint(red.originalRfc3161Checkpoint, `${path}.originalRfc3161Checkpoint`);
      }
    }
  }

  return c.errors;
}

/** Validate and return a typed payload, or throw a bounded StewardReceiptError. */
export function parseStewardReceiptPayload(value: unknown): StewardReceiptPayload {
  const errors = validateStewardReceiptPayload(value);
  if (errors.length > 0) {
    throw new StewardReceiptError(
      `invalid steward receipt payload: ${errors.slice(0, 5).join("; ")}`,
    );
  }
  return value as StewardReceiptPayload;
}

// ─── Semantic integrity (pure, offline) ──────────────────────────────────────

export interface ReceiptSemanticOptions {
  /** Minimum number of DISTINCT approvers required. */
  minApprovals?: number;
}

/**
 * Cross-field integrity checks over a structurally valid payload: officer
 * distinctness and request/policy binding, quorum, authority-chain
 * acyclicity, decision/outcome consistency, and RFC 3161 imprint binding.
 */
export function checkStewardReceiptSemantics(
  payload: StewardReceiptPayload,
  payloadDigest: string,
  options: ReceiptSemanticOptions = {},
): { errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];

  const approvers = new Set<string>();
  payload.approvals.forEach((approval, i) => {
    if (approvers.has(approval.approverId)) {
      errors.push(`approvals[${i}]: duplicate approverId`);
    }
    approvers.add(approval.approverId);
    if (approval.requestDigest !== payload.requestDigest) {
      errors.push(`approvals[${i}]: requestDigest does not match receipt requestDigest`);
    }
    const policyVersion = payload.policyDecision.policyVersion;
    if (policyVersion !== undefined && approval.policyRevision !== policyVersion) {
      errors.push(`approvals[${i}]: policyRevision does not match policyDecision.policyVersion`);
    }
  });
  const minApprovals = options.minApprovals ?? 0;
  if (approvers.size < minApprovals) {
    errors.push(
      `quorum not met: ${approvers.size} distinct approval(s) < required ${minApprovals}`,
    );
  }

  const parents = new Map<string, string | undefined>();
  payload.authorityChain.forEach((ref, i) => {
    if (parents.has(ref.grantId)) errors.push(`authorityChain[${i}]: duplicate grantId`);
    parents.set(ref.grantId, ref.parentGrantId);
  });
  let cyclic = false;
  for (const start of parents.keys()) {
    const seen = new Set<string>();
    let cursor: string | undefined = start;
    while (cursor !== undefined && parents.has(cursor)) {
      if (seen.has(cursor)) {
        cyclic = true;
        break;
      }
      seen.add(cursor);
      cursor = parents.get(cursor);
    }
    if (cyclic) break;
  }
  if (cyclic) errors.push("authorityChain: delegation cycle detected");
  payload.authorityChain.forEach((ref, i) => {
    if (ref.parentGrantId !== undefined && !parents.has(ref.parentGrantId)) {
      warnings.push(`authorityChain[${i}]: parent grant is outside the receipt`);
    }
  });

  const status = payload.outcome.status;
  if (payload.policyDecision.decision === "deny" && status === "confirmed") {
    errors.push("outcome: confirmed execution contradicts a deny policy decision");
  }
  if (
    payload.policyDecision.decision === "require_approval" &&
    payload.approvals.length === 0 &&
    status === "confirmed"
  ) {
    errors.push("outcome: confirmed execution requires approvals but none are recorded");
  }
  if (
    payload.kind === "safe_multisig" &&
    status === "confirmed" &&
    payload.approvals.length === 0
  ) {
    errors.push("safe_multisig: confirmed execution carries no officer approvals");
  }
  if (status === "outcome_unknown") {
    warnings.push("outcome: execution outcome is unknown (may or may not have landed)");
  }

  if (payload.rfc3161Checkpoint) {
    if (payload.rfc3161Checkpoint.messageImprintSha256 !== payloadDigest) {
      errors.push("rfc3161Checkpoint: messageImprintSha256 does not match payload digest");
    } else {
      warnings.push("rfc3161Checkpoint: imprint bound; TSA token signature not verified offline");
    }
  }
  const redaction = payload.redaction;
  if (redaction) {
    if (redaction.originalPayloadDigest === payloadDigest) {
      errors.push("redaction: originalPayloadDigest must differ from the redacted payload digest");
    }
    const original = redaction.originalRfc3161Checkpoint;
    if (original && original.messageImprintSha256 !== redaction.originalPayloadDigest) {
      errors.push("redaction: original rfc3161 imprint does not match originalPayloadDigest");
    }
    warnings.push("redaction: audit-redacted export; original payload not included");
  }

  return { errors, warnings };
}

// ─── Audit redaction ─────────────────────────────────────────────────────────

const EMAIL_LOCAL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-";
const EMAIL_DOMAIN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-";

function isAsciiLetter(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/** Linear-time email detector (avoids regex backtracking on uncontrolled strings). */
function containsEmail(value: string): boolean {
  let at = value.indexOf("@");
  while (at !== -1) {
    if (at > 0 && EMAIL_LOCAL_CHARS.includes(value[at - 1])) {
      let end = at + 1;
      while (end < value.length && EMAIL_DOMAIN_CHARS.includes(value[end])) {
        end += 1;
      }
      const domain = value.slice(at + 1, end);
      const lastDot = domain.lastIndexOf(".");
      if (lastDot > 0 && domain.length - lastDot - 1 >= 2) {
        const tld = domain.slice(lastDot + 1);
        let allLetters = true;
        for (let i = 0; i < tld.length; i += 1) {
          if (!isAsciiLetter(tld[i])) {
            allLetters = false;
            break;
          }
        }
        if (allLetters) return true;
      }
    }
    at = value.indexOf("@", at + 1);
  }
  return false;
}

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/;
const IPV6_CANDIDATE = /[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}/g;
const BEARER = /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/i;
const JWT = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/;
const SECRET_TOKEN =
  /\b(?:sk|rk|whsec|ghp|gho|ghs|github_pat|xox[abprs]|stwd_sk|pat)[-_][A-Za-z0-9_-]{8,}|\bAKIA[0-9A-Z]{16}\b|-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----/;
const SENSITIVE_KEY_PARTS = [
  "authorization",
  "cookie",
  "token",
  "secret",
  "password",
  "passphrase",
  "apikey",
  "privatekey",
  "credential",
  "mnemonic",
  "seedphrase",
  "sessionid",
  "jwt",
  "bearer",
  "signingkey",
  "email",
  "ipaddress",
  "useragent",
  "phone",
];
/** Keys whose entire subtree is dropped (raw headers, free-form metadata). */
const WHOLE_SUBTREE_KEYS = ["headers", "rawheaders", "requestheaders", "authheaders"];
/** Keys whose string leaves are always redacted (arbitrary metadata). */
const METADATA_KEYS = ["metadata", "meta", "notes", "memo", "description", "comment"];

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function looksSensitiveString(value: string): boolean {
  if (containsEmail(value) || IPV4.test(value) || BEARER.test(value) || JWT.test(value))
    return true;
  if (SECRET_TOKEN.test(value)) return true;
  for (const match of value.matchAll(IPV6_CANDIDATE)) {
    const text = match[0];
    if (text.includes("::") || text.split(":").length === 8) return true;
  }
  return false;
}

export interface RedactReceiptOptions {
  /** Pseudonymize actor/beneficiary/approver ids even if they look benign. */
  redactIdentifiers?: boolean;
  /** Extra field names (case/punctuation-insensitive) to redact. */
  extraSensitiveKeys?: string[];
  /** Fixed redaction time (defaults to now). */
  redactedAt?: string;
}

/**
 * Produce an audit-safe copy of a receipt payload. Emails, IP addresses, raw
 * auth headers, bearer/secret/JWT patterns, credential-named fields, and
 * free-form metadata strings are replaced by stable per-receipt pseudonyms
 * (`[REDACTED:n]`; equal inputs map to equal tokens so officer distinctness
 * survives). Every digest, scope hash, tx hash, and approval binding is left
 * untouched. The RFC 3161 checkpoint (which attests the ORIGINAL digest) and
 * the original detached proof move under `redaction` so they stay checkable by
 * anyone holding the original payload.
 *
 * The result has a new payload digest; re-sign it (e.g. `signStewardReceipt`)
 * to obtain an independently verifiable redacted receipt.
 */
export async function redactReceiptForAudit(
  receipt: StewardSignedReceipt | StewardReceiptPayload,
  options: RedactReceiptOptions = {},
): Promise<StewardReceiptPayload> {
  const signed = "payload" in receipt && "proof" in receipt ? receipt : null;
  const source: StewardReceiptPayload = signed
    ? signed.payload
    : (receipt as StewardReceiptPayload);
  const sourceErrors = validateStewardReceiptPayload(source);
  if (sourceErrors.length > 0) {
    throw new StewardReceiptError("cannot redact an invalid steward receipt payload");
  }
  const originalPayloadDigest = await computeReceiptPayloadDigest(source);
  if (signed && signed.payloadDigest !== originalPayloadDigest) {
    throw new StewardReceiptError("cannot redact a receipt whose payload digest does not match");
  }

  const tokens = new Map<string, string>();
  const redactedPaths: string[] = [];
  const extra = new Set((options.extraSensitiveKeys ?? []).map(normalizeKey));
  const pseudonym = (value: string, path: string): string => {
    let token = tokens.get(value);
    if (!token) {
      token = `[REDACTED:${tokens.size + 1}]`;
      tokens.set(value, token);
    }
    redactedPaths.push(path);
    return token;
  };
  const sensitiveKey = (key: string): boolean => {
    const n = normalizeKey(key);
    return extra.has(n) || SENSITIVE_KEY_PARTS.some((part) => n.endsWith(part) || n === part);
  };

  const walk = (value: ReceiptJsonValue, path: string, forceStrings: boolean): ReceiptJsonValue => {
    if (typeof value === "string") {
      return forceStrings || looksSensitiveString(value) ? pseudonym(value, path) : value;
    }
    if (Array.isArray(value))
      return value.map((item, i) => walk(item, `${path}[${i}]`, forceStrings));
    if (value !== null && typeof value === "object") {
      const out: { [key: string]: ReceiptJsonValue } = {};
      for (const [key, child] of Object.entries(value)) {
        const childPath = `${path}.${key}`;
        const n = normalizeKey(key);
        if (WHOLE_SUBTREE_KEYS.includes(n)) {
          out[key] = "[REDACTED]";
          redactedPaths.push(childPath);
        } else if (sensitiveKey(key)) {
          out[key] = typeof child === "string" ? pseudonym(child, childPath) : "[REDACTED]";
          if (typeof child !== "string") redactedPaths.push(childPath);
        } else {
          out[key] = walk(child, childPath, forceStrings || METADATA_KEYS.includes(n));
        }
      }
      return out;
    }
    return value;
  };
  const scanId = (value: string, path: string, force: boolean): string =>
    force || looksSensitiveString(value) ? pseudonym(value, path) : value;
  const forceIds = options.redactIdentifiers === true;

  const redacted: StewardReceiptPayload = {
    receiptId: source.receiptId,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind: source.kind,
    tenantId: source.tenantId,
    issuedAt: source.issuedAt,
    requestDigest: source.requestDigest,
    canonicalRequest: walk(source.canonicalRequest, "canonicalRequest", false) as {
      [key: string]: ReceiptJsonValue;
    },
    actor: { id: scanId(source.actor.id, "actor.id", forceIds), type: source.actor.type },
    authorityChain: source.authorityChain.map((ref) => ({ ...ref })),
    policyDecision: {
      ...source.policyDecision,
      ruleIds: source.policyDecision.ruleIds.map((rule, i) =>
        scanId(rule, `policyDecision.ruleIds[${i}]`, false),
      ),
    },
    approvals: source.approvals.map((approval, i) => ({
      ...approval,
      approverId: scanId(approval.approverId, `approvals[${i}].approverId`, forceIds),
    })),
    executionClaim: { ...source.executionClaim },
    outcome: { ...source.outcome },
    redaction: {
      originalPayloadDigest,
      redactedPaths,
      redactedAt: options.redactedAt ?? new Date().toISOString(),
    },
  };
  if (source.beneficiary) {
    redacted.beneficiary = {
      id: scanId(source.beneficiary.id, "beneficiary.id", forceIds),
      type: source.beneficiary.type,
    };
  }
  if (redacted.executionClaim.executionRef !== undefined) {
    redacted.executionClaim.executionRef = scanId(
      redacted.executionClaim.executionRef,
      "executionClaim.executionRef",
      false,
    );
  }
  if (redacted.outcome.providerCorrelationId !== undefined) {
    redacted.outcome.providerCorrelationId = scanId(
      redacted.outcome.providerCorrelationId,
      "outcome.providerCorrelationId",
      false,
    );
  }
  const redaction = redacted.redaction as StewardReceiptRedaction;
  if (signed) {
    redaction.originalProof = {
      alg: signed.proof.alg,
      kid: signed.proof.kid,
      jws: signed.proof.jws,
    };
  }
  if (source.rfc3161Checkpoint)
    redaction.originalRfc3161Checkpoint = { ...source.rfc3161Checkpoint };
  return redacted;
}
