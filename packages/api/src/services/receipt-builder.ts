/**
 * receipt-builder.ts — assemble and sign `steward.receipt.v1` receipts from
 * existing Steward records (wallet transactions, Safe multisig executions,
 * provider-action case manifests).
 *
 * Pure helpers: nothing here reads the database or is wired into a route. A
 * caller hands in the already-loaded record and gets back a signed receipt
 * that any holder of the published audit public key can verify offline with
 * `@stwd/sdk` `verifyStewardReceipt` or the `steward-verify-receipt` CLI.
 *
 * Signing uses the Ed25519 `STEWARD_AUDIT_SIGNING_KEY` (same key and parser as
 * the audit checkpoint signer, see audit-checkpoint.ts) or an injected signer.
 * The proof is a detached compact JWS (`EdDSA`) over the canonical payload
 * bytes with the exact protected header the SDK verifier requires.
 *
 * Canonical requests carry hashes and bounded identifiers only: calldata is
 * replaced by its SHA-256, and provider request bodies never enter a receipt.
 */

import { createHash, createPublicKey, type KeyObject, sign } from "node:crypto";
import {
  buildReceiptProtectedHeader,
  canonicalizeReceiptPayload,
  computeReceiptPayloadDigest,
  computeStewardRequestDigest,
  type ProviderCaseManifestV1,
  type ReceiptJsonValue,
  STEWARD_RECEIPT_SCHEMA_VERSION,
  type StewardReceiptAlg,
  type StewardReceiptApproval,
  type StewardReceiptAuthorityRef,
  StewardReceiptError,
  type StewardReceiptOutcomeStatus,
  type StewardReceiptPayload,
  type StewardReceiptPolicyDecision,
  type StewardSignedReceipt,
  validateStewardReceiptPayload,
} from "@stwd/shared";
import { getCheckpointSigner, parseSigningKey } from "./audit-checkpoint";

// ─── Encoding helpers (no Buffer: workers-types shadows Node's) ──────────────

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** Strip an optional `sha256:` prefix and require lowercase 64-hex. */
function bareSha256(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const bare = value.startsWith("sha256:") ? value.slice(7) : value;
  return /^[0-9a-f]{64}$/.test(bare) ? bare : undefined;
}

function iso(value: Date | string | null | undefined, fallback: string): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string" && !Number.isNaN(Date.parse(value))) {
    return new Date(value).toISOString();
  }
  return fallback;
}

// ─── Signer ──────────────────────────────────────────────────────────────────

export interface ReceiptSigner {
  readonly kid: string;
  readonly alg: StewardReceiptAlg;
  /** Return the raw JWS signature bytes over `signingInput` (ASCII). */
  sign(signingInput: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Stable kid for an Ed25519 public key: `ed25519:<sha256(spki der) hex prefix>`. */
export function receiptKeyIdFor(privateKey: KeyObject): string {
  const der = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const digest = createHash("sha256")
    .update(der as unknown as Uint8Array)
    .digest("hex");
  return `ed25519:${digest.slice(0, 32)}`;
}

/** Build an EdDSA receipt signer from a raw key string (PEM / hex / base64 seed). */
export function createEd25519ReceiptSigner(rawKey: string, kid?: string): ReceiptSigner {
  const key = parseSigningKey(rawKey);
  return createEd25519ReceiptSignerFromKey(key, kid);
}

export function createEd25519ReceiptSignerFromKey(key: KeyObject, kid?: string): ReceiptSigner {
  if (key.asymmetricKeyType !== "ed25519") {
    throw new StewardReceiptError("receipt signer requires an Ed25519 private key");
  }
  const keyId = kid ?? receiptKeyIdFor(key);
  return {
    kid: keyId,
    alg: "EdDSA",
    sign: (input) => new Uint8Array(sign(null, input, key)),
  };
}

/**
 * Env-backed signer from `STEWARD_AUDIT_SIGNING_KEY`. Throws (via the shared
 * checkpoint signer gate) when the key is unset or invalid; callers must gate.
 */
export function getAuditReceiptSigner(kid?: string): ReceiptSigner {
  // Reuse the checkpoint gate so misconfiguration fails identically.
  getCheckpointSigner();
  return createEd25519ReceiptSigner(process.env.STEWARD_AUDIT_SIGNING_KEY ?? "", kid);
}

/** Public JWK for publishing the receipt verification key. */
export function receiptPublicJwk(rawKey: string, kid?: string): Record<string, string> {
  const key = parseSigningKey(rawKey);
  const jwk = createPublicKey(key).export({ format: "jwk" }) as Record<string, string>;
  return {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    kid: kid ?? receiptKeyIdFor(key),
    alg: "EdDSA",
    use: "sig",
  };
}

/** Sign a validated payload into a `StewardSignedReceipt` (detached JWS). */
export async function signReceiptPayload(
  payload: StewardReceiptPayload,
  signer: ReceiptSigner,
): Promise<StewardSignedReceipt> {
  const errors = validateStewardReceiptPayload(payload);
  if (errors.length > 0) {
    throw new StewardReceiptError(
      `refusing to sign invalid receipt: ${errors.slice(0, 5).join("; ")}`,
    );
  }
  const payloadDigest = await computeReceiptPayloadDigest(payload);
  const header = buildReceiptProtectedHeader(signer.alg, signer.kid, payloadDigest);
  const encodedHeader = bytesToBase64Url(utf8(JSON.stringify(header)));
  const encodedPayload = bytesToBase64Url(utf8(canonicalizeReceiptPayload(payload)));
  const signature = await signer.sign(utf8(`${encodedHeader}.${encodedPayload}`));
  return {
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    payload,
    payloadDigest,
    proof: {
      type: "jws-detached",
      alg: signer.alg,
      kid: signer.kid,
      jws: `${encodedHeader}..${bytesToBase64Url(signature)}`,
    },
  };
}

// ─── Record → payload assemblers ─────────────────────────────────────────────

export interface ReceiptCommonInput {
  receiptId: string;
  tenantId: string;
  issuedAt?: string;
  actor: { id: string; type: string };
  beneficiary?: { id: string; type: string };
  authorityChain?: StewardReceiptAuthorityRef[];
  policyDecision: StewardReceiptPolicyDecision;
  approvals?: StewardReceiptApproval[];
}

/** Minimal shape of a `transactions` row (packages/db schema) used for receipts. */
export interface WalletTransactionRecord {
  id: string;
  agentId: string;
  status: string;
  toAddress: string;
  value: string;
  data?: string | null;
  chainId: number;
  txHash?: string | null;
  executionPayloadDigest?: string | null;
  executionPolicyRevisionHash?: string | null;
  executionBackend?: string | null;
  signedArtifactEvidenceDigest?: string | null;
  createdAt?: Date | string | null;
  signedAt?: Date | string | null;
  confirmedAt?: Date | string | null;
  nonce?: string | number | null;
}

/** Map an internal transaction / provider status to a receipt outcome status. */
export function receiptOutcomeStatus(status: string): StewardReceiptOutcomeStatus {
  switch (status) {
    case "confirmed":
    case "succeeded":
      return "confirmed";
    case "failed":
      return "failed";
    case "rejected":
    case "denied_access":
    case "denied_policy":
    case "approval_denied":
    case "approval_expired":
    case "approval_staled":
    case "retired":
      return "rejected";
    default:
      // signed/broadcast/pending/outcome_unknown/executing: never claim success.
      return "outcome_unknown";
  }
}

function walletCanonicalRequest(tx: WalletTransactionRecord): { [key: string]: ReceiptJsonValue } {
  return {
    agentId: tx.agentId,
    to: tx.toAddress,
    value: tx.value,
    chainId: tx.chainId,
    dataSha256: tx.data ? sha256Hex(tx.data) : null,
  };
}

/** Build a `wallet_sign` receipt payload from a transaction record. */
export async function buildWalletSignReceiptPayload(
  tx: WalletTransactionRecord,
  common: ReceiptCommonInput,
): Promise<StewardReceiptPayload> {
  const now = new Date().toISOString();
  const canonicalRequest = walletCanonicalRequest(tx);
  const requestDigest =
    bareSha256(tx.executionPayloadDigest) ?? (await computeStewardRequestDigest(canonicalRequest));
  return {
    receiptId: common.receiptId,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind: "wallet_sign",
    tenantId: common.tenantId,
    issuedAt: common.issuedAt ?? now,
    requestDigest,
    canonicalRequest,
    actor: common.actor,
    ...(common.beneficiary ? { beneficiary: common.beneficiary } : {}),
    authorityChain: common.authorityChain ?? [],
    policyDecision: common.policyDecision,
    approvals: common.approvals ?? [],
    executionClaim: {
      executionRef: tx.id,
      chainId: tx.chainId,
      ...(tx.nonce !== undefined && tx.nonce !== null ? { nonce: String(tx.nonce) } : {}),
      ...(tx.executionBackend ? { signerBackend: tx.executionBackend } : {}),
      ...(bareSha256(tx.signedArtifactEvidenceDigest)
        ? { broadcastCheckpointHash: bareSha256(tx.signedArtifactEvidenceDigest) }
        : {}),
    },
    outcome: {
      status: receiptOutcomeStatus(tx.status),
      ...(tx.txHash ? { txHash: tx.txHash } : {}),
      observedAt: iso(tx.confirmedAt ?? tx.signedAt ?? tx.createdAt, now),
    },
  };
}

/** Safe multisig execution record (officer quorum over a Safe transaction hash). */
export interface SafeMultisigRecord {
  executionId: string;
  safeAddress: string;
  chainId: number;
  safeTxHash: string;
  to: string;
  value: string;
  data?: string | null;
  operation?: number;
  safeNonce: string | number;
  threshold: number;
  status: string;
  txHash?: string | null;
  observedAt?: Date | string | null;
}

/** Build a `safe_multisig` receipt payload. Approvals are bound to the request digest. */
export async function buildSafeMultisigReceiptPayload(
  record: SafeMultisigRecord,
  common: ReceiptCommonInput & {
    officerVotes: Array<{ approverId: string; approvedAt: Date | string; signature?: string }>;
    policyRevision: string;
  },
): Promise<StewardReceiptPayload> {
  const now = new Date().toISOString();
  const canonicalRequest: { [key: string]: ReceiptJsonValue } = {
    safeAddress: record.safeAddress,
    chainId: record.chainId,
    safeTxHash: record.safeTxHash,
    to: record.to,
    value: record.value,
    dataSha256: record.data ? sha256Hex(record.data) : null,
    operation: record.operation ?? 0,
    safeNonce: String(record.safeNonce),
    threshold: record.threshold,
  };
  const requestDigest = await computeStewardRequestDigest(canonicalRequest);
  return {
    receiptId: common.receiptId,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind: "safe_multisig",
    tenantId: common.tenantId,
    issuedAt: common.issuedAt ?? now,
    requestDigest,
    canonicalRequest,
    actor: common.actor,
    ...(common.beneficiary ? { beneficiary: common.beneficiary } : {}),
    authorityChain: common.authorityChain ?? [],
    policyDecision: common.policyDecision,
    approvals: common.officerVotes.map((vote) => ({
      approverId: vote.approverId,
      requestDigest,
      policyRevision: common.policyRevision,
      approvedAt: iso(vote.approvedAt, now),
      ...(vote.signature ? { signature: vote.signature } : {}),
    })),
    executionClaim: {
      executionRef: record.executionId,
      chainId: record.chainId,
      nonce: String(record.safeNonce),
      signerBackend: "safe",
    },
    outcome: {
      status: receiptOutcomeStatus(record.status),
      ...(record.txHash ? { txHash: record.txHash } : {}),
      observedAt: iso(record.observedAt, now),
    },
  };
}

/**
 * Build a `provider_action` receipt payload from a provider-case manifest
 * (services/provider-case.ts). Only manifest commitments enter the receipt.
 */
export function buildProviderActionReceiptPayload(
  manifest: ProviderCaseManifestV1,
  common: Omit<ReceiptCommonInput, "actor" | "tenantId" | "policyDecision"> & {
    policyDecision?: StewardReceiptPolicyDecision;
    approvals?: StewardReceiptApproval[];
    providerCorrelationId?: string;
  },
): StewardReceiptPayload {
  const now = new Date().toISOString();
  const requestDigest = bareSha256(manifest.requestHash);
  if (!requestDigest) throw new StewardReceiptError("provider case requestHash is not sha256");
  const policyEffect = manifest.policyDecision.effect;
  const decision =
    common.policyDecision ??
    ({
      decision:
        policyEffect === "deny"
          ? "deny"
          : manifest.approvalCommitmentHash
            ? "require_approval"
            : "allow",
      evaluatedAt: iso(manifest.genesisAt, now),
      ...(manifest.dependencyRevisions.policyRevisionHash
        ? { policyVersion: manifest.dependencyRevisions.policyRevisionHash }
        : {}),
      ruleIds: manifest.policyDecision.id ? [manifest.policyDecision.id] : [],
    } satisfies StewardReceiptPolicyDecision);
  const authorityChain: StewardReceiptAuthorityRef[] =
    common.authorityChain ??
    manifest.dependencyRevisions.matchedGrants.map((grant) => ({
      grantId: grant.id,
      ...(manifest.dependencyRevisions.policyRevisionHash
        ? { policyRevision: manifest.dependencyRevisions.policyRevisionHash }
        : {}),
      scopeHash: sha256Hex(`${grant.id}:${grant.revision}`),
    }));
  const execution = manifest.execution;
  return {
    receiptId: common.receiptId,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind: "provider_action",
    tenantId: manifest.tenantId,
    issuedAt: common.issuedAt ?? now,
    requestDigest,
    canonicalRequest: {
      caseId: manifest.caseId,
      workspaceId: manifest.workspaceId,
      providerAccountId: manifest.providerAccount.id,
      operationKey: manifest.operation.key,
      canonicalProfile: manifest.operation.canonicalProfile,
      riskClass: manifest.operation.riskClass,
      actionDigest: manifest.actionDigest,
      idempotencyKeyHash: manifest.idempotencyKeyHash,
    },
    actor: { id: manifest.requestActor.id, type: manifest.requestActor.type },
    ...(common.beneficiary ? { beneficiary: common.beneficiary } : {}),
    authorityChain,
    policyDecision: decision,
    approvals: common.approvals ?? [],
    executionClaim: {
      executionRef: manifest.caseId,
      ...(execution?.authorizationId ? { nonce: execution.authorizationId } : {}),
      signerBackend: "provider",
    },
    outcome: {
      status: receiptOutcomeStatus(manifest.terminalState),
      ...(common.providerCorrelationId
        ? { providerCorrelationId: common.providerCorrelationId }
        : {}),
      observedAt: iso(manifest.terminalAt ?? manifest.genesisAt, now),
    },
  };
}
