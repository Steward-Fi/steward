/**
 * Vault routes — transaction signing, approval/rejection, history, key import,
 * multi-wallet addresses, RPC passthrough, Solana signing, EIP-712 typed data.
 *
 * Mount: app.route("/vault", vaultRoutes)
 */

import {
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  type KeyObject,
  randomBytes,
} from "node:crypto";
import {
  agents,
  appendRequiredAuditOnTransaction,
  executionAuthorizationNonces,
  getDatabaseDriver,
  getDb,
  hasSpendAttemptLink,
  hasTenantTransactionDatabase,
  lockAgentSpend,
  runInRequestLockOrderScope,
  tenantConfigs as tenantConfigsTable,
  users,
  userTenants,
  withTenantAuditedTransaction,
  withTenantAuditedTransactionOnDb,
  withTenantTransactionDatabase,
} from "@stwd/db";
import { recordAggregationEvent } from "@stwd/redis";
import {
  canonicalJsonStringify,
  ExecutionPayloadNormalizationError,
  isSignedArtifactEvidence,
  type PolicyResult,
  rawSigningChainSupport,
  redactedThrownDiagnostics,
  type TenantAuthAbuseConfig,
  toCaip2,
} from "@stwd/shared";
import {
  AgentChangedError,
  assertMoneroAddress,
  assertPinnedAdminForChain,
  assertSolanaPriorityFeeWithinCap,
  assertVaultSigningActive,
  BackendBindingMismatchError,
  computeProtectedReviewDigest,
  type DerivedSolanaPolicyFields,
  deriveSolanaPolicyFields,
  detectSolanaPolicyConflicts,
  ENTRY_POINT_V07,
  type ExportPrivateKeyResult,
  ExternalBroadcastOutcomeUnknownError,
  executionClaimDigestForGovernedSolanaParsedSign,
  executionPayloadDigestForGovernedSolanaNativeSign,
  executionPayloadDigestForGovernedSolanaParsedSign,
  extractSolanaLookupTableAddresses,
  type GovernedSolanaParsedEffects,
  type GovernedSolanaParsedExecutionClaim,
  GovernedVault,
  GovernedVaultError,
  getUserOperationHash,
  isChainRpcNotConfiguredError,
  isVaultSigningFrozenError,
  lockedRowIsAuthoritative,
  MoneroNotConfiguredError,
  MoneroRelayOutcomeUnknownError,
  MoneroRelayRejectedError,
  normalizedSolanaMessageDigest,
  ProtectedAgentCustodyError,
  ProtectedSignerError,
  packUserOperation,
  parseMoneroWalletScope,
  parseSolanaTransaction,
  readEip7702Delegation,
  resolveSolanaLookupTables,
  SolanaBroadcastNotSubmittedError,
  SolanaRecoveryOwnershipLostError,
  type UnpackedUserOperationFields,
} from "@stwd/vault";
import { ProtectedAdmissionError } from "@stwd/vault/src/protected-admission";
import {
  ClaimRefusal,
  coordinateProtectedVote,
  ProtectedPreDispatchRefusal,
  recordProtectedOutcome,
  runProtectedUnit,
} from "@stwd/vault/src/protected-claim";
import { and, desc, eq, inArray, type SQL, sql } from "drizzle-orm";
import { type Context, Hono } from "hono";
import {
  loadProtectedAgentPosture,
  mapProtectedSignerErrorStatus,
  rejectIfProtectedAgent,
} from "../middleware/protected-agent";
import { isRedisAvailable, isRedisConfigured } from "../middleware/redis";
import { enforceRateLimit, recordVaultSpend } from "../middleware/redis-enforcement";
import { type AuditEventInput, writeAuditEvent } from "../services/audit";
import {
  type ApiResponse,
  type AppVariables,
  agentKeyQuorums,
  agentSigners,
  approvalQueue,
  db,
  ensureAgentForTenant,
  extractRpcErrorMessage,
  getScopedPolicySet,
  getTransactionStats,
  isNonEmptyString,
  isRpcError,
  isValidAddress,
  isValidAgentId,
  isValidAnyAddress,
  isValidSolanaAddress,
  loadAggregationsForPolicies,
  loadConditionSetsForPolicies,
  policyEngine,
  priceOracle,
  publicChainRpcNotConfiguredMessage,
  type RpcRequest,
  type RpcResponse,
  redactRpcMessage,
  requireAgentAccess,
  requireTenantLevel,
  type SignRequest,
  type SignTypedDataRequest,
  safeJsonParse,
  sanitizeErrorMessage,
  setNoStoreHeaders,
  toSignRequest,
  toTxRecord,
  transactions,
  vault,
  withAuthenticatedTenantDatabase,
  withIndependentAuthenticatedTenantDatabase,
} from "../services/context";
import {
  isRuntimeVaultRpcMethodAllowed,
  resolveRuntimeChainId,
  runtimeCustodyValue,
} from "../services/custody-runtime";
import {
  consumeExecutionAuthorization,
  consumeExecutionAuthorizationNonce,
  executionPayloadDigestForEvmSign,
  executionPayloadDigestForTypedData,
  mintExecutionAuthorization,
  policyRevisionHashForPolicySet,
} from "../services/execution-authorization";
import {
  recordSponsoredGasEvent,
  reserveSponsoredGasEvent,
  resolveGasSponsorshipRequest,
} from "../services/gas-sponsorship";
import { plaintextKeyExportResponseGateError } from "../services/key-export-plaintext-gate";
import { commitPreflightAudit } from "../services/ordered-audit";
import { lockRowForNonClaimWrite, PROTECTED_CLAIM_OWNED } from "../services/protected-claim-owned";
import { isRecentMfaTimestamp } from "../services/recent-mfa";
import { verifySignerCredential } from "../services/signer-credentials";
import { lockUnclaimedProposal } from "../services/unclaimed-proposal";
import {
  completeNonSolanaAccountingEffects,
  findUnsettledProtectedSpend,
  stageNonSolanaAccountingEffects,
} from "../services/vault-accounting-effects";
import {
  dispatchWebhook,
  dispatchWebhookDurably,
  WebhookConfigBusyError,
} from "../services/webhook-dispatch";
import {
  decryptImportSessionJson,
  encryptImportSessionJson,
  getImportSessionBackend,
} from "./auth";

export const vaultRoutes = new Hono<{ Variables: AppVariables }>();
// Lock-order checker under request scope (#966): outside production every
// request on this router is one transaction for the order assertion, so an
// audit append followed by an earlier-class lock throws in mounted tests.
vaultRoutes.use("*", (_c, next) => runInRequestLockOrderScope(next));

vaultRoutes.use("*", async (c, next) => {
  setNoStoreHeaders(c);
  await next();
});

/**
 * Maps a vault signing-freeze error to HTTP 423 Locked. The freeze gate lives at
 * the lowest signing chokepoint (before key decryption) inside the vault, so any
 * signing handler that awaits a `vault.sign*` call can surface a frozen state
 * here. Returns null for any other error so the caller falls through to its
 * normal error handling.
 */
function frozenSigningResponse(
  c: Context<{ Variables: AppVariables }>,
  error: unknown,
): Response | null {
  if (!isVaultSigningFrozenError(error)) return null;
  return c.json<ApiResponse<{ code: string; scopeType: string }>>(
    {
      ok: false,
      error: error.message,
      data: { code: error.code, scopeType: error.scopeType },
    },
    423,
  );
}

async function writeVaultAudit(
  c: Context<{ Variables: AppVariables }>,
  event: Omit<AuditEventInput, "ipAddress" | "userAgent" | "requestId">,
): Promise<void> {
  await writeAuditEvent({
    ...event,
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  });
}

async function writeOutcomeUnknownAudit(
  c: Context<{ Variables: AppVariables }>,
  event: Omit<AuditEventInput, "ipAddress" | "userAgent" | "requestId">,
): Promise<void> {
  try {
    await writeVaultAudit(c, event);
  } catch (error) {
    // The deterministic hash and outcome_unknown row are already durable. An
    // audit sink failure must never replace the non-retryable 202 response with
    // a generic 500 that could induce a fresh broadcast.
    console.error(
      "[vault] Failed to append outcome_unknown audit",
      redactedThrownDiagnostics(error),
    );
  }
}
// ─── Unsafe-signing opt-in flags (request-local, not module-captured) ──────
//
// Each accessor resolves the immutable environment snapshot bound to the active
// request. Node entrypoints fall back to process.env, while concurrent Worker
// requests cannot borrow break-glass authority from the isolate-wide compatibility
// mirror after an await. Call-time resolution also lets the single-process API
// suite exercise opt-in and fail-closed paths without module-registry leakage.
//
// Fail-closed by construction: anything other than the exact string "true"
// (unset, "false", "1", etc.) yields false, i.e. signing disabled.
const allowPrivateKeyExport = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_KEY_EXPORT") !== "false" &&
  runtimeCustodyValue("STEWARD_ALLOW_PRIVATE_KEY_EXPORT") === "true";
const allowVaultPrivateKeyExport = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_VAULT_PRIVATE_KEY_EXPORT") === "true";
const allowUnsafeMessageSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_MESSAGE_SIGNING") === "true";
const allowVaultUnsafeMessageSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_VAULT_UNSAFE_MESSAGE_SIGNING") === "true";
// Audited opt-in for UNCONSTRAINED EIP-712 typed-data signing (no `typed-data`
// policy required). Both flags must be set. Normally typed-data signing is
// authorized per-agent by a `typed-data` policy instead; this is the
// break-glass equivalent of the message-signing flags.
const allowUnsafeTypedDataSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_TYPED_DATA_SIGNING") === "true";
const allowVaultUnsafeTypedDataSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_VAULT_UNSAFE_TYPED_DATA_SIGNING") === "true";
const allowUnsafeRawSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_RAW_SIGNING") === "true";
const allowVaultUnsafeRawSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING") === "true";
const allowUnsafeContractCallSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_CONTRACT_CALL_SIGNING") === "true";
const allowUnsafeUserOperationSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_USER_OPERATION_SIGNING") === "true";
const allowUnsafeAuthorizationSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_AUTHORIZATION_SIGNING") === "true";
/**
 * Blind-signing opt-in for Solana. When false (default), the sign-solana route
 * refuses any transaction whose instructions cannot all be confidently decoded
 * into policy fields (unknown program ids, lookup-table-loaded accounts, etc.).
 * Set to "true" ONLY for audited compatibility flows where the caller accepts
 * that policy controls cannot be enforced against the transaction's real effects.
 */
const allowUnsafeSolanaBlindSigning = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING") === "true";
const allowPrivateKeyImport = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_PRIVATE_KEY_IMPORT") === "true";
const allowVaultPrivateKeyImport = (): boolean =>
  runtimeCustodyValue("STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT") === "true";
const MAX_VAULT_HISTORY_LIMIT = 200;
const MAX_UINT256_DECIMAL =
  "115792089237316195423570985008687907853269984665640564039457584007913129639935";
const MAX_UINT256_DECIMAL_DIGITS = 78;
const MAX_UINT64_DECIMAL = "18446744073709551615";
const MAX_UINT64_DECIMAL_DIGITS = 20;
const MAX_QUORUM_CREDENTIALS = 32;
const MAX_BITCOIN_PSBT_BASE64_LENGTH = 1_000_000;
const DEFAULT_MAX_BITCOIN_PSBT_FEE_SATS = 100_000n;
const DEFAULT_MFA_MAX_AGE_MS = 5 * 60_000;
const ENCRYPTED_IMPORT_SESSION_TTL_MS = 10 * 60_000;
const ENCRYPTED_IMPORT_MAX_CIPHERTEXT_BYTES = 4096;

type EncryptedImportSession = {
  id: string;
  tenantId: string;
  agentId: string;
  chain: "evm" | "solana";
  createdBy: string | null;
  /** Generation (migration 0131) of the agent this session was issued for.
   * Submit is refused unless the row it locks shows exactly this value. */
  agentGeneration: number | null;
  privateKey: string;
  publicKey: string;
  createdAt: number;
  expiresAt: number;
};

type TenantMfaPolicyConfig = {
  maxAgeSeconds?: number;
  maxAgeFor?: {
    vaultSigning?: number;
    keyImport?: number;
    keyExport?: number;
    recoveryCodes?: number;
    tenantAdmin?: number;
  };
  requireFor?: {
    vaultSigning?: boolean;
    keyImport?: boolean;
    keyExport?: boolean;
    recoveryCodes?: boolean;
    tenantAdmin?: boolean;
  };
  disableFor?: {
    keyImport?: boolean;
    keyExport?: boolean;
  };
  allowDelegatedSignerAutomation?: boolean;
  allowKeyQuorumAutomation?: boolean;
};

type TenantAuthAbuseConfigWithMfa = TenantAuthAbuseConfig & {
  mfa?: TenantMfaPolicyConfig;
};

function userOperationPolicyModelAvailable(): boolean {
  return false;
}

function authorizationPolicyModelAvailable(): boolean {
  return false;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value: string): Uint8Array | null {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
    const padded = value.replace(/-/g, "+").replace(/_/g, "/");
    const paddingLength = (4 - (padded.length % 4)) % 4;
    const binary = atob(`${padded}${"=".repeat(paddingLength)}`);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function exportKeyDerBase64Url(key: KeyObject, type: "spki" | "pkcs8"): string {
  return base64UrlEncode(key.export({ type, format: "der" }) as Uint8Array);
}

function encryptedImportSessionId(): string {
  return `wimp_${base64UrlEncode(randomBytes(24))}`;
}

function encryptedImportSessionStoreKey(id: string): string {
  return `vault-agent:${id}`;
}

function parseStoredEncryptedImportSession(raw: string | null): EncryptedImportSession | null {
  if (!raw) return null;
  try {
    const parsed = decryptImportSessionJson<Partial<EncryptedImportSession>>(raw);
    const createdAt = parsed.createdAt;
    const expiresAt = parsed.expiresAt;
    if (
      !isNonEmptyString(parsed.id) ||
      !isNonEmptyString(parsed.tenantId) ||
      !isNonEmptyString(parsed.agentId) ||
      (parsed.chain !== "evm" && parsed.chain !== "solana") ||
      !isNonEmptyString(parsed.privateKey) ||
      !isNonEmptyString(parsed.publicKey) ||
      typeof createdAt !== "number" ||
      !Number.isSafeInteger(createdAt) ||
      typeof expiresAt !== "number" ||
      !Number.isSafeInteger(expiresAt)
    ) {
      return null;
    }
    return {
      id: parsed.id,
      tenantId: parsed.tenantId,
      agentId: parsed.agentId,
      chain: parsed.chain,
      createdBy: typeof parsed.createdBy === "string" ? parsed.createdBy : null,
      // A session stored without a generation (issued before 0131) cannot be
      // bound to an agent incarnation: submit refuses it.
      agentGeneration:
        typeof parsed.agentGeneration === "number" && Number.isSafeInteger(parsed.agentGeneration)
          ? parsed.agentGeneration
          : null,
      privateKey: parsed.privateKey,
      publicKey: parsed.publicKey,
      createdAt,
      expiresAt,
    };
  } catch {
    return null;
  }
}

async function createEncryptedImportSession(input: {
  tenantId: string;
  agentId: string;
  chain: "evm" | "solana";
  createdBy: string | null;
  agentGeneration: number;
}): Promise<EncryptedImportSession> {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const now = Date.now();
  const session: EncryptedImportSession = {
    id: encryptedImportSessionId(),
    tenantId: input.tenantId,
    agentId: input.agentId,
    chain: input.chain,
    createdBy: input.createdBy,
    agentGeneration: input.agentGeneration,
    publicKey: exportKeyDerBase64Url(publicKey, "spki"),
    privateKey: exportKeyDerBase64Url(privateKey, "pkcs8"),
    createdAt: now,
    expiresAt: now + ENCRYPTED_IMPORT_SESSION_TTL_MS,
  };
  await getImportSessionBackend().set(
    encryptedImportSessionStoreKey(session.id),
    encryptImportSessionJson(session),
    ENCRYPTED_IMPORT_SESSION_TTL_MS,
  );
  return session;
}

async function takeEncryptedImportSession(
  id: unknown,
  tenantId: string,
  agentId: string,
): Promise<EncryptedImportSession | string> {
  if (!isNonEmptyString(id)) return "importSessionId is required";
  const key = encryptedImportSessionStoreKey(id);
  const session = parseStoredEncryptedImportSession(await getImportSessionBackend().get(key));
  if (!session) return "Encrypted import session is invalid or expired";
  if (session.tenantId !== tenantId || session.agentId !== agentId) {
    return "Encrypted import session does not match this tenant or agent";
  }
  if (session.expiresAt <= Date.now()) {
    return "Encrypted import session is invalid or expired";
  }
  const consumed = parseStoredEncryptedImportSession(await getImportSessionBackend().consume(key));
  if (
    !consumed ||
    consumed.tenantId !== tenantId ||
    consumed.agentId !== agentId ||
    consumed.expiresAt <= Date.now()
  ) {
    return "Encrypted import session is invalid or expired";
  }
  return consumed;
}

function decryptEncryptedImportPrivateKey(
  session: EncryptedImportSession,
  payload: {
    ephemeralPublicKey?: unknown;
    iv?: unknown;
    ciphertext?: unknown;
    tag?: unknown;
  },
): string | null {
  if (
    !isNonEmptyString(payload.ephemeralPublicKey) ||
    !isNonEmptyString(payload.iv) ||
    !isNonEmptyString(payload.ciphertext) ||
    !isNonEmptyString(payload.tag)
  ) {
    return null;
  }
  const ephemeralPublicKeyDer = base64UrlDecode(payload.ephemeralPublicKey);
  const iv = base64UrlDecode(payload.iv);
  const ciphertext = base64UrlDecode(payload.ciphertext);
  const tag = base64UrlDecode(payload.tag);
  if (!ephemeralPublicKeyDer || !iv || !ciphertext || !tag) return null;
  if (iv.length !== 12 || tag.length !== 16) return null;
  if (ciphertext.length === 0 || ciphertext.length > ENCRYPTED_IMPORT_MAX_CIPHERTEXT_BYTES) {
    return null;
  }
  const privateKeyDer = base64UrlDecode(session.privateKey);
  if (!privateKeyDer) return null;

  const clientPublicKey = createPublicKey({
    key: ephemeralPublicKeyDer as never,
    type: "spki",
    format: "der",
  });
  const sharedSecret = diffieHellman({
    privateKey: createPrivateKey({ key: privateKeyDer as never, type: "pkcs8", format: "der" }),
    publicKey: clientPublicKey,
  });
  const info = new TextEncoder().encode(
    `steward:vault-import:v1:${session.tenantId}:${session.agentId}:${session.chain}:${session.id}`,
  );
  const derivedKey = hkdfSync("sha256", sharedSecret, new Uint8Array(), info, 32);
  const decipher = createDecipheriv("aes-256-gcm", derivedKey as never, iv as never);
  decipher.setAAD(new TextEncoder().encode(session.id));
  decipher.setAuthTag(tag as never);
  const first = decipher.update(ciphertext);
  const final = decipher.final();
  const plaintextBytes = new Uint8Array(first.length + final.length);
  plaintextBytes.set(first, 0);
  plaintextBytes.set(final, first.length);
  return new TextDecoder().decode(plaintextBytes);
}

function parseListLimit(value: string | undefined, fallback = 100): number {
  const parsed = value ? Number(value) : fallback;
  if (!Number.isSafeInteger(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, MAX_VAULT_HISTORY_LIMIT);
}

function parseListOffset(value: string | undefined): number {
  const parsed = value ? Number(value) : 0;
  if (!Number.isSafeInteger(parsed) || parsed < 0) return 0;
  return Math.min(parsed, 100_000);
}

function isUint256DecimalString(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return false;
  const normalized = value.replace(/^0+/, "") || "0";
  if (normalized.length > MAX_UINT256_DECIMAL_DIGITS) return false;
  return normalized.length < MAX_UINT256_DECIMAL_DIGITS || normalized <= MAX_UINT256_DECIMAL;
}

function isUint64DecimalString(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return false;
  const normalized = value.replace(/^0+/, "") || "0";
  if (normalized.length > MAX_UINT64_DECIMAL_DIGITS) return false;
  return normalized.length < MAX_UINT64_DECIMAL_DIGITS || normalized <= MAX_UINT64_DECIMAL;
}

type TransferActionInput = {
  to?: unknown;
  token?: unknown;
  value?: unknown;
  amountWei?: unknown;
  chainId?: unknown;
  broadcast?: unknown;
  referenceId?: unknown;
  sponsor?: unknown;
};

type SendCallsActionInput = {
  calls?: unknown;
  chainId?: unknown;
  broadcast?: unknown;
  referenceId?: unknown;
  sponsor?: unknown;
};

type ParsedSendCall = {
  to: string;
  value: string;
  data?: string;
};

function isSolanaActionChain(chainId: number): boolean {
  return chainId === 101 || chainId === 102;
}

function parseReferenceId(value: unknown): string | undefined | null {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128) return null;
  return trimmed;
}

function parseTransferActionInput(body: TransferActionInput): {
  to: string;
  token: "native" | string;
  value: string;
  chainId: number;
  broadcast: boolean;
  referenceId?: string;
  sponsor: boolean;
} | null {
  const value = typeof body.value === "string" ? body.value : body.amountWei;
  const token =
    body.token === undefined || body.token === null || body.token === "" ? "native" : body.token;
  const chainId =
    typeof body.chainId === "number" && Number.isInteger(body.chainId)
      ? body.chainId
      : resolveRuntimeChainId(8453);
  const referenceId = parseReferenceId(body.referenceId);
  const isSolanaTransfer = isSolanaActionChain(chainId);

  if (
    !isNonEmptyString(body.to) ||
    (isSolanaTransfer ? !isValidSolanaAddress(body.to) : !isValidAddress(body.to))
  ) {
    return null;
  }
  if (
    token !== "native" &&
    (!isNonEmptyString(token) ||
      (isSolanaTransfer ? !isValidSolanaAddress(token) : !isValidAddress(token)))
  ) {
    return null;
  }
  if (!isNonEmptyString(value) || !isUint256DecimalString(value)) return null;
  if (isSolanaTransfer && token !== "native" && !isUint64DecimalString(value)) return null;
  if (!Number.isSafeInteger(chainId) || chainId <= 0) return null;
  if (referenceId === null) return null;

  return {
    to: body.to,
    token,
    value,
    chainId,
    broadcast: body.broadcast !== false,
    referenceId,
    sponsor: body.sponsor === true,
  };
}

function parseSendCallsActionInput(body: SendCallsActionInput):
  | {
      calls: ParsedSendCall[];
      chainId: number;
      broadcast: boolean;
      totalValue: string;
      referenceId?: string;
      sponsor: boolean;
    }
  | string {
  if (!Array.isArray(body.calls) || body.calls.length === 0) {
    return "calls must be a non-empty array";
  }
  if (body.calls.length > 25) {
    return "calls must contain at most 25 entries";
  }

  const chainId =
    typeof body.chainId === "number" && Number.isInteger(body.chainId)
      ? body.chainId
      : resolveRuntimeChainId(8453);
  if (!Number.isSafeInteger(chainId) || chainId <= 0) return "chainId must be a positive integer";
  const referenceId = parseReferenceId(body.referenceId);
  if (referenceId === null) return "referenceId must be a non-empty string up to 128 characters";

  let totalValue = 0n;
  const calls: ParsedSendCall[] = [];
  for (const [index, rawCall] of body.calls.entries()) {
    if (!rawCall || typeof rawCall !== "object") return `calls[${index}] must be an object`;
    const call = rawCall as Record<string, unknown>;
    if (!isNonEmptyString(call.to) || !isValidAddress(call.to)) {
      return `calls[${index}].to must be an EVM address`;
    }
    const value = call.value === undefined ? "0" : call.value;
    if (!isNonEmptyString(value) || !isUint256DecimalString(value)) {
      return `calls[${index}].value must be a uint256 wei string`;
    }
    const data = call.data;
    if (data !== undefined && !isHex(data)) {
      return `calls[${index}].data must be hex`;
    }
    totalValue += BigInt(value);
    calls.push({
      to: call.to,
      value,
      data: data === "0x" || data === undefined ? undefined : data,
    });
  }

  return {
    calls,
    chainId,
    broadcast: body.broadcast !== false,
    totalValue: totalValue.toString(),
    referenceId,
    sponsor: body.sponsor === true,
  };
}

function transferActionResponse(input: {
  actionId: string;
  status:
    | "pending_approval"
    | "rejected"
    | "signed"
    | "broadcast"
    | "confirmed"
    | "failed"
    | "outcome_unknown"
    | "retired";
  chainId: number;
  to: string;
  value: string;
  token: "native" | string;
  txHash?: string;
  signedTx?: string;
  sponsorship?: Record<string, unknown>;
  policyResults?: unknown;
}) {
  return {
    id: input.actionId,
    type: "transfer" as const,
    status: input.status,
    chainId: input.chainId,
    to: input.to,
    value: input.value,
    token: input.token,
    txHash: input.txHash,
    signedTx: input.signedTx,
    sponsorship: input.sponsorship,
    policyResults: input.policyResults,
  };
}

function transferActionPayload(input: {
  token: "native" | string;
  recipient: string;
  amount: string;
  broadcast: boolean;
  referenceId?: string | null;
  sponsorship?: Record<string, unknown>;
  idempotencyKeyDigest?: string;
  requestDigest?: string;
}) {
  return {
    type: "transfer",
    token: input.token,
    recipient: input.recipient,
    amount: input.amount,
    broadcast: input.broadcast,
    ...(input.referenceId ? { referenceId: input.referenceId } : {}),
    ...(input.sponsorship ? { sponsorship: input.sponsorship } : {}),
    ...(input.idempotencyKeyDigest ? { idempotencyKeyDigest: input.idempotencyKeyDigest } : {}),
    ...(input.requestDigest ? { requestDigest: input.requestDigest } : {}),
  };
}

function sendCallsActionPayload(input: {
  calls: ParsedSendCall[];
  broadcast: boolean;
  totalValue: string;
  referenceId?: string;
  sponsorship?: Record<string, unknown>;
}) {
  return {
    type: "send_calls",
    calls: input.calls,
    broadcast: input.broadcast,
    totalValue: input.totalValue,
    ...(input.referenceId ? { referenceId: input.referenceId } : {}),
    ...(input.sponsorship ? { sponsorship: input.sponsorship } : {}),
  };
}

function transactionActionPayload(input: {
  broadcast: boolean;
  referenceId?: string | null;
  nonce?: number | null;
  gasLimit?: string | null;
  venue?: string | null;
  walletAddress?: string | null;
}) {
  return {
    type: "transaction",
    broadcast: input.broadcast,
    ...(input.referenceId ? { referenceId: input.referenceId } : {}),
    ...(input.nonce !== undefined && input.nonce !== null ? { nonce: input.nonce } : {}),
    ...(input.gasLimit ? { gasLimit: input.gasLimit } : {}),
    ...(input.venue ? { venue: input.venue } : {}),
    ...(input.walletAddress ? { walletAddress: input.walletAddress } : {}),
  };
}

function getTransferActionPayload(payload: unknown): {
  type: "transfer";
  token: string;
  recipient?: string;
  amount?: string;
  broadcast: boolean;
  referenceId?: string;
  sponsorship?: Record<string, unknown>;
} | null {
  if (!payload || typeof payload !== "object") return null;
  const value = payload as Record<string, unknown>;
  if (value.type !== "transfer") return null;
  return {
    type: "transfer",
    token: typeof value.token === "string" ? value.token : "native",
    recipient: typeof value.recipient === "string" ? value.recipient : undefined,
    amount: typeof value.amount === "string" ? value.amount : undefined,
    broadcast: value.broadcast !== false,
    referenceId: actionReferenceId(value) ?? undefined,
    sponsorship:
      value.sponsorship && typeof value.sponsorship === "object"
        ? (value.sponsorship as Record<string, unknown>)
        : undefined,
  };
}

async function recordSponsoredActionIfNeeded(input: {
  sponsorship: Record<string, unknown> | undefined;
  tenantId: string;
  agentId: string;
  txId: string;
  chainId: number;
  caip2?: string;
  txHash?: string;
  actionType: string;
  status?: "pending" | "rejected" | "failed" | "reserved" | "signed" | "submitted";
}) {
  if (!input.sponsorship || input.sponsorship.sponsored !== true) return;
  if (input.status === "pending" || input.status === "rejected") {
    return;
  }
  const provider = input.sponsorship.provider;
  const mode = input.sponsorship.mode;
  if (typeof provider !== "string" || typeof mode !== "string") return;
  const estimatedUsd =
    typeof input.sponsorship.estimatedUsd === "number" ? input.sponsorship.estimatedUsd : undefined;
  if (input.status === "reserved") {
    if (estimatedUsd === undefined) return "Gas sponsorship estimate is unavailable";
    return reserveSponsoredGasEvent({
      tenantId: input.tenantId,
      agentId: input.agentId,
      txId: input.txId,
      chainFamily: "evm",
      chainId: input.chainId,
      caip2: input.caip2,
      provider,
      mode,
      reservedUsd: estimatedUsd,
      metadata: { actionType: input.actionType },
    });
  }
  await recordSponsoredGasEvent({
    tenantId: input.tenantId,
    agentId: input.agentId,
    txId: input.txId,
    chainFamily: "evm",
    chainId: input.chainId,
    caip2: input.caip2,
    provider,
    mode,
    status: input.status ?? (input.txHash ? "submitted" : "reserved"),
    reservedUsd: input.status === "failed" ? 0 : estimatedUsd,
    actualUsd: input.status === "failed" ? 0 : undefined,
    txHash: input.txHash,
    metadata: { actionType: input.actionType },
  });
}

function transferResponseStatus(
  status: string,
):
  | "pending_approval"
  | "rejected"
  | "signed"
  | "broadcast"
  | "confirmed"
  | "failed"
  | "outcome_unknown"
  | "retired" {
  if (status === "pending") return "pending_approval";
  if (status === "rejected") return "rejected";
  if (status === "broadcast") return "broadcast";
  if (status === "confirmed") return "confirmed";
  if (status === "failed") return "failed";
  if (status === "outcome_unknown") return "outcome_unknown";
  if (status === "retired") return "retired";
  return "signed";
}

function transferActionResponseFromTransaction(row: typeof transactions.$inferSelect) {
  const payload = getTransferActionPayload(row.actionPayload);
  return transferActionResponse({
    actionId: row.id,
    status: transferResponseStatus(row.status),
    chainId: row.chainId,
    to: payload?.recipient ?? row.toAddress,
    value: payload?.amount ?? row.value,
    token: payload?.token ?? "native",
    txHash: row.txHash ?? undefined,
    sponsorship: payload?.sponsorship,
    policyResults: row.policyResults ?? undefined,
  });
}

async function findActionByReferenceId(
  agentId: string,
  actionType: string,
  referenceId: string | undefined,
) {
  if (!referenceId) return null;
  const [existing] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.agentId, agentId),
        eq(transactions.actionType, actionType),
        sql`(${transactions.actionPayload}->>'referenceId' = ${referenceId} or ${transactions.actionPayload}->>'reference_id' = ${referenceId})`,
      ),
    )
    .limit(1);
  return existing ?? null;
}

async function findActionByIdempotency(agentId: string, actionType: string, keyDigest: string) {
  const [existing] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.agentId, agentId),
        eq(transactions.actionType, actionType),
        sql`${transactions.actionPayload}->>'idempotencyKeyDigest' = ${keyDigest}`,
      ),
    )
    .limit(1);
  return existing ?? null;
}

function requireBroadcastActionIdempotency(
  c: Context<{ Variables: AppVariables }>,
  broadcast: boolean,
  actionLabel: string,
): Response | null {
  if (!broadcast) return null;
  const key = c.req.header("Idempotency-Key");
  if (isNonEmptyString(key) && /^[\x21-\x7e]{8,255}$/.test(key)) return null;
  return c.json<ApiResponse>(
    {
      ok: false,
      error: key
        ? "Invalid Idempotency-Key header"
        : `${actionLabel} require an Idempotency-Key header`,
    },
    400,
  );
}

function getSendCallsActionPayload(payload: unknown): {
  type: "send_calls";
  broadcast: boolean;
  totalValue?: string;
  referenceId?: string;
} | null {
  if (!payload || typeof payload !== "object") return null;
  const value = payload as Record<string, unknown>;
  if (value.type !== "send_calls") return null;
  return {
    type: "send_calls",
    broadcast: value.broadcast !== false,
    totalValue: typeof value.totalValue === "string" ? value.totalValue : undefined,
    referenceId: actionReferenceId(value) ?? undefined,
  };
}

/**
 * Raised when a stored transaction action contains a present field with the
 * wrong type or range. The approval replay path converts it into a fail-closed
 * 409 and a malformed_transaction_action_payload audit.
 */
class TransactionActionPayloadValidationError extends Error {
  constructor(
    message: string,
    readonly field: string,
  ) {
    super(message);
    this.name = "TransactionActionPayloadValidationError";
  }
}

/**
 * STRICT validator for a stored `transaction` action payload.
 *
 * Returns null ONLY when the payload is not a transaction-typed action (so
 * transfer/send_calls actions flow past unaffected). For a transaction-typed
 * payload every present optional field is validated to its exact contract and a
 * violation THROWS TransactionActionPayloadValidationError rather than being
 * silently coerced/dropped. This keeps the replay digest an honest reflection
 * of the approved caller intent.
 */
function getTransactionActionPayload(payload: unknown): {
  type: "transaction";
  broadcast: boolean;
  referenceId?: string;
  nonce?: number;
  gasLimit?: string;
  venue?: string;
  walletAddress?: string;
} | null {
  if (!payload || typeof payload !== "object") return null;
  const value = payload as Record<string, unknown>;
  if (value.type !== "transaction") return null;

  // broadcast is required; an ambiguous value must never imply execution.
  if (typeof value.broadcast !== "boolean") {
    throw new TransactionActionPayloadValidationError(
      "transaction action payload 'broadcast' must be a boolean",
      "broadcast",
    );
  }

  // nonce is optional, but a present value (including null) must be a
  // non-negative safe integer. Object.hasOwn distinguishes absence from an
  // adversarial present-null value.
  let nonce: number | undefined;
  if (Object.hasOwn(value, "nonce")) {
    if (typeof value.nonce !== "number" || !Number.isSafeInteger(value.nonce) || value.nonce < 0) {
      throw new TransactionActionPayloadValidationError(
        "transaction action payload 'nonce' must be a non-negative safe integer",
        "nonce",
      );
    }
    nonce = value.nonce;
  }

  // gasLimit is optional, but a present value (including null) must be a
  // decimal uint string such as "65000".
  let gasLimit: string | undefined;
  if (Object.hasOwn(value, "gasLimit")) {
    if (!isUint256DecimalString(value.gasLimit)) {
      throw new TransactionActionPayloadValidationError(
        "transaction action payload 'gasLimit' must be a decimal uint string",
        "gasLimit",
      );
    }
    gasLimit = value.gasLimit;
  }

  // venue and walletAddress are optional, but present values must be strings.
  let venue: string | undefined;
  if (Object.hasOwn(value, "venue")) {
    if (typeof value.venue !== "string") {
      throw new TransactionActionPayloadValidationError(
        "transaction action payload 'venue' must be a string",
        "venue",
      );
    }
    venue = value.venue;
  }

  let walletAddress: string | undefined;
  if (Object.hasOwn(value, "walletAddress")) {
    if (typeof value.walletAddress !== "string") {
      throw new TransactionActionPayloadValidationError(
        "transaction action payload 'walletAddress' must be a string",
        "walletAddress",
      );
    }
    walletAddress = value.walletAddress;
  }

  return {
    type: "transaction",
    broadcast: value.broadcast,
    referenceId: actionReferenceId(value) ?? undefined,
    nonce,
    gasLimit,
    venue,
    walletAddress,
  };
}

type TransactionLifecycleEventType =
  | "transaction.broadcasted"
  | "transaction.confirmed"
  | "transaction.execution_reverted"
  | "transaction.replaced"
  | "transaction.failed"
  | "transaction.provider_error"
  | "transaction.still_pending";

type WalletFundsEventType = "wallet.funds_deposited" | "wallet.funds_withdrawn";

type TransactionLifecycleUpdateEventType = TransactionLifecycleEventType | WalletFundsEventType;

const TRANSACTION_LIFECYCLE_EVENTS = new Set<TransactionLifecycleUpdateEventType>([
  "transaction.broadcasted",
  "transaction.confirmed",
  "transaction.execution_reverted",
  "transaction.replaced",
  "transaction.failed",
  "transaction.provider_error",
  "transaction.still_pending",
  "wallet.funds_deposited",
  "wallet.funds_withdrawn",
]);

function isTransactionLifecycleEvent(value: unknown): value is TransactionLifecycleUpdateEventType {
  return (
    typeof value === "string" &&
    TRANSACTION_LIFECYCLE_EVENTS.has(value as TransactionLifecycleUpdateEventType)
  );
}

function dispatchTransactionLifecycleWebhook(
  tenantId: string,
  agentId: string,
  type: TransactionLifecycleEventType,
  payload: {
    txId: string;
    txHash?: string | null;
    previousTxHash?: string | null;
    replacementTxHash?: string | null;
    chainId?: number;
    status?: string;
    reason?: string;
    error?: string;
    provider?: string;
    blockNumber?: string | number;
    confirmations?: number;
    referenceId?: string | null;
    transactionRequest?: Record<string, unknown> | null;
  },
): void {
  const caip2 = payload.chainId
    ? (toCaip2(payload.chainId) ?? `eip155:${payload.chainId}`)
    : undefined;
  dispatchWebhook(tenantId, agentId, type, {
    txId: payload.txId,
    wallet_id: agentId,
    transaction_id: payload.txId,
    ...(payload.txHash ? { txHash: payload.txHash } : {}),
    ...(payload.txHash ? { transaction_hash: payload.txHash } : {}),
    ...(payload.previousTxHash ? { previousTxHash: payload.previousTxHash } : {}),
    ...(payload.replacementTxHash ? { replacementTxHash: payload.replacementTxHash } : {}),
    ...(payload.chainId ? { chainId: payload.chainId } : {}),
    ...(caip2 ? { caip2 } : {}),
    ...(payload.status ? { status: payload.status } : {}),
    ...(payload.reason ? { reason: payload.reason } : {}),
    ...(payload.error ? { error: payload.error } : {}),
    ...(payload.provider ? { provider: payload.provider } : {}),
    ...(payload.blockNumber !== undefined ? { blockNumber: payload.blockNumber } : {}),
    ...(payload.confirmations !== undefined ? { confirmations: payload.confirmations } : {}),
    ...(payload.referenceId ? { reference_id: payload.referenceId } : {}),
    ...(payload.transactionRequest ? { transaction_request: payload.transactionRequest } : {}),
  });
}

function dispatchWalletFundsWebhook(
  tenantId: string,
  agentId: string,
  type: WalletFundsEventType,
  row: typeof transactions.$inferSelect,
  payload: {
    txHash?: string | null;
    walletAddress?: string | null;
    amount?: string | null;
    asset?: Record<string, unknown> | null;
    sender?: string | null;
    recipient?: string | null;
    blockNumber?: string | number;
    confirmations?: number;
    referenceId?: string | null;
  },
): void {
  const caip2 = toCaip2(row.chainId) ?? `eip155:${row.chainId}`;
  const walletAddress = payload.walletAddress ?? null;
  const defaultSender = type === "wallet.funds_withdrawn" ? walletAddress : undefined;
  const defaultRecipient = type === "wallet.funds_deposited" ? walletAddress : row.toAddress;
  dispatchWebhook(tenantId, agentId, type, {
    wallet_id: agentId,
    transaction_id: row.id,
    ...(payload.txHash ? { txHash: payload.txHash, transaction_hash: payload.txHash } : {}),
    caip2,
    asset: payload.asset ?? { type: "native-token", address: null },
    amount: payload.amount ?? row.value,
    ...((payload.sender ?? defaultSender) ? { sender: payload.sender ?? defaultSender } : {}),
    ...((payload.recipient ?? defaultRecipient)
      ? { recipient: payload.recipient ?? defaultRecipient }
      : {}),
    ...(payload.blockNumber !== undefined ? { block: { number: payload.blockNumber } } : {}),
    ...(payload.confirmations !== undefined ? { confirmations: payload.confirmations } : {}),
    ...(payload.referenceId ? { reference_id: payload.referenceId } : {}),
  });
}

function actionReferenceId(payload: unknown): string | null {
  if (!payload || typeof payload !== "object") return null;
  const value = payload as Record<string, unknown>;
  const referenceId = value.referenceId ?? value.reference_id;
  return typeof referenceId === "string" && referenceId.trim() ? referenceId : null;
}

function intentActionType(actionType: string | null | undefined): string {
  if (actionType === "transfer") return "wallet_action.transfer";
  if (actionType === "send_calls") return "wallet_action.send_calls";
  if (actionType === "user_operation") return "user_operation";
  if (actionType === "authorization") return "eip7702_authorization";
  return "transaction";
}

function dispatchIntentWebhook(
  tenantId: string,
  agentId: string,
  type:
    | "intent.created"
    | "intent.authorized"
    | "intent.executed"
    | "intent.failed"
    | "intent.rejected",
  payload: {
    intentId: string;
    actionType?: string | null;
    status: "pending" | "authorized" | "executed" | "failed" | "rejected";
    txHash?: string;
    signedTx?: string;
    error?: string;
    reason?: string;
    referenceId?: string | null;
    policyResults?: unknown;
  },
): void {
  dispatchWebhook(tenantId, agentId, type, {
    intent_id: payload.intentId,
    txId: payload.intentId,
    transaction_id: payload.intentId,
    wallet_id: agentId,
    action_type: intentActionType(payload.actionType),
    status: payload.status,
    ...(payload.txHash ? { txHash: payload.txHash, transaction_hash: payload.txHash } : {}),
    ...(payload.signedTx ? { signed_tx: payload.signedTx } : {}),
    ...(payload.error ? { error: payload.error } : {}),
    ...(payload.reason ? { reason: payload.reason } : {}),
    ...(payload.referenceId ? { reference_id: payload.referenceId } : {}),
    ...(payload.policyResults ? { policy_results: payload.policyResults } : {}),
  });
}

function transactionRequestPayload(row: typeof transactions.$inferSelect): Record<string, unknown> {
  return {
    to: row.toAddress,
    value: row.value,
    data: row.data ?? "0x",
    chainId: row.chainId,
    ...(row.txHash ? { transaction_hash: row.txHash } : {}),
  };
}

function userOperationEventPayload(
  agentId: string,
  row: typeof transactions.$inferSelect,
  payload: {
    txHash?: string | null;
    status: "completed" | "failed";
    error?: string;
    blockNumber?: string | number;
    confirmations?: number;
  },
): Record<string, unknown> | null {
  if (row.actionType !== "user_operation" || !row.actionPayload) return null;
  const actionPayload = row.actionPayload as Record<string, unknown>;
  const userOperationHash = actionPayload.userOperationHash;
  if (typeof userOperationHash !== "string" || !userOperationHash) return null;
  const caip2 = toCaip2(row.chainId) ?? `eip155:${row.chainId}`;
  return {
    wallet_id: agentId,
    transaction_id: row.id,
    user_operation_hash: userOperationHash,
    caip2,
    status: payload.status,
    ...(typeof actionPayload.entryPoint === "string"
      ? { entry_point: actionPayload.entryPoint }
      : {}),
    ...(typeof actionPayload.sender === "string" ? { sender: actionPayload.sender } : {}),
    ...(payload.txHash ? { transaction_hash: payload.txHash } : {}),
    ...(payload.error ? { error: payload.error } : {}),
    ...(payload.blockNumber !== undefined ? { blockNumber: payload.blockNumber } : {}),
    ...(payload.confirmations !== undefined ? { confirmations: payload.confirmations } : {}),
  };
}

function toTransactionResponse(row: typeof transactions.$inferSelect) {
  return {
    ...toTxRecord(row),
    actionType: row.actionType ?? null,
    actionPayload: row.actionPayload ?? null,
  };
}

function hasCalldata(value: unknown): boolean {
  return typeof value === "string" && value.trim() !== "" && value.trim().toLowerCase() !== "0x";
}

function executionAuthorizationErrorResponse(
  c: Context<{ Variables: AppVariables }>,
  error: unknown,
): Response | null {
  if (!(error instanceof GovernedVaultError)) return null;
  const status = error.code === "authorization_rejected" ? 403 : 500;
  return c.json<ApiResponse>({ ok: false, error: error.message }, status);
}

function externalBroadcastOutcomeUnknownResponse(
  c: Context<{ Variables: AppVariables }>,
  error: unknown,
  txId?: string,
): Response | null {
  if (!(error instanceof ExternalBroadcastOutcomeUnknownError)) return null;
  return c.json<
    ApiResponse<{ code: string; txId?: string; txHash: string; reconciliationRequired: true }>
  >(
    {
      ok: false,
      error: "Broadcast outcome is unknown; reconcile the transaction hash before retrying",
      data: {
        code: error.code,
        ...(txId ? { txId } : {}),
        txHash: error.transactionHash,
        reconciliationRequired: true,
      },
    },
    202,
  );
}

// Fail-closed handler for the TOCTOU backend-binding guard.
//
// `BackendBindingMismatchError` is thrown at the vault signing boundary
// (Vault.signTransaction) AFTER the gateway authorization has been minted and
// consumed, when the wallet's custody backend has flipped from the
// gateway-supported "local-vault" to "third-party-custody" between the gateway's
// resolveExecutionBackend precheck and the raw sign. It is NOT a
// GovernedVaultError, so without this explicit handler it would fall through to
// the generic 500 path with no specific audit. Here we write a dedicated
// rejection audit event (matching the vault.execution_authorization.rejected
// taxonomy, reason `backend_binding_mismatch`) and return the same 409
// fail-closed shape the earlier gateway precheck uses, so the two custody-
// mismatch rejection points are indistinguishable to the caller.
//
// Returns null (does NOT swallow) for any other error so the outer catch keeps
// its existing handling for GovernedVaultError / RPC / generic failures.
async function backendBindingMismatchResponse(
  c: Context<{ Variables: AppVariables }>,
  error: unknown,
  context: {
    tenantId: string;
    agentId: string;
    txId?: string;
    authorizationId?: string;
    chainId?: number;
  },
): Promise<Response | null> {
  if (!(error instanceof BackendBindingMismatchError)) return null;
  await writeVaultAudit(c, {
    tenantId: context.tenantId,
    actorType: "agent",
    actorId: context.agentId,
    action: "vault.execution_authorization.rejected",
    resourceType: context.authorizationId ? "execution_authorization" : "transaction",
    resourceId: context.authorizationId ?? context.txId ?? context.agentId,
    metadata: {
      agentId: context.agentId,
      reason: error.code,
      expectedBackend: error.expectedBackend,
      resolvedBackend: error.resolvedBackend,
      ...(context.txId ? { txId: context.txId } : {}),
      ...(context.authorizationId ? { authorizationId: context.authorizationId } : {}),
      ...(context.chainId !== undefined ? { chainId: context.chainId } : {}),
    },
  });
  return c.json<ApiResponse<{ code: string }>>(
    {
      ok: false,
      error:
        error.code === "backend_identity_mismatch"
          ? "The external custody provider, key, or address changed after authorization. Resubmit the transaction."
          : "The wallet custody backend changed after authorization. Resubmit the transaction.",
      data: { code: error.code },
    },
    409,
  );
}

function isHex(value: unknown): value is `0x${string}` {
  return typeof value === "string" && /^0x[0-9a-fA-F]*$/.test(value);
}

function encodeErc20TransferCalldata(recipient: string, amount: string): string {
  const normalizedRecipient = recipient.toLowerCase().replace(/^0x/, "");
  const encodedRecipient = normalizedRecipient.padStart(64, "0");
  const encodedAmount = BigInt(amount).toString(16).padStart(64, "0");
  return `0xa9059cbb${encodedRecipient}${encodedAmount}`;
}

function erc20TransferPolicyPrecheck(
  policySet: Array<{ id: string; type: string; enabled: boolean; config: unknown }>,
  token: string,
): PolicyResult | null {
  const selector = "0xa9059cbb";
  const target = token.toLowerCase();
  for (const policy of policySet) {
    if (policy.type !== "contract-allowlist" || !policy.enabled) continue;
    const config = policy.config;
    if (!config || typeof config !== "object" || !("contracts" in config)) continue;
    const contracts = (config as { contracts?: unknown }).contracts;
    if (!Array.isArray(contracts)) continue;
    for (const entry of contracts) {
      if (!entry || typeof entry !== "object") continue;
      const contract = entry as {
        address?: unknown;
        selectors?: unknown;
        constraints?: unknown;
      };
      if (typeof contract.address !== "string" || contract.address.toLowerCase() !== target) {
        continue;
      }
      if (
        !Array.isArray(contract.selectors) ||
        !contract.selectors.some(
          (allowed) => typeof allowed === "string" && allowed.toLowerCase() === selector,
        )
      ) {
        continue;
      }
      const constraints =
        contract.constraints && typeof contract.constraints === "object"
          ? (contract.constraints as Record<string, unknown>)
          : {};
      const constraint = constraints[selector] ?? constraints[selector.toUpperCase()];
      if (!constraint || typeof constraint !== "object") {
        return {
          policyId: policy.id,
          type: policy.type,
          passed: false,
          reason: "ERC20 transfer selector requires recipient and maxAmount constraints",
        };
      }
      const typedConstraint = constraint as Record<string, unknown>;
      const hasRecipientConstraint =
        Array.isArray(typedConstraint.recipientAllowlist) ||
        Array.isArray(typedConstraint.recipientBlocklist);
      if (typeof typedConstraint.maxAmount !== "string" || !hasRecipientConstraint) {
        return {
          policyId: policy.id,
          type: policy.type,
          passed: false,
          reason: "ERC20 transfer selector requires recipient and maxAmount constraints",
        };
      }
      return null;
    }
  }
  return {
    policyId: "erc20-transfer-contract-allowlist-required",
    type: "contract-allowlist",
    passed: false,
    reason:
      "ERC20 transfer actions require an enabled contract-allowlist policy for the token transfer selector",
  };
}

function splTransferPolicyPrecheck(
  policySet: Array<{ id: string; type: string; enabled: boolean; config: unknown }>,
  recipient: string,
  mint: string,
): PolicyResult | null {
  for (const policy of policySet) {
    if (policy.type !== "approved-addresses" || !policy.enabled) continue;
    const config = policy.config;
    if (!config || typeof config !== "object") continue;
    const typedConfig = config as { addresses?: unknown; mode?: unknown };
    if (typedConfig.mode !== "whitelist" || !Array.isArray(typedConfig.addresses)) continue;
    const addresses = typedConfig.addresses.filter(
      (address): address is string => typeof address === "string",
    );
    if (addresses.includes(recipient) && addresses.includes(mint)) {
      return null;
    }
  }
  return {
    policyId: "spl-transfer-mint-recipient-allowlist-required",
    type: "approved-addresses",
    passed: false,
    reason:
      "SPL transfer actions require an enabled approved-addresses whitelist policy containing both the recipient and token mint",
  };
}

function isBytes32Hex(value: unknown): value is `0x${string}` {
  return typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value);
}

function isBitcoinPsbtBase64(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_BITCOIN_PSBT_BASE64_LENGTH &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(value)
  );
}

function maxBitcoinPsbtFeeSats(): bigint {
  const configured = runtimeCustodyValue("STEWARD_MAX_BITCOIN_PSBT_FEE_SATS");
  if (configured && /^\d+$/.test(configured)) return BigInt(configured);
  return DEFAULT_MAX_BITCOIN_PSBT_FEE_SATS;
}

/** Default Monero fee ceiling: 0.1 XMR — far above any sane network fee. */
const DEFAULT_MAX_MONERO_FEE_PICONERO = 100_000_000_000n;

function maxMoneroFeePiconero(): bigint {
  const configured = runtimeCustodyValue("STEWARD_MAX_MONERO_FEE_PICONERO");
  if (configured && /^\d+$/.test(configured)) return BigInt(configured);
  return DEFAULT_MAX_MONERO_FEE_PICONERO;
}

/** Positive uint64 decimal string (piconero). */
function isPiconeroAmountString(value: unknown): value is string {
  if (typeof value !== "string" || !/^[0-9]{1,20}$/.test(value)) return false;
  const amount = BigInt(value);
  return amount > 0n && amount <= 2n ** 64n - 1n;
}

type MoneroRecoveryPayload = {
  type: "monero_transfer";
  recoveryVersion: 1;
  idempotencyKeyDigest: string;
  requestFingerprint: string;
  txMetadataDigest: string;
  relayState: "prepared" | "outcome_unknown" | "broadcast" | "confirmed" | "failed";
  walletScope: string;
  walletAddress: string;
  network: "mainnet" | "stagenet";
  destinations: Array<{ address: string; amountPiconero: string }>;
  destinationTotalPiconero: string;
  feePiconero: string;
  totalPiconero: string;
  priority: number;
  referenceId: string | null;
  recoveryEffectsState?: "pending" | "processing" | "complete";
  recoveryEffectsToken?: string;
  recoveryEffectsLeaseUntil?: string;
  recoveryEffectsCompletedAt?: string;
};

function digestMoneroValue(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function moneroRequestFingerprint(input: {
  walletScope: string;
  destinations: Array<{ address: string; amountPiconero: string }>;
  priority: number;
}): string {
  return digestMoneroValue(canonicalJsonStringify(input));
}

function readMoneroRecoveryPayload(value: unknown): MoneroRecoveryPayload | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const payload = value as Record<string, unknown>;
  if (
    payload.type !== "monero_transfer" ||
    payload.recoveryVersion !== 1 ||
    typeof payload.idempotencyKeyDigest !== "string" ||
    !/^[0-9a-f]{64}$/.test(payload.idempotencyKeyDigest) ||
    typeof payload.requestFingerprint !== "string" ||
    !/^[0-9a-f]{64}$/.test(payload.requestFingerprint) ||
    typeof payload.txMetadataDigest !== "string" ||
    !/^[0-9a-f]{64}$/.test(payload.txMetadataDigest) ||
    !["prepared", "outcome_unknown", "broadcast", "confirmed", "failed"].includes(
      String(payload.relayState),
    ) ||
    typeof payload.walletScope !== "string" ||
    typeof payload.walletAddress !== "string" ||
    (payload.network !== "mainnet" && payload.network !== "stagenet") ||
    !Array.isArray(payload.destinations) ||
    typeof payload.destinationTotalPiconero !== "string" ||
    typeof payload.feePiconero !== "string" ||
    typeof payload.totalPiconero !== "string" ||
    typeof payload.priority !== "number" ||
    !(payload.referenceId === null || typeof payload.referenceId === "string")
  ) {
    return null;
  }
  const destinations: Array<{ address: string; amountPiconero: string }> = [];
  for (const destination of payload.destinations) {
    if (!destination || typeof destination !== "object" || Array.isArray(destination)) return null;
    const entry = destination as Record<string, unknown>;
    if (typeof entry.address !== "string" || !isPiconeroAmountString(entry.amountPiconero)) {
      return null;
    }
    destinations.push({ address: entry.address, amountPiconero: entry.amountPiconero });
  }
  return {
    type: "monero_transfer",
    recoveryVersion: 1,
    idempotencyKeyDigest: payload.idempotencyKeyDigest,
    requestFingerprint: payload.requestFingerprint,
    txMetadataDigest: payload.txMetadataDigest,
    relayState: payload.relayState as MoneroRecoveryPayload["relayState"],
    walletScope: payload.walletScope,
    walletAddress: payload.walletAddress,
    network: payload.network,
    destinations,
    destinationTotalPiconero: payload.destinationTotalPiconero,
    feePiconero: payload.feePiconero,
    totalPiconero: payload.totalPiconero,
    priority: payload.priority,
    referenceId: payload.referenceId,
    ...(payload.recoveryEffectsState === "pending" ||
    payload.recoveryEffectsState === "processing" ||
    payload.recoveryEffectsState === "complete"
      ? { recoveryEffectsState: payload.recoveryEffectsState }
      : {}),
    ...(typeof payload.recoveryEffectsToken === "string"
      ? { recoveryEffectsToken: payload.recoveryEffectsToken }
      : {}),
    ...(typeof payload.recoveryEffectsLeaseUntil === "string"
      ? { recoveryEffectsLeaseUntil: payload.recoveryEffectsLeaseUntil }
      : {}),
    ...(typeof payload.recoveryEffectsCompletedAt === "string"
      ? { recoveryEffectsCompletedAt: payload.recoveryEffectsCompletedAt }
      : {}),
  };
}

async function findMoneroActionByIdempotency(agentId: string, keyDigest: string) {
  const rows = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.agentId, agentId),
        eq(transactions.actionType, "monero_transfer"),
        sql`${transactions.actionPayload}->>'idempotencyKeyDigest' = ${keyDigest}`,
      ),
    )
    .limit(2);
  if (rows.length > 1) throw new Error("Duplicate Monero idempotency anchors");
  return rows[0] ?? null;
}

async function moneroRecoveryResponse(
  c: Context<{ Variables: AppVariables }>,
  row: typeof transactions.$inferSelect,
  expectedFingerprint: string,
): Promise<Response> {
  const payload = readMoneroRecoveryPayload(row.actionPayload);
  if (!payload) {
    return c.json<ApiResponse>({ ok: false, error: "Monero recovery anchor is malformed" }, 409);
  }
  if (payload.requestFingerprint !== expectedFingerprint) {
    return c.json<ApiResponse>(
      { ok: false, error: "Idempotency-Key is already bound to a different Monero transfer" },
      409,
    );
  }
  const data = {
    transactionId: row.id,
    txHash: row.txHash,
    status: row.status,
    feePiconero: payload.feePiconero,
    amountPiconero: payload.destinationTotalPiconero,
    totalPiconero: payload.totalPiconero,
    walletScope: payload.walletScope,
    walletAddress: payload.walletAddress,
    network: payload.network,
    deduplicated: true,
  };
  if (row.status === "broadcast" || row.status === "confirmed") {
    try {
      if (
        !(await completeMoneroRecoveryEffects({
          tenantId: c.get("tenantId"),
          agentId: row.agentId,
          txId: row.id,
          txHash: row.txHash ?? "",
        }))
      ) {
        return c.json<ApiResponse>(
          { ok: false, error: "Monero relay effects are pending retry", data },
          202,
        );
      }
    } catch (error) {
      console.error(
        `[Vault] Monero recovery effects retry failed for ${row.id}`,
        redactedThrownDiagnostics(error),
      );
      return c.json<ApiResponse>(
        { ok: false, error: "Monero relay effects are pending retry", data },
        202,
      );
    }
    return c.json<ApiResponse>({ ok: true, data });
  }
  if (row.status === "failed") {
    return c.json<ApiResponse>({ ok: false, error: "Monero relay was rejected", data }, 409);
  }
  return c.json<ApiResponse>(
    { ok: false, error: "Monero relay outcome is pending reconciliation", data },
    202,
  );
}

async function completeMoneroRecoveryEffects(input: {
  tenantId: string;
  agentId: string;
  txId: string;
  txHash: string;
}): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/.test(input.txHash)) return false;
  const [row] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.id, input.txId),
        eq(transactions.agentId, input.agentId),
        eq(transactions.actionType, "monero_transfer"),
        eq(transactions.txHash, input.txHash),
        inArray(transactions.status, ["broadcast", "confirmed"]),
      ),
    )
    .limit(1);
  if (!row) return false;
  const payload = readMoneroRecoveryPayload(row.actionPayload);
  if (!payload) return false;
  if (payload.recoveryEffectsState === "complete") return true;

  const claimToken = crypto.randomUUID();
  const claimLeaseUntil = new Date(Date.now() + 60_000).toISOString();
  const claimableBefore = new Date().toISOString();
  const [claimed] = await db
    .update(transactions)
    .set({
      actionPayload: sql`jsonb_set(jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"processing"'::jsonb), '{recoveryEffectsToken}', ${JSON.stringify(claimToken)}::jsonb), '{recoveryEffectsLeaseUntil}', ${JSON.stringify(claimLeaseUntil)}::jsonb)`,
    })
    .where(
      and(
        eq(transactions.id, input.txId),
        eq(transactions.agentId, input.agentId),
        eq(transactions.txHash, input.txHash),
        eq(transactions.status, row.status),
        sql`(
          coalesce(${transactions.actionPayload}->>'recoveryEffectsState', 'pending') = 'pending'
          or (
            ${transactions.actionPayload}->>'recoveryEffectsState' = 'processing'
            and coalesce(${transactions.actionPayload}->>'recoveryEffectsLeaseUntil', '') <= ${claimableBefore}
          )
        )`,
      ),
    )
    .returning({ id: transactions.id });
  if (!claimed) return false;

  try {
    if (isRedisConfigured() && !isRedisAvailable()) {
      throw new Error("Configured Redis accounting backend is unavailable");
    }
    const eventId = `monero:${input.txId}:${input.txHash}`;
    const occurredAt = row.signedAt ?? row.createdAt;
    if (isRedisAvailable()) {
      await recordVaultSpend(input.agentId, input.tenantId, row.value, row.chainId, {
        eventId,
        occurredAt,
        throwOnError: true,
      });
      await recordAggregationEvent({
        eventId,
        agentId: input.agentId,
        valueRaw: row.value,
        to: row.toAddress,
        chainId: row.chainId,
        timestamp: occurredAt.getTime(),
      });
    }
    await dispatchWebhookDurably(
      input.tenantId,
      input.agentId,
      "tx_signed",
      {
        transactionId: input.txId,
        chainId: row.chainId,
        caip2: toCaip2(row.chainId),
        txHash: input.txHash,
        to: row.toAddress,
        value: row.value,
        actionType: "monero_transfer",
      },
      eventId,
    );
    return await withTenantAuditedTransaction(
      input.tenantId,
      async (rawTx, appendRequiredAudit) => {
        const tx = rawTx as typeof db;
        const [completed] = await tx
          .update(transactions)
          .set({
            actionPayload: sql`jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"complete"'::jsonb), '{recoveryEffectsCompletedAt}', ${JSON.stringify(new Date().toISOString())}::jsonb) - 'recoveryEffectsToken' - 'recoveryEffectsLeaseUntil'`,
          })
          .where(
            and(
              eq(transactions.id, input.txId),
              eq(transactions.agentId, input.agentId),
              eq(transactions.txHash, input.txHash),
              sql`${transactions.actionPayload}->>'recoveryEffectsToken' = ${claimToken}`,
            ),
          )
          .returning({ id: transactions.id });
        if (!completed) return false;
        await appendRequiredAudit({
          tenantId: input.tenantId,
          actorType: "system",
          actorId: "monero-recovery",
          action: "vault.monero_transfer.effects_completed",
          resourceType: "transaction",
          resourceId: input.txId,
          metadata: { txHash: input.txHash, status: row.status },
        });
        return true;
      },
    );
  } catch (error) {
    await db
      .update(transactions)
      .set({
        actionPayload: sql`jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"pending"'::jsonb) - 'recoveryEffectsToken' - 'recoveryEffectsLeaseUntil'`,
      })
      .where(
        and(
          eq(transactions.id, input.txId),
          sql`${transactions.actionPayload}->>'recoveryEffectsToken' = ${claimToken}`,
        ),
      );
    throw error;
  }
}

/**
 * Maps Monero vault failures to their HTTP shape: 423 for signing freezes,
 * 503 when the wallet-rpc backend is not configured (fail closed, e.g. the
 * Workers deployment), 404 for unknown wallet scopes. Returns null so callers
 * fall through to their own handling otherwise.
 */
function moneroErrorResponse(
  c: Context<{ Variables: AppVariables }>,
  error: unknown,
): Response | null {
  const frozen = frozenSigningResponse(c, error);
  if (frozen) return frozen;
  if (
    error instanceof MoneroNotConfiguredError ||
    (error instanceof Error && error.name === "MoneroNotConfiguredError")
  ) {
    return c.json<ApiResponse>({ ok: false, error: error.message }, 503);
  }
  const raw = error instanceof Error ? error.message : String(error);
  if (raw.includes("No signing key found")) {
    return c.json<ApiResponse>({ ok: false, error: "Monero wallet not found for this scope" }, 404);
  }
  if (raw.includes("Monero wallet scope must look like")) {
    return c.json<ApiResponse>(
      { ok: false, error: "walletScope must look like monero:<network>:<account>" },
      400,
    );
  }
  return null;
}

function parseBigIntString(value: unknown): bigint | null {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (!isUint256DecimalString(value)) return null;
  return BigInt(value);
}

function parseUserOperation(body: unknown): UnpackedUserOperationFields | string {
  if (!body || typeof body !== "object") return "userOperation is required";
  const value = body as Record<string, unknown>;
  if (!isValidAddress(value.sender)) return "userOperation.sender must be an Ethereum address";
  if (!isHex(value.callData)) return "userOperation.callData must be hex";
  if (value.initCode !== undefined && !isHex(value.initCode)) {
    return "userOperation.initCode must be hex";
  }
  if (value.paymasterAndData !== undefined && !isHex(value.paymasterAndData)) {
    return "userOperation.paymasterAndData must be hex";
  }

  const nonce = parseBigIntString(value.nonce);
  const verificationGasLimit = parseBigIntString(value.verificationGasLimit);
  const callGasLimit = parseBigIntString(value.callGasLimit);
  const preVerificationGas = parseBigIntString(value.preVerificationGas);
  const maxPriorityFeePerGas = parseBigIntString(value.maxPriorityFeePerGas);
  const maxFeePerGas = parseBigIntString(value.maxFeePerGas);
  if (
    nonce === null ||
    verificationGasLimit === null ||
    callGasLimit === null ||
    preVerificationGas === null ||
    maxPriorityFeePerGas === null ||
    maxFeePerGas === null
  ) {
    return "userOperation gas, fee, and nonce fields must be non-negative decimal strings";
  }

  return {
    sender: value.sender as `0x${string}`,
    nonce,
    initCode: (value.initCode as `0x${string}` | undefined) ?? "0x",
    callData: value.callData,
    verificationGasLimit,
    callGasLimit,
    preVerificationGas,
    maxPriorityFeePerGas,
    maxFeePerGas,
    paymasterAndData: (value.paymasterAndData as `0x${string}` | undefined) ?? "0x",
  };
}

function looksLikeAuthMessage(message: string): boolean {
  const normalized = message.toLowerCase();
  return (
    normalized.includes("wants you to sign in with your ethereum account") ||
    normalized.includes("sign-in with ethereum") ||
    normalized.includes("siwe") ||
    normalized.includes("permit(") ||
    normalized.includes("permit2")
  );
}

function hasRecentSessionMfa(
  c: Context<{ Variables: AppVariables }>,
  maxAgeMs = DEFAULT_MFA_MAX_AGE_MS,
) {
  return isRecentMfaTimestamp(c.get("sessionMfaVerifiedAt"), maxAgeMs);
}

function hasTenantAdminSession(c: Context<{ Variables: AppVariables }>): boolean {
  const role = c.get("tenantRole");
  return c.get("authType") === "session-jwt" && (role === "owner" || role === "admin");
}

async function hasCurrentTenantAdminMembership(
  tenantId: string,
  userId: string | undefined,
): Promise<boolean> {
  if (!userId) return false;
  const [membership] = await db
    .select({ role: userTenants.role, deactivatedAt: users.deactivatedAt })
    .from(userTenants)
    .innerJoin(users, eq(users.id, userTenants.userId))
    .where(and(eq(userTenants.userId, userId), eq(userTenants.tenantId, tenantId)));
  return (
    (membership?.role === "owner" || membership?.role === "admin") &&
    membership.deactivatedAt === null
  );
}

type ApprovalPrincipal = {
  type: "user" | "signer" | "quorum" | "agent";
  id: string;
};

function approvalPrincipal(
  c: Context<{ Variables: AppVariables }>,
  agentId: string,
  auth?: SignerAuthorization,
): ApprovalPrincipal {
  if (auth?.authMode === "signer") return { type: "signer", id: auth.signerId };
  if (auth?.authMode === "quorum") return { type: "quorum", id: auth.quorumId };

  const userId = c.get("userId");
  const authType = c.get("authType");
  if (typeof userId === "string" && (authType === "session-jwt" || authType === "dashboard-jwt")) {
    return { type: "user", id: userId };
  }

  return { type: "agent", id: agentId };
}

function approvalQueueValues(
  c: Context<{ Variables: AppVariables }>,
  agentId: string,
  txId: string,
  auth?: SignerAuthorization,
) {
  const principal = approvalPrincipal(c, agentId, auth);
  return {
    id: crypto.randomUUID(),
    txId,
    agentId,
    status: "pending" as const,
    requestedByType: principal.type,
    requestedById: principal.id,
  };
}

function isSameApprovalPrincipal(
  row: { requestedByType: string | null; requestedById: string | null },
  principal: ApprovalPrincipal,
): boolean {
  return row.requestedByType === principal.type && row.requestedById === principal.id;
}

async function readTenantMfaPolicy(tenantId: string): Promise<TenantMfaPolicyConfig> {
  const [row] = await db
    .select({ authAbuseConfig: tenantConfigsTable.authAbuseConfig })
    .from(tenantConfigsTable)
    .where(eq(tenantConfigsTable.tenantId, tenantId));
  return (row?.authAbuseConfig as TenantAuthAbuseConfigWithMfa | undefined)?.mfa ?? {};
}

function tenantMfaMaxAgeMs(
  policy: TenantMfaPolicyConfig,
  action?: keyof NonNullable<TenantMfaPolicyConfig["requireFor"]>,
): number {
  const seconds = action
    ? (policy.maxAgeFor?.[action] ?? policy.maxAgeSeconds)
    : policy.maxAgeSeconds;
  return typeof seconds === "number" && Number.isFinite(seconds)
    ? Math.max(30, Math.min(3600, Math.floor(seconds))) * 1000
    : DEFAULT_MFA_MAX_AGE_MS;
}

function tenantMfaRequiredFor(
  policy: TenantMfaPolicyConfig,
  action: keyof NonNullable<TenantMfaPolicyConfig["requireFor"]>,
): boolean {
  return policy.requireFor?.[action] !== false;
}

function tenantMfaDisabledFor(
  policy: TenantMfaPolicyConfig,
  action: keyof NonNullable<TenantMfaPolicyConfig["disableFor"]>,
): boolean {
  return policy.disableFor?.[action] === true;
}

async function hasRecentTenantSessionMfa(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  action?: keyof NonNullable<TenantMfaPolicyConfig["requireFor"]>,
): Promise<boolean> {
  const policy = await readTenantMfaPolicy(tenantId);
  if (action && !tenantMfaRequiredFor(policy, action)) return true;
  return hasRecentSessionMfa(c, tenantMfaMaxAgeMs(policy, action));
}

function signerHasPermission(permissions: readonly string[], required: string): boolean {
  const family = required.includes("_") ? `${required.split("_")[0]}:*` : `${required}:*`;
  const aliases =
    required === "wallet_action_transfer"
      ? ["transfer"]
      : required === "wallet_action_send_calls"
        ? ["send_calls"]
        : [];
  return (
    permissions.includes("*") ||
    (required.startsWith("sign_") && permissions.includes("sign:*")) ||
    permissions.includes(required) ||
    aliases.some((permission) => permissions.includes(permission)) ||
    permissions.includes(family)
  );
}

type SignerAuthorization =
  | { authMode: "admin"; signerId: string | null }
  | { authMode: "signer"; signerId: string }
  | { authMode: "quorum"; quorumId: string; memberSignerIds: string[] };

const SIGNER_AUTH_REQUIRED_ERROR =
  "Signing requires owner/admin MFA (owner or admin session with recent MFA), or signer-bound X-Steward-Signer-Id and X-Steward-Signer-Secret headers";

function signerAuthAuditMetadata(auth: SignerAuthorization): Record<string, unknown> {
  if (auth.authMode === "quorum") {
    return {
      authMode: "quorum",
      quorumId: auth.quorumId,
      memberSignerIds: auth.memberSignerIds,
    };
  }
  return {
    authMode: auth.authMode,
    signerId: auth.signerId,
  };
}

function applySignerPolicyScope(
  c: Context<{ Variables: AppVariables }>,
  policyIds: readonly string[],
): void {
  const scopedPolicyIds = [...new Set(policyIds.filter((id) => typeof id === "string" && id))];
  if (scopedPolicyIds.length > 0) {
    c.set("agentPolicyIds", scopedPolicyIds);
  }
}

/**
 * Fail-closed guard for every direct (non-quorum) signing and key-mutation
 * route. A protected signer agent may only produce signatures through the
 * governed `/sign` -> M-of-N officer `/approve` path, so this runs BEFORE any
 * break-glass or compatibility flag is consulted: no flag combination can
 * re-open a direct path on a protected agent.
 *
 * Posture is only disclosed to callers already scoped to the agent. Callers
 * that fail the route's own access check fall through to that route's
 * existing denial, so responses for unprotected agents are unchanged.
 */
async function rejectProtectedAgentDirectAccess(
  c: Context<{ Variables: AppVariables }>,
  actionLabel: string,
  hasRouteAccess: (c: Context<{ Variables: AppVariables }>) => boolean = requireAgentAccess,
): Promise<Response | null> {
  if (!hasRouteAccess(c)) return null;
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  if (!tenantId || !agentId) return null;
  return rejectIfProtectedAgent(c, tenantId, agentId, actionLabel);
}

async function requireSignerPermission(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  agentId: string,
  requiredPermission: string,
): Promise<{ ok: true; auth: SignerAuthorization } | { ok: false; response: Response }> {
  const mfaPolicy = await readTenantMfaPolicy(tenantId);
  const vaultSigningRequiresMfa = tenantMfaRequiredFor(mfaPolicy, "vaultSigning");
  if (hasTenantAdminSession(c)) {
    if (
      !vaultSigningRequiresMfa ||
      hasRecentSessionMfa(c, tenantMfaMaxAgeMs(mfaPolicy, "vaultSigning"))
    ) {
      return { ok: true, auth: { authMode: "admin", signerId: c.get("userId") ?? null } };
    }
    return {
      ok: false,
      response: c.json<ApiResponse>(
        { ok: false, error: "Signing requires recent MFA verification" },
        403,
      ),
    };
  }

  const signerId = c.req.header("x-steward-signer-id")?.trim();
  const signerSecret = c.req.header("x-steward-signer-secret");
  const quorumId = c.req.header("x-steward-key-quorum-id")?.trim();
  if (quorumId) {
    if (mfaPolicy.allowKeyQuorumAutomation === false) {
      return {
        ok: false,
        response: c.json<ApiResponse>(
          { ok: false, error: "Tenant MFA policy disables key quorum automation" },
          403,
        ),
      };
    }
    const credentialsHeader = c.req.header("x-steward-key-quorum-credentials");
    if (!credentialsHeader) {
      return {
        ok: false,
        response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
      };
    }

    let credentials: Array<{ signerId: string; signerSecret: string }>;
    try {
      const parsed = JSON.parse(credentialsHeader) as unknown;
      if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > MAX_QUORUM_CREDENTIALS) {
        throw new Error("invalid quorum credential count");
      }
      credentials = parsed.map((credential) => {
        if (!credential || typeof credential !== "object") {
          throw new Error("invalid quorum credential");
        }
        const value = credential as Record<string, unknown>;
        if (typeof value.signerId !== "string" || !value.signerId.trim()) {
          throw new Error("invalid quorum signer id");
        }
        if (typeof value.signerSecret !== "string" || !value.signerSecret) {
          throw new Error("invalid quorum signer secret");
        }
        return {
          signerId: value.signerId.trim(),
          signerSecret: value.signerSecret,
        };
      });
    } catch {
      return {
        ok: false,
        response: c.json<ApiResponse>(
          { ok: false, error: "Invalid X-Steward-Key-Quorum-Credentials header" },
          400,
        ),
      };
    }

    const uniqueSignerIds = [...new Set(credentials.map((credential) => credential.signerId))];
    if (uniqueSignerIds.length !== credentials.length) {
      return {
        ok: false,
        response: c.json<ApiResponse>(
          { ok: false, error: "Key quorum credentials must use unique signer ids" },
          400,
        ),
      };
    }

    const [quorum] = await db
      .select()
      .from(agentKeyQuorums)
      .where(
        and(
          eq(agentKeyQuorums.id, quorumId),
          eq(agentKeyQuorums.tenantId, tenantId),
          eq(agentKeyQuorums.agentId, agentId),
        ),
      );
    if (!quorum || quorum.status !== "active") {
      return {
        ok: false,
        response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
      };
    }
    if (!signerHasPermission(quorum.permissions, requiredPermission)) {
      return {
        ok: false,
        response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
      };
    }

    const memberSet = new Set(quorum.memberSignerIds);
    if (uniqueSignerIds.some((id) => !memberSet.has(id))) {
      return {
        ok: false,
        response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
      };
    }
    if (uniqueSignerIds.length < quorum.threshold) {
      return {
        ok: false,
        response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
      };
    }

    const rows = await db
      .select()
      .from(agentSigners)
      .where(and(eq(agentSigners.tenantId, tenantId), eq(agentSigners.agentId, agentId)));
    const signersById = new Map(rows.map((row) => [row.id, row]));
    const now = new Date();
    const scopedPolicyIds: string[] = [];
    for (const credential of credentials) {
      const signer = signersById.get(credential.signerId);
      const credentialHash =
        signer?.metadata && typeof signer.metadata.credentialHash === "string"
          ? signer.metadata.credentialHash
          : null;
      if (
        !signer ||
        signer.status !== "active" ||
        !credentialHash ||
        !(await verifySignerCredential(credential.signerSecret, credentialHash))
      ) {
        return {
          ok: false,
          response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
        };
      }
      if (!signerHasPermission(signer.permissions, requiredPermission)) {
        return {
          ok: false,
          response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
        };
      }
      scopedPolicyIds.push(...signer.policyIds);
      await db
        .update(agentSigners)
        .set({
          metadata: {
            ...signer.metadata,
            credentialLastUsedAt: now.toISOString(),
          },
          updatedAt: now,
        })
        .where(eq(agentSigners.id, signer.id));
    }
    applySignerPolicyScope(c, scopedPolicyIds);

    return {
      ok: true,
      auth: { authMode: "quorum", quorumId: quorum.id, memberSignerIds: uniqueSignerIds },
    };
  }

  if (!signerId || !signerSecret) {
    return {
      ok: false,
      response: c.json<ApiResponse>(
        {
          ok: false,
          error: SIGNER_AUTH_REQUIRED_ERROR,
        },
        403,
      ),
    };
  }

  if (mfaPolicy.allowDelegatedSignerAutomation === false) {
    return {
      ok: false,
      response: c.json<ApiResponse>(
        { ok: false, error: "Tenant MFA policy disables delegated signer automation" },
        403,
      ),
    };
  }

  const [signer] = await db
    .select()
    .from(agentSigners)
    .where(
      and(
        eq(agentSigners.id, signerId),
        eq(agentSigners.tenantId, tenantId),
        eq(agentSigners.agentId, agentId),
      ),
    );
  const credentialHash =
    signer?.metadata && typeof signer.metadata.credentialHash === "string"
      ? signer.metadata.credentialHash
      : null;

  if (
    !signer ||
    signer.status !== "active" ||
    !credentialHash ||
    !(await verifySignerCredential(signerSecret, credentialHash))
  ) {
    return {
      ok: false,
      response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
    };
  }
  if (!signerHasPermission(signer.permissions, requiredPermission)) {
    return {
      ok: false,
      response: c.json<ApiResponse>({ ok: false, error: SIGNER_AUTH_REQUIRED_ERROR }, 403),
    };
  }

  await db
    .update(agentSigners)
    .set({
      metadata: {
        ...signer.metadata,
        credentialLastUsedAt: new Date().toISOString(),
      },
      updatedAt: new Date(),
    })
    .where(eq(agentSigners.id, signer.id));

  applySignerPolicyScope(c, signer.policyIds);

  return { ok: true, auth: { authMode: "signer", signerId: signer.id } };
}

const pgliteAgentSpendQueues = new Map<string, Promise<void>>();
let solanaRecoveryEffectsClaimHookForTests:
  | ((input: { txId: string; status: string; claimToken: string }) => Promise<void>)
  | null = null;

export function __setSolanaRecoveryEffectsClaimHookForTests(
  hook: typeof solanaRecoveryEffectsClaimHookForTests,
): () => void {
  const previous = solanaRecoveryEffectsClaimHookForTests;
  solanaRecoveryEffectsClaimHookForTests = hook;
  return () => {
    solanaRecoveryEffectsClaimHookForTests = previous;
  };
}

async function withAgentSpendLock<T>(agentId: string, fn: () => Promise<T>): Promise<T> {
  if (process.env.STEWARD_DB_MODE === "pglite" || process.env.STEWARD_PGLITE_MEMORY === "true") {
    return fn();
  }
  return db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${agentId}, 0))`);
    return fn();
  });
}

async function withAgentTransferSpendLock<T>(agentId: string, fn: () => Promise<T>): Promise<T> {
  if (process.env.STEWARD_DB_MODE !== "pglite" && process.env.STEWARD_PGLITE_MEMORY !== "true") {
    return withAgentSpendLock(agentId, fn);
  }
  const predecessor = pgliteAgentSpendQueues.get(agentId) ?? Promise.resolve();
  let release!: () => void;
  const owned = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = predecessor.catch(() => undefined).then(() => owned);
  pgliteAgentSpendQueues.set(agentId, tail);
  await predecessor.catch(() => undefined);
  try {
    return await fn();
  } finally {
    release();
    if (pgliteAgentSpendQueues.get(agentId) === tail) pgliteAgentSpendQueues.delete(agentId);
  }
}

/** A writer outside the protected claim family reached a claimed row. */
function protectedClaimOwnedResponse(c: Context<{ Variables: AppVariables }>): Response {
  return c.json(
    {
      ok: false,
      code: PROTECTED_CLAIM_OWNED,
      error:
        "Transaction belongs to a consumed protected proposal; only the protected claim path may change its outcome",
    },
    409,
  );
}

function accountingEffectsPendingResponse(
  c: Context<{ Variables: AppVariables }>,
  txId: string,
  status: string,
): Response {
  c.header("Retry-After", "1");
  return c.json<ApiResponse>(
    {
      ok: false,
      error:
        "Transaction completed, but durable accounting is still pending; retry the same request",
      data: { txId, status, accounting: "pending" },
    },
    // A terminal chain result exists, but the request is not settled until its
    // durable accounting effects complete. A 5xx is intentional here: the
    // global idempotency middleware releases (rather than caches) 5xx
    // reservations, so the same key can re-enter the recovery path without
    // ever resubmitting the external transaction.
    503,
  );
}

/**
 * Keep the agent parent row alive from the recovery checkpoint through the
 * irreversible Monero relay. Agent deletion takes FOR UPDATE on the same row,
 * so it cannot cascade the anchor while wallet-rpc may still submit it.
 */
async function withMoneroRelayLock<T>(
  agentId: string,
  fn: () => Promise<T>,
  onBackendForTests?: (pid: number) => void,
): Promise<T> {
  if (process.env.STEWARD_DB_MODE === "pglite" || process.env.STEWARD_PGLITE_MEMORY === "true") {
    return fn();
  }
  return db.transaction(async (tx) => {
    if (onBackendForTests) {
      const [backend] = await tx.execute(sql<{ pid: number }>`select pg_backend_pid()::int as pid`);
      if (!backend) throw new Error("Monero relay lock backend is unavailable");
      const backendPid = Number(backend.pid);
      if (!Number.isInteger(backendPid)) throw new Error("Monero relay lock backend is invalid");
      onBackendForTests(backendPid);
    }
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${agentId}, 0))`);
    const locked = await tx
      .select({ id: agents.id })
      .from(agents)
      .where(eq(agents.id, agentId))
      .for("share");
    if (locked.length !== 1) throw new Error("Agent disappeared before Monero relay lock");
    return fn();
  });
}

/** Real-Postgres lock contract seam; production callers use withMoneroRelayLock directly. */
export const __withMoneroRelayLockForTests = withMoneroRelayLock;

async function nativeTransferGasAccountingGuard(
  c: Context<{ Variables: AppVariables }>,
  to: string,
  chainId: number,
  gasLimit: unknown,
): Promise<Response | null> {
  if (!isValidAddress(to)) return null;
  if (gasLimit !== undefined) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Native transfers cannot set gasLimit because gas spend is not policy-accounted",
      },
      403,
    );
  }

  let codeResponse: Awaited<ReturnType<typeof vault.rpcPassthrough>>;
  try {
    codeResponse = await vault.rpcPassthrough({
      method: "eth_getCode",
      params: [to, "latest"],
      chainId,
    });
  } catch {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Native transfers cannot be signed until recipient contract code is verified",
      },
      502,
    );
  }
  if (codeResponse.error) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Native transfers cannot be signed until recipient contract code is verified",
      },
      502,
    );
  }
  if (typeof codeResponse.result !== "string" || !/^0x[0-9a-fA-F]*$/.test(codeResponse.result)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recipient contract code lookup returned an invalid response" },
      502,
    );
  }
  if (codeResponse.result !== "0x") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Native transfers to contract recipients are disabled because gas spend is not policy-accounted",
      },
      403,
    );
  }
  return null;
}

// ─── Sign transaction (EVM) ───────────────────────────────────────────────────

/**
 * RPC readiness preflight shared by sign and approve. Runs before anything is
 * reserved, rate-limited, evaluated, claimed or decrypted, so a missing
 * explicit endpoint changes no state. The public body names only the chain id.
 */
function chainRpcPreflightResponse(
  c: Context<{ Variables: AppVariables }>,
  chainId: number,
  agentId: string,
): Response | null {
  try {
    vault.assertChainRpcReady(chainId);
    return null;
  } catch (error: unknown) {
    const requestId = c.get("requestId") || "unknown";
    if (isChainRpcNotConfiguredError(error)) {
      console.error(
        `[${requestId}] RPC preflight failed for agent ${agentId}: endpoint not configured for chainId ${chainId}`,
      );
      return c.json<ApiResponse>(
        { ok: false, error: publicChainRpcNotConfiguredMessage(error.chainId) },
        503,
      );
    }
    console.error(
      `[${requestId}] RPC preflight failed for agent ${agentId}`,
      redactedThrownDiagnostics(error),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(error) }, 500);
  }
}

function validExecutionRef(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 128 &&
    /^[A-Za-z0-9]/.test(value) &&
    !/[^A-Za-z0-9_.:@-]/.test(value)
  );
}

vaultRoutes.post("/:agentId/sign", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedPosture = await loadProtectedAgentPosture(tenantId, agentId);

  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const request = await safeJsonParse<Omit<SignRequest, "agentId" | "tenantId">>(c);
  if (!request) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  if (request.executionRef !== undefined && !validExecutionRef(request.executionRef)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid executionRef" }, 400);
  }
  if (!isNonEmptyString(request.to)) {
    return c.json<ApiResponse>({ ok: false, error: "'to' address is required" }, 400);
  }
  if (!isValidAnyAddress(request.to)) {
    const errMsg = request.to.startsWith("0x")
      ? "'to' must be a valid Ethereum address (0x + 40 hex chars)"
      : "'to' must be a valid Ethereum address (0x + 40 hex chars) or a valid Solana address (base58, 32–44 chars)";
    return c.json<ApiResponse>({ ok: false, error: errMsg }, 400);
  }
  if (request.value === undefined || request.value === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "'value' is required (wei amount as string)" },
      400,
    );
  }
  if (!isNonEmptyString(request.value) || !isUint256DecimalString(request.value)) {
    return c.json<ApiResponse>({ ok: false, error: "'value' must be a uint256 wei string" }, 400);
  }

  const resolvedChainId = request.chainId || resolveRuntimeChainId(8453);
  let protectedReviewDigest: string | null = null;
  if (protectedPosture.isProtected) {
    if (protectedPosture.configInvalid || !protectedPosture.protectedConfig) {
      return c.json<ApiResponse & { code: string }>(
        {
          ok: false,
          code: "PROTECTED_CONFIG_INVALID",
          error: "Protected signer configuration is invalid",
        },
        403,
      );
    }
    try {
      assertPinnedAdminForChain(protectedPosture.protectedConfig, resolvedChainId, request.to);
      protectedReviewDigest = computeProtectedReviewDigest({
        tenantId,
        agentId,
        chainId: resolvedChainId,
        to: request.to,
        value: request.value,
        data: request.data ?? "0x",
      });
    } catch (error) {
      if (error instanceof ProtectedSignerError) {
        return c.json<ApiResponse & { code: string }>(
          { ok: false, code: error.code, error: error.message },
          mapProtectedSignerErrorStatus(error.code),
        );
      }
      throw error;
    }
  } else if (hasCalldata(request.data) && !allowUnsafeContractCallSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Contract calldata signing is disabled unless selector-specific policy extraction is configured",
      },
      403,
    );
  }

  // RPC readiness first: the native-transfer guard below already talks to the
  // chain, so a missing explicit endpoint must surface as a clean 503 here.
  const rpcPreflight = chainRpcPreflightResponse(c, resolvedChainId, agentId);
  if (rpcPreflight) return rpcPreflight;
  if (!hasCalldata(request.data)) {
    const gasGuard = await nativeTransferGasAccountingGuard(
      c,
      request.to,
      resolvedChainId,
      request.gasLimit,
    );
    if (gasGuard) return gasGuard;
  }
  const signRequest: SignRequest = {
    executionRef: request.executionRef,
    tenantId,
    agentId,
    to: request.to,
    value: request.value,
    data: request.data,
    chainId: resolvedChainId,
    nonce: request.nonce,
    gasLimit: request.gasLimit,
    broadcast: request.broadcast,
    venue: request.venue,
    walletAddress: request.walletAddress,
  };
  const shouldBroadcast = signRequest.broadcast !== false;
  if (shouldBroadcast && !isNonEmptyString(c.req.header("Idempotency-Key"))) {
    return c.json<ApiResponse>(
      { ok: false, error: "Broadcast signing requires an Idempotency-Key header" },
      428,
    );
  }

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const isEvmSignRequest = resolvedChainId !== 101 && resolvedChainId !== 102;
  const executionPayloadDigest = isEvmSignRequest
    ? executionPayloadDigestForEvmSign(signRequest)
    : null;
  const executionPolicyRevisionHash = isEvmSignRequest
    ? policyRevisionHashForPolicySet(policySet)
    : null;

  let executionTarget: Awaited<ReturnType<typeof vault.resolveExecutionTarget>> = {
    backend: "local-vault",
  };
  if (isEvmSignRequest) {
    executionTarget = await vault.resolveExecutionTarget({
      tenantId,
      agentId,
      chainId: signRequest.chainId,
      venue: signRequest.venue,
      walletAddress: signRequest.walletAddress,
    });
  }

  // ── Redis rate-limit check (before policy evaluation) ──────────────────────
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) {
        c.header(key, value);
      }
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  // Set rate limit headers on success too
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) {
      c.header(key, value);
    }
  }

  return withAgentSpendLock(agentId, async () => {
    if (protectedReviewDigest) {
      const [unresolved] = await db
        .select({ id: transactions.id })
        .from(transactions)
        .innerJoin(
          approvalQueue,
          and(
            eq(approvalQueue.txId, transactions.id),
            eq(approvalQueue.agentId, transactions.agentId),
          ),
        )
        .where(
          and(
            eq(transactions.agentId, agentId),
            inArray(transactions.status, ["pending", "outcome_unknown"]),
            eq(approvalQueue.approvalKind, "transaction"),
            eq(approvalQueue.reviewDigest, protectedReviewDigest),
            eq(approvalQueue.status, "approved"),
            sql`${approvalQueue.consumedAt} is not null`,
          ),
        )
        .limit(1);
      if (unresolved)
        return c.json(
          {
            ok: false,
            code: "PROTECTED_RECONCILIATION_REQUIRED",
            error: "Reconcile the spent protected proposal before submitting the same call",
            data: { txId: unresolved.id },
          },
          409,
        );
    }
    const idempotencyKey = c.req.header("Idempotency-Key");
    if (isEvmSignRequest && idempotencyKey && executionPayloadDigest) {
      const [priorAuthorization] = await db
        .select({
          requestId: executionAuthorizationNonces.requestId,
          payloadDigest: executionAuthorizationNonces.payloadDigest,
        })
        .from(executionAuthorizationNonces)
        .where(
          and(
            eq(executionAuthorizationNonces.tenantId, tenantId),
            eq(executionAuthorizationNonces.agentId, agentId),
            eq(executionAuthorizationNonces.idempotencyKey, idempotencyKey),
          ),
        )
        .orderBy(desc(executionAuthorizationNonces.issuedAt))
        .limit(1);
      if (priorAuthorization) {
        if (priorAuthorization.payloadDigest !== executionPayloadDigest) {
          return c.json<ApiResponse>(
            { ok: false, error: "Idempotency-Key was already used for a different transaction" },
            409,
          );
        }
        const [priorTransaction] = await db
          .select({
            status: transactions.status,
            txHash: transactions.txHash,
            executionRef: transactions.executionRef,
          })
          .from(transactions)
          .where(
            and(
              eq(transactions.id, priorAuthorization.requestId),
              eq(transactions.agentId, agentId),
            ),
          );
        if (priorTransaction && priorTransaction.executionRef !== (request.executionRef ?? null)) {
          return c.json<ApiResponse>(
            { ok: false, error: "Idempotency-Key reference mismatch" },
            409,
          );
        }
        if (priorTransaction?.status === "outcome_unknown" && priorTransaction.txHash) {
          if (
            !(await completeNonSolanaAccountingEffects({
              tenantId,
              agentId,
              txId: priorAuthorization.requestId,
            }))
          ) {
            return accountingEffectsPendingResponse(
              c,
              priorAuthorization.requestId,
              priorTransaction.status,
            );
          }
          const response = externalBroadcastOutcomeUnknownResponse(
            c,
            new ExternalBroadcastOutcomeUnknownError(priorTransaction.txHash),
            priorAuthorization.requestId,
          );
          if (!response) throw new Error("invariant: outcome_unknown response was not constructed");
          return response;
        }
        if (
          priorTransaction?.txHash &&
          (priorTransaction.status === "broadcast" || priorTransaction.status === "confirmed")
        ) {
          if (
            !(await completeNonSolanaAccountingEffects({
              tenantId,
              agentId,
              txId: priorAuthorization.requestId,
            }))
          ) {
            return accountingEffectsPendingResponse(
              c,
              priorAuthorization.requestId,
              priorTransaction.status,
            );
          }
          return c.json<ApiResponse<{ txId: string; txHash: string }>>({
            ok: true,
            data: { txId: priorAuthorization.requestId, txHash: priorTransaction.txHash },
          });
        }
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Transaction execution is already recorded; inspect its status before retrying",
            data: { txId: priorAuthorization.requestId, status: priorTransaction?.status },
          },
          409,
        );
      }
    }

    // An executionRef names exactly one action per agent. Reuse is refused
    // before policy evaluation or signing, unless this is the same request
    // being replayed under its original Idempotency-Key (handled above for
    // EVM and checked here for non-EVM paths). The partial unique index stays
    // the cross-process backstop.
    if (request.executionRef) {
      const [existingRef] = await db
        .select({ id: transactions.id, status: transactions.status })
        .from(transactions)
        .where(
          and(
            eq(transactions.agentId, agentId),
            eq(transactions.executionRef, request.executionRef),
          ),
        )
        .limit(1);
      if (existingRef) {
        const replayKey = c.req.header("Idempotency-Key");
        const [replay] = replayKey
          ? await db
              .select({ requestId: executionAuthorizationNonces.requestId })
              .from(executionAuthorizationNonces)
              .where(
                and(
                  eq(executionAuthorizationNonces.tenantId, tenantId),
                  eq(executionAuthorizationNonces.agentId, agentId),
                  eq(executionAuthorizationNonces.idempotencyKey, replayKey),
                  eq(executionAuthorizationNonces.requestId, existingRef.id),
                ),
              )
              .limit(1)
          : [];
        if (!replay) {
          return c.json<ApiResponse>(
            {
              ok: false,
              error: "executionRef already used for another action",
              data: { txId: existingRef.id, status: existingRef.status },
            },
            409,
          );
        }
      }
    }

    const stats = await getTransactionStats(agentId, signRequest.chainId);

    // Authoritative cumulative aggregates (Redis-sourced) for any aggregation
    // policies on this agent. Loaded INSIDE the per-agent spend lock so the
    // snapshot the evaluator sees is consistent with the recordAggregationEvent
    // write we make on commit below — concurrent signs cannot race a cap.
    // Fail-closed: snapshots that cannot be sourced are omitted from the lookup,
    // which makes the evaluator deny that aggregation condition.
    const aggregations = await loadAggregationsForPolicies(policySet, signRequest);

    const evaluation = await policyEngine.evaluate(policySet, {
      request: signRequest,
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
      aggregations,
    });

    if (!evaluation.approved || protectedPosture.isProtected) {
      const txId = crypto.randomUUID();

      if (
        evaluation.requiresManualApproval ||
        (evaluation.approved && protectedPosture.isProtected)
      ) {
        await db.transaction(async (tx) => {
          await tx.insert(transactions).values({
            executionRef: request.executionRef,
            id: txId,
            agentId,
            status: "pending",
            toAddress: signRequest.to,
            value: signRequest.value,
            data: signRequest.data,
            chainId: signRequest.chainId,
            executionPayloadDigest,
            executionPolicyRevisionHash,
            executionBackend: executionTarget.backend,
            executionBackendIdentityDigest: executionTarget.backendIdentityDigest,
            policyResults: evaluation.results,
            actionPayload: transactionActionPayload({
              broadcast: signRequest.broadcast !== false,
              nonce: signRequest.nonce,
              gasLimit: signRequest.gasLimit,
              venue: signRequest.venue,
              walletAddress: signRequest.walletAddress,
            }),
          });
          await tx.insert(approvalQueue).values({
            ...approvalQueueValues(c, agentId, txId, signerAuthorization.auth),
            ...(protectedReviewDigest
              ? { reviewDigest: protectedReviewDigest, officerApprovals: [] }
              : {}),
          });
        });

        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.sign.queued_for_approval",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            chainId: signRequest.chainId,
            to: signRequest.to,
            value: signRequest.value,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            policyResults: evaluation.results,
            ...(protectedReviewDigest ? { reviewDigest: protectedReviewDigest } : {}),
          },
        });

        dispatchWebhook(tenantId, agentId, "approval_required", {
          txId,
          results: evaluation.results,
        });
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: txId,
          status: "pending",
          policyResults: evaluation.results,
        });

        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Transaction requires manual approval",
            data: {
              txId,
              results: evaluation.results,
              status: "pending_approval",
              ...(protectedPosture.isProtected && protectedPosture.protectedConfig
                ? {
                    reviewDigest: protectedReviewDigest,
                    requiredApprovals: protectedPosture.protectedConfig.requiredApprovals,
                    approvalsRecorded: 0,
                  }
                : {}),
            },
          },
          202,
        );
      }

      await db.insert(transactions).values({
        executionRef: request.executionRef,
        id: txId,
        agentId,
        status: "rejected",
        toAddress: signRequest.to,
        value: signRequest.value,
        data: signRequest.data,
        chainId: signRequest.chainId,
        executionPayloadDigest,
        executionPolicyRevisionHash,
        policyResults: evaluation.results,
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.rejected_by_policy",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          to: signRequest.to,
          value: signRequest.value,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          venue: signRequest.venue,
          walletAddress: signRequest.walletAddress,
          policyResults: evaluation.results,
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_rejected", {
        txId,
        results: evaluation.results,
      });

      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Transaction rejected by policy",
          data: { txId, results: evaluation.results },
        },
        403,
      );
    }

    const solanaNativeBinding = !isEvmSignRequest
      ? createSolanaRecoveryBinding(c, {
          routeFamily: "sign",
          tenantId,
          agentId,
          transaction: signRequest.data ?? "",
          chainId: resolvedChainId,
          toAddress: signRequest.to,
          value: signRequest.value,
          broadcastRequested: shouldBroadcast,
          blindSigned: false,
        })
      : null;
    const solanaNativeExecutionDigest = !isEvmSignRequest
      ? executionPayloadDigestForGovernedSolanaNativeSign(signRequest)
      : null;
    const executionTxId = solanaNativeBinding?.txId ?? crypto.randomUUID();
    const nonSolanaEffectsOccurredAt = new Date();
    let stagedDirectExecution = false;
    let solanaNativeExecutionToken: string | null = null;
    try {
      const txId = executionTxId;
      const txStatus: "broadcast" | "signed" = shouldBroadcast ? "broadcast" : "signed";
      const executionAuthorization =
        isEvmSignRequest && executionPayloadDigest
          ? await mintExecutionAuthorization({
              requestId: txId,
              tenantId,
              agentId,
              capability: "wallet.sign_transaction",
              payloadDigest: executionPayloadDigest,
              backend: executionTarget.backend,
              backendIdentityDigest: executionTarget.backendIdentityDigest,
              policyRevisionHash: executionPolicyRevisionHash ?? undefined,
              idempotencyKey: idempotencyKey ?? undefined,
            })
          : null;
      if (executionAuthorization && executionPayloadDigest) {
        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.execution_authorization.minted",
          resourceType: "execution_authorization",
          resourceId: executionAuthorization.id,
          metadata: {
            txId,
            payloadDigest: executionPayloadDigest,
            policyRevisionHash: executionPolicyRevisionHash,
            backend: executionTarget.backend,
            backendIdentityDigest: executionTarget.backendIdentityDigest,
            expiresAt: executionAuthorization.expiresAt,
          },
        });
      }

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.authorized",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: resolvedChainId,
          to: signRequest.to,
          value: signRequest.value,
          broadcast: shouldBroadcast,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });
      if (solanaNativeBinding) {
        const staged = await stageSolanaRecoveryAnchor({
          executionRef: request.executionRef,
          agentId,
          transaction: signRequest.data,
          chainId: resolvedChainId,
          toAddress: signRequest.to,
          value: signRequest.value,
          broadcastRequested: shouldBroadcast,
          blindSigned: false,
          policyResults: evaluation.results,
          binding: solanaNativeBinding,
          actionType: "transaction",
          actionPayload: {
            ...transactionActionPayload({
              broadcast: shouldBroadcast,
              nonce: signRequest.nonce,
              gasLimit: signRequest.gasLimit,
              venue: signRequest.venue,
              walletAddress: signRequest.walletAddress,
            }),
            executionDigest: solanaNativeExecutionDigest,
          },
        });
        if (!staged.executionToken) {
          return solanaLostOwnershipResponse(c, txId, agentId, "sign");
        }
        solanaNativeExecutionToken = staged.executionToken;
      }
      const result =
        executionAuthorization && executionPayloadDigest
          ? await new GovernedVault(vault, async (authorization, expected) => {
              try {
                await consumeExecutionAuthorization(authorization, expected);
                await writeVaultAudit(c, {
                  tenantId,
                  actorType: "agent",
                  actorId: agentId,
                  action: "vault.execution_authorization.consumed",
                  resourceType: "execution_authorization",
                  resourceId: authorization.id,
                  metadata: {
                    txId,
                    payloadDigest: expected.payloadDigest,
                    capability: expected.capability,
                    backend: expected.backend,
                  },
                });
                // Stage the governed intent after authorization consumption but
                // before the raw signer can perform external I/O. This exact
                // row is the durable recovery anchor if the provider returns a
                // hash and Vault.recordSignedTransaction subsequently fails.
                await db.insert(transactions).values({
                  executionRef: request.executionRef,
                  id: txId,
                  agentId,
                  status: "approved",
                  toAddress: signRequest.to,
                  value: signRequest.value,
                  data: signRequest.data,
                  chainId: resolvedChainId,
                  executionPayloadDigest,
                  executionPolicyRevisionHash,
                  executionBackend: executionTarget.backend,
                  executionBackendIdentityDigest: executionTarget.backendIdentityDigest,
                  policyResults: evaluation.results,
                  actionPayload: stageNonSolanaAccountingEffects(
                    transactionActionPayload({
                      broadcast: shouldBroadcast,
                      nonce: signRequest.nonce,
                      gasLimit: signRequest.gasLimit,
                      venue: signRequest.venue,
                      walletAddress: signRequest.walletAddress,
                    }),
                    {
                      txId,
                      occurredAt: nonSolanaEffectsOccurredAt,
                      shouldAccount: shouldBroadcast,
                    },
                  ),
                });
                stagedDirectExecution = true;
              } catch (error) {
                await writeVaultAudit(c, {
                  tenantId,
                  actorType: "agent",
                  actorId: agentId,
                  action: "vault.execution_authorization.rejected",
                  resourceType: "execution_authorization",
                  resourceId: authorization.id,
                  metadata: {
                    txId,
                    payloadDigest: expected.payloadDigest,
                    ...redactedThrownDiagnostics(error),
                  },
                });
                throw error;
              }
            }).signTransactionAuthorized(signRequest, {
              txId,
              policyResults: evaluation.results,
              status: txStatus,
              executionAuthorization,
              executionPayloadDigest,
            })
          : await (async () => {
              // Defense-in-depth: every primary EVM sign request has a non-null
              // executionPayloadDigest and therefore mints+consumes an
              // authorization above. The raw fallback exists ONLY for the
              // non-EVM (Solana) chain family. An EVM request reaching here is an
              // invariant violation (fail-open), not a signable request.
              if (isEvmSignRequest) {
                throw new Error(
                  "invariant: primary EVM sign reached raw signer without gateway authorization",
                );
              }
              if (!solanaNativeExecutionToken || !solanaNativeExecutionDigest) {
                throw new SolanaExecutionLeaseConflictError(
                  "Direct Solana native signing lacks a durable execution claim",
                );
              }
              const executionToken = solanaNativeExecutionToken;
              return new GovernedVault(vault, async () => {
                throw new GovernedVaultError(
                  "EVM execution authorization is unavailable on the Solana gateway",
                  "unsupported_chain_family",
                );
              }).signSolanaNativeTransferAuthorized(signRequest, {
                txId,
                policyResults: evaluation.results,
                status: txStatus,
                executionToken,
                executionClaimDigest: solanaNativeExecutionDigest,
                executionPayloadDigest: solanaNativeExecutionDigest,
                consumeExecutionClaim: assertApprovedSolanaExecutionClaim,
                solanaRecoveryExecutionToken: shouldBroadcast ? executionToken : undefined,
                onSolanaBroadcastPrepared: shouldBroadcast
                  ? (checkpoint) =>
                      checkpointSolanaBroadcastSubmission(txId, agentId, executionToken, checkpoint)
                  : undefined,
              });
            })();

      const completedAt = new Date();
      const updated = await db
        .update(transactions)
        .set({
          status: txStatus,
          txHash: shouldBroadcast ? result : undefined,
          executionPayloadDigest,
          executionPolicyRevisionHash,
          policyResults: evaluation.results,
          signedAt: completedAt,
          ...(isEvmSignRequest && !solanaNativeExecutionToken
            ? {
                actionPayload: stageNonSolanaAccountingEffects(
                  transactionActionPayload({
                    broadcast: shouldBroadcast,
                    nonce: signRequest.nonce,
                    gasLimit: signRequest.gasLimit,
                    venue: signRequest.venue,
                    walletAddress: signRequest.walletAddress,
                  }),
                  {
                    txId,
                    occurredAt: nonSolanaEffectsOccurredAt,
                    shouldAccount: shouldBroadcast,
                  },
                ),
              }
            : {}),
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            solanaNativeExecutionToken
              ? and(
                  eq(transactions.status, shouldBroadcast ? "broadcast" : "signed"),
                  shouldBroadcast
                    ? eq(transactions.txHash, result)
                    : sql`${transactions.txHash} is null`,
                  sql`${transactions.actionPayload}->>'executionToken' = ${solanaNativeExecutionToken}`,
                )
              : undefined,
          ),
        )
        .returning({ id: transactions.id });
      if (updated.length !== 1) {
        if (solanaNativeExecutionToken) {
          return solanaLostOwnershipResponse(c, txId, agentId, "sign");
        }
        throw new Error("Transaction success write was not applied");
      }

      if (solanaNativeExecutionToken && shouldBroadcast) {
        await tryCompleteSolanaRecoveryEffects({ tenantId, agentId, txId, signature: result });
      } else {
        // Signed-only artifacts do not debit spend because Steward did not
        // submit an on-chain effect. Broadcast and outcome-unknown artifacts
        // use the durable, idempotent accounting protocol.
        if (
          shouldBroadcast &&
          !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))
        ) {
          return accountingEffectsPendingResponse(c, txId, txStatus);
        }

        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.sign",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            chainId: resolvedChainId,
            to: signRequest.to,
            value: signRequest.value,
            broadcast: shouldBroadcast,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            txHash: shouldBroadcast ? result : undefined,
          },
        });

        dispatchWebhook(tenantId, agentId, "tx_signed", {
          txId,
          txHash: shouldBroadcast ? result : undefined,
        });
        if (shouldBroadcast) {
          dispatchTransactionLifecycleWebhook(tenantId, agentId, "transaction.broadcasted", {
            txId,
            txHash: result,
            chainId: resolvedChainId,
            status: "broadcast",
          });
        }
      }

      if (shouldBroadcast) {
        return c.json<ApiResponse<{ txId: string; txHash: string }>>({
          ok: true,
          data: { txId, txHash: result },
        });
      }

      return c.json<ApiResponse<{ txId: string; signedTx: string }>>({
        ok: true,
        data: { txId, signedTx: result },
      });
    } catch (e: unknown) {
      if (e instanceof SolanaRecoveryOwnershipLostError) {
        return solanaLostOwnershipResponse(c, executionTxId, agentId, "sign");
      }
      const frozen = frozenSigningResponse(c, e);
      if (frozen) return frozen;
      const bindingMismatch = await backendBindingMismatchResponse(c, e, {
        tenantId,
        agentId,
        chainId: resolvedChainId,
      });
      if (bindingMismatch) return bindingMismatch;
      const authorizationError = executionAuthorizationErrorResponse(c, e);
      if (authorizationError) return authorizationError;
      const outcomeUnknown = externalBroadcastOutcomeUnknownResponse(c, e, executionTxId);
      if (outcomeUnknown) {
        if (solanaNativeExecutionToken && e instanceof ExternalBroadcastOutcomeUnknownError) {
          const preserved = await preserveUnknownSolanaOutcome(
            executionTxId,
            agentId,
            solanaNativeExecutionToken,
            e.transactionHash,
          );
          if (!preserved) {
            return solanaLostOwnershipResponse(c, executionTxId, agentId, "sign");
          }
          await tryCompleteSolanaRecoveryEffects({
            tenantId,
            agentId,
            txId: executionTxId,
            signature: e.transactionHash,
          });
          return outcomeUnknown;
        }
        // This is also the fallback for a failed Vault.recordSignedTransaction
        // write. Preserve the irreversible hash on the pre-staged intent before
        // returning the typed 202 response.
        try {
          const outcomeOccurredAt = new Date();
          await db
            .update(transactions)
            .set({
              status: "outcome_unknown",
              txHash:
                e instanceof ExternalBroadcastOutcomeUnknownError ? e.transactionHash : undefined,
              signedAt: outcomeOccurredAt,
              actionPayload: stageNonSolanaAccountingEffects(
                transactionActionPayload({
                  broadcast: true,
                  nonce: signRequest.nonce,
                  gasLimit: signRequest.gasLimit,
                  venue: signRequest.venue,
                  walletAddress: signRequest.walletAddress,
                }),
                {
                  txId: executionTxId,
                  occurredAt: nonSolanaEffectsOccurredAt,
                  shouldAccount: true,
                },
              ),
            })
            .where(and(eq(transactions.id, executionTxId), eq(transactions.agentId, agentId)));
        } catch {
          // The awaited pre-broadcast checkpoint is already durable. Do not
          // replace the non-retryable result with a generic 500 merely because
          // this redundant bookkeeping write is temporarily unavailable.
          console.error("[vault] Failed to refresh durable outcome_unknown transaction state");
        }

        if (
          !(await completeNonSolanaAccountingEffects({
            tenantId,
            agentId,
            txId: executionTxId,
          }))
        ) {
          return accountingEffectsPendingResponse(c, executionTxId, "outcome_unknown");
        }
        const outcomeUnknownTransactionHash =
          e instanceof ExternalBroadcastOutcomeUnknownError ? e.transactionHash : null;
        await writeOutcomeUnknownAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.broadcast.outcome_unknown",
          resourceType: "transaction",
          resourceId: executionTxId,
          metadata: {
            agentId,
            txId: executionTxId,
            txHash: outcomeUnknownTransactionHash,
            chainId: resolvedChainId,
          },
        });
        return outcomeUnknown;
      }
      if (solanaNativeExecutionToken) {
        if (
          !(await markSolanaRecoveryAnchorFailed(
            executionTxId,
            agentId,
            solanaNativeExecutionToken,
          ))
        ) {
          return solanaLostOwnershipResponse(c, executionTxId, agentId, "sign");
        }
      } else if (stagedDirectExecution) {
        await db.transaction(async (tx) => {
          if (await lockUnclaimedProposal(tx, tenantId, agentId, executionTxId, true))
            await tx
              .update(transactions)
              .set({ status: "failed" })
              .where(
                and(
                  eq(transactions.id, executionTxId),
                  eq(transactions.agentId, agentId),
                  eq(transactions.status, "approved"),
                ),
              );
        });
      }
      const requestId = c.get("requestId") || "unknown";
      console.error(
        `[${requestId}] Sign transaction failed for agent ${agentId}`,
        redactedThrownDiagnostics(e),
      );

      dispatchWebhook(tenantId, agentId, "tx_failed", {
        error: "Transaction signing failed",
        requestId,
      });

      if (isRpcError(e)) {
        return c.json<ApiResponse>({ ok: false, error: extractRpcErrorMessage(e) }, 502);
      }
      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

// ─── Privy-style transfer actions ────────────────────────────────────────────

vaultRoutes.post("/:agentId/actions/transfer/quote", async (c) => {
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transfer actions require owner or admin session with recent MFA" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);

  const body = await safeJsonParse<TransferActionInput>(c);
  if (!body) return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  const transfer = parseTransferActionInput(body);
  if (!transfer) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "'to' must be an EVM address or a Solana address on chainId 101/102, optional 'token' must be 'native', an EVM token address, or a Solana token mint on chainId 101/102, and 'value'/'amountWei' must be a base-unit integer string",
      },
      400,
    );
  }

  const quoteId = crypto.randomUUID();
  return c.json<
    ApiResponse<{
      quoteId: string;
      type: "transfer";
      chainId: number;
      from: string;
      to: string;
      value: string;
      token: "native" | string;
      expiresAt: string;
      request: {
        to: string;
        token: "native" | string;
        value: string;
        chainId: number;
        broadcast: boolean;
        referenceId?: string;
        sponsor?: boolean;
      };
    }>
  >({
    ok: true,
    data: {
      quoteId,
      type: "transfer",
      chainId: transfer.chainId,
      from: agent.walletAddress,
      to: transfer.to,
      value: transfer.value,
      token: transfer.token,
      expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
      request: transfer,
    },
  });
});

vaultRoutes.post("/:agentId/actions/send-calls", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Batch call signing");
  if (protectedBlock) return protectedBlock;
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "wallet_action_send_calls",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const body = await safeJsonParse<SendCallsActionInput>(c);
  if (!body) return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  const parsed = parseSendCallsActionInput(body);
  if (typeof parsed === "string") {
    return c.json<ApiResponse>({ ok: false, error: parsed }, 400);
  }
  const sponsorship = await resolveGasSponsorshipRequest({
    tenantId,
    agentId,
    chainId: parsed.chainId,
    caip2: toCaip2(parsed.chainId),
    sponsor: parsed.sponsor,
  });
  if (sponsorship.requested && !sponsorship.sponsored) {
    const status: 403 | 501 | 503 =
      sponsorship.status === 501 ? 501 : sponsorship.status === 503 ? 503 : 403;
    return c.json<ApiResponse>({ ok: false, error: sponsorship.error }, status);
  }
  const sponsorshipPayload =
    sponsorship.requested && sponsorship.sponsored
      ? {
          requested: true,
          sponsored: true,
          provider: sponsorship.provider,
          mode: sponsorship.mode,
          estimatedUsd: sponsorship.estimatedUsd,
        }
      : parsed.sponsor
        ? { requested: true, sponsored: false }
        : undefined;
  if (parsed.calls.some((call) => hasCalldata(call.data)) && !allowUnsafeContractCallSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Batch call calldata signing is disabled unless selector-specific policy extraction is configured",
      },
      403,
    );
  }
  const idempotencyResponse = requireBroadcastActionIdempotency(
    c,
    parsed.broadcast,
    "Broadcast send-calls actions",
  );
  if (idempotencyResponse) return idempotencyResponse;
  const existingAction = await findActionByReferenceId(agentId, "send_calls", parsed.referenceId);
  if (existingAction) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "referenceId has already been used for this action type",
        data: { actionId: existingAction.id, status: existingAction.status },
      },
      409,
    );
  }

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) {
        c.header(key, value);
      }
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) {
      c.header(key, value);
    }
  }

  return withAgentSpendLock(agentId, async () => {
    const lockedExistingAction = await findActionByReferenceId(
      agentId,
      "send_calls",
      parsed.referenceId,
    );
    if (lockedExistingAction) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "referenceId has already been used for this action type",
          data: { actionId: lockedExistingAction.id, status: lockedExistingAction.status },
        },
        409,
      );
    }

    const stats = await getTransactionStats(agentId, parsed.chainId);
    let runningSpentToday = stats.spentToday;
    let runningSpentThisWeek = stats.spentThisWeek;
    const evaluations = [];
    for (const call of parsed.calls) {
      const request: SignRequest = {
        tenantId,
        agentId,
        to: call.to,
        value: call.value,
        data: call.data,
        chainId: parsed.chainId,
        broadcast: parsed.broadcast,
      };
      evaluations.push(
        await policyEngine.evaluate(policySet, {
          request,
          recentTxCount1h: stats.recentTxCount1h,
          recentTxCount24h: stats.recentTxCount24h,
          spentToday: runningSpentToday,
          spentThisWeek: runningSpentThisWeek,
          solanaUsdHistory: stats.solanaUsdHistory,
          additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
          additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
          priceOracle,
          conditionSets,
        }),
      );
      const callValue = BigInt(call.value);
      runningSpentToday += callValue;
      runningSpentThisWeek += callValue;
    }

    const requiresManualApproval = evaluations.some(
      (evaluation) => evaluation.requiresManualApproval,
    );
    const approved = evaluations.every((evaluation) => evaluation.approved);
    const policyResults = evaluations.flatMap((evaluation, index) =>
      evaluation.results.map((result) => ({ ...result, callIndex: index })),
    );
    const actionId = crypto.randomUUID();
    const payload = sendCallsActionPayload({
      calls: parsed.calls,
      broadcast: parsed.broadcast,
      totalValue: parsed.totalValue,
      referenceId: parsed.referenceId,
      sponsorship: sponsorshipPayload,
    });

    if (!approved) {
      const status = requiresManualApproval ? "pending" : "rejected";
      await db.insert(transactions).values({
        id: actionId,
        agentId,
        status,
        toAddress: parsed.calls[0].to,
        value: parsed.totalValue,
        data: JSON.stringify(parsed.calls),
        chainId: parsed.chainId,
        actionType: "send_calls",
        actionPayload: payload,
        policyResults,
      });
      if (requiresManualApproval) {
        await db
          .insert(approvalQueue)
          .values(approvalQueueValues(c, agentId, actionId, signerAuthorization.auth));
      }
      await recordSponsoredActionIfNeeded({
        sponsorship: sponsorshipPayload,
        tenantId,
        agentId,
        txId: actionId,
        chainId: parsed.chainId,
        caip2: toCaip2(parsed.chainId),
        actionType: "send_calls",
        status: requiresManualApproval ? "pending" : "rejected",
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: requiresManualApproval
          ? "wallet_action.send_calls.queued_for_approval"
          : "wallet_action.send_calls.rejected",
        resourceType: "wallet_action",
        resourceId: actionId,
        metadata: {
          chainId: parsed.chainId,
          callCount: parsed.calls.length,
          totalValue: parsed.totalValue,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults,
        },
      });
      dispatchWebhook(
        tenantId,
        agentId,
        requiresManualApproval
          ? "wallet_action.send_calls.created"
          : "wallet_action.send_calls.rejected",
        { actionId, results: policyResults },
      );
      if (requiresManualApproval) {
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: actionId,
          actionType: "send_calls",
          status: "pending",
          referenceId: parsed.referenceId,
          policyResults,
        });
      }

      return c.json<ApiResponse>(
        {
          ok: requiresManualApproval,
          error: requiresManualApproval ? undefined : "Batch calls rejected by policy",
          data: {
            id: actionId,
            type: "send_calls",
            status: requiresManualApproval ? "pending_approval" : "rejected",
            chainId: parsed.chainId,
            calls: parsed.calls,
            totalValue: parsed.totalValue,
            sponsorship: sponsorshipPayload,
            policyResults,
          },
        },
        requiresManualApproval ? 202 : 403,
      );
    }

    await db.insert(transactions).values({
      id: actionId,
      agentId,
      status: "pending",
      toAddress: parsed.calls[0].to,
      value: parsed.totalValue,
      data: JSON.stringify(parsed.calls),
      chainId: parsed.chainId,
      actionType: "send_calls",
      actionPayload: payload,
      policyResults,
    });
    await db
      .insert(approvalQueue)
      .values(approvalQueueValues(c, agentId, actionId, signerAuthorization.auth));
    await recordSponsoredActionIfNeeded({
      sponsorship: sponsorshipPayload,
      tenantId,
      agentId,
      txId: actionId,
      chainId: parsed.chainId,
      caip2: toCaip2(parsed.chainId),
      actionType: "send_calls",
      status: "pending",
    });
    await writeVaultAudit(c, {
      tenantId,
      actorType: "agent",
      actorId: agentId,
      action: "wallet_action.send_calls.queued_for_approval",
      resourceType: "wallet_action",
      resourceId: actionId,
      metadata: {
        chainId: parsed.chainId,
        callCount: parsed.calls.length,
        totalValue: parsed.totalValue,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        policyResults,
      },
    });
    dispatchWebhook(tenantId, agentId, "wallet_action.send_calls.created", {
      actionId,
      results: policyResults,
    });
    dispatchIntentWebhook(tenantId, agentId, "intent.created", {
      intentId: actionId,
      actionType: "send_calls",
      status: "pending",
      referenceId: parsed.referenceId,
      policyResults,
    });

    return c.json<ApiResponse>(
      {
        ok: true,
        data: {
          id: actionId,
          type: "send_calls",
          status: "pending_approval",
          chainId: parsed.chainId,
          calls: parsed.calls,
          totalValue: parsed.totalValue,
          sponsorship: sponsorshipPayload,
          policyResults,
        },
      },
      202,
    );
  });
});

vaultRoutes.post("/:agentId/actions/transfer", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Transfer action");
  if (protectedBlock) return protectedBlock;
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "wallet_action_transfer",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const body = await safeJsonParse<TransferActionInput>(c);
  if (!body) return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  const transfer = parseTransferActionInput(body);
  if (!transfer) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "'to' must be an EVM address or a Solana address on chainId 101/102, optional 'token' must be 'native' for Solana or 'native'/EVM token address for EVM, and 'value'/'amountWei' must be a uint256 base-unit string",
      },
      400,
    );
  }
  if (transfer.sponsor === true && transfer.broadcast === false) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Gas sponsorship requires broadcast=true because signed-only actions do not spend sponsored gas",
      },
      400,
    );
  }
  const idempotencyResponse = requireBroadcastActionIdempotency(
    c,
    transfer.broadcast,
    "Broadcast transfer actions",
  );
  if (idempotencyResponse) return idempotencyResponse;
  const transferIdempotencyKey = c.req.header("Idempotency-Key");
  const transferIdempotencyKeyDigest =
    transfer.broadcast && transferIdempotencyKey
      ? sha256(`${tenantId}\0${agentId}\0${transferIdempotencyKey}`)
      : undefined;
  const transferRequestDigest = sha256(
    canonicalJsonStringify({
      to: transfer.to,
      token: transfer.token,
      value: transfer.value,
      chainId: transfer.chainId,
      broadcast: transfer.broadcast,
      sponsor: transfer.sponsor === true,
    }),
  );
  const solanaRecoveryBinding =
    isSolanaActionChain(transfer.chainId) && transfer.broadcast
      ? createSolanaTransferRecoveryBinding(c, {
          tenantId,
          agentId,
          chainId: transfer.chainId,
          to: transfer.to,
          token: transfer.token,
          value: transfer.value,
          referenceId: transfer.referenceId,
          sponsor: transfer.sponsor,
        })
      : null;
  const findExistingTransferAction = async () => {
    const [byIdempotencyKey, byReferenceId] = await Promise.all([
      solanaRecoveryBinding
        ? db
            .select()
            .from(transactions)
            .where(
              and(
                eq(transactions.id, solanaRecoveryBinding.txId),
                eq(transactions.agentId, agentId),
                eq(transactions.actionType, "transfer"),
              ),
            )
            .limit(1)
            .then((rows) => rows[0] ?? null)
        : transferIdempotencyKeyDigest
          ? findActionByIdempotency(agentId, "transfer", transferIdempotencyKeyDigest)
          : Promise.resolve(null),
      findActionByReferenceId(agentId, "transfer", transfer.referenceId),
    ]);
    if (byIdempotencyKey && byReferenceId && byIdempotencyKey.id !== byReferenceId.id) {
      return { conflict: "Idempotency-Key and referenceId identify different requests" } as const;
    }
    const existing = byIdempotencyKey ?? byReferenceId;
    if (!existing) return { existing: null } as const;
    if (existing && solanaRecoveryBinding) {
      const metadata = readSolanaRecoveryMetadata(existing.actionPayload);
      if (
        existing.id !== solanaRecoveryBinding.txId ||
        metadata.idempotencyKeyDigest !== solanaRecoveryBinding.idempotencyKeyDigest ||
        metadata.requestDigest !== solanaRecoveryBinding.requestDigest
      ) {
        return { conflict: "Idempotency-Key was already used for a different request" } as const;
      }
      return { existing } as const;
    }
    const payload = existing.actionPayload as Record<string, unknown> | null;
    if (payload?.requestDigest !== transferRequestDigest) {
      return {
        conflict:
          typeof payload?.requestDigest !== "string"
            ? "Stored transfer replay binding is incomplete"
            : byIdempotencyKey
              ? "Idempotency-Key was already used for a different request"
              : "referenceId was already used for a different request",
      } as const;
    }
    if (byIdempotencyKey && actionReferenceId(payload) !== (transfer.referenceId ?? null)) {
      return { conflict: "Idempotency-Key was already used with a different referenceId" } as const;
    }
    return { existing } as const;
  };
  const existingLookup = await findExistingTransferAction();
  if ("conflict" in existingLookup) {
    return c.json<ApiResponse>({ ok: false, error: existingLookup.conflict }, 409);
  }
  const existingAction = existingLookup.existing;
  if (existingAction) {
    if (solanaRecoveryBinding) {
      return solanaLostOwnershipResponse(c, existingAction.id, agentId, "transfer");
    }
    if (
      (existingAction.status === "broadcast" ||
        existingAction.status === "confirmed" ||
        existingAction.status === "outcome_unknown") &&
      !(await completeNonSolanaAccountingEffects({
        tenantId,
        agentId,
        txId: existingAction.id,
      }))
    ) {
      return accountingEffectsPendingResponse(c, existingAction.id, existingAction.status);
    }
    return c.json<ApiResponse>({
      ok: existingAction.status !== "rejected" && existingAction.status !== "failed",
      error:
        existingAction.status === "rejected"
          ? "Transfer rejected by policy"
          : existingAction.status === "failed"
            ? "Transfer failed"
            : undefined,
      data: transferActionResponseFromTransaction(existingAction),
    });
  }

  return withAgentTransferSpendLock(agentId, async () => {
    const lockedLookup = await findExistingTransferAction();
    if ("conflict" in lockedLookup) {
      return c.json<ApiResponse>({ ok: false, error: lockedLookup.conflict }, 409);
    }
    const lockedExistingAction = lockedLookup.existing;
    if (lockedExistingAction) {
      if (solanaRecoveryBinding) {
        return solanaLostOwnershipResponse(c, lockedExistingAction.id, agentId, "transfer");
      }
      if (
        (lockedExistingAction.status === "broadcast" ||
          lockedExistingAction.status === "confirmed" ||
          lockedExistingAction.status === "outcome_unknown") &&
        !(await completeNonSolanaAccountingEffects({
          tenantId,
          agentId,
          txId: lockedExistingAction.id,
        }))
      ) {
        return accountingEffectsPendingResponse(
          c,
          lockedExistingAction.id,
          lockedExistingAction.status,
        );
      }
      return c.json<ApiResponse>({
        ok: lockedExistingAction.status !== "rejected" && lockedExistingAction.status !== "failed",
        error:
          lockedExistingAction.status === "rejected"
            ? "Transfer rejected by policy"
            : lockedExistingAction.status === "failed"
              ? "Transfer failed"
              : undefined,
        data: transferActionResponseFromTransaction(lockedExistingAction),
      });
    }

    const sponsorship = await resolveGasSponsorshipRequest({
      tenantId,
      agentId,
      chainId: transfer.chainId,
      caip2: toCaip2(transfer.chainId),
      sponsor: transfer.sponsor,
    });
    if (sponsorship.requested && !sponsorship.sponsored) {
      const status: 403 | 501 | 503 =
        sponsorship.status === 501 ? 501 : sponsorship.status === 503 ? 503 : 403;
      return c.json<ApiResponse>({ ok: false, error: sponsorship.error }, status);
    }
    const sponsorshipPayload =
      sponsorship.requested && sponsorship.sponsored
        ? {
            requested: true,
            sponsored: true,
            provider: sponsorship.provider,
            mode: sponsorship.mode,
            estimatedUsd: sponsorship.estimatedUsd,
          }
        : transfer.sponsor
          ? { requested: true, sponsored: false }
          : undefined;

    const isTokenTransfer = transfer.token !== "native";
    const isSolanaTransfer = isSolanaActionChain(transfer.chainId);
    const isSolanaTokenTransfer = isSolanaTransfer && isTokenTransfer;
    let solanaTokenTransaction:
      | Awaited<ReturnType<typeof vault.buildSolanaSplTransferTransaction>>
      | undefined;
    if (!isTokenTransfer) {
      const gasGuard = await nativeTransferGasAccountingGuard(
        c,
        transfer.to,
        transfer.chainId,
        undefined,
      );
      if (gasGuard) return gasGuard;
    } else if (isSolanaTokenTransfer) {
      try {
        solanaTokenTransaction = await vault.buildSolanaSplTransferTransaction({
          tenantId,
          agentId,
          to: transfer.to,
          token: transfer.token,
          value: transfer.value,
          chainId: transfer.chainId,
        });
      } catch (error) {
        return c.json<ApiResponse>(
          { ok: false, error: sanitizeErrorMessage(error) || "Failed to build SPL transfer" },
          422,
        );
      }
    }
    const signRequest: SignRequest = {
      tenantId,
      agentId,
      to: isTokenTransfer && !isSolanaTokenTransfer ? transfer.token : transfer.to,
      value: isTokenTransfer && !isSolanaTokenTransfer ? "0" : transfer.value,
      data: isTokenTransfer
        ? isSolanaTokenTransfer
          ? solanaTokenTransaction?.transaction
          : encodeErc20TransferCalldata(transfer.to, transfer.value)
        : undefined,
      chainId: transfer.chainId,
      gasLimit: isTokenTransfer && !isSolanaTokenTransfer ? "65000" : undefined,
      broadcast: transfer.broadcast,
    };
    const parsedSolanaTransferApproval =
      isSolanaTokenTransfer && signRequest.data
        ? (() => {
            const derived = deriveSolanaPolicyFields(parseSolanaTransaction(signRequest.data!));
            if (!derived.fullyParsed) {
              throw new SolanaExecutionLeaseConflictError(
                "Built SPL transfer is not fully policy-verifiable",
              );
            }
            const parsedEffects = solanaParsedEffects(derived);
            return {
              signingMode: "parsed" as const,
              blindSigned: false,
              parsedEffects,
              reviewedRequestDigest: solanaCallerIntentDigest({
                route: "transfer",
                tenantId,
                agentId,
                chainId: transfer.chainId,
                broadcast: transfer.broadcast,
                signingMode: "spl",
                to: transfer.to,
                value: transfer.value,
                token: transfer.token,
                referenceId: transfer.referenceId,
                sponsor: transfer.sponsor,
                messageDigest: normalizedSolanaMessageDigest(signRequest.data),
                parsedEffects,
              }),
            };
          })()
        : null;
    const baseTransferActionPayload = {
      ...transferActionPayload({
        token: transfer.token,
        recipient: transfer.to,
        amount: transfer.value,
        broadcast: transfer.broadcast,
        referenceId: transfer.referenceId,
        sponsorship: sponsorshipPayload,
        idempotencyKeyDigest: transferIdempotencyKeyDigest,
        requestDigest:
          transferIdempotencyKeyDigest || transfer.referenceId ? transferRequestDigest : undefined,
      }),
      ...(parsedSolanaTransferApproval ?? {}),
      ...(solanaRecoveryBinding
        ? {
            recoveryType: "solana_transaction",
            recoveryActionType: "transfer",
            idempotencyKeyDigest: solanaRecoveryBinding.idempotencyKeyDigest,
            requestDigest: solanaRecoveryBinding.requestDigest,
          }
        : {}),
    };
    const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
    const transferPolicyRevisionHash = policyRevisionHashForPolicySet(policySet);
    const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);

    const rateLimitResult = await enforceRateLimit(agentId, policySet);
    if (!rateLimitResult.allowed) {
      if (rateLimitResult.headers) {
        for (const [key, value] of Object.entries(rateLimitResult.headers)) {
          c.header(key, value);
        }
      }
      return c.json<ApiResponse>(
        { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
        429,
      );
    }
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) {
        c.header(key, value);
      }
    }

    const stats = await getTransactionStats(agentId, signRequest.chainId);
    const transferPrecheckFailure = isSolanaTokenTransfer
      ? splTransferPolicyPrecheck(policySet, transfer.to, transfer.token)
      : isTokenTransfer
        ? erc20TransferPolicyPrecheck(policySet, transfer.token)
        : null;
    const evaluation = transferPrecheckFailure
      ? {
          approved: false,
          requiresManualApproval: false,
          results: [transferPrecheckFailure],
        }
      : await policyEngine.evaluate(policySet, {
          request: signRequest,
          solanaAssets:
            isSolanaTokenTransfer && signRequest.data
              ? parseSolanaTransaction(signRequest.data)
              : undefined,
          recentTxCount1h: stats.recentTxCount1h,
          recentTxCount24h: stats.recentTxCount24h,
          spentToday: stats.spentToday,
          spentThisWeek: stats.spentThisWeek,
          solanaUsdHistory: stats.solanaUsdHistory,
          additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
          additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
          priceOracle,
          conditionSets,
        });

    const actionId = solanaRecoveryBinding?.txId ?? crypto.randomUUID();
    if (!evaluation.approved) {
      const status = evaluation.requiresManualApproval ? "pending" : "rejected";
      await db.insert(transactions).values({
        id: actionId,
        agentId,
        status,
        toAddress: signRequest.to,
        value: signRequest.value,
        data: signRequest.data,
        chainId: signRequest.chainId,
        actionType: "transfer",
        actionPayload: baseTransferActionPayload,
        policyResults: evaluation.results,
      });
      if (evaluation.requiresManualApproval) {
        await db
          .insert(approvalQueue)
          .values(approvalQueueValues(c, agentId, actionId, signerAuthorization.auth));
      }
      if (evaluation.requiresManualApproval) {
        const reservationError = await recordSponsoredActionIfNeeded({
          sponsorship: sponsorshipPayload,
          tenantId,
          agentId,
          txId: actionId,
          chainId: signRequest.chainId,
          caip2: toCaip2(signRequest.chainId),
          actionType: "transfer",
          status: "reserved",
        });
        if (typeof reservationError === "string") {
          await db.delete(transactions).where(eq(transactions.id, actionId));
          return c.json<ApiResponse>({ ok: false, error: reservationError }, 403);
        }
      }

      try {
        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: evaluation.requiresManualApproval
            ? "wallet_action.transfer.queued_for_approval"
            : "wallet_action.transfer.rejected",
          resourceType: "wallet_action",
          resourceId: actionId,
          metadata: {
            chainId: signRequest.chainId,
            to: transfer.to,
            value: transfer.value,
            token: transfer.token,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            policyResults: evaluation.results,
          },
        });
      } catch (error) {
        if (evaluation.requiresManualApproval) {
          await recordSponsoredActionIfNeeded({
            sponsorship: sponsorshipPayload,
            tenantId,
            agentId,
            txId: actionId,
            chainId: signRequest.chainId,
            caip2: toCaip2(signRequest.chainId),
            actionType: "transfer",
            status: "failed",
          });
        }
        await db.delete(transactions).where(eq(transactions.id, actionId));
        throw error;
      }
      dispatchWebhook(
        tenantId,
        agentId,
        evaluation.requiresManualApproval
          ? "wallet_action.transfer.created"
          : "wallet_action.transfer.rejected",
        { actionId, results: evaluation.results },
      );
      if (evaluation.requiresManualApproval) {
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: actionId,
          actionType: "transfer",
          status: "pending",
          referenceId: transfer.referenceId,
          policyResults: evaluation.results,
        });
      }

      const response = transferActionResponse({
        actionId,
        status: evaluation.requiresManualApproval ? "pending_approval" : "rejected",
        chainId: signRequest.chainId,
        to: transfer.to,
        value: transfer.value,
        token: transfer.token,
        policyResults: evaluation.results,
        sponsorship: sponsorshipPayload,
      });
      return c.json<ApiResponse>(
        {
          ok: evaluation.requiresManualApproval,
          error: evaluation.requiresManualApproval ? undefined : "Transfer rejected by policy",
          data: response,
        },
        evaluation.requiresManualApproval ? 202 : 403,
      );
    }

    let solanaExecutionToken: string | null = null;
    let storedTransferActionPayload: Record<string, unknown> = baseTransferActionPayload;
    const solanaSigningBinding = isSolanaTokenTransfer
      ? (solanaRecoveryBinding ?? {
          txId: actionId,
          requestDigest: parsedSolanaTransferApproval?.reviewedRequestDigest,
        })
      : solanaRecoveryBinding;
    if (solanaSigningBinding) {
      try {
        const staged = await stageSolanaRecoveryAnchor({
          tenantId,
          agentId,
          transaction: signRequest.data ?? "",
          chainId: transfer.chainId,
          toAddress: transfer.to,
          value: transfer.value,
          broadcastRequested: transfer.broadcast,
          blindSigned: false,
          policyResults: evaluation.results,
          binding: solanaSigningBinding,
          actionType: "transfer",
          actionPayload: baseTransferActionPayload,
          ...(isSolanaTokenTransfer && parsedSolanaTransferApproval
            ? {
                parsedAuthorization: {
                  messageDigest: normalizedSolanaMessageDigest(signRequest.data!),
                  parsedEffects: parsedSolanaTransferApproval.parsedEffects,
                  policyRevisionHash: transferPolicyRevisionHash,
                },
              }
            : {}),
        });
        if (!staged.executionToken) {
          return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
        }
        solanaExecutionToken = staged.executionToken;
        storedTransferActionPayload = readSolanaRecoveryMetadata(staged.row.actionPayload);
      } catch (error) {
        if (error instanceof SolanaIdempotencyConflictError) {
          return c.json<ApiResponse>({ ok: false, error: error.message }, 409);
        }
        throw error;
      }
    }

    let completedResult: string | null = null;
    let completedStatus: "broadcast" | "signed" | null = null;
    let sponsoredTransferStaged = false;
    let transferActionStaged = false;
    try {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "wallet_action.transfer.authorized",
        resourceType: "wallet_action",
        resourceId: actionId,
        metadata: {
          chainId: signRequest.chainId,
          to: transfer.to,
          value: transfer.value,
          token: transfer.token,
          broadcast: transfer.broadcast,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });
      if (
        sponsorshipPayload?.sponsored === true &&
        !solanaRecoveryBinding &&
        !solanaExecutionToken
      ) {
        await db.insert(transactions).values({
          id: actionId,
          agentId,
          status: "pending",
          toAddress: signRequest.to,
          value: signRequest.value,
          data: signRequest.data,
          chainId: signRequest.chainId,
          actionType: "transfer",
          actionPayload: storedTransferActionPayload,
          policyResults: evaluation.results,
        });
        sponsoredTransferStaged = true;
        transferActionStaged = true;
      }
      const reservationError = await recordSponsoredActionIfNeeded({
        sponsorship: sponsorshipPayload,
        tenantId,
        agentId,
        txId: actionId,
        chainId: signRequest.chainId,
        caip2: toCaip2(signRequest.chainId),
        actionType: "transfer",
        status: "reserved",
      });
      if (typeof reservationError === "string") {
        if (sponsoredTransferStaged) {
          await db.delete(transactions).where(eq(transactions.id, actionId));
          sponsoredTransferStaged = false;
          transferActionStaged = false;
        }
        return c.json<ApiResponse>({ ok: false, error: reservationError }, 403);
      }
      if (!isSolanaTransfer && transfer.broadcast) {
        storedTransferActionPayload = stageNonSolanaAccountingEffects(storedTransferActionPayload, {
          txId: actionId,
          occurredAt: new Date(),
          shouldAccount: transfer.broadcast,
        });
        if (sponsoredTransferStaged) {
          await db
            .update(transactions)
            .set({
              status: "approved",
              actionPayload: storedTransferActionPayload,
              policyResults: evaluation.results,
            })
            .where(and(eq(transactions.id, actionId), eq(transactions.agentId, agentId)));
        } else {
          await db.insert(transactions).values({
            id: actionId,
            agentId,
            status: "approved",
            toAddress: signRequest.to,
            value: signRequest.value,
            data: signRequest.data,
            chainId: signRequest.chainId,
            actionType: "transfer",
            actionPayload: storedTransferActionPayload,
            policyResults: evaluation.results,
          });
          transferActionStaged = true;
        }
      }
      let result: string;
      let solanaArtifactEvidence:
        | {
            artifactSignature: string;
            recentBlockhash: string;
            blockhashKind: "recent" | "durable_nonce" | "unknown";
          }
        | undefined;
      let solanaSigningResult: SolanaSigningResult | null = null;
      if (isSolanaTokenTransfer) {
        if (!signRequest.data) {
          throw new Error("SPL transfer transaction was not built");
        }
        // Parsed SPL execution is normally pre-staged by the durable Solana
        // claim above. Only create a row when no claim or sponsorship row did.
        if (!solanaExecutionToken && !sponsoredTransferStaged)
          await db.insert(transactions).values({
            id: actionId,
            agentId,
            status: "pending",
            toAddress: transfer.to,
            value: transfer.value,
            data: signRequest.data,
            chainId: transfer.chainId,
            actionType: "transfer",
            actionPayload: storedTransferActionPayload,
            policyResults: evaluation.results,
          });
        if (!solanaExecutionToken || !parsedSolanaTransferApproval) {
          throw new SolanaExecutionLeaseConflictError(
            "SPL transfer lacks a durable parsed Solana execution claim",
          );
        }
        const messageDigest = normalizedSolanaMessageDigest(signRequest.data);
        const executionPayloadDigest = executionPayloadDigestForGovernedSolanaParsedSign(
          {
            agentId,
            tenantId,
            transaction: signRequest.data,
            chainId: transfer.chainId,
            broadcast: transfer.broadcast,
          },
          {
            messageDigest,
            parsedEffects: parsedSolanaTransferApproval.parsedEffects,
            policyRevisionHash: transferPolicyRevisionHash,
          },
        );
        const signed = await new GovernedVault(vault, async () => {
          throw new GovernedVaultError(
            "EVM execution authorization is unavailable on the Solana gateway",
            "unsupported_chain_family",
          );
        }).signSolanaParsedTransactionAuthorized(
          {
            agentId,
            tenantId,
            transaction: signRequest.data,
            chainId: transfer.chainId,
            broadcast: transfer.broadcast,
            onBroadcastPrepared: (checkpoint) =>
              checkpointSolanaBroadcastSubmission(
                actionId,
                agentId,
                solanaExecutionToken!,
                checkpoint,
              ),
          },
          {
            txId: actionId,
            executionToken: solanaExecutionToken,
            executionClaimDigest: executionClaimDigestForGovernedSolanaParsedSign({
              executionPayloadDigest,
              executionToken: solanaExecutionToken,
              txId: actionId,
            }),
            executionPayloadDigest,
            messageDigest,
            parsedEffects: parsedSolanaTransferApproval.parsedEffects,
            policyRevisionHash: transferPolicyRevisionHash,
            consumeExecutionClaim: consumeParsedSolanaExecutionClaim,
          },
        );
        solanaSigningResult = { ...signed, caip2: toCaip2(transfer.chainId) };
        result = signed.signature;
        if (signed.artifactSignature && signed.recentBlockhash && signed.blockhashKind) {
          solanaArtifactEvidence = {
            artifactSignature: signed.artifactSignature,
            recentBlockhash: signed.recentBlockhash,
            blockhashKind: signed.blockhashKind,
          };
        }
      } else {
        result = await vault.signTransaction(signRequest, {
          txId: actionId,
          policyResults: evaluation.results,
          status: transfer.broadcast ? "broadcast" : "signed",
          ...(solanaExecutionToken
            ? {
                solanaRecoveryExecutionToken: solanaExecutionToken,
                onSolanaBroadcastPrepared: (checkpoint) =>
                  checkpointSolanaBroadcastSubmission(
                    actionId,
                    agentId,
                    solanaExecutionToken,
                    checkpoint,
                  ),
              }
            : {}),
        });
      }
      const txStatus = transfer.broadcast ? "broadcast" : "signed";
      completedResult = result;
      completedStatus = txStatus;
      if (
        isSolanaTokenTransfer &&
        solanaExecutionToken &&
        (!solanaSigningResult ||
          !(await finalizeSolanaRecoveryAnchor(
            actionId,
            agentId,
            solanaExecutionToken,
            solanaSigningResult,
          )))
      ) {
        return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
      }
      const signedTx = transfer.broadcast ? undefined : result;
      const completedAt = new Date();
      const updatedTransfer = await db
        .update(transactions)
        .set({
          status: txStatus,
          txHash: transfer.broadcast ? result : solanaArtifactEvidence?.artifactSignature,
          actionType: "transfer",
          ...(solanaRecoveryBinding
            ? {}
            : {
                actionPayload: isSolanaTransfer
                  ? { ...storedTransferActionPayload, ...solanaArtifactEvidence }
                  : stageNonSolanaAccountingEffects(storedTransferActionPayload, {
                      txId: actionId,
                      occurredAt: completedAt,
                      shouldAccount: transfer.broadcast,
                    }),
              }),
          policyResults: evaluation.results,
          signedAt: completedAt,
        })
        .where(
          and(
            eq(transactions.id, actionId),
            eq(transactions.agentId, agentId),
            solanaExecutionToken
              ? and(
                  eq(transactions.status, txStatus),
                  transfer.broadcast
                    ? eq(transactions.txHash, result)
                    : eq(transactions.txHash, solanaSigningResult?.artifactSignature ?? ""),
                  sql`${transactions.actionPayload}->>'executionToken' = ${solanaExecutionToken}`,
                )
              : undefined,
          ),
        )
        .returning({ id: transactions.id });
      if (updatedTransfer.length !== 1) {
        if (solanaExecutionToken) {
          return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
        }
        throw new Error("Transfer success write was not applied");
      }

      if (solanaExecutionToken && transfer.broadcast) {
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId: actionId,
          signature: result,
        });
      } else {
        if (
          transfer.broadcast &&
          !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId: actionId }))
        ) {
          return accountingEffectsPendingResponse(c, actionId, txStatus);
        }
        await recordSponsoredActionIfNeeded({
          sponsorship: sponsorshipPayload,
          tenantId,
          agentId,
          txId: actionId,
          chainId: signRequest.chainId,
          caip2: toCaip2(signRequest.chainId),
          txHash: transfer.broadcast ? result : undefined,
          actionType: "transfer",
          status: transfer.broadcast ? "submitted" : "signed",
        });

        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "wallet_action.transfer.succeeded",
          resourceType: "wallet_action",
          resourceId: actionId,
          metadata: {
            chainId: signRequest.chainId,
            to: transfer.to,
            value: transfer.value,
            token: transfer.token,
            broadcast: transfer.broadcast,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            txHash: transfer.broadcast ? result : undefined,
          },
        });
        dispatchWebhook(tenantId, agentId, "wallet_action.transfer.succeeded", {
          actionId,
          txHash: transfer.broadcast ? result : undefined,
        });
        if (transfer.broadcast) {
          dispatchTransactionLifecycleWebhook(tenantId, agentId, "transaction.broadcasted", {
            txId: actionId,
            txHash: result,
            chainId: signRequest.chainId,
            status: "broadcast",
          });
        }
      }

      return c.json<ApiResponse>({
        ok: true,
        data: transferActionResponse({
          actionId,
          status: txStatus,
          chainId: signRequest.chainId,
          to: transfer.to,
          value: transfer.value,
          token: transfer.token,
          txHash: transfer.broadcast ? result : undefined,
          signedTx,
          sponsorship: sponsorshipPayload,
          policyResults: evaluation.results,
        }),
      });
    } catch (e: unknown) {
      if (e instanceof SolanaRecoveryOwnershipLostError) {
        return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
      }
      if (solanaRecoveryBinding && e instanceof ExternalBroadcastOutcomeUnknownError) {
        const preserved = await preserveUnknownSolanaOutcome(
          actionId,
          agentId,
          solanaExecutionToken,
          e.transactionHash,
        );
        if (!preserved) {
          return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
        }
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId: actionId,
          signature: e.transactionHash,
        });
        return externalBroadcastOutcomeUnknownResponse(c, e, actionId) as Response;
      }
      if (solanaRecoveryBinding && e instanceof SolanaBroadcastNotSubmittedError) {
        const marked = await markSolanaBroadcastNotSubmitted(
          tenantId,
          actionId,
          agentId,
          solanaExecutionToken,
          e.transactionHash,
        );
        if (!marked) return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Solana RPC preflight rejected the transfer",
            data: { actionId },
          },
          502,
        );
      }
      const frozen = frozenSigningResponse(c, e);
      if (frozen) return frozen;
      if (completedResult && completedStatus) {
        if (completedStatus === "signed") {
          // Signed bytes must never be returned after their durable evidence or
          // required audit failed to commit.
          return c.json<ApiResponse>(
            { ok: false, error: "Signed artifact bookkeeping did not commit" },
            500,
          );
        }
        if (solanaExecutionToken && transfer.broadcast) {
          await tryCompleteSolanaRecoveryEffects({
            tenantId,
            agentId,
            txId: actionId,
            signature: completedResult,
          });
        } else {
          const recoveredAt = new Date();
          await db
            .update(transactions)
            .set({
              status: completedStatus,
              txHash: transfer.broadcast ? completedResult : undefined,
              actionType: "transfer",
              ...(solanaRecoveryBinding
                ? {}
                : {
                    actionPayload: isSolanaTransfer
                      ? storedTransferActionPayload
                      : stageNonSolanaAccountingEffects(storedTransferActionPayload, {
                          txId: actionId,
                          occurredAt: recoveredAt,
                          shouldAccount: transfer.broadcast,
                        }),
                  }),
              policyResults: evaluation.results,
              signedAt: recoveredAt,
            })
            .where(eq(transactions.id, actionId))
            .catch(() => null);
          if (
            transfer.broadcast &&
            !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId: actionId }))
          ) {
            return accountingEffectsPendingResponse(c, actionId, completedStatus);
          }
        }

        return c.json<ApiResponse>({
          ok: true,
          data: transferActionResponse({
            actionId,
            status: completedStatus,
            chainId: signRequest.chainId,
            to: transfer.to,
            value: transfer.value,
            token: transfer.token,
            txHash: transfer.broadcast ? completedResult : undefined,
            signedTx: transfer.broadcast ? undefined : completedResult,
            sponsorship: sponsorshipPayload,
            policyResults: evaluation.results,
          }),
        });
      }
      if (solanaExecutionToken) {
        if (!(await markSolanaRecoveryAnchorFailed(actionId, agentId, solanaExecutionToken))) {
          return solanaLostOwnershipResponse(c, actionId, agentId, "transfer");
        }
      } else if (transferActionStaged) {
        await db
          .update(transactions)
          .set({ status: "failed", policyResults: evaluation.results })
          .where(and(eq(transactions.id, actionId), eq(transactions.agentId, agentId)));
      } else {
        await db.insert(transactions).values({
          id: actionId,
          agentId,
          status: "failed",
          toAddress: signRequest.to,
          value: signRequest.value,
          data: signRequest.data,
          chainId: signRequest.chainId,
          actionType: "transfer",
          actionPayload: baseTransferActionPayload,
          policyResults: evaluation.results,
        });
      }
      await recordSponsoredActionIfNeeded({
        sponsorship: sponsorshipPayload,
        tenantId,
        agentId,
        txId: actionId,
        chainId: signRequest.chainId,
        caip2: toCaip2(signRequest.chainId),
        actionType: "transfer",
        status: "failed",
      });
      const error = isRpcError(e) ? extractRpcErrorMessage(e) : sanitizeErrorMessage(e);
      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "wallet_action.transfer.failed",
        resourceType: "wallet_action",
        resourceId: actionId,
        metadata: { error },
      });
      dispatchWebhook(tenantId, agentId, "wallet_action.transfer.failed", { actionId, error });
      return c.json<ApiResponse>(
        { ok: false, error, data: { actionId } },
        isRpcError(e) ? 502 : 500,
      );
    }
  });
});

vaultRoutes.get("/:agentId/actions/by-ref/:ref", async (c) => {
  const missing = () => c.json<ApiResponse>({ ok: false, error: "Wallet action not found" }, 404);
  if (!requireAgentAccess(c)) return missing();
  const ref = c.req.param("ref");
  if (!validExecutionRef(ref))
    return c.json<ApiResponse>({ ok: false, error: "Invalid executionRef" }, 400);
  const tenantId = c.get("tenantId");
  const userId = c.get("userId");
  return withAuthenticatedTenantDatabase(
    tenantId,
    "vault-action-lookup",
    userId ?? tenantId,
    async () => {
      const [row] = await db
        .select({
          txId: transactions.id,
          executionRef: transactions.executionRef,
          status: transactions.status,
          txHash: transactions.txHash,
        })
        .from(transactions)
        .innerJoin(agents, eq(agents.id, transactions.agentId))
        .where(
          and(
            eq(agents.tenantId, tenantId),
            eq(transactions.agentId, c.req.param("agentId")),
            eq(transactions.executionRef, ref),
          ),
        )
        .limit(1);
      return row ? c.json<ApiResponse>({ ok: true, data: row }) : missing();
    },
    userId,
  );
});

vaultRoutes.get("/:agentId/actions/:actionId", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction lifecycle updates require owner or admin session with recent MFA",
      },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const actionId = c.req.param("actionId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) return c.json<ApiResponse>({ ok: false, error: "Wallet action not found" }, 404);

  const [row] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.id, actionId),
        eq(transactions.agentId, agentId),
        eq(transactions.actionType, "transfer"),
      ),
    );
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Wallet action not found" }, 404);
  const actionPayload = getTransferActionPayload(row.actionPayload);
  if (!actionPayload) {
    return c.json<ApiResponse>({ ok: false, error: "Wallet action not found" }, 404);
  }

  const status =
    row.status === "pending"
      ? "pending_approval"
      : row.status === "rejected"
        ? "rejected"
        : row.status === "broadcast"
          ? "broadcast"
          : row.status === "confirmed"
            ? "confirmed"
            : row.status === "failed"
              ? "failed"
              : row.status === "outcome_unknown"
                ? "outcome_unknown"
                : "signed";
  return c.json<ApiResponse>({
    ok: true,
    data: {
      id: row.id,
      type: "transfer",
      status,
      chainId: row.chainId,
      to: actionPayload.recipient ?? row.toAddress,
      value: actionPayload.amount ?? row.value,
      token: actionPayload.token,
      txHash: row.txHash ?? undefined,
      policyResults: row.policyResults,
      createdAt: row.createdAt.toISOString(),
      signedAt: row.signedAt?.toISOString(),
      confirmedAt: row.confirmedAt?.toISOString(),
    },
  });
});

// ─── Approve transaction ──────────────────────────────────────────────────────

async function protectedVoteResponse(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  agentId: string,
  txId: string,
  suppliedDigest: unknown,
): Promise<Response> {
  const userId = c.get("userId");
  if (!userId || !hasTenantAdminSession(c) || !hasRecentSessionMfa(c))
    return c.json<ApiResponse>(
      { ok: false, error: "Protected voting requires an authenticated officer" },
      403,
    );
  const correlation = c.get("requestId") || crypto.randomUUID();
  const requestId =
    correlation.length <= 64 ? correlation : createHash("sha256").update(correlation).digest("hex");
  const finishAccounting = () =>
    runProtectedUnit(tenantId, userId, () =>
      completeNonSolanaAccountingEffects({ tenantId, agentId, txId }),
    ).catch(() => false);
  const unknown = () =>
    c.json<ApiResponse & { code: string }>(
      {
        ok: false,
        code: "outcome_unknown",
        error: "Protected execution outcome is unknown. Do not retry signing.",
        data: { txId, status: "outcome_unknown" },
      },
      409,
    );
  try {
    const decision = await coordinateProtectedVote(
      { tenantId, agentId, txId, userId, suppliedDigest },
      {
        validate: async (tx, row) => {
          const payload = getTransactionActionPayload(row.actionPayload);
          if (!payload)
            throw new ClaimRefusal(
              "PROTECTED_PRIMARY_EVM_REQUIRED",
              409,
              "Missing primary EVM execution payload",
            );
          const request: SignRequest = {
            ...toSignRequest(row),
            tenantId,
            broadcast: payload.broadcast,
            nonce: payload.nonce,
            gasLimit: payload.gasLimit,
            venue: payload.venue,
            walletAddress: payload.walletAddress,
          };
          if (payload.venue && payload.walletAddress && getDatabaseDriver() !== "postgres-js")
            throw new ClaimRefusal(
              "PROTECTED_COMMIT_BOUNDARY_UNAVAILABLE",
              503,
              "Venue custody requires a PostgreSQL session transport",
            );
          const digest = executionPayloadDigestForEvmSign(request);
          if (digest !== row.executionPayloadDigest)
            throw new ClaimRefusal(
              "REVIEW_DIGEST_MISMATCH",
              409,
              "Protected execution payload changed",
            );
          const policies = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"), tx);
          const revision = policyRevisionHashForPolicySet(policies);
          if (revision !== row.executionPolicyRevisionHash)
            throw new ClaimRefusal(
              "PROTECTED_POLICY_CHANGED",
              409,
              "Protected policy revision changed",
            );
          await assertVaultSigningActive({
            ...request,
            chainFamily: "evm",
            venue: payload.venue ?? null,
            db: tx as unknown as typeof db,
          });
          const target = await vault.resolveProtectedExecutionTarget(request, tx);
          if (
            target.backend !== row.executionBackend ||
            (target.backendIdentityDigest ?? null) !== row.executionBackendIdentityDigest
          )
            throw new ClaimRefusal(
              "PROTECTED_CUSTODY_CHANGED",
              409,
              "Protected custody binding changed",
            );
          vault.assertChainRpcReady(request.chainId);
          const limit = await enforceRateLimit(agentId, policies);
          if (!limit.allowed)
            throw new ClaimRefusal("PROTECTED_RATE_LIMIT", 429, "Rate limit exceeded");
          // Redis aggregates cannot include a claim still in flight. Serialize
          // this policy family conservatively until the prior debit is settled.
          if (policies.some((rule) => rule.enabled && rule.type === "aggregation")) {
            const unsettled = await findUnsettledProtectedSpend(tx, agentId);
            if (unsettled)
              throw new ClaimRefusal(
                "PROTECTED_ACCOUNTING_PENDING",
                409,
                "An earlier protected attempt has unresolved spend",
              );
          }
          const stats = await getTransactionStats(agentId, request.chainId, tx);
          const evaluation = await policyEngine.evaluate(policies, {
            request,
            ...stats,
            priceOracle,
            conditionSets: await loadConditionSetsForPolicies(tenantId, policies, tx),
            aggregations: await loadAggregationsForPolicies(policies, request),
          });
          if (!evaluation.approved && !evaluation.requiresManualApproval)
            throw new ClaimRefusal(
              "PROTECTED_POLICY_DENIED",
              403,
              "Current policy refuses the protected proposal",
            );
          return {
            request,
            payloadDigest: digest,
            policyRevisionHash: revision,
            policyResults: evaluation.results,
            ...target,
          };
        },
        authorize: async (tx, evaluation, queueId, authorizationId, proposal) => {
          // The held amount and chain are the original locked values. A
          // status-only cleanup, or even a much later unknown outcome, cannot
          // reopen spend. Only the claim-aware finalizer settles/releases it.

          const [staged] = await tx
            .update(transactions)
            .set({
              actionPayload: stageNonSolanaAccountingEffects(
                {
                  ...proposal.actionPayload,
                  protectedSpendReservation: {
                    queueId,
                    amount: proposal.value,
                    chainId: proposal.chainId,
                    state: "held",
                  },
                },
                {
                  txId,
                  occurredAt: new Date(),
                  shouldAccount: evaluation.request.broadcast !== false,
                },
              ),
            })
            .where(
              and(
                eq(transactions.id, txId),
                eq(transactions.agentId, agentId),
                eq(transactions.status, "pending"),
              ),
            )
            .returning({ id: transactions.id });
          if (!staged)
            throw new ClaimRefusal(
              "PROTECTED_PROPOSAL_CLOSED",
              409,
              "Protected proposal no longer pending",
            );

          const expected = {
            tenantId,
            agentId,
            capability: "wallet.sign_transaction" as const,
            backend: evaluation.backend,
            backendIdentityDigest: evaluation.backendIdentityDigest,
            payloadDigest: evaluation.payloadDigest,
          };
          const auth = await mintExecutionAuthorization(
            {
              ...expected,
              requestId,
              policyRevisionHash: evaluation.policyRevisionHash,
              approvalId: queueId,
            },
            tx,
            authorizationId,
          );
          const nonceId = await consumeExecutionAuthorizationNonce(auth, expected, tx);
          return { authorization: auth, nonceId };
        },
      },
    );
    if (decision.kind === "expired")
      return c.json(
        { ok: false, code: "PROTECTED_PROPOSAL_EXPIRED", error: "Protected proposal expired" },
        409,
      );
    if (decision.kind === "recorded")
      return (await finishAccounting())
        ? c.json({ ok: true, data: { txId, txHash: decision.txHash } })
        : accountingEffectsPendingResponse(c, txId, decision.status);
    if (decision.kind === "unknown") {
      await finishAccounting();
      return unknown();
    }
    if (decision.kind === "pending") return c.json<ApiResponse>({ ok: true, data: decision.data });
    const { evaluation, authorization, binding, permit } = decision;
    try {
      const governed = new GovernedVault(vault, async () => {
        throw new Error("Protected nonce was already consumed");
      });
      const broadcast = evaluation.request.broadcast !== false;
      const result = await governed.signTransactionAuthorized(evaluation.request, {
        executionAuthorization: authorization,
        executionPayloadDigest: evaluation.payloadDigest,
        protectedPermit: permit,
        txId,
        policyResults: evaluation.policyResults,
        status: broadcast ? "broadcast" : "signed",
      });
      if (broadcast && !(await finishAccounting()))
        return accountingEffectsPendingResponse(c, txId, "broadcast");
      dispatchWebhook(tenantId, agentId, "tx_signed", {
        txId,
        txHash: broadcast ? result : undefined,
        chainId: evaluation.request.chainId,
      });
      return c.json<ApiResponse>({
        ok: true,
        data: broadcast ? { txId, txHash: result } : { txId, signedTx: result },
      });
    } catch (error) {
      const refused =
        error instanceof ProtectedPreDispatchRefusal || error instanceof GovernedVaultError;
      const status = await recordProtectedOutcome(
        binding,
        refused ? "failed" : "outcome_unknown",
      ).catch(() => null);
      if (refused && status === "failed")
        return c.json<ApiResponse>({ ok: false, error: "Protected signer refused dispatch" }, 409);
      if (status === "outcome_unknown") await finishAccounting();
      return unknown();
    }
  } catch (error) {
    if (error instanceof ProtectedPreDispatchRefusal)
      return c.json(
        {
          ok: false,
          code: "PROTECTED_CUSTODY_CHANGED",
          error: "Protected custody is unavailable or no longer matches",
        },
        409,
      );
    if (error instanceof ProtectedSignerError)
      return c.json(
        { ok: false, code: error.code, error: error.message },
        mapProtectedSignerErrorStatus(error.code),
      );
    if (error instanceof ClaimRefusal)
      return error.code === "outcome_unknown"
        ? unknown()
        : c.json({ ok: false, code: error.code, error: error.message }, error.status);
    if (error instanceof ProtectedAdmissionError)
      return c.json({ ok: false, error: "Protected execution capacity unavailable" }, 503);
    const frozen = frozenSigningResponse(c, error);
    if (frozen) return frozen;
    if (
      error instanceof TransactionActionPayloadValidationError ||
      error instanceof ExecutionPayloadNormalizationError
    )
      return c.json({ ok: false, error: "Malformed protected execution payload" }, 409);
    return c.json({ ok: false, error: "Protected execution could not be confirmed" }, 503);
  }
}

vaultRoutes.post("/:agentId/approve/:txId", async (c) => {
  if (!hasTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction approval requires owner or admin session",
      },
      403,
    );
  }
  if (!hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction approval requires recent MFA verification" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const actorId = c.get("userId") ?? tenantId;
  if (!(await hasCurrentTenantAdminMembership(tenantId, c.get("userId")))) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Transaction approval requires an active owner or admin tenant membership at review time",
      },
      403,
    );
  }
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedPosture = await loadProtectedAgentPosture(tenantId, agentId);
  if (protectedPosture.isProtected) {
    const body = await safeJsonParse<{ reviewDigest?: unknown }>(c);
    return protectedVoteResponse(c, tenantId, agentId, txId, body?.reviewDigest);
  }
  const [transaction] = await db
    .select({
      transaction: transactions,
      approval: {
        status: approvalQueue.status,
        requestedByType: approvalQueue.requestedByType,
        requestedById: approvalQueue.requestedById,
        resolvedByType: approvalQueue.resolvedByType,
        resolvedById: approvalQueue.resolvedById,
        reviewDigest: approvalQueue.reviewDigest,
        officerApprovals: approvalQueue.officerApprovals,
      },
    })
    .from(transactions)
    .innerJoin(
      approvalQueue,
      and(eq(approvalQueue.txId, transactions.id), eq(approvalQueue.agentId, transactions.agentId)),
    )
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));
  if (!transaction) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  }
  const pendingApproval = transaction.approval;
  if (pendingApproval.reviewDigest !== null)
    return c.json<ApiResponse>(
      { ok: false, error: "Protected proposal posture changed. Submit a fresh proposal." },
      409,
    );
  const transactionRow = transaction.transaction;
  const approverPrincipal = approvalPrincipal(c, agentId);
  if (isSameApprovalPrincipal(pendingApproval, approverPrincipal)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Manual approval requires separation of duties from the requester",
      },
      403,
    );
  }

  const approveRpcPreflight = chainRpcPreflightResponse(c, transactionRow.chainId, agentId);
  if (approveRpcPreflight) return approveRpcPreflight;

  const isSolana = transactionRow.chainId === 101 || transactionRow.chainId === 102;
  const approvalRecoveryMetadata = readSolanaRecoveryMetadata(transactionRow.actionPayload);
  const queuedSolanaSigningMode =
    approvalRecoveryMetadata.signingMode === "parsed" ||
    approvalRecoveryMetadata.signingMode === "blind"
      ? approvalRecoveryMetadata.signingMode
      : null;
  const isQueuedSolanaSplTransfer =
    isSolana &&
    transactionRow.actionType === "transfer" &&
    typeof approvalRecoveryMetadata.token === "string" &&
    approvalRecoveryMetadata.token !== "native";
  let queuedParsedSolanaEffects: GovernedSolanaParsedEffects | null = null;
  if (
    isSolana &&
    (transactionRow.actionType === "solana_transaction" || isQueuedSolanaSplTransfer) &&
    queuedSolanaSigningMode === null
  ) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "This pending Solana approval predates signing-mode binding and cannot be replayed. Resubmit the transaction.",
      },
      409,
    );
  }
  if (isQueuedSolanaSplTransfer && queuedSolanaSigningMode !== "parsed") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Approved SPL transfers require a parsed signing-mode binding",
      },
      409,
    );
  }
  if (isSolana && queuedSolanaSigningMode === "parsed") {
    if (!transactionRow.data) {
      return c.json<ApiResponse>(
        { ok: false, error: "Approved parsed Solana transaction blob is unavailable" },
        409,
      );
    }
    try {
      const lookupTables = await resolveServerSolanaLookupTables(
        transactionRow.data,
        transactionRow.chainId,
      );
      queuedParsedSolanaEffects = assertQueuedParsedSolanaIntent({
        tenantId,
        agentId,
        transaction: transactionRow.data,
        chainId: transactionRow.chainId,
        toAddress: transactionRow.toAddress,
        value: transactionRow.value,
        actionType: transactionRow.actionType,
        metadata: approvalRecoveryMetadata,
        lookupTables,
      });
    } catch (error) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            error instanceof Error
              ? error.message
              : "Approved parsed Solana transaction failed policy revalidation",
        },
        409,
      );
    }
  }
  if (
    isSolana &&
    pendingApproval.status === "approved" &&
    (transactionRow.status === "outcome_unknown" ||
      transactionRow.status === "broadcast" ||
      transactionRow.status === "confirmed")
  ) {
    return solanaLostOwnershipResponse(c, txId, agentId, "approval");
  }
  if (
    !isSolana &&
    pendingApproval.status === "approved" &&
    (transactionRow.status === "broadcast" ||
      transactionRow.status === "confirmed" ||
      transactionRow.status === "outcome_unknown")
  ) {
    if (!(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))) {
      return accountingEffectsPendingResponse(c, txId, transactionRow.status);
    }
    if (transactionRow.status === "outcome_unknown" && transactionRow.txHash) {
      return externalBroadcastOutcomeUnknownResponse(
        c,
        new ExternalBroadcastOutcomeUnknownError(transactionRow.txHash),
        txId,
      ) as Response;
    }
    if (transactionRow.txHash) {
      return c.json<ApiResponse<{ txId: string; txHash: string }>>({
        ok: true,
        data: { txId, txHash: transactionRow.txHash },
      });
    }
  }
  const leaseUntil =
    typeof approvalRecoveryMetadata.attemptLeaseUntil === "string"
      ? Date.parse(approvalRecoveryMetadata.attemptLeaseUntil)
      : Number.NaN;
  const isFreshApproval =
    transactionRow.status === "pending" && pendingApproval.status === "pending";
  const isApprovedSolanaResume =
    isSolana &&
    pendingApproval.status === "approved" &&
    approvalRecoveryMetadata.recoveryType === "solana_transaction" &&
    approvalRecoveryMetadata.recoveryActionType === (transactionRow.actionType ?? "transaction") &&
    (transactionRow.status === "pending" ||
      (transactionRow.status === "approved" &&
        Number.isFinite(leaseUntil) &&
        leaseUntil <= Date.now()));
  if (!isFreshApproval && !isApprovedSolanaResume) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction already processed or not found" },
      409,
    );
  }
  const transferPayload =
    transactionRow.actionType === "transfer"
      ? getTransferActionPayload(transactionRow.actionPayload)
      : null;
  const sendCallsPayload =
    transactionRow.actionType === "send_calls"
      ? getSendCallsActionPayload(transactionRow.actionPayload)
      : null;
  // Validate the stored transaction action payload strictly. A malformed present
  // field (wrong-type broadcast, string/float/negative/unsafe nonce, wrong-type
  // gasLimit/venue/walletAddress) THROWS here rather than being silently
  // coerced/dropped. We fail closed with a specific rejection audit and 409 so
  // no mutated intent can ever reach the replay digest / raw signer.
  let transactionPayload: ReturnType<typeof getTransactionActionPayload> = null;
  if (!transactionRow.actionType || transactionRow.actionType === "transaction") {
    try {
      transactionPayload = getTransactionActionPayload(transactionRow.actionPayload);
    } catch (error) {
      if (error instanceof TransactionActionPayloadValidationError) {
        const malformedField = error.field;
        await writeVaultAudit(c, {
          tenantId,
          actorType: "user",
          actorId,
          action: "vault.execution_authorization.rejected",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            agentId,
            reason: "malformed_transaction_action_payload",
            field: malformedField,
          },
        });
        return c.json<ApiResponse>(
          {
            ok: false,
            error:
              "This pending EVM approval has a malformed transaction action payload and cannot be replayed. Resubmit the transaction.",
          },
          409,
        );
      }
      throw error;
    }
  }
  const isSendCallsAction = sendCallsPayload !== null;
  if (
    transactionRow.actionType === "send_calls" ||
    transactionRow.actionType === "user_operation" ||
    transactionRow.actionType === "authorization"
  ) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          transactionRow.actionType === "send_calls"
            ? "Approval execution for batch call actions is disabled until typed batch replay is implemented"
            : "Approval execution for unsafe account-abstraction actions is disabled until typed replay is implemented",
      },
      403,
    );
  }
  return withAgentSpendLock(agentId, async () => {
    // Resource-before-chain, including the ordinary path. Do not hold a
    // linked-row lock on R across the venue session's durable checkpoint.
    await writeVaultAudit(c, {
      tenantId,
      actorType: "user",
      actorId,
      action: transferPayload
        ? "wallet_action.transfer.approve.authorized"
        : isSendCallsAction
          ? "wallet_action.send_calls.approve.authorized"
          : "vault.approve.authorized",
      resourceType: transferPayload || isSendCallsAction ? "wallet_action" : "transaction",
      resourceId: txId,
      metadata: {
        agentId,
        chainId: transactionRow.chainId,
        to: transactionRow.toAddress,
        value: transactionRow.value,
        broadcast:
          transferPayload?.broadcast ??
          sendCallsPayload?.broadcast ??
          transactionPayload?.broadcast,
      },
    });
    const resolvedAt = new Date();
    let irreversibleResult = false;
    let completedTxHash: string | null = null;
    let approvedSolanaExecutionToken: string | null = null;
    let approvedSolanaActionPayload: Record<string, unknown> | null = null;
    try {
      const requestedBroadcast = transferPayload
        ? transferPayload.broadcast
        : sendCallsPayload
          ? sendCallsPayload.broadcast
          : isSolana && typeof approvalRecoveryMetadata.broadcast === "boolean"
            ? approvalRecoveryMetadata.broadcast
            : transactionPayload
              ? transactionPayload.broadcast
              : true;
      const shouldBroadcast = requestedBroadcast !== false;
      const approvalSignRequest: SignRequest = {
        ...toSignRequest(transactionRow),
        tenantId,
        nonce: transactionPayload?.nonce,
        gasLimit:
          transferPayload && transferPayload.token !== "native" && transactionRow.data
            ? "65000"
            : transactionPayload?.gasLimit,
        broadcast: requestedBroadcast,
        venue: transactionPayload?.venue,
        walletAddress: transactionPayload?.walletAddress,
      };
      const currentPolicySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
      const currentExecutionPolicyRevisionHash = policyRevisionHashForPolicySet(currentPolicySet);
      // A row that is neither Solana, nor a transfer action, nor a send_calls
      // action would, on the EVM path, reach the raw Vault.signTransaction
      // fallback. Every such row is a raw-EVM-signing candidate and MUST be
      // proven to be a validated primary EVM approval (typed transaction action
      // payload + non-null stored digest + non-null stored policy revision +
      // digest match). If any invariant is absent/malformed we reject fail-closed
      // here and NEVER route to raw signing. This closes the legacy/null-digest
      // and malformed-actionPayload replay-fail-open holes.
      const isRawEvmSigningCandidate = !isSolana && transferPayload === null && !isSendCallsAction;
      const isPrimaryEvmApproval = isRawEvmSigningCandidate && transactionPayload !== null;

      const failClosed = async (
        reason: string,
        error: string,
        replayPayloadDigest: string | null,
        extraMetadata?: Record<string, unknown>,
      ) => {
        await writeVaultAudit(c, {
          tenantId,
          actorType: "user",
          actorId,
          action: "vault.execution_authorization.rejected",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            agentId,
            reason,
            hasTransactionActionPayload: transactionPayload !== null,
            hasStoredPayloadDigest: transactionRow.executionPayloadDigest !== null,
            hasStoredPolicyRevisionHash: transactionRow.executionPolicyRevisionHash !== null,
            storedPayloadDigest: transactionRow.executionPayloadDigest,
            replayPayloadDigest,
            ...extraMetadata,
          },
        });
        return c.json<ApiResponse>({ ok: false, error }, 409);
      };

      // Compute the replay digest inside a guarded block. The shared normalizer
      // throws ExecutionPayloadNormalizationError on any malformed numeric caller
      // field (e.g. an unsafe-integer nonce). Convert it into the audited,
      // fail-closed 409 path with a specific reason.
      let approvalExecutionPayloadDigest: string | null = null;
      let approvalExecutionTarget: Awaited<ReturnType<typeof vault.resolveExecutionTarget>> = {
        backend: "local-vault",
      };
      if (isPrimaryEvmApproval) {
        try {
          approvalExecutionPayloadDigest = executionPayloadDigestForEvmSign(approvalSignRequest);
        } catch (error) {
          if (error instanceof ExecutionPayloadNormalizationError) {
            return failClosed(
              "malformed_transaction_action_payload",
              "This pending EVM approval has a malformed transaction action payload and cannot be replayed. Resubmit the transaction.",
              null,
              { field: error.field, error: error.message },
            );
          }
          throw error;
        }
      }

      if (isRawEvmSigningCandidate) {
        // 1. Require a valid typed transaction action payload. Missing or
        //    malformed action metadata must never fall through to raw signing.
        if (!isPrimaryEvmApproval) {
          return failClosed(
            "missing_or_malformed_transaction_action_payload",
            "This pending EVM approval lacks a valid typed transaction action payload and cannot be replayed. Resubmit the transaction.",
            approvalExecutionPayloadDigest,
          );
        }
        // 2. Require a non-null stored execution payload digest. Legacy/null-digest
        //    rows minted before the gateway must be resubmitted, never raw-signed.
        if (!transactionRow.executionPayloadDigest) {
          return failClosed(
            "missing_stored_execution_payload_digest",
            "This pending EVM approval predates execution-authorization binding (no stored payload digest) and cannot be replayed. Resubmit the transaction.",
            approvalExecutionPayloadDigest,
          );
        }
        // 3. Require a non-null stored execution policy revision hash. Binds the
        //    approval decision to the policy snapshot evaluated at queue time.
        if (!transactionRow.executionPolicyRevisionHash) {
          return failClosed(
            "missing_stored_execution_policy_revision_hash",
            "This pending EVM approval predates policy-revision binding (no stored policy revision hash) and cannot be replayed. Resubmit the transaction.",
            approvalExecutionPayloadDigest,
          );
        }
        // 4. Require the stored digest (from the immutable approval snapshot) to
        //    equal the digest recomputed from the replay request. This prevents
        //    any post-queue mutation of the approved caller intent.
        if (transactionRow.executionPayloadDigest !== approvalExecutionPayloadDigest) {
          return failClosed(
            "stored_digest_mismatch",
            "Pending transaction digest no longer matches the replay request",
            approvalExecutionPayloadDigest,
          );
        }
        // 5. Re-resolve the exact custody provider/key/address identity at
        //    approval time and require it to match the immutable queued
        //    snapshot. The authorization minted below repeats this commitment,
        //    and raw signing performs one final fresh re-resolution.
        approvalExecutionTarget = await vault.resolveExecutionTarget({
          tenantId,
          agentId,
          chainId: approvalSignRequest.chainId,
          venue: approvalSignRequest.venue,
          walletAddress: approvalSignRequest.walletAddress,
        });
        // 0087 adds the custody commitment after payload/policy binding already
        // existed. A pre-0087 row with NULL backend can safely mean ONLY the
        // legacy local vault: external custody did not have a governed approval
        // path. Preserve those local approvals while still rejecting a NULL row
        // that now resolves to any external provider.
        const storedExecutionBackend = transactionRow.executionBackend ?? "local-vault";
        if (
          storedExecutionBackend !== approvalExecutionTarget.backend ||
          transactionRow.executionBackendIdentityDigest !==
            (approvalExecutionTarget.backendIdentityDigest ?? null)
        ) {
          return failClosed(
            "custody_identity_changed_since_approval_request",
            "The custody provider, key, or address changed after this approval was requested. Resubmit the transaction.",
            approvalExecutionPayloadDigest,
            {
              storedBackend: storedExecutionBackend,
              storedBackendIdentityDigest: transactionRow.executionBackendIdentityDigest,
              resolvedBackend: approvalExecutionTarget.backend,
              resolvedBackendIdentityDigest: approvalExecutionTarget.backendIdentityDigest,
            },
          );
        }
      }
      const currentRateLimitResult = await enforceRateLimit(agentId, currentPolicySet);
      if (!currentRateLimitResult.allowed) {
        if (currentRateLimitResult.headers) {
          for (const [key, value] of Object.entries(currentRateLimitResult.headers)) {
            c.header(key, value);
          }
        }
        return c.json<ApiResponse>(
          { ok: false, error: currentRateLimitResult.reason || "Rate limit exceeded" },
          429,
        );
      }
      if (currentRateLimitResult.headers) {
        for (const [key, value] of Object.entries(currentRateLimitResult.headers)) {
          c.header(key, value);
        }
      }
      const currentConditionSets = await loadConditionSetsForPolicies(tenantId, currentPolicySet);
      const stats = await getTransactionStats(agentId, approvalSignRequest.chainId);
      const currentTransferPrecheckFailure =
        isSolana &&
        transferPayload !== null &&
        transferPayload.token !== "native" &&
        transactionRow.toAddress
          ? splTransferPolicyPrecheck(
              currentPolicySet,
              transactionRow.toAddress,
              transferPayload.token,
            )
          : null;
      const currentEvaluation = currentTransferPrecheckFailure
        ? {
            approved: false,
            requiresManualApproval: false,
            results: [currentTransferPrecheckFailure],
          }
        : await policyEngine.evaluate(currentPolicySet, {
            request: approvalSignRequest,
            solanaAssets:
              queuedParsedSolanaEffects && transactionRow.data
                ? parseSolanaTransaction(transactionRow.data)
                : undefined,
            recentTxCount1h: stats.recentTxCount1h,
            recentTxCount24h: stats.recentTxCount24h,
            spentToday: stats.spentToday,
            spentThisWeek: stats.spentThisWeek,
            solanaUsdHistory: stats.solanaUsdHistory,
            additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
            additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
            priceOracle,
            conditionSets: currentConditionSets,
          });

      if (!currentEvaluation.approved && !currentEvaluation.requiresManualApproval) {
        await db
          .update(transactions)
          .set({ status: "rejected", policyResults: currentEvaluation.results })
          .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));
        await db
          .update(approvalQueue)
          .set({
            status: "rejected",
            resolvedAt,
            resolvedBy: `${approverPrincipal.type}:${approverPrincipal.id}`,
            resolvedByType: approverPrincipal.type,
            resolvedById: approverPrincipal.id,
          })
          .where(
            and(
              eq(approvalQueue.txId, txId),
              eq(approvalQueue.agentId, agentId),
              eq(approvalQueue.status, "pending"),
            ),
          );
        await writeVaultAudit(c, {
          tenantId,
          actorType: "user",
          actorId,
          action: "vault.approve.rejected_by_current_policy",
          resourceType: transferPayload || isSendCallsAction ? "wallet_action" : "transaction",
          resourceId: txId,
          metadata: {
            agentId,
            chainId: transactionRow.chainId,
            to: transactionRow.toAddress,
            value: transactionRow.value,
            policyResults: currentEvaluation.results,
          },
        });
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Pending transaction no longer satisfies current policy",
            data: { txId, results: currentEvaluation.results },
          },
          403,
        );
      }

      const requiresSolanaExecutionClaim =
        isSolana && (shouldBroadcast || transferPayload?.token === "native");
      const claimResult = isApprovedSolanaResume
        ? await db
            .select({ id: approvalQueue.id })
            .from(approvalQueue)
            .where(
              and(
                eq(approvalQueue.txId, txId),
                eq(approvalQueue.agentId, agentId),
                eq(approvalQueue.status, "approved"),
              ),
            )
            .limit(1)
        : requiresSolanaExecutionClaim
          ? await db
              .select({ id: approvalQueue.id })
              .from(approvalQueue)
              .where(
                and(
                  eq(approvalQueue.txId, txId),
                  eq(approvalQueue.agentId, agentId),
                  eq(approvalQueue.status, "pending"),
                  sql`${approvalQueue.consumedAt} is null`,
                  sql`${approvalQueue.reviewDigest} is null`,
                ),
              )
              .limit(1)
          : await db
              .update(approvalQueue)
              .set({
                status: "approved",
                resolvedAt,
                resolvedBy: `${approverPrincipal.type}:${approverPrincipal.id}`,
                resolvedByType: approverPrincipal.type,
                resolvedById: approverPrincipal.id,
              })
              .where(
                and(
                  eq(approvalQueue.txId, txId),
                  eq(approvalQueue.agentId, agentId),
                  eq(approvalQueue.status, "pending"),
                  sql`${approvalQueue.consumedAt} is null`,
                  sql`${approvalQueue.reviewDigest} is null`,
                ),
              )
              .returning();

      if (claimResult.length === 0) {
        return c.json<ApiResponse>(
          { ok: false, error: "Transaction already processed or not found" },
          409,
        );
      }
      if (transferPayload?.sponsorship?.sponsored === true && !shouldBroadcast) {
        await db
          .update(approvalQueue)
          .set({
            status: "pending",
            resolvedAt: null,
            resolvedBy: null,
            resolvedByType: null,
            resolvedById: null,
          })
          .where(and(eq(approvalQueue.txId, txId), eq(approvalQueue.agentId, agentId)));
        return c.json<ApiResponse>(
          {
            ok: false,
            error:
              "Gas sponsorship requires broadcast=true because signed-only actions do not spend sponsored gas",
          },
          400,
        );
      }
      if (transferPayload) {
        const reservationError = await recordSponsoredActionIfNeeded({
          sponsorship: transferPayload.sponsorship,
          tenantId,
          agentId,
          txId,
          chainId: transactionRow.chainId,
          caip2: toCaip2(transactionRow.chainId),
          actionType: "transfer",
          status: "reserved",
        });
        if (typeof reservationError === "string") {
          await db
            .update(approvalQueue)
            .set({
              status: "pending",
              resolvedAt: null,
              resolvedBy: null,
              resolvedByType: null,
              resolvedById: null,
            })
            .where(and(eq(approvalQueue.txId, txId), eq(approvalQueue.agentId, agentId)));
          return c.json<ApiResponse>({ ok: false, error: reservationError }, 403);
        }
      }
      if (requiresSolanaExecutionClaim) {
        const claimed = await claimApprovedSolanaExecution(transactionRow, {
          takeover: isApprovedSolanaResume,
          resolver: approverPrincipal,
          approvePendingQueue: isFreshApproval ? { resolvedAt } : undefined,
          ...(queuedSolanaSigningMode === "parsed" &&
          transactionRow.data &&
          queuedParsedSolanaEffects
            ? {
                parsedAuthorization: {
                  tenantId,
                  messageDigest: normalizedSolanaMessageDigest(transactionRow.data),
                  parsedEffects: queuedParsedSolanaEffects,
                  policyRevisionHash: currentExecutionPolicyRevisionHash,
                },
              }
            : {}),
        });
        approvedSolanaExecutionToken = claimed.executionToken;
        approvedSolanaActionPayload = claimed.actionPayload;
      }
      if (!isSolana && shouldBroadcast) {
        await db
          .update(transactions)
          .set({
            actionPayload: stageNonSolanaAccountingEffects(transactionRow.actionPayload, {
              txId,
              occurredAt: resolvedAt,
              shouldAccount: true,
            }),
          })
          .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));
      }
      dispatchIntentWebhook(tenantId, agentId, "intent.authorized", {
        intentId: txId,
        actionType: transactionRow.actionType,
        status: "authorized",
        referenceId: actionReferenceId(transactionRow.actionPayload),
        policyResults: transactionRow.policyResults,
      });

      let txHash: string;
      let solanaArtifactEvidence:
        | {
            artifactSignature: string;
            recentBlockhash: string;
            blockhashKind: "recent" | "durable_nonce" | "unknown";
          }
        | undefined;

      if (isSolana) {
        const checkpoint = approvedSolanaExecutionToken
          ? (prepared: {
              signature: string;
              recentBlockhash: string;
              blockhashKind: "recent" | "durable_nonce" | "unknown";
            }) =>
              checkpointSolanaBroadcastSubmission(
                txId,
                agentId,
                approvedSolanaExecutionToken!,
                prepared,
              )
          : undefined;
        if (transferPayload?.token === "native" && !transactionRow.data) {
          const executionClaimDigest = approvedSolanaActionPayload?.executionDigest;
          if (
            !approvedSolanaExecutionToken ||
            typeof executionClaimDigest !== "string" ||
            executionClaimDigest.length === 0
          ) {
            throw new SolanaExecutionLeaseConflictError(
              "Approved Solana native transfer lacks a durable execution claim",
            );
          }
          const executionPayloadDigest =
            executionPayloadDigestForGovernedSolanaNativeSign(approvalSignRequest);
          const executionToken = approvedSolanaExecutionToken;
          const governedSolanaVault = new GovernedVault(vault, async () => {
            throw new GovernedVaultError(
              "EVM execution authorization is unavailable on the Solana gateway",
              "unsupported_chain_family",
            );
          });
          txHash = await governedSolanaVault.signSolanaNativeTransferAuthorized(
            approvalSignRequest,
            {
              txId,
              policyResults: currentEvaluation.results,
              status: shouldBroadcast ? "broadcast" : "signed",
              executionToken,
              executionClaimDigest,
              executionPayloadDigest,
              consumeExecutionClaim: assertApprovedSolanaExecutionClaim,
              onSolanaBroadcastPrepared: checkpoint,
              solanaRecoveryExecutionToken: shouldBroadcast ? executionToken : undefined,
            },
          );
        } else {
          if (!transactionRow.data) {
            throw new Error("Solana transaction blob not found; cannot replay approval");
          }
          const result =
            queuedSolanaSigningMode === "parsed"
              ? await (async () => {
                  if (!approvedSolanaExecutionToken || !queuedParsedSolanaEffects) {
                    throw new SolanaExecutionLeaseConflictError(
                      "Approved parsed Solana transaction lacks a durable execution claim",
                    );
                  }
                  const messageDigest = normalizedSolanaMessageDigest(transactionRow.data!);
                  const executionPayloadDigest = executionPayloadDigestForGovernedSolanaParsedSign(
                    {
                      agentId,
                      tenantId,
                      transaction: transactionRow.data!,
                      chainId: transactionRow.chainId,
                      broadcast: shouldBroadcast,
                      onBroadcastPrepared: checkpoint,
                    },
                    {
                      messageDigest,
                      parsedEffects: queuedParsedSolanaEffects,
                      policyRevisionHash: currentExecutionPolicyRevisionHash,
                    },
                  );
                  return new GovernedVault(vault, async () => {
                    throw new GovernedVaultError(
                      "EVM execution authorization is unavailable on the Solana gateway",
                      "unsupported_chain_family",
                    );
                  }).signSolanaParsedTransactionAuthorized(
                    {
                      agentId,
                      tenantId,
                      transaction: transactionRow.data!,
                      chainId: transactionRow.chainId,
                      broadcast: shouldBroadcast,
                      onBroadcastPrepared: checkpoint,
                    },
                    {
                      txId,
                      executionToken: approvedSolanaExecutionToken,
                      executionClaimDigest: executionClaimDigestForGovernedSolanaParsedSign({
                        executionPayloadDigest,
                        executionToken: approvedSolanaExecutionToken,
                        txId,
                      }),
                      executionPayloadDigest,
                      messageDigest,
                      parsedEffects: queuedParsedSolanaEffects,
                      policyRevisionHash: currentExecutionPolicyRevisionHash,
                      consumeExecutionClaim: consumeParsedSolanaExecutionClaim,
                    },
                  );
                })()
              : await vault.signSolanaTransaction({
                  agentId,
                  tenantId,
                  transaction: transactionRow.data,
                  chainId: transactionRow.chainId,
                  broadcast: shouldBroadcast,
                  ...(queuedSolanaSigningMode === "blind"
                    ? { allowBlindSign: true }
                    : {
                        expectedTo: transactionRow.toAddress,
                        expectedValue: transactionRow.value,
                      }),
                  onBroadcastPrepared: checkpoint,
                });
          txHash = result.signature;
          if (result.artifactSignature && result.recentBlockhash && result.blockhashKind) {
            solanaArtifactEvidence = {
              artifactSignature: result.artifactSignature,
              recentBlockhash: result.recentBlockhash,
              blockhashKind: result.blockhashKind,
            };
          }
          if (shouldBroadcast && approvedSolanaExecutionToken) {
            const finalized = await finalizeSolanaRecoveryAnchor(
              txId,
              agentId,
              approvedSolanaExecutionToken,
              result,
            );
            if (!finalized) return solanaLostOwnershipResponse(c, txId, agentId, "approval");
          }
        }
        irreversibleResult = shouldBroadcast;
        if (shouldBroadcast) completedTxHash = txHash;
      } else {
        if (isPrimaryEvmApproval && approvalExecutionPayloadDigest) {
          const executionAuthorization = await mintExecutionAuthorization({
            requestId: txId,
            tenantId,
            agentId,
            capability: "wallet.sign_transaction",
            payloadDigest: approvalExecutionPayloadDigest,
            backend: approvalExecutionTarget.backend,
            backendIdentityDigest: approvalExecutionTarget.backendIdentityDigest,
            policyRevisionHash: currentExecutionPolicyRevisionHash,
            approvalId: txId,
            idempotencyKey: c.req.header("Idempotency-Key") ?? undefined,
          });
          await writeVaultAudit(c, {
            tenantId,
            actorType: "user",
            actorId,
            action: "vault.execution_authorization.minted",
            resourceType: "execution_authorization",
            resourceId: executionAuthorization.id,
            metadata: {
              txId,
              payloadDigest: approvalExecutionPayloadDigest,
              originalPayloadDigest: transactionRow.executionPayloadDigest,
              originalPolicyRevisionHash: transactionRow.executionPolicyRevisionHash,
              policyRevisionHash: currentExecutionPolicyRevisionHash,
              backend: approvalExecutionTarget.backend,
              backendIdentityDigest: approvalExecutionTarget.backendIdentityDigest,
              approvalId: txId,
              expiresAt: executionAuthorization.expiresAt,
            },
          });
          const governedVault = new GovernedVault(vault, async (authorization, expected) => {
            try {
              await consumeExecutionAuthorization(authorization, expected);
              await writeVaultAudit(c, {
                tenantId,
                actorType: "user",
                actorId,
                action: "vault.execution_authorization.consumed",
                resourceType: "execution_authorization",
                resourceId: authorization.id,
                metadata: {
                  txId,
                  payloadDigest: expected.payloadDigest,
                  capability: expected.capability,
                  backend: expected.backend,
                },
              });
            } catch (error) {
              await writeVaultAudit(c, {
                tenantId,
                actorType: "user",
                actorId,
                action: "vault.execution_authorization.rejected",
                resourceType: "execution_authorization",
                resourceId: authorization.id,
                metadata: {
                  txId,
                  payloadDigest: expected.payloadDigest,
                  ...redactedThrownDiagnostics(error),
                },
              });
              throw error;
            }
          });
          txHash = await governedVault.signTransactionAuthorized(approvalSignRequest, {
            txId,
            policyResults: currentEvaluation.results,
            status: shouldBroadcast ? "broadcast" : "signed",
            executionAuthorization,
            executionPayloadDigest: approvalExecutionPayloadDigest,
          });
        } else {
          // Defense-in-depth: the fail-closed gate above returns early for every
          // raw-EVM-signing candidate that is not a validated primary EVM
          // approval, so this raw fallback must only ever handle non-primary EVM
          // action surfaces (transfer). A raw-EVM-signing candidate reaching here
          // is an invariant violation, not a signable request.
          if (isRawEvmSigningCandidate) {
            throw new Error(
              "invariant: primary EVM approval reached raw signer without gateway authorization",
            );
          }
          txHash = await vault.signTransaction(approvalSignRequest, {
            txId,
            policyResults: currentEvaluation.results,
            status: shouldBroadcast ? "broadcast" : "signed",
          });
        }
        irreversibleResult = shouldBroadcast;
        if (shouldBroadcast) completedTxHash = txHash;
      }

      const nextStatus = transferPayload
        ? transferPayload.broadcast === false
          ? "signed"
          : "broadcast"
        : sendCallsPayload
          ? sendCallsPayload.broadcast === false
            ? "signed"
            : "broadcast"
          : transactionPayload?.broadcast === false
            ? "signed"
            : "broadcast";
      const rebuiltApprovalActionPayload = transferPayload
        ? transferActionPayload({
            token: transferPayload.token,
            recipient: transferPayload.recipient ?? transactionRow.toAddress,
            amount: transferPayload.amount ?? transactionRow.value,
            broadcast: transferPayload.broadcast,
            referenceId: transferPayload.referenceId,
            sponsorship: transferPayload.sponsorship,
          })
        : transactionPayload
          ? transactionActionPayload({
              broadcast: transactionPayload.broadcast,
              referenceId: transactionPayload.referenceId,
              nonce: transactionPayload.nonce,
              gasLimit: transactionPayload.gasLimit,
              venue: transactionPayload.venue,
              walletAddress: transactionPayload.walletAddress,
            })
          : transactionRow.actionPayload;
      const completedApprovalActionPayload = isSolana
        ? {
            ...(transferPayload || transactionPayload
              ? (rebuiltApprovalActionPayload as Record<string, unknown>)
              : readSolanaRecoveryMetadata(transactionRow.actionPayload)),
            ...solanaArtifactEvidence,
          }
        : stageNonSolanaAccountingEffects(rebuiltApprovalActionPayload, {
            txId,
            occurredAt: resolvedAt,
            shouldAccount: shouldBroadcast,
          });
      const updatedApprovedTransactions = await db
        .update(transactions)
        .set({
          status: nextStatus,
          txHash: shouldBroadcast ? txHash : (solanaArtifactEvidence?.artifactSignature ?? null),
          executionPayloadDigest:
            approvalExecutionPayloadDigest ?? transactionRow.executionPayloadDigest,
          executionPolicyRevisionHash: isPrimaryEvmApproval
            ? currentExecutionPolicyRevisionHash
            : transactionRow.executionPolicyRevisionHash,
          policyResults: currentEvaluation.results,
          ...(approvedSolanaActionPayload
            ? {}
            : {
                actionPayload: completedApprovalActionPayload,
              }),
          signedAt: resolvedAt,
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            approvedSolanaExecutionToken
              ? and(
                  eq(transactions.status, shouldBroadcast ? "broadcast" : "signed"),
                  shouldBroadcast
                    ? eq(transactions.txHash, txHash)
                    : sql`${transactions.txHash} is null`,
                  sql`${transactions.actionPayload}->>'executionToken' = ${approvedSolanaExecutionToken}`,
                )
              : undefined,
          ),
        )
        .returning({ id: transactions.id });
      if (updatedApprovedTransactions.length !== 1) {
        throw new Error("Approved transaction execution owner changed before finalization");
      }

      if (approvedSolanaExecutionToken && shouldBroadcast) {
        await tryCompleteSolanaRecoveryEffects({ tenantId, agentId, txId, signature: txHash });
      } else {
        if (
          !isSolana &&
          shouldBroadcast &&
          !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))
        ) {
          return accountingEffectsPendingResponse(c, txId, nextStatus);
        }
        if (transferPayload) {
          await recordSponsoredActionIfNeeded({
            sponsorship: transferPayload.sponsorship,
            tenantId,
            agentId,
            txId,
            chainId: transactionRow.chainId,
            caip2: toCaip2(transactionRow.chainId),
            txHash: shouldBroadcast ? txHash : undefined,
            actionType: "transfer",
            status: shouldBroadcast ? "submitted" : "signed",
          });
        }

        await writeVaultAudit(c, {
          tenantId,
          actorType: "user",
          actorId,
          action: transferPayload
            ? "wallet_action.transfer.succeeded"
            : isSendCallsAction
              ? "wallet_action.send_calls.succeeded"
              : "vault.approve",
          resourceType: transferPayload || isSendCallsAction ? "wallet_action" : "transaction",
          resourceId: txId,
          metadata: {
            agentId,
            chainId: transactionRow.chainId,
            txHash: shouldBroadcast ? txHash : undefined,
            broadcast:
              transferPayload?.broadcast ??
              sendCallsPayload?.broadcast ??
              transactionPayload?.broadcast,
          },
        });

        if (transferPayload) {
          dispatchWebhook(tenantId, agentId, "wallet_action.transfer.succeeded", {
            actionId: txId,
            txHash: transferPayload.broadcast ? txHash : undefined,
          });
        } else if (isSendCallsAction) {
          dispatchWebhook(tenantId, agentId, "wallet_action.send_calls.succeeded", {
            actionId: txId,
            txHash: sendCallsPayload.broadcast ? txHash : undefined,
          });
        } else {
          dispatchWebhook(tenantId, agentId, "tx_signed", {
            txId,
            txHash: shouldBroadcast ? txHash : undefined,
            signedTx: shouldBroadcast ? undefined : txHash,
          });
        }
        dispatchIntentWebhook(tenantId, agentId, "intent.executed", {
          intentId: txId,
          actionType: transactionRow.actionType,
          status: "executed",
          txHash: shouldBroadcast ? txHash : undefined,
          signedTx: shouldBroadcast ? undefined : txHash,
          referenceId: actionReferenceId(transactionRow.actionPayload),
          policyResults: transactionRow.policyResults,
        });
        if (shouldBroadcast) {
          dispatchTransactionLifecycleWebhook(tenantId, agentId, "transaction.broadcasted", {
            txId,
            txHash,
            chainId: transactionRow.chainId,
            status: "broadcast",
          });
        }
      }

      return c.json<ApiResponse<{ txId: string; txHash?: string; signedTx?: string }>>({
        ok: true,
        data: !shouldBroadcast ? { txId, signedTx: txHash } : { txId, txHash },
      });
    } catch (e: unknown) {
      if (e instanceof SolanaRecoveryOwnershipLostError) {
        return solanaLostOwnershipResponse(c, txId, agentId, "approval");
      }
      if (e instanceof SolanaExecutionLeaseConflictError) {
        return c.json<ApiResponse>({ ok: false, error: e.message }, 409);
      }
      if (e instanceof ExternalBroadcastOutcomeUnknownError) {
        irreversibleResult = true;
        completedTxHash = e.transactionHash;
      }
      if (e instanceof SolanaBroadcastNotSubmittedError && approvedSolanaExecutionToken) {
        const reset = await resetSolanaApprovalBroadcastNotSubmitted(
          tenantId,
          txId,
          agentId,
          approvedSolanaExecutionToken,
          e.transactionHash,
          transactionRow.actionPayload,
          approverPrincipal.type,
          approverPrincipal.id,
        );
        if (!reset) return solanaLostOwnershipResponse(c, txId, agentId, "approval");
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Solana RPC preflight rejected the approved transaction",
            data: { txId },
          },
          502,
        );
      }
      const frozen = frozenSigningResponse(c, e);
      if (frozen) return frozen;
      const authorizationError = executionAuthorizationErrorResponse(c, e);
      const bindingMismatch = await backendBindingMismatchResponse(c, e, {
        tenantId,
        agentId,
        txId,
        chainId: transactionRow.chainId,
      });
      if (!irreversibleResult) {
        const mayReopenApproval = approvedSolanaExecutionToken
          ? await resetSolanaApprovalRecoveryAnchor(
              tenantId,
              txId,
              agentId,
              approvedSolanaExecutionToken,
              transactionRow.actionPayload,
              approverPrincipal.type,
              approverPrincipal.id,
            )
          : !isApprovedSolanaResume;
        if (!mayReopenApproval && approvedSolanaExecutionToken) {
          return solanaLostOwnershipResponse(c, txId, agentId, "approval");
        }
        if (mayReopenApproval && !approvedSolanaExecutionToken) {
          await db
            .update(approvalQueue)
            .set({
              status: "pending",
              resolvedAt: null,
              resolvedBy: null,
              resolvedByType: null,
              resolvedById: null,
            })
            .where(
              and(
                eq(approvalQueue.txId, txId),
                eq(approvalQueue.agentId, agentId),
                eq(approvalQueue.status, "approved"),
                eq(approvalQueue.resolvedByType, approverPrincipal.type),
                eq(approvalQueue.resolvedById, approverPrincipal.id),
              ),
            );
        }
        if (transferPayload) {
          await recordSponsoredActionIfNeeded({
            sponsorship: transferPayload.sponsorship,
            tenantId,
            agentId,
            txId,
            chainId: transactionRow.chainId,
            caip2: toCaip2(transactionRow.chainId),
            actionType: "transfer",
            status: "failed",
          });
        }
      } else {
        try {
          if (approvedSolanaExecutionToken && completedTxHash) {
            const refreshed =
              e instanceof ExternalBroadcastOutcomeUnknownError
                ? await preserveUnknownSolanaOutcome(
                    txId,
                    agentId,
                    approvedSolanaExecutionToken,
                    completedTxHash,
                  )
                : (
                    await db
                      .update(transactions)
                      .set({ status: "broadcast", signedAt: resolvedAt })
                      .where(
                        and(
                          eq(transactions.id, txId),
                          eq(transactions.agentId, agentId),
                          eq(transactions.status, "broadcast"),
                          eq(transactions.txHash, completedTxHash),
                          sql`${transactions.actionPayload}->>'executionToken' = ${approvedSolanaExecutionToken}`,
                        ),
                      )
                      .returning({ id: transactions.id })
                  ).length === 1;
            if (!refreshed) return solanaLostOwnershipResponse(c, txId, agentId, "approval");
          } else {
            await db
              .update(transactions)
              .set({
                status:
                  e instanceof ExternalBroadcastOutcomeUnknownError
                    ? "outcome_unknown"
                    : "broadcast",
                txHash: completedTxHash ?? transactionRow.txHash ?? null,
                signedAt: resolvedAt,
                actionPayload: stageNonSolanaAccountingEffects(transactionRow.actionPayload, {
                  txId,
                  occurredAt: resolvedAt,
                  shouldAccount: true,
                }),
              })
              .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));
          }
        } catch {
          // Approval execution already crossed the durable checkpoint. Keep
          // the approval terminal and preserve the typed response; reopening
          // here would permit a duplicate external broadcast.
          console.error("[vault] Failed to refresh approved irreversible transaction state");
        }
      }

      if (bindingMismatch) return bindingMismatch;
      if (authorizationError) return authorizationError;

      const outcomeUnknown = externalBroadcastOutcomeUnknownResponse(c, e, txId);
      if (outcomeUnknown) {
        if (approvedSolanaExecutionToken && completedTxHash) {
          await tryCompleteSolanaRecoveryEffects({
            tenantId,
            agentId,
            txId,
            signature: completedTxHash,
          });
          return outcomeUnknown;
        }
        if (!(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))) {
          return accountingEffectsPendingResponse(c, txId, "outcome_unknown");
        }
        await writeOutcomeUnknownAudit(c, {
          tenantId,
          actorType: "user",
          actorId,
          action: "vault.broadcast.outcome_unknown",
          resourceType: "transaction",
          resourceId: txId,
          metadata: { agentId, txId, txHash: completedTxHash, chainId: transactionRow.chainId },
        });
        return outcomeUnknown;
      }

      const requestId = c.get("requestId") || "unknown";
      const safeFailureMessage = "Transaction approval execution failed";
      console.error(`[${requestId}] Approve transaction failed for agent ${agentId}, tx ${txId}`);

      if (irreversibleResult && completedTxHash) {
        console.error(
          `[${requestId}] Approved transaction ${txId} broadcast before bookkeeping failed; returning broadcast result to prevent duplicate retry`,
        );
        if (approvedSolanaExecutionToken) {
          await tryCompleteSolanaRecoveryEffects({
            tenantId,
            agentId,
            txId,
            signature: completedTxHash,
          });
        }
        return c.json<ApiResponse<{ txId: string; txHash: string }>>({
          ok: true,
          data: { txId, txHash: completedTxHash },
        });
      }

      if (transactionRow.actionType === "send_calls") {
        dispatchWebhook(tenantId, agentId, "wallet_action.send_calls.failed", {
          actionId: txId,
          error: safeFailureMessage,
          requestId,
        });
      } else {
        dispatchWebhook(tenantId, agentId, "tx_failed", {
          txId,
          error: safeFailureMessage,
          requestId,
        });
      }
      dispatchIntentWebhook(tenantId, agentId, "intent.failed", {
        intentId: txId,
        actionType: transactionRow.actionType,
        status: "failed",
        error: safeFailureMessage,
        referenceId: actionReferenceId(transactionRow.actionPayload),
        policyResults: transactionRow.policyResults,
      });

      if (isRpcError(e)) {
        return c.json<ApiResponse>({ ok: false, error: extractRpcErrorMessage(e) }, 502);
      }
      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

// ─── Reject transaction ───────────────────────────────────────────────────────

vaultRoutes.post("/:agentId/reject/:txId", async (c) => {
  if (!hasTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction rejection requires owner or admin session",
      },
      403,
    );
  }
  if (!hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction rejection requires recent MFA verification" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const actorId = c.get("userId") ?? tenantId;
  const rejectorPrincipal = approvalPrincipal(c, agentId);
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  await commitPreflightAudit(
    {
      tenantId,
      actorType: "user",
      actorId,
      action: "vault.reject.authorized",
      resourceType: "transaction",
      resourceId: txId,
      metadata: { agentId },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    },
    { authType: c.get("authType"), userId: c.get("userId") },
  );

  const [rejectedTransaction] = await db.transaction(async (tx) => {
    await lockAgentSpend(tx, agentId);
    if (!(await lockUnclaimedProposal(tx, tenantId, agentId, txId, true))) return [];
    const rejectResult = await tx
      .update(approvalQueue)
      .set({
        status: "rejected",
        resolvedAt: new Date(),
        resolvedBy: `${rejectorPrincipal.type}:${rejectorPrincipal.id}`,
        resolvedByType: rejectorPrincipal.type,
        resolvedById: rejectorPrincipal.id,
      })
      .where(
        and(
          eq(approvalQueue.txId, txId),
          eq(approvalQueue.agentId, agentId),
          eq(approvalQueue.status, "pending"),
        ),
      )
      .returning();

    if (rejectResult.length === 0) return [];

    return tx
      .update(transactions)
      .set({ status: "rejected" })
      .where(
        and(
          eq(transactions.id, txId),
          eq(transactions.agentId, agentId),
          sql`${transactions.status} in ('pending', 'approved')`,
        ),
      )
      .returning({
        actionType: transactions.actionType,
        actionPayload: transactions.actionPayload,
        policyResults: transactions.policyResults,
      });
  });

  if (!rejectedTransaction) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction already processed or not found" },
      409,
    );
  }

  await writeVaultAudit(c, {
    tenantId,
    actorType: "user",
    actorId,
    action:
      rejectedTransaction?.actionType === "transfer"
        ? "wallet_action.transfer.rejected"
        : rejectedTransaction?.actionType === "send_calls"
          ? "wallet_action.send_calls.rejected"
          : "vault.reject",
    resourceType:
      rejectedTransaction?.actionType === "transfer" ||
      rejectedTransaction?.actionType === "send_calls"
        ? "wallet_action"
        : "transaction",
    resourceId: txId,
    metadata: { agentId },
  });

  if (rejectedTransaction?.actionType === "transfer") {
    dispatchWebhook(tenantId, agentId, "wallet_action.transfer.rejected", { actionId: txId });
  } else if (rejectedTransaction?.actionType === "send_calls") {
    dispatchWebhook(tenantId, agentId, "wallet_action.send_calls.rejected", { actionId: txId });
  }
  dispatchIntentWebhook(tenantId, agentId, "intent.rejected", {
    intentId: txId,
    actionType: rejectedTransaction?.actionType,
    status: "rejected",
    referenceId: actionReferenceId(rejectedTransaction?.actionPayload),
    policyResults: rejectedTransaction?.policyResults,
  });

  return c.json<ApiResponse>({ ok: true });
});

// ─── Pending approvals ────────────────────────────────────────────────────────

vaultRoutes.get("/:agentId/pending", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const limit = parseListLimit(c.req.query("limit"));
  const offset = parseListOffset(c.req.query("offset"));
  const pendingTransactions = await db
    .select({
      queueId: approvalQueue.id,
      status: approvalQueue.status,
      requestedAt: approvalQueue.requestedAt,
      reviewDigest: approvalQueue.reviewDigest,
      officerApprovals: approvalQueue.officerApprovals,
      transaction: transactions,
    })
    .from(approvalQueue)
    .innerJoin(transactions, eq(transactions.id, approvalQueue.txId))
    .where(
      and(
        eq(approvalQueue.agentId, agentId),
        eq(approvalQueue.status, "pending"),
        eq(transactions.agentId, agentId),
      ),
    )
    .orderBy(desc(approvalQueue.requestedAt))
    .limit(limit)
    .offset(offset);

  return c.json<ApiResponse>({
    ok: true,
    data: {
      approvals: pendingTransactions.map((entry) => ({
        queueId: entry.queueId,
        status: entry.status,
        requestedAt: entry.requestedAt,
        reviewDigest: entry.reviewDigest,
        officerApprovals: entry.officerApprovals,
        transaction: toTxRecord(entry.transaction),
      })),
      limit,
      offset,
    },
  });
});

// ─── Transaction history ──────────────────────────────────────────────────────

vaultRoutes.get("/:agentId/history", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const limit = parseListLimit(c.req.query("limit"));
  const offset = parseListOffset(c.req.query("offset"));
  const history = await db
    .select()
    .from(transactions)
    .where(eq(transactions.agentId, agentId))
    .orderBy(desc(transactions.createdAt), desc(transactions.id))
    .limit(limit)
    .offset(offset);

  return c.json<ApiResponse>({
    ok: true,
    data: { transactions: history.map(toTxRecord), limit, offset },
  });
});

vaultRoutes.get("/:agentId/transactions", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const limit = parseListLimit(c.req.query("limit"));
  const offset = parseListOffset(c.req.query("offset"));
  const status = c.req.query("status");
  const actionType = c.req.query("actionType");
  const txHash = c.req.query("txHash");
  const referenceId = parseReferenceId(c.req.query("referenceId") ?? c.req.query("reference_id"));
  const allowedStatuses = new Set([
    "pending",
    "approved",
    "rejected",
    "signed",
    "broadcast",
    "confirmed",
    "failed",
    "outcome_unknown",
    "retired",
  ]);
  if (status && !allowedStatuses.has(status)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid transaction status filter" }, 400);
  }
  if (referenceId === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "referenceId must be a non-empty string up to 128 characters" },
      400,
    );
  }

  const conditions: SQL[] = [eq(transactions.agentId, agentId)];
  if (status)
    conditions.push(eq(transactions.status, status as typeof transactions.$inferSelect.status));
  if (actionType) conditions.push(eq(transactions.actionType, actionType));
  if (txHash) conditions.push(eq(transactions.txHash, txHash));
  if (referenceId) {
    conditions.push(
      sql`(${transactions.actionPayload}->>'referenceId' = ${referenceId} or ${transactions.actionPayload}->>'reference_id' = ${referenceId})`,
    );
  }

  const rows = await db
    .select()
    .from(transactions)
    .where(and(...conditions))
    .orderBy(desc(transactions.createdAt))
    .limit(limit)
    .offset(offset);

  return c.json<ApiResponse>({
    ok: true,
    data: { transactions: rows.map(toTransactionResponse), limit, offset },
  });
});

vaultRoutes.get("/:agentId/transactions/:txId", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  }

  const [row] = await db
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));

  if (!row) return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  return c.json<ApiResponse>({ ok: true, data: toTransactionResponse(row) });
});

type LifecycleBody = {
  type: TransactionLifecycleUpdateEventType;
  txHash?: unknown;
  replacementTxHash?: unknown;
  reason?: unknown;
  error?: unknown;
  provider?: unknown;
  blockNumber?: unknown;
  confirmations?: unknown;
  amount?: unknown;
  asset?: unknown;
  sender?: unknown;
  recipient?: unknown;
};
type VaultWriterContext = Context<{ Variables: AppVariables }>;

// Request RLS already pins getDb() to a transaction. For standalone
// handlers pin the same capability across the preflight, audit and CAS.
// The legacy path locks only the transaction, never the attempt (T1 takes
// tenant, attempt, transaction). Read the immutable link AFTER the lock.
async function replacementUnit(tenantId: string, run: () => Promise<Response>) {
  if (hasTenantTransactionDatabase({ tenantId })) return run();
  return db.transaction((tx) =>
    withTenantTransactionDatabase(tx as unknown as typeof db, { tenantId }, run),
  );
}

const SPEND_ATTEMPT_LINKED = "SPEND_ATTEMPT_LINKED";
function attemptLinkedResponse(c: VaultWriterContext) {
  return c.json(
    {
      ok: false,
      code: SPEND_ATTEMPT_LINKED,
      error: "Cannot replace a transaction linked to a spend attempt",
    },
    409,
  );
}

vaultRoutes.post("/:agentId/transactions/:txId/lifecycle", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction lifecycle updates require owner or admin session with recent MFA",
      },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  }

  const body = await safeJsonParse<LifecycleBody>(c);
  if (!isTransactionLifecycleEvent(body?.type)) {
    return c.json<ApiResponse>(
      { ok: false, error: "type must be a valid transaction lifecycle event" },
      400,
    );
  }

  const run = () => recordLifecycle(c, tenantId, agentId, txId, agent.walletAddress, body);
  return canRelabelHash(body) ? replacementUnit(tenantId, run) : run();
});

// Broadcast and funds events also copy a caller-supplied hash. A different
// hash is a relabel regardless of the event name. Same-hash events stay live.
function canRelabelHash(body: LifecycleBody) {
  return (
    body.type === "transaction.replaced" ||
    ((body.type === "transaction.broadcasted" ||
      body.type === "wallet.funds_deposited" ||
      body.type === "wallet.funds_withdrawn") &&
      typeof body.txHash === "string" &&
      !!body.txHash.trim())
  );
}

async function recordLifecycle(
  c: VaultWriterContext,
  tenantId: string,
  agentId: string,
  txId: string,
  walletAddress: string,
  body: LifecycleBody,
) {
  // Take the linked row before any preflight effect or audit append, in the
  // canonical order (row, then audit chain). Inside a request transaction the
  // lock is held to the end; the write unit below re-checks under its own
  // lock for runtimes where this statement is its own transaction.
  const { row, claimOwned } = await lockRowForNonClaimWrite(db, agentId, txId);
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  if (claimOwned) return protectedClaimOwnedResponse(c);
  // T1 only binds a matching non-null hash. Trim as the update does.
  const relabels = (hash: string | null) =>
    canRelabelHash(body) &&
    (body.type === "transaction.replaced" ||
      (typeof body.txHash === "string" && body.txHash.trim() !== hash));
  if (relabels(row.txHash) && (await hasSpendAttemptLink(db, tenantId, agentId, txId)))
    return attemptLinkedResponse(c);
  const lifecycleMetadata = readSolanaRecoveryMetadata(row.actionPayload);

  const isFailure =
    body.type === "transaction.failed" ||
    body.type === "transaction.provider_error" ||
    body.type === "transaction.execution_reverted";
  // A signed artifact remains independently broadcastable after Steward loses
  // custody of the response. Generic provider errors therefore cannot prove a
  // signed artifact is safe to abandon. Only the dedicated chain-authoritative
  // retirement route may terminalize it.
  if (
    (row.status === "signed" ||
      lifecycleMetadata.lifecycleOriginStatus === "signed" ||
      isNonEmptyString(lifecycleMetadata.artifactSignature)) &&
    isFailure
  ) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Transactions originating from a signed artifact cannot be relabeled as failed; use authoritative reconciliation or signed-artifact retirement",
      },
      409,
    );
  }

  const txHash = typeof body.txHash === "string" && body.txHash.trim() ? body.txHash.trim() : null;
  // Spend recovery design #701: T5 makes settlement terminal and T6 reserves
  // hash changes for replacements. A generic failure authorizes neither.
  // Refuse it before attempting any pending accounting effects.
  if (isFailure && row.status === "confirmed") {
    return c.json<ApiResponse>(
      { ok: false, error: "Confirmed transactions cannot be relabeled as failed" },
      409,
    );
  }
  if (isFailure && txHash && row.txHash && txHash !== row.txHash) {
    return c.json<ApiResponse>({ ok: false, error: "txHash does not match transaction" }, 409);
  }

  if (
    row.chainId !== 101 &&
    row.chainId !== 102 &&
    (row.status === "broadcast" ||
      row.status === "confirmed" ||
      row.status === "outcome_unknown") &&
    !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))
  ) {
    return accountingEffectsPendingResponse(c, txId, row.status);
  }

  const isBroadcastPromotion =
    body.type === "transaction.broadcasted" ||
    body.type === "transaction.confirmed" ||
    body.type === "transaction.replaced";
  if (
    (body.type === "transaction.broadcasted" || body.type === "transaction.replaced") &&
    !["signed", "broadcast"].includes(row.status)
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction must be signed or broadcast before this lifecycle event" },
      409,
    );
  }
  if (body.type === "transaction.confirmed" && row.status !== "broadcast") {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction must be broadcast before confirmation" },
      409,
    );
  }
  if (isBroadcastPromotion) {
    const [pendingApproval] = await db
      .select({ id: approvalQueue.id })
      .from(approvalQueue)
      .where(
        and(
          eq(approvalQueue.txId, txId),
          eq(approvalQueue.agentId, agentId),
          eq(approvalQueue.status, "pending"),
        ),
      );
    if (pendingApproval) {
      return c.json<ApiResponse>(
        { ok: false, error: "Pending approval must be resolved before lifecycle promotion" },
        409,
      );
    }
  }

  const replacementTxHash =
    typeof body.replacementTxHash === "string" && body.replacementTxHash.trim()
      ? body.replacementTxHash.trim()
      : null;
  const reason =
    typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : undefined;
  const error = typeof body.error === "string" && body.error.trim() ? body.error.trim() : undefined;
  const provider =
    typeof body.provider === "string" && body.provider.trim() ? body.provider.trim() : undefined;
  const blockNumber =
    typeof body.blockNumber === "string" || typeof body.blockNumber === "number"
      ? body.blockNumber
      : undefined;
  const confirmations =
    typeof body.confirmations === "number" && Number.isSafeInteger(body.confirmations)
      ? body.confirmations
      : undefined;
  const amount =
    typeof body.amount === "string" && body.amount.trim() ? body.amount.trim() : undefined;
  const asset =
    body.asset && typeof body.asset === "object" && !Array.isArray(body.asset)
      ? (body.asset as Record<string, unknown>)
      : undefined;
  const sender =
    typeof body.sender === "string" && body.sender.trim() ? body.sender.trim() : undefined;
  const recipient =
    typeof body.recipient === "string" && body.recipient.trim() ? body.recipient.trim() : undefined;

  const update: Partial<typeof transactions.$inferInsert> = {};
  // Payload writes derive from the live locked row, never this snapshot.
  let nextPayload: ((live: unknown) => Record<string, unknown>) | undefined;
  let eventTxHash = txHash ?? row.txHash;
  let nextStatus = row.status;
  const now = new Date();

  switch (body.type) {
    case "transaction.broadcasted":
      if (!eventTxHash) {
        return c.json<ApiResponse>({ ok: false, error: "txHash is required" }, 400);
      }
      update.status = "broadcast";
      update.txHash = eventTxHash;
      update.signedAt = row.signedAt ?? now;
      if (row.chainId === 101 || row.chainId === 102) {
        nextPayload = (live) => {
          const metadata = readSolanaRecoveryMetadata(live);
          return {
            ...metadata,
            lifecycleOriginStatus: metadata.lifecycleOriginStatus ?? row.status,
          };
        };
      } else if (row.status === "signed") {
        nextPayload = (live) =>
          stageNonSolanaAccountingEffects(live, {
            txId,
            occurredAt: row.signedAt ?? now,
            shouldAccount: true,
          });
      }
      nextStatus = "broadcast";
      break;
    case "transaction.confirmed":
      if (txHash && row.txHash && txHash !== row.txHash) {
        return c.json<ApiResponse>({ ok: false, error: "txHash does not match transaction" }, 409);
      }
      if (!eventTxHash) {
        return c.json<ApiResponse>({ ok: false, error: "txHash is required" }, 400);
      }
      update.status = "confirmed";
      update.txHash = eventTxHash;
      update.confirmedAt = now;
      nextStatus = "confirmed";
      break;
    case "transaction.failed":
    case "transaction.provider_error":
    case "transaction.execution_reverted":
      update.status = "failed";
      if (txHash) update.txHash = txHash;
      nextStatus = "failed";
      break;
    case "transaction.replaced":
      if (!replacementTxHash) {
        return c.json<ApiResponse>({ ok: false, error: "replacementTxHash is required" }, 400);
      }
      update.status = "broadcast";
      update.txHash = replacementTxHash;
      update.signedAt = row.signedAt ?? now;
      nextPayload = (live) => {
        const metadata = readSolanaRecoveryMetadata(live);
        return {
          ...metadata,
          lifecycleOriginStatus: metadata.lifecycleOriginStatus ?? row.status,
        };
      };
      eventTxHash = replacementTxHash;
      nextStatus = "broadcast";
      break;
    case "transaction.still_pending":
      break;
    case "wallet.funds_deposited":
    case "wallet.funds_withdrawn":
      if (!eventTxHash) {
        return c.json<ApiResponse>({ ok: false, error: "txHash is required" }, 400);
      }
      update.status = "confirmed";
      update.txHash = eventTxHash;
      update.confirmedAt = row.confirmedAt ?? now;
      nextStatus = "confirmed";
      break;
  }

  await writeVaultAudit(c, {
    tenantId,
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "transaction.lifecycle.authorized",
    resourceType: "transaction",
    resourceId: txId,
    metadata: {
      type: body.type,
      currentStatus: row.status,
      nextStatus,
      txHash: eventTxHash,
      previousTxHash: body.type === "transaction.replaced" ? row.txHash : undefined,
      replacementTxHash: body.type === "transaction.replaced" ? replacementTxHash : undefined,
      reason,
      error,
      provider,
      blockNumber,
      confirmations,
      amount,
      asset,
      sender,
      recipient,
    },
  });

  const updated =
    Object.keys(update).length > 0
      ? await db.transaction(async (tx) => {
          const locked = await lockRowForNonClaimWrite(tx, agentId, txId);
          if (locked.claimOwned) return PROTECTED_CLAIM_OWNED;
          if (!locked.row) return undefined;
          if (
            relabels(locked.row.txHash) &&
            (await hasSpendAttemptLink(tx, tenantId, agentId, txId))
          )
            return SPEND_ATTEMPT_LINKED;
          const [written] = await tx
            .update(transactions)
            .set(
              nextPayload
                ? { ...update, actionPayload: nextPayload(locked.row.actionPayload) }
                : update,
            )
            .where(
              and(
                eq(transactions.id, txId),
                eq(transactions.agentId, agentId),
                eq(transactions.status, row.status),
                row.txHash === null
                  ? sql`${transactions.txHash} is null`
                  : eq(transactions.txHash, row.txHash),
              ),
            )
            .returning();
          return written;
        })
      : row;

  if (updated === SPEND_ATTEMPT_LINKED) return attemptLinkedResponse(c);
  if (updated === PROTECTED_CLAIM_OWNED) return protectedClaimOwnedResponse(c);
  if (!updated) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction state changed concurrently; retry" },
      409,
    );
  }

  if (
    row.chainId !== 101 &&
    row.chainId !== 102 &&
    nextStatus === "broadcast" &&
    !(await completeNonSolanaAccountingEffects({ tenantId, agentId, txId }))
  ) {
    return accountingEffectsPendingResponse(c, txId, nextStatus);
  }

  await writeVaultAudit(c, {
    tenantId,
    actorType: "agent",
    actorId: agentId,
    action: body.type,
    resourceType: "transaction",
    resourceId: txId,
    metadata: {
      txHash: eventTxHash,
      previousTxHash: body.type === "transaction.replaced" ? row.txHash : undefined,
      replacementTxHash: body.type === "transaction.replaced" ? replacementTxHash : undefined,
      status: nextStatus,
      reason,
      error,
      provider,
      blockNumber,
      confirmations,
      amount,
      asset,
      sender,
      recipient,
    },
  });

  if (body.type === "wallet.funds_deposited" || body.type === "wallet.funds_withdrawn") {
    dispatchWalletFundsWebhook(tenantId, agentId, body.type, updated, {
      txHash: eventTxHash,
      walletAddress,
      amount,
      asset,
      sender,
      recipient,
      blockNumber,
      confirmations,
      referenceId: actionReferenceId(row.actionPayload),
    });
  } else {
    dispatchTransactionLifecycleWebhook(tenantId, agentId, body.type, {
      txId,
      txHash: eventTxHash,
      previousTxHash: body.type === "transaction.replaced" ? row.txHash : undefined,
      replacementTxHash: body.type === "transaction.replaced" ? replacementTxHash : undefined,
      chainId: row.chainId,
      status: nextStatus,
      reason,
      error,
      provider,
      blockNumber,
      confirmations,
      referenceId: actionReferenceId(row.actionPayload),
      transactionRequest:
        body.type === "transaction.still_pending" ? transactionRequestPayload(row) : undefined,
    });
  }

  if (body.type === "transaction.confirmed") {
    const eventPayload = userOperationEventPayload(agentId, updated, {
      txHash: eventTxHash,
      status: "completed",
      blockNumber,
      confirmations,
    });
    if (eventPayload) {
      dispatchWebhook(tenantId, agentId, "user_operation.completed", eventPayload);
    }
  } else if (
    body.type === "transaction.failed" ||
    body.type === "transaction.provider_error" ||
    body.type === "transaction.execution_reverted"
  ) {
    const eventPayload = userOperationEventPayload(agentId, updated, {
      txHash: eventTxHash,
      status: "failed",
      error,
      blockNumber,
      confirmations,
    });
    if (eventPayload) {
      dispatchWebhook(tenantId, agentId, "user_operation.failed", eventPayload);
    }
  }

  return c.json<ApiResponse>({
    ok: true,
    data: toTransactionResponse(updated),
  });
}

vaultRoutes.post("/:agentId/transactions/:txId/replace", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction replacement requires owner or admin session with recent MFA",
      },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  }

  const body = await safeJsonParse<{
    replacementTxHash?: unknown;
    reason?: unknown;
    provider?: unknown;
    blockNumber?: unknown;
    confirmations?: unknown;
  }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  const replacementTxHash =
    typeof body.replacementTxHash === "string" && body.replacementTxHash.trim()
      ? body.replacementTxHash.trim()
      : null;
  if (!replacementTxHash) {
    return c.json<ApiResponse>({ ok: false, error: "replacementTxHash is required" }, 400);
  }

  const [row] = await db
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)));
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  return replacementUnit(tenantId, () =>
    recordReplacement(c, tenantId, agentId, txId, body, replacementTxHash, row),
  );
});

async function recordReplacement(
  c: VaultWriterContext,
  tenantId: string,
  agentId: string,
  txId: string,
  body: Omit<LifecycleBody, "type">,
  replacementTxHash: string,
  row: typeof transactions.$inferSelect,
) {
  // Take the linked row before the audit append, in the canonical order.
  // The write unit below re-checks under its own lock.
  const locked = await lockRowForNonClaimWrite(db, agentId, txId);
  if (locked.claimOwned) return protectedClaimOwnedResponse(c);
  if (!locked.row)
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction state changed concurrently; retry" },
      409,
    );
  if (await hasSpendAttemptLink(db, tenantId, agentId, txId)) return attemptLinkedResponse(c);
  if (!["signed", "broadcast"].includes(row.status)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction must be signed or broadcast before replacement" },
      409,
    );
  }

  const [pendingApproval] = await db
    .select({ id: approvalQueue.id })
    .from(approvalQueue)
    .where(
      and(
        eq(approvalQueue.txId, txId),
        eq(approvalQueue.agentId, agentId),
        eq(approvalQueue.status, "pending"),
      ),
    );
  if (pendingApproval) {
    return c.json<ApiResponse>(
      { ok: false, error: "Pending approval must be resolved before replacement" },
      409,
    );
  }

  const reason =
    typeof body?.reason === "string" && body.reason.trim() ? body.reason.trim() : undefined;
  const provider =
    typeof body?.provider === "string" && body.provider.trim() ? body.provider.trim() : undefined;
  const blockNumber =
    typeof body?.blockNumber === "string" || typeof body?.blockNumber === "number"
      ? body.blockNumber
      : undefined;
  const confirmations =
    typeof body?.confirmations === "number" && Number.isSafeInteger(body.confirmations)
      ? body.confirmations
      : undefined;
  const now = new Date();

  await writeVaultAudit(c, {
    tenantId,
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "transaction.replace.authorized",
    resourceType: "transaction",
    resourceId: txId,
    metadata: {
      currentStatus: row.status,
      nextStatus: "broadcast",
      previousTxHash: row.txHash,
      replacementTxHash,
      reason,
      provider,
      blockNumber,
      confirmations,
    },
  });

  const updated = await db.transaction(async (tx) => {
    const locked = await lockRowForNonClaimWrite(tx, agentId, txId);
    if (locked.claimOwned) return PROTECTED_CLAIM_OWNED;
    if (!locked.row) return undefined;
    if (await hasSpendAttemptLink(tx, tenantId, agentId, txId)) return SPEND_ATTEMPT_LINKED;
    // The payload derives from the live locked row: a completed accounting
    // effect committed after the read above is never written back as pending.
    const liveMetadata = readSolanaRecoveryMetadata(locked.row.actionPayload);
    const [written] = await tx
      .update(transactions)
      .set({
        status: "broadcast",
        txHash: replacementTxHash,
        signedAt: row.signedAt ?? now,
        actionPayload: {
          ...liveMetadata,
          lifecycleOriginStatus: liveMetadata.lifecycleOriginStatus ?? row.status,
        },
      })
      .where(
        and(
          eq(transactions.id, txId),
          eq(transactions.agentId, agentId),
          eq(transactions.status, row.status),
          row.txHash === null
            ? sql`${transactions.txHash} is null`
            : eq(transactions.txHash, row.txHash),
        ),
      )
      .returning();
    return written;
  });

  if (updated === SPEND_ATTEMPT_LINKED) return attemptLinkedResponse(c);
  if (updated === PROTECTED_CLAIM_OWNED) return protectedClaimOwnedResponse(c);
  if (!updated) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction state changed concurrently; retry" },
      409,
    );
  }

  await writeVaultAudit(c, {
    tenantId,
    actorType: "agent",
    actorId: agentId,
    action: "transaction.replaced",
    resourceType: "transaction",
    resourceId: txId,
    metadata: {
      txHash: replacementTxHash,
      previousTxHash: row.txHash,
      replacementTxHash,
      status: "broadcast",
      reason,
      provider,
      blockNumber,
      confirmations,
    },
  });

  dispatchTransactionLifecycleWebhook(tenantId, agentId, "transaction.replaced", {
    txId,
    txHash: replacementTxHash,
    previousTxHash: row.txHash,
    replacementTxHash,
    chainId: row.chainId,
    status: "broadcast",
    reason,
    provider,
    blockNumber,
    confirmations,
    referenceId: actionReferenceId(row.actionPayload),
  });

  return c.json<ApiResponse>({
    ok: true,
    data: toTransactionResponse(updated),
  });
}

// ─── EIP-712 Typed Data Signing ───────────────────────────────────────────────

// ─── Sign arbitrary message (personal_sign / eth_sign) ───────────────────────────────
//
// Used by server-to-server flows that need an off-chain signature from an
// agent (e.g. four.meme SIWE login). EVM uses viem's personal_sign over the
// UTF-8 bytes of the message. Solana uses Ed25519 over the message bytes.
//
// POST /vault/:agentId/sign-message
// body: { "message": "<string>" }
// resp: { ok: true, data: { signature: "0x..." } }
vaultRoutes.post("/:agentId/sign-message", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Message signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!allowUnsafeMessageSigning() || !allowVaultUnsafeMessageSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Message signing is disabled because arbitrary signatures bypass transaction policy controls. Set STEWARD_ALLOW_UNSAFE_MESSAGE_SIGNING=true and STEWARD_ALLOW_VAULT_UNSAFE_MESSAGE_SIGNING=true only for audited compatibility flows.",
      },
      403,
    );
  }
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Message signing");
  if (protectedBlock) return protectedBlock;

  const body = await safeJsonParse<{ message: string }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (!isNonEmptyString(body.message)) {
    return c.json<ApiResponse>({ ok: false, error: "'message' is required" }, 400);
  }
  if (looksLikeAuthMessage(body.message)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Refusing to sign authentication or permit-style messages" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Message signing requires owner/admin session with recent MFA verification",
      },
      403,
    );
  }
  const signerAuthorization = await requireSignerPermission(c, tenantId, agentId, "sign_message");
  if (!signerAuthorization.ok) return signerAuthorization.response;

  try {
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? null,
      action: "vault.message.sign.authorized",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        messageLength: body.message.length,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        unsafeCompatibilityMode: true,
      },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    });
    const signature = await vault.signMessage(tenantId, agentId, body.message);
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? null,
      action: "vault.message.signed",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        messageLength: body.message.length,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        unsafeCompatibilityMode: true,
      },
    });
    setNoStoreHeaders(c);
    return c.json<ApiResponse>({ ok: true, data: { signature } });
  } catch (e) {
    const frozen = frozenSigningResponse(c, e);
    if (frozen) return frozen;
    console.error(
      `[Vault] sign-message failed for ${tenantId}/${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// ─── Sign raw EVM digest (secp256k1_sign) ────────────────────────────────────
//
// POST /vault/:agentId/sign-raw-hash
// body: { "hash": "0x<32-byte digest>", "referenceId"?: "caller-id" }
// resp: { ok: true, data: { signature, hash, walletAddress } }
vaultRoutes.post("/:agentId/sign-raw-hash", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Raw hash signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!allowUnsafeRawSigning() || !allowVaultUnsafeRawSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Raw secp256k1 signing is disabled because digest signatures bypass transaction and message policy controls. Set STEWARD_ALLOW_UNSAFE_RAW_SIGNING=true and STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING=true only for audited compatibility flows.",
      },
      403,
    );
  }
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Unsafe raw hash signing requires owner or admin session with recent MFA",
      },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<{ hash: string; referenceId?: string }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (!isBytes32Hex(body.hash)) {
    return c.json<ApiResponse>({ ok: false, error: "hash must be a 32-byte hex string" }, 400);
  }
  if (body.referenceId !== undefined && !isNonEmptyString(body.referenceId)) {
    return c.json<ApiResponse>({ ok: false, error: "referenceId must be a non-empty string" }, 400);
  }
  const signerAuthorization = await requireSignerPermission(c, tenantId, agentId, "sign_raw_hash");
  if (!signerAuthorization.ok) return signerAuthorization.response;

  try {
    await writeVaultAudit(c, {
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.raw_hash.sign.authorized",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        hash: body.hash,
        referenceId: body.referenceId ?? null,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        unsafeCompatibilityMode: true,
      },
    });

    const result = await vault.signRawHash(tenantId, agentId, body.hash);

    await writeVaultAudit(c, {
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.raw_hash.signed",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        hash: body.hash,
        referenceId: body.referenceId ?? null,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        walletAddress: result.walletAddress,
        unsafeCompatibilityMode: true,
      },
    });
    dispatchWebhook(tenantId, agentId, "wallet.raw_signature.created", {
      kind: "raw_hash",
      hash: body.hash,
      referenceId: body.referenceId ?? null,
      walletAddress: result.walletAddress,
    });

    setNoStoreHeaders(c);
    return c.json<ApiResponse>({ ok: true, data: result });
  } catch (e) {
    console.error(
      `[Vault] sign-raw-hash failed for ${tenantId}/${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// POST /vault/:agentId/sign-raw-digest
// Cross-curve generalization of sign-raw-hash: signs an exactly-32-byte digest
// with the agent's secp256k1 (EVM) or ed25519 (Solana) key. `stark` fails closed.
// body: { "curve": "secp256k1"|"ed25519"|"stark", "payloadHex": "0x<32-byte>", "referenceId"?: "caller-id" }
// resp: { ok: true, data: { signature, curve, payloadHex, publicKey } }
//
// Shares the same audited env opt-in as sign-raw-hash because both produce raw
// signatures that bypass transaction/message policy controls. Fail-closed by
// default; auth gate fires before any parsing.
vaultRoutes.post("/:agentId/sign-raw-digest", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Raw digest signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!allowUnsafeRawSigning() || !allowVaultUnsafeRawSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Raw digest signing is disabled because digest signatures bypass transaction and message policy controls. Set STEWARD_ALLOW_UNSAFE_RAW_SIGNING=true and STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING=true only for audited compatibility flows.",
      },
      403,
    );
  }
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Unsafe raw digest signing requires owner or admin session with recent MFA",
      },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<{
    chain: string;
    curve: string;
    payloadHex: string;
    referenceId?: string;
  }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (!isNonEmptyString(body.chain)) {
    return c.json<ApiResponse>({ ok: false, error: "chain is required" }, 400);
  }
  const chainSupport = rawSigningChainSupport(body.chain);
  if (!chainSupport) {
    return c.json<ApiResponse>(
      { ok: false, error: `Unsupported raw signing chain: ${body.chain}` },
      400,
    );
  }
  if (!chainSupport.supported) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: `${body.chain} raw signing is not supported: ${chainSupport.unsupportedReason ?? "unsupported chain"}`,
      },
      400,
    );
  }
  if (chainSupport.capability !== "raw-digest") {
    // e.g. Monero: ed25519 keys but CLSAG ring signatures — a raw ed25519
    // digest signature would be meaningless/dangerous. Fail closed and point
    // at the dedicated transfer route.
    return c.json<ApiResponse>(
      {
        ok: false,
        error: `${body.chain} does not support raw-digest signing; use the dedicated /vault/:agentId/${body.chain}/transfer route`,
      },
      400,
    );
  }
  if (body.curve !== "secp256k1" && body.curve !== "ed25519") {
    const error =
      body.curve === "stark"
        ? "stark curve raw signing is not supported: no vetted starknet signing library is installed"
        : "curve must be 'secp256k1' or 'ed25519'";
    return c.json<ApiResponse>({ ok: false, error }, 400);
  }
  if (body.curve !== chainSupport.curve) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: `${body.chain} raw signing requires ${chainSupport.curve}, received ${body.curve}`,
      },
      400,
    );
  }
  if (!isBytes32Hex(body.payloadHex)) {
    return c.json<ApiResponse>(
      { ok: false, error: "payloadHex must be a 32-byte hex string" },
      400,
    );
  }
  if (body.referenceId !== undefined && !isNonEmptyString(body.referenceId)) {
    return c.json<ApiResponse>({ ok: false, error: "referenceId must be a non-empty string" }, 400);
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_raw_digest",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const hasRawSigningPolicy = policySet.some((p) => p.enabled && p.type === "raw-signing-chain");
  if (!hasRawSigningPolicy) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Raw digest signing requires a `raw-signing-chain` policy for this agent. Add one that explicitly allows the requested chain and curve.",
      },
      403,
    );
  }
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
  }
  const stats = await getTransactionStats(agentId, 0);
  const evaluation = await policyEngine.evaluate(policySet, {
    request: {
      agentId,
      tenantId,
      to: "0x0000000000000000000000000000000000000000",
      value: "0",
      chainId: 0,
      broadcast: false,
    },
    recentTxCount1h: stats.recentTxCount1h,
    recentTxCount24h: stats.recentTxCount24h,
    spentToday: stats.spentToday,
    spentThisWeek: stats.spentThisWeek,
    solanaUsdHistory: stats.solanaUsdHistory,
    additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
    additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
    priceOracle,
    conditionSets,
    rawSigning: { chain: body.chain, curve: body.curve },
  });
  if (!evaluation.approved) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Raw digest signing rejected by policy",
        data: { policyResults: evaluation.results },
      },
      403,
    );
  }

  try {
    await writeVaultAudit(c, {
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.raw_digest.sign.authorized",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        chain: body.chain,
        curve: body.curve,
        payloadHex: body.payloadHex,
        referenceId: body.referenceId ?? null,
        policyResults: evaluation.results,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        unsafeCompatibilityMode: true,
      },
    });

    const result = await vault.signRawDigest(tenantId, agentId, body.curve, body.payloadHex);

    await writeVaultAudit(c, {
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.raw_digest.signed",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        chain: body.chain,
        curve: result.curve,
        payloadHex: result.payloadHex,
        referenceId: body.referenceId ?? null,
        policyResults: evaluation.results,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        publicKey: result.publicKey,
        unsafeCompatibilityMode: true,
      },
    });
    dispatchWebhook(tenantId, agentId, "wallet.raw_signature.created", {
      kind: "raw_digest",
      chain: body.chain,
      curve: result.curve,
      payloadHex: result.payloadHex,
      referenceId: body.referenceId ?? null,
      publicKey: result.publicKey,
    });

    setNoStoreHeaders(c);
    return c.json<ApiResponse>({ ok: true, data: result });
  } catch (e) {
    console.error(
      `[Vault] sign-raw-digest failed for ${tenantId}/${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// POST /vault/:agentId/sign-bitcoin-psbt
// Signs a Bitcoin PSBT with one scoped Bitcoin wallet. Standard non-change
// outputs are decoded and evaluated against normal policy controls, same-agent
// same-network Bitcoin wallet outputs are treated as change, and an explicit
// raw-signing-chain bitcoin/secp256k1 policy keeps the capability opt-in and
// fail-closed per agent.
// body: { "walletScope": "bitcoin:testnet:p2wpkh:0:0:0", "psbtBase64": "...", "finalize"?: true, "referenceId"?: "caller-id" }
// resp: { ok: true, data: { signedPsbtBase64, signedInputs, addressType, network, walletScope, walletAddress, transactionId, finalizedTxHex?, txId?, vsize?, feeSats? } }
vaultRoutes.post("/:agentId/sign-bitcoin-psbt", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Bitcoin PSBT signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<{
    walletScope?: unknown;
    psbtBase64?: unknown;
    finalize?: unknown;
    referenceId?: unknown;
  }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (
    !isNonEmptyString(body.walletScope) ||
    body.walletScope.length > 256 ||
    !body.walletScope.startsWith("bitcoin:")
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "walletScope must be a non-empty Bitcoin wallet scope" },
      400,
    );
  }
  if (!isBitcoinPsbtBase64(body.psbtBase64)) {
    return c.json<ApiResponse>(
      { ok: false, error: "psbtBase64 must be a non-empty base64 PSBT up to 1000000 bytes" },
      400,
    );
  }
  if (body.finalize !== undefined && typeof body.finalize !== "boolean") {
    return c.json<ApiResponse>({ ok: false, error: "finalize must be a boolean" }, 400);
  }
  const walletScope = body.walletScope;
  const psbtBase64 = body.psbtBase64;
  const finalize = body.finalize === true;
  const referenceId = parseReferenceId(body.referenceId);
  if (referenceId === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "referenceId must be a non-empty string up to 128 characters" },
      400,
    );
  }

  const chainSupport = rawSigningChainSupport("bitcoin");
  if (!chainSupport?.supported || chainSupport.curve !== "secp256k1") {
    return c.json<ApiResponse>(
      { ok: false, error: "Bitcoin PSBT signing is not supported by the raw-signing policy model" },
      400,
    );
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const hasBitcoinSigningPolicy = policySet.some(
    (p) => p.enabled && p.type === "raw-signing-chain",
  );
  if (!hasBitcoinSigningPolicy) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Bitcoin PSBT signing requires a `raw-signing-chain` policy for this agent. Add one that explicitly allows bitcoin and secp256k1.",
      },
      403,
    );
  }
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
  }
  let psbtInspection: Awaited<ReturnType<typeof vault.inspectBitcoinPsbt>>;
  try {
    psbtInspection = await vault.inspectBitcoinPsbt({
      tenantId,
      agentId,
      walletScope,
      psbtBase64,
    });
  } catch (e) {
    const rawError = e instanceof Error ? e.message : String(e);
    let error = sanitizeErrorMessage(e);
    let status: 400 | 500 = 500;
    if (rawError.includes("Malformed Bitcoin PSBT")) {
      error = "Malformed Bitcoin PSBT";
      status = 400;
    } else if (rawError.includes("Bitcoin PSBT input amounts")) {
      error = "Bitcoin PSBT input amounts are required for fee policy";
      status = 400;
    } else if (rawError.includes("Bitcoin PSBT outputs spend more")) {
      error = "Bitcoin PSBT outputs spend more than input amounts";
      status = 400;
    }
    return c.json<ApiResponse>({ ok: false, error }, status);
  }
  const destinationOutputs = psbtInspection.outputs.filter((output) => !output.isChange);
  if (destinationOutputs.length === 0) {
    return c.json<ApiResponse>(
      { ok: false, error: "Bitcoin PSBT must contain at least one non-change output" },
      400,
    );
  }
  const destinationTotalSats = destinationOutputs.reduce(
    (total, output) => total + BigInt(output.amountSats),
    0n,
  );
  const feeSats = BigInt(psbtInspection.feeSats);
  const maxFeeSats = maxBitcoinPsbtFeeSats();
  if (feeSats > maxFeeSats) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Bitcoin PSBT fee exceeds configured maximum",
        data: {
          feeSats: feeSats.toString(),
          maxFeeSats: maxFeeSats.toString(),
        },
      },
      403,
    );
  }
  const bitcoinSpendSats = (destinationTotalSats + feeSats).toString();

  return withAgentSpendLock(agentId, async () => {
    const bitcoinChainId = psbtInspection.network === "mainnet" ? 201 : 202;
    const stats = await getTransactionStats(agentId, bitcoinChainId);
    const policyResults: PolicyResult[] = [];
    for (const output of destinationOutputs) {
      const evaluation = await policyEngine.evaluate(policySet, {
        request: {
          agentId,
          tenantId,
          to: output.address,
          value: output.amountSats,
          chainId: bitcoinChainId,
          broadcast: false,
        },
        recentTxCount1h: stats.recentTxCount1h,
        recentTxCount24h: stats.recentTxCount24h,
        spentToday: stats.spentToday,
        spentThisWeek: stats.spentThisWeek,
        solanaUsdHistory: stats.solanaUsdHistory,
        additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
        additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
        priceOracle,
        conditionSets,
        rawSigning: { chain: "bitcoin", curve: "secp256k1" },
      });
      const outputResults = evaluation.results.map((result) => ({
        ...result,
        outputIndex: output.index,
      }));
      policyResults.push(...outputResults);
      if (!evaluation.approved) {
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Bitcoin PSBT signing rejected by policy",
            data: {
              output: {
                index: output.index,
                address: output.address,
                amountSats: output.amountSats,
              },
              policyResults: outputResults,
            },
          },
          403,
        );
      }
    }

    const aggregateEvaluation = await policyEngine.evaluate(policySet, {
      request: {
        agentId,
        tenantId,
        to: destinationOutputs[0].address,
        value: bitcoinSpendSats,
        chainId: bitcoinChainId,
        broadcast: false,
      },
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
      rawSigning: { chain: "bitcoin", curve: "secp256k1" },
    });
    const aggregatePolicyResults = aggregateEvaluation.results.map((result) => ({
      ...result,
      aggregate: true,
    }));
    policyResults.push(...aggregatePolicyResults);
    if (!aggregateEvaluation.approved) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Bitcoin PSBT signing rejected by policy",
          data: {
            aggregate: {
              destinationTotalSats: destinationTotalSats.toString(),
              feeSats: feeSats.toString(),
              spendSats: bitcoinSpendSats,
            },
            policyResults: aggregatePolicyResults,
          },
        },
        403,
      );
    }

    try {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.bitcoin_psbt.sign.authorized",
        resourceType: "wallet",
        resourceId: agentId,
        metadata: {
          walletScope,
          psbtSize: psbtBase64.length,
          inputTotalSats: psbtInspection.inputTotalSats,
          outputTotalSats: psbtInspection.outputTotalSats,
          destinationTotalSats: destinationTotalSats.toString(),
          feeSats: feeSats.toString(),
          destinationOutputs: destinationOutputs.map(({ index, address, amountSats }) => ({
            index,
            address,
            amountSats,
          })),
          changeOutputCount: psbtInspection.outputs.length - destinationOutputs.length,
          finalize,
          referenceId: referenceId ?? null,
          policyResults,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });

      const result = await vault.signBitcoinPsbt({
        tenantId,
        agentId,
        walletScope,
        psbtBase64,
        finalize,
        // SEC-163: the vault layer applies no PSBT fee/output policy; the
        // inspect + aggregate policy evaluation above approved this PSBT.
        allowBlindSign: true,
      });
      const transactionId = crypto.randomUUID();
      await db.insert(transactions).values({
        id: transactionId,
        agentId,
        status: "signed",
        toAddress: destinationOutputs[0].address,
        value: bitcoinSpendSats,
        data: null,
        chainId: bitcoinChainId,
        txHash: result.txId ?? null,
        actionType: "bitcoin_psbt",
        actionPayload: {
          type: "bitcoin_psbt",
          walletScope: result.walletScope,
          walletAddress: result.walletAddress,
          psbtSize: psbtBase64.length,
          inputTotalSats: psbtInspection.inputTotalSats,
          outputTotalSats: psbtInspection.outputTotalSats,
          destinationTotalSats: destinationTotalSats.toString(),
          feeSats: feeSats.toString(),
          spendSats: bitcoinSpendSats,
          destinationOutputs: destinationOutputs.map(({ index, address, amountSats }) => ({
            index,
            address,
            amountSats,
          })),
          changeOutputCount: psbtInspection.outputs.length - destinationOutputs.length,
          finalize,
          referenceId: referenceId ?? null,
        },
        policyResults,
        signedAt: new Date(),
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.bitcoin_psbt.signed",
        resourceType: "wallet",
        resourceId: agentId,
        metadata: {
          transactionId,
          walletScope: result.walletScope,
          walletAddress: result.walletAddress,
          signedInputs: result.signedInputs,
          addressType: result.addressType,
          network: result.network,
          psbtSize: psbtBase64.length,
          inputTotalSats: psbtInspection.inputTotalSats,
          outputTotalSats: psbtInspection.outputTotalSats,
          destinationTotalSats: destinationTotalSats.toString(),
          destinationOutputs: destinationOutputs.map(({ index, address, amountSats }) => ({
            index,
            address,
            amountSats,
          })),
          changeOutputCount: psbtInspection.outputs.length - destinationOutputs.length,
          finalize,
          txId: result.txId ?? null,
          vsize: result.vsize ?? null,
          feeSats: result.feeSats ?? psbtInspection.feeSats,
          referenceId: referenceId ?? null,
          policyResults,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });

      setNoStoreHeaders(c);
      return c.json<ApiResponse>({ ok: true, data: { ...result, transactionId } });
    } catch (e) {
      console.error(
        `[Vault] sign-bitcoin-psbt failed for ${tenantId}/${agentId}`,
        redactedThrownDiagnostics(e),
      );
      const rawError = e instanceof Error ? e.message : String(e);
      const isFinalizationFailure = rawError.includes("Bitcoin PSBT finalization failed");
      const noSpendableInput = rawError.includes(
        "Bitcoin PSBT does not contain inputs spendable by this wallet",
      );
      const error = isFinalizationFailure
        ? "Bitcoin PSBT finalization failed"
        : sanitizeErrorMessage(e);
      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.bitcoin_psbt.sign.failed",
        resourceType: "wallet",
        resourceId: agentId,
        metadata: {
          walletScope,
          psbtSize: psbtBase64.length,
          inputTotalSats: psbtInspection.inputTotalSats,
          outputTotalSats: psbtInspection.outputTotalSats,
          destinationTotalSats: destinationTotalSats.toString(),
          feeSats: feeSats.toString(),
          destinationOutputs: destinationOutputs.map(({ index, address, amountSats }) => ({
            index,
            address,
            amountSats,
          })),
          changeOutputCount: psbtInspection.outputs.length - destinationOutputs.length,
          finalize,
          referenceId: referenceId ?? null,
          error,
          failureKind: isFinalizationFailure
            ? "finalization"
            : noSpendableInput
              ? "no_spendable_input"
              : "signing",
          policyResults,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });
      const status = isFinalizationFailure || noSpendableInput ? 400 : 500;
      return c.json<ApiResponse>({ ok: false, error }, status);
    }
  });
});

// GET /vault/:agentId/monero/balance?walletScope=monero:mainnet:0
// Read-only wallet balance via the monero-wallet-rpc sidecar. The first call
// after a long idle period refreshes the wallet scan and can take a few
// seconds; restoreHeight-at-creation keeps that incremental. 503 when Monero
// support is not configured (fail closed, never a mock balance).
// resp: { ok: true, data: { balancePiconero, unlockedPiconero, blocksToUnlock, syncedHeight, walletScope, walletAddress, network } }
vaultRoutes.get("/:agentId/monero/balance", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const walletScope = c.req.query("walletScope");
  if (
    !isNonEmptyString(walletScope) ||
    walletScope.length > 256 ||
    !walletScope.startsWith("monero:")
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "walletScope must be a non-empty Monero wallet scope" },
      400,
    );
  }

  try {
    const balance = await vault.getMoneroBalance({ tenantId, agentId, walletScope });
    return c.json<ApiResponse>({
      ok: true,
      data: {
        balancePiconero: balance.balancePiconero.toString(),
        unlockedPiconero: balance.unlockedPiconero.toString(),
        blocksToUnlock: balance.blocksToUnlock,
        syncedHeight: balance.syncedHeight,
        walletScope: balance.walletScope,
        walletAddress: balance.walletAddress,
        network: balance.network,
      },
    });
  } catch (e) {
    const mapped = moneroErrorResponse(c, e);
    if (mapped) return mapped;
    console.error(
      `[Vault] monero/balance failed for ${tenantId}/${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// POST /vault/:agentId/monero/transfer
// Builds, signs, and RELAYS a native Monero transfer through the vault's
// monero-wallet-rpc backend. Two-phase under the hood: destinations are
// policy-evaluated first, wallet2 then builds the transaction (do_not_relay)
// so the exact fee is known, the fee-inclusive aggregate is re-evaluated, and
// only then is the transaction relayed to the remote daemon. An explicit
// raw-signing-chain policy keeps the capability opt-in and fail-closed per
// agent; the vault never accepts a caller-built transaction blob, so policy
// fields are authoritative by construction.
// body: { "walletScope": "monero:mainnet:0", "destinations": [{ "address": "4...", "amountPiconero": "1000000000000" }], "priority"?: 0-3, "referenceId"?: "caller-id" }
// resp: { ok: true, data: { transactionId, txHash, feePiconero, amountPiconero, totalPiconero, walletScope, walletAddress, network } }
vaultRoutes.post("/:agentId/monero/transfer", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Monero transfer");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<{
    walletScope?: unknown;
    destinations?: unknown;
    priority?: unknown;
    referenceId?: unknown;
  }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (
    !isNonEmptyString(body.walletScope) ||
    body.walletScope.length > 256 ||
    !body.walletScope.startsWith("monero:")
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "walletScope must be a non-empty Monero wallet scope" },
      400,
    );
  }
  const walletScope = body.walletScope;
  let scopeNetwork: "mainnet" | "stagenet";
  try {
    scopeNetwork = parseMoneroWalletScope(walletScope).network;
  } catch {
    return c.json<ApiResponse>(
      { ok: false, error: "walletScope must look like monero:<network>:<account>" },
      400,
    );
  }
  if (!Array.isArray(body.destinations) || body.destinations.length === 0) {
    return c.json<ApiResponse>({ ok: false, error: "destinations must be a non-empty array" }, 400);
  }
  if (body.destinations.length > 15) {
    return c.json<ApiResponse>(
      { ok: false, error: "destinations must contain at most 15 entries" },
      400,
    );
  }
  const destinations: Array<{ address: string; amountPiconero: string }> = [];
  for (const [index, entry] of body.destinations.entries()) {
    const destination = entry as { address?: unknown; amountPiconero?: unknown };
    if (!isNonEmptyString(destination.address) || destination.address.length > 128) {
      return c.json<ApiResponse>(
        { ok: false, error: `destinations[${index}].address must be a Monero address` },
        400,
      );
    }
    try {
      // Base58 + checksum + network-prefix validation. Base58 is
      // case-significant, so no normalization happens anywhere in this path.
      assertMoneroAddress(destination.address, scopeNetwork);
    } catch (e) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: `destinations[${index}].address is invalid: ${e instanceof Error ? e.message : "malformed"}`,
        },
        400,
      );
    }
    if (!isPiconeroAmountString(destination.amountPiconero)) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: `destinations[${index}].amountPiconero must be a positive decimal piconero string`,
        },
        400,
      );
    }
    destinations.push({
      address: destination.address,
      amountPiconero: destination.amountPiconero,
    });
  }
  if (
    body.priority !== undefined &&
    (typeof body.priority !== "number" ||
      !Number.isInteger(body.priority) ||
      body.priority < 0 ||
      body.priority > 3)
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "priority must be an integer between 0 and 3" },
      400,
    );
  }
  const priority = body.priority as number | undefined;
  const referenceId = parseReferenceId(body.referenceId);
  if (referenceId === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "referenceId must be a non-empty string up to 128 characters" },
      400,
    );
  }

  // Honest-capability gate: Monero is a transfer-intent chain — the generic
  // raw-digest surface can never serve it, and this route can never serve
  // anything else.
  const chainSupport = rawSigningChainSupport("monero");
  if (
    !chainSupport?.supported ||
    chainSupport.curve !== "ed25519" ||
    chainSupport.capability !== "transfer-intent"
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Monero transfers are not supported by the raw-signing policy model" },
      400,
    );
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  // Recover an already-durable request before reading mutable policy/rate
  // state. A retry after an acknowledgement loss must return the anchored
  // outcome even when limits or policy configuration changed meanwhile.
  const idempotencyResponse = requireBroadcastActionIdempotency(c, true, "Monero transfers");
  if (idempotencyResponse) return idempotencyResponse;
  const idempotencyKey = c.req.header("Idempotency-Key") as string;
  const idempotencyKeyDigest = digestMoneroValue(idempotencyKey);
  const requestFingerprint = moneroRequestFingerprint({
    walletScope,
    destinations,
    priority: priority ?? 0,
  });
  const existingIdempotencyAction = await findMoneroActionByIdempotency(
    agentId,
    idempotencyKeyDigest,
  );
  if (existingIdempotencyAction) {
    return moneroRecoveryResponse(c, existingIdempotencyAction, requestFingerprint);
  }
  const existingAction = await findActionByReferenceId(agentId, "monero_transfer", referenceId);
  if (existingAction) {
    const recovery = readMoneroRecoveryPayload(existingAction.actionPayload);
    if (recovery && recovery.requestFingerprint !== requestFingerprint) {
      return c.json<ApiResponse>(
        { ok: false, error: "referenceId is already bound to a different Monero transfer" },
        409,
      );
    }
    return c.json<ApiResponse>({
      ok: existingAction.status !== "rejected" && existingAction.status !== "failed",
      error:
        existingAction.status === "rejected"
          ? "Monero transfer rejected by policy"
          : existingAction.status === "failed"
            ? "Monero transfer failed"
            : undefined,
      data: {
        transactionId: existingAction.id,
        txHash: existingAction.txHash ?? null,
        status: existingAction.status,
        deduplicated: true,
      },
    });
  }

  const moneroChainId = scopeNetwork === "mainnet" ? 301 : 302;

  return withMoneroRelayLock(agentId, async () => {
    const lockedExistingIdempotencyAction = await findMoneroActionByIdempotency(
      agentId,
      idempotencyKeyDigest,
    );
    if (lockedExistingIdempotencyAction) {
      return moneroRecoveryResponse(c, lockedExistingIdempotencyAction, requestFingerprint);
    }
    const lockedExistingAction = await findActionByReferenceId(
      agentId,
      "monero_transfer",
      referenceId,
    );
    if (lockedExistingAction) {
      const recovery = readMoneroRecoveryPayload(lockedExistingAction.actionPayload);
      if (recovery && recovery.requestFingerprint !== requestFingerprint) {
        return c.json<ApiResponse>(
          { ok: false, error: "referenceId is already bound to a different Monero transfer" },
          409,
        );
      }
      return c.json<ApiResponse>({
        ok: lockedExistingAction.status !== "rejected" && lockedExistingAction.status !== "failed",
        data: {
          transactionId: lockedExistingAction.id,
          txHash: lockedExistingAction.txHash ?? null,
          status: lockedExistingAction.status,
          deduplicated: true,
        },
      });
    }

    const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
    const hasMoneroSigningPolicy = policySet.some(
      (policy) => policy.enabled && policy.type === "raw-signing-chain",
    );
    if (!hasMoneroSigningPolicy) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            "Monero transfers require a `raw-signing-chain` policy for this agent. Add one that explicitly allows monero and ed25519.",
        },
        403,
      );
    }
    const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
    const rateLimitResult = await enforceRateLimit(agentId, policySet);
    if (!rateLimitResult.allowed) {
      if (rateLimitResult.headers) {
        for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
      }
      return c.json<ApiResponse>(
        { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
        429,
      );
    }
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
    }
    const destinationTotalPiconero = destinations.reduce(
      (total, destination) => total + BigInt(destination.amountPiconero),
      0n,
    );

    const stats = await getTransactionStats(agentId, moneroChainId);
    const policyResults: PolicyResult[] = [];
    // NOTE: USD-denominated rules fail closed for Monero (the price oracle has
    // no XMR source), so operators must use piconero-denominated limits.
    for (const [index, destination] of destinations.entries()) {
      const evaluation = await policyEngine.evaluate(policySet, {
        request: {
          agentId,
          tenantId,
          to: destination.address,
          value: destination.amountPiconero,
          chainId: moneroChainId,
          broadcast: true,
        },
        recentTxCount1h: stats.recentTxCount1h,
        recentTxCount24h: stats.recentTxCount24h,
        spentToday: stats.spentToday,
        spentThisWeek: stats.spentThisWeek,
        solanaUsdHistory: stats.solanaUsdHistory,
        additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
        additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
        priceOracle,
        conditionSets,
        rawSigning: { chain: "monero", curve: "ed25519" },
      });
      const destinationResults = evaluation.results.map((result) => ({
        ...result,
        destinationIndex: index,
      }));
      policyResults.push(...destinationResults);
      if (!evaluation.approved) {
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Monero transfer rejected by policy",
            data: {
              destination: {
                index,
                address: destination.address,
                amountPiconero: destination.amountPiconero,
              },
              policyResults: destinationResults,
            },
          },
          403,
        );
      }
    }

    // Build + sign WITHOUT relaying so the exact fee is known before the
    // aggregate policy decision and before anything reaches the network.
    let prepared: Awaited<ReturnType<typeof vault.prepareMoneroTransfer>>;
    try {
      prepared = await vault.prepareMoneroTransfer({
        tenantId,
        agentId,
        walletScope,
        destinations,
        priority,
      });
    } catch (e) {
      const mapped = moneroErrorResponse(c, e);
      if (mapped) return mapped;
      console.error(
        `[Vault] monero/transfer prepare failed for ${tenantId}/${agentId}`,
        redactedThrownDiagnostics(e),
      );
      const raw = e instanceof Error ? e.message : String(e);
      const isFundsError = /not enough (unlocked )?money|not enough outputs/i.test(raw);
      return c.json<ApiResponse>(
        {
          ok: false,
          error: isFundsError ? "Insufficient unlocked Monero balance" : sanitizeErrorMessage(e),
        },
        isFundsError ? 400 : 500,
      );
    }

    const discardPrepared = async () => {
      try {
        await vault.discardMoneroTransfer({ tenantId, agentId, walletScope });
      } catch {
        // Best-effort: the wallet cache self-heals on rehydration.
      }
    };

    const feePiconero = prepared.feePiconero;
    const maxFee = maxMoneroFeePiconero();
    if (feePiconero > maxFee) {
      await discardPrepared();
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Monero transfer fee exceeds configured maximum",
          data: { feePiconero: feePiconero.toString(), maxFeePiconero: maxFee.toString() },
        },
        403,
      );
    }
    const totalPiconero = destinationTotalPiconero + feePiconero;

    const aggregateEvaluation = await policyEngine.evaluate(policySet, {
      request: {
        agentId,
        tenantId,
        to: destinations[0].address,
        value: totalPiconero.toString(),
        chainId: moneroChainId,
        broadcast: true,
      },
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
      rawSigning: { chain: "monero", curve: "ed25519" },
    });
    const aggregatePolicyResults = aggregateEvaluation.results.map((result) => ({
      ...result,
      aggregate: true,
    }));
    policyResults.push(...aggregatePolicyResults);
    if (!aggregateEvaluation.approved) {
      await discardPrepared();
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Monero transfer rejected by policy",
          data: {
            aggregate: {
              destinationTotalPiconero: destinationTotalPiconero.toString(),
              feePiconero: feePiconero.toString(),
              totalPiconero: totalPiconero.toString(),
            },
            policyResults: aggregatePolicyResults,
          },
        },
        403,
      );
    }

    const transactionId = crypto.randomUUID();
    const recoveryPayload: MoneroRecoveryPayload = {
      type: "monero_transfer",
      recoveryVersion: 1,
      idempotencyKeyDigest,
      requestFingerprint,
      txMetadataDigest: digestMoneroValue(prepared.txMetadata),
      relayState: "prepared",
      walletScope: prepared.walletScope,
      walletAddress: prepared.walletAddress,
      network: prepared.network,
      destinations,
      destinationTotalPiconero: destinationTotalPiconero.toString(),
      feePiconero: feePiconero.toString(),
      totalPiconero: totalPiconero.toString(),
      priority: priority ?? 0,
      referenceId: referenceId ?? null,
      recoveryEffectsState: "pending",
    };
    try {
      const authenticatedUserId = c.get("userId");
      const tenantTransactionUserId =
        authenticatedUserId &&
        /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
          authenticatedUserId,
        )
          ? authenticatedUserId
          : undefined;
      await withIndependentAuthenticatedTenantDatabase(
        tenantId,
        c.get("authType") ?? "monero-transfer",
        c.get("agentSubject") ?? c.get("userId") ?? agentId,
        () =>
          withTenantAuditedTransaction(tenantId, async (rawTx, appendRequiredAudit) => {
            const tx = rawTx as typeof db;
            await tx.insert(transactions).values({
              id: transactionId,
              agentId,
              status: "approved",
              toAddress: destinations[0].address,
              value: totalPiconero.toString(),
              data: null,
              chainId: moneroChainId,
              txHash: prepared.txHash,
              actionType: "monero_transfer",
              actionPayload: recoveryPayload,
              policyResults,
              signedAt: new Date(),
            });
            await appendRequiredAudit({
              tenantId,
              actorType: "user",
              actorId: c.get("userId") ?? c.get("authType") ?? null,
              action: "vault.monero_transfer.authorized",
              resourceType: "transaction",
              resourceId: transactionId,
              metadata: {
                walletScope,
                network: prepared.network,
                txHash: prepared.txHash,
                txMetadataDigest: recoveryPayload.txMetadataDigest,
                requestFingerprint,
                destinations,
                destinationTotalPiconero: destinationTotalPiconero.toString(),
                feePiconero: feePiconero.toString(),
                totalPiconero: totalPiconero.toString(),
                priority: priority ?? 0,
                referenceId: referenceId ?? null,
                policyResults,
                ...signerAuthAuditMetadata(signerAuthorization.auth),
              },
              ipAddress: c.req.header("x-forwarded-for") ?? null,
              userAgent: c.req.header("user-agent") ?? null,
              requestId: c.get("requestId") ?? null,
            });
          }),
        tenantTransactionUserId,
      );
    } catch (checkpointError) {
      await discardPrepared();
      throw checkpointError;
    }

    let relayAccepted = false;
    try {
      const relayed = await vault.relayMoneroTransfer({
        tenantId,
        agentId,
        walletScope,
        txMetadata: prepared.txMetadata,
        expectedTxHash: prepared.txHash,
      });
      relayAccepted = true;

      const transitioned = await withTenantAuditedTransaction(
        tenantId,
        async (rawTx, appendRequiredAudit) => {
          const tx = rawTx as typeof db;
          const [updated] = await tx
            .update(transactions)
            .set({
              status: "broadcast",
              actionPayload: { ...recoveryPayload, relayState: "broadcast" },
            })
            .where(
              and(
                eq(transactions.id, transactionId),
                eq(transactions.agentId, agentId),
                eq(transactions.status, "approved"),
                eq(transactions.txHash, relayed.txHash),
                sql`${transactions.actionPayload}->>'requestFingerprint' = ${requestFingerprint}`,
              ),
            )
            .returning({ id: transactions.id });
          if (!updated) return false;
          await appendRequiredAudit({
            tenantId,
            actorType: "user",
            actorId: c.get("userId") ?? c.get("authType") ?? null,
            action: "vault.monero_transfer.relayed",
            resourceType: "transaction",
            resourceId: transactionId,
            metadata: {
              walletScope: prepared.walletScope,
              walletAddress: prepared.walletAddress,
              network: prepared.network,
              txHash: relayed.txHash,
              requestFingerprint,
              destinationTotalPiconero: destinationTotalPiconero.toString(),
              feePiconero: feePiconero.toString(),
              totalPiconero: totalPiconero.toString(),
              referenceId: referenceId ?? null,
              ...signerAuthAuditMetadata(signerAuthorization.auth),
            },
            ipAddress: c.req.header("x-forwarded-for") ?? null,
            userAgent: c.req.header("user-agent") ?? null,
            requestId: c.get("requestId") ?? null,
          });
          return true;
        },
      );
      if (!transitioned) {
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Monero relay completed but recovery state changed; reconcile by transactionId",
            data: { transactionId, txHash: prepared.txHash, status: "outcome_unknown" },
          },
          202,
        );
      }

      try {
        if (
          !(await completeMoneroRecoveryEffects({
            tenantId,
            agentId,
            txId: transactionId,
            txHash: relayed.txHash,
          }))
        ) {
          return c.json<ApiResponse>(
            {
              ok: false,
              error: "Monero relay completed; post-terminal effects are pending retry",
              data: { transactionId, txHash: relayed.txHash, status: "broadcast" },
            },
            202,
          );
        }
      } catch (effectError) {
        console.error(
          `[Vault] Monero post-terminal effects failed for ${transactionId}`,
          redactedThrownDiagnostics(effectError),
        );
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Monero relay completed; post-terminal effects are pending retry",
            data: { transactionId, txHash: relayed.txHash, status: "broadcast" },
          },
          202,
        );
      }

      setNoStoreHeaders(c);
      return c.json<ApiResponse>({
        ok: true,
        data: {
          transactionId,
          txHash: relayed.txHash,
          feePiconero: feePiconero.toString(),
          amountPiconero: destinationTotalPiconero.toString(),
          totalPiconero: totalPiconero.toString(),
          walletScope: prepared.walletScope,
          walletAddress: prepared.walletAddress,
          network: prepared.network,
        },
      });
    } catch (e) {
      console.error(
        `[Vault] monero/transfer relay failed for ${tenantId}/${agentId}`,
        redactedThrownDiagnostics(e),
      );
      const definiteRejection = e instanceof MoneroRelayRejectedError;
      const definiteFailure = !relayAccepted && !(e instanceof MoneroRelayOutcomeUnknownError);
      const ambiguous = !definiteFailure;
      if (definiteFailure || ambiguous) {
        const nextStatus = definiteFailure ? "failed" : "outcome_unknown";
        const nextRelayState = definiteFailure ? "failed" : "outcome_unknown";
        try {
          await withTenantAuditedTransaction(tenantId, async (rawTx, appendRequiredAudit) => {
            const tx = rawTx as typeof db;
            const [updated] = await tx
              .update(transactions)
              .set({
                status: nextStatus,
                actionPayload: { ...recoveryPayload, relayState: nextRelayState },
              })
              .where(
                and(
                  eq(transactions.id, transactionId),
                  eq(transactions.agentId, agentId),
                  eq(transactions.status, "approved"),
                  eq(transactions.txHash, prepared.txHash),
                ),
              )
              .returning({ id: transactions.id });
            if (!updated) return;
            await appendRequiredAudit({
              tenantId,
              actorType: "user",
              actorId: c.get("userId") ?? c.get("authType") ?? null,
              action: definiteFailure
                ? "vault.monero_transfer.failed"
                : "vault.monero_transfer.outcome_unknown",
              resourceType: "transaction",
              resourceId: transactionId,
              metadata: {
                walletScope,
                txHash: prepared.txHash,
                requestFingerprint,
                destinations,
                feePiconero: feePiconero.toString(),
                totalPiconero: totalPiconero.toString(),
                referenceId: referenceId ?? null,
                ...redactedThrownDiagnostics(e),
                policyResults,
                ...signerAuthAuditMetadata(signerAuthorization.auth),
              },
              ipAddress: c.req.header("x-forwarded-for") ?? null,
              userAgent: c.req.header("user-agent") ?? null,
              requestId: c.get("requestId") ?? null,
            });
          });
        } catch (recoveryError) {
          if (!ambiguous) throw recoveryError;
          // The approved anchor already prevents a second relay. If persisting
          // the stronger outcome_unknown state itself fails, still return the
          // anchored identity and require daemon reconciliation.
          console.error(
            `[Vault] failed to persist ambiguous Monero relay state for ${transactionId}`,
            redactedThrownDiagnostics(recoveryError),
          );
        }
      }
      if (ambiguous) {
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Monero relay outcome is unknown; reconcile by transactionId",
            data: { transactionId, txHash: prepared.txHash, status: "outcome_unknown" },
          },
          202,
        );
      }
      await discardPrepared();
      if (definiteRejection) {
        return c.json<ApiResponse>({ ok: false, error: "Monero relay was rejected" }, 502);
      }
      const mapped = moneroErrorResponse(c, e);
      if (mapped) return mapped;
      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

// POST /vault/:agentId/monero/transactions/:txId/reconcile
// Queries the configured daemon by the exact public transaction hash anchored
// before relay_tx. This endpoint never has access to tx_metadata and can never
// submit or resubmit a transaction.
vaultRoutes.post("/:agentId/monero/transactions/:txId/reconcile", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const [row] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.id, txId),
        eq(transactions.agentId, agentId),
        eq(transactions.actionType, "monero_transfer"),
      ),
    )
    .limit(1);
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Monero transaction not found" }, 404);
  const payload = readMoneroRecoveryPayload(row.actionPayload);
  if (!payload || !row.txHash || !/^[0-9a-f]{64}$/.test(row.txHash)) {
    return c.json<ApiResponse>({ ok: false, error: "Monero recovery anchor is malformed" }, 409);
  }
  if (row.status === "broadcast" || row.status === "confirmed") {
    try {
      if (
        !(await completeMoneroRecoveryEffects({
          tenantId,
          agentId,
          txId: row.id,
          txHash: row.txHash,
        }))
      ) {
        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Monero relay effects are pending retry",
            data: { transactionId: row.id, txHash: row.txHash, status: row.status },
          },
          202,
        );
      }
    } catch (error) {
      console.error(
        `[Vault] Monero recovery effects retry failed for ${row.id}`,
        redactedThrownDiagnostics(error),
      );
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Monero relay effects are pending retry",
          data: { transactionId: row.id, txHash: row.txHash, status: row.status },
        },
        202,
      );
    }
    return c.json<ApiResponse>({
      ok: true,
      data: { transactionId: row.id, txHash: row.txHash, status: row.status, reconciled: true },
    });
  }
  if (row.status === "failed") {
    return c.json<ApiResponse>({ ok: false, error: "Monero relay was rejected" }, 409);
  }
  if (row.status !== "approved" && row.status !== "outcome_unknown") {
    return c.json<ApiResponse>(
      { ok: false, error: "Monero transaction is not eligible for reconciliation" },
      409,
    );
  }

  const anchoredTxHash = row.txHash;
  let daemonStatus: Awaited<ReturnType<typeof vault.reconcileMoneroTransfer>>;
  try {
    daemonStatus = await vault.reconcileMoneroTransfer(anchoredTxHash, payload.network);
  } catch (error) {
    console.error(
      `[Vault] monero reconciliation failed for ${tenantId}/${agentId}/${txId}`,
      redactedThrownDiagnostics(error),
    );
    return c.json<ApiResponse>(
      { ok: false, error: "Monero daemon reconciliation is unavailable" },
      503,
    );
  }
  if (daemonStatus === "not_found") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Monero relay outcome is still unknown",
        data: { transactionId: row.id, txHash: row.txHash, status: "outcome_unknown" },
      },
      202,
    );
  }

  const nextStatus = daemonStatus;
  const transitioned = await withTenantAuditedTransaction(
    tenantId,
    async (rawTx, appendRequiredAudit) => {
      const tx = rawTx as typeof db;
      const [updated] = await tx
        .update(transactions)
        .set({
          status: nextStatus,
          confirmedAt: nextStatus === "confirmed" ? new Date() : row.confirmedAt,
          actionPayload: {
            ...payload,
            relayState: nextStatus,
            reconciledAt: new Date().toISOString(),
          },
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            inArray(transactions.status, ["approved", "outcome_unknown"]),
            eq(transactions.txHash, anchoredTxHash),
            sql`${transactions.actionPayload}->>'requestFingerprint' = ${payload.requestFingerprint}`,
            sql`${transactions.actionPayload}->>'txMetadataDigest' = ${payload.txMetadataDigest}`,
          ),
        )
        .returning({ id: transactions.id });
      if (!updated) return false;
      await appendRequiredAudit({
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.monero_transfer.reconciled",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          previousStatus: row.status,
          status: nextStatus,
          txHash: row.txHash,
          requestFingerprint: payload.requestFingerprint,
          evidence: "monero_daemon_get_transactions",
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      });
      return true;
    },
  );
  if (!transitioned) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction state changed; retry" }, 409);
  }

  try {
    if (
      !(await completeMoneroRecoveryEffects({ tenantId, agentId, txId, txHash: anchoredTxHash }))
    ) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Monero relay effects are pending retry",
          data: { transactionId: txId, txHash: anchoredTxHash, status: nextStatus },
        },
        202,
      );
    }
  } catch (error) {
    console.error(
      `[Vault] Monero recovery effects failed for ${txId}`,
      redactedThrownDiagnostics(error),
    );
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Monero relay effects are pending retry",
        data: { transactionId: txId, txHash: anchoredTxHash, status: nextStatus },
      },
      202,
    );
  }
  return c.json<ApiResponse>({
    ok: true,
    data: { transactionId: txId, txHash: anchoredTxHash, status: nextStatus, reconciled: true },
  });
});

vaultRoutes.post("/:agentId/sign-typed-data", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "Typed data signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_typed_data",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const body = await safeJsonParse<{
    domain: SignTypedDataRequest["domain"];
    types: SignTypedDataRequest["types"];
    primaryType: string;
    value: Record<string, unknown>;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  if (!body.domain || typeof body.domain !== "object") {
    return c.json<ApiResponse>(
      { ok: false, error: "'domain' is required and must be an object" },
      400,
    );
  }
  if (!body.types || typeof body.types !== "object") {
    return c.json<ApiResponse>(
      { ok: false, error: "'types' is required and must be an object" },
      400,
    );
  }
  if (!isNonEmptyString(body.primaryType)) {
    return c.json<ApiResponse>({ ok: false, error: "'primaryType' is required" }, 400);
  }
  if (!body.value || typeof body.value !== "object") {
    return c.json<ApiResponse>(
      { ok: false, error: "'value' is required and must be an object" },
      400,
    );
  }

  const resolvedChainId =
    (typeof body.domain.chainId === "number" ? body.domain.chainId : 0) ||
    resolveRuntimeChainId(8453);
  // Use the EIP-712 domain's verifyingContract as the request `to` so that
  // destination-based policies (approved-addresses, condition-set, contract
  // allowlist) meaningfully gate the contract the typed data authorizes. Falls
  // back to the zero address when the domain has no (valid) verifyingContract.
  const verifyingContractTo =
    typeof body.domain.verifyingContract === "string" &&
    isValidAddress(body.domain.verifyingContract)
      ? body.domain.verifyingContract
      : "0x0000000000000000000000000000000000000000";
  const signRequest: SignRequest = {
    agentId,
    tenantId,
    to: verifyingContractTo,
    value: "0",
    chainId: resolvedChainId,
  };

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);

  // ── Fail-closed gate ────────────────────────────────────────────────────────
  // EIP-712 typed-data signing produces off-chain signatures (permits, orders,
  // delegations) that can move funds without an on-chain transaction passing
  // through the vault's normal policy path. We therefore REFUSE it unless the
  // agent has an explicit `typed-data` policy authorizing (and constraining)
  // it, OR an audited env break-glass opt-in is set. When a `typed-data` policy
  // is present, the decoded payload below is evaluated against it.
  const hasTypedDataPolicy = policySet.some((p) => p.enabled && p.type === "typed-data");
  const typedDataEnvOptIn = allowUnsafeTypedDataSigning() && allowVaultUnsafeTypedDataSigning();
  if (!hasTypedDataPolicy && !typedDataEnvOptIn) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "EIP-712 typed-data signing requires a `typed-data` policy for this agent (to constrain the domain/primaryType/message). Add one, or set STEWARD_ALLOW_UNSAFE_TYPED_DATA_SIGNING=true and STEWARD_ALLOW_VAULT_UNSAFE_TYPED_DATA_SIGNING=true only for audited compatibility flows.",
      },
      403,
    );
  }

  const typedData = {
    domain: body.domain,
    types: body.types,
    primaryType: body.primaryType,
    value: body.value,
  };

  // ── Redis rate-limit check (typed data) ────────────────────────────────────
  const rlResult = await enforceRateLimit(agentId, policySet);
  if (!rlResult.allowed) {
    if (rlResult.headers) {
      for (const [key, value] of Object.entries(rlResult.headers)) {
        c.header(key, value);
      }
    }
    return c.json<ApiResponse>({ ok: false, error: rlResult.reason || "Rate limit exceeded" }, 429);
  }

  const stats = await getTransactionStats(agentId, resolvedChainId);

  const evaluation = await policyEngine.evaluate(policySet, {
    request: signRequest,
    recentTxCount1h: stats.recentTxCount1h,
    recentTxCount24h: stats.recentTxCount24h,
    spentToday: stats.spentToday,
    spentThisWeek: stats.spentThisWeek,
    solanaUsdHistory: stats.solanaUsdHistory,
    additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
    additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
    priceOracle,
    conditionSets,
    typedData,
  });

  if (!evaluation.approved) {
    const txId = crypto.randomUUID();

    if (evaluation.requiresManualApproval) {
      await db.transaction(async (tx) => {
        await tx.insert(transactions).values({
          id: txId,
          agentId,
          status: "pending",
          toAddress: signRequest.to,
          value: signRequest.value,
          chainId: signRequest.chainId,
          policyResults: evaluation.results,
        });
        await tx
          .insert(approvalQueue)
          .values(approvalQueueValues(c, agentId, txId, signerAuthorization.auth));
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.typed_data.queued_for_approval",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          primaryType: body.primaryType,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });

      dispatchWebhook(tenantId, agentId, "approval_required", {
        txId,
        results: evaluation.results,
      });
      dispatchIntentWebhook(tenantId, agentId, "intent.created", {
        intentId: txId,
        status: "pending",
        policyResults: evaluation.results,
      });

      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Transaction requires manual approval",
          data: {
            txId,
            results: evaluation.results,
            status: "pending_approval",
          },
        },
        202,
      );
    }

    await db.insert(transactions).values({
      id: txId,
      agentId,
      status: "rejected",
      toAddress: signRequest.to,
      value: signRequest.value,
      chainId: signRequest.chainId,
      policyResults: evaluation.results,
    });

    await writeVaultAudit(c, {
      tenantId,
      actorType: "agent",
      actorId: agentId,
      action: "vault.sign.typed_data.rejected_by_policy",
      resourceType: "transaction",
      resourceId: txId,
      metadata: {
        chainId: signRequest.chainId,
        primaryType: body.primaryType,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        policyResults: evaluation.results,
      },
    });

    dispatchWebhook(tenantId, agentId, "tx_rejected", {
      txId,
      results: evaluation.results,
    });

    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transaction rejected by policy",
        data: { txId, results: evaluation.results },
      },
      403,
    );
  }

  const txId = crypto.randomUUID();

  try {
    await writeVaultAudit(c, {
      tenantId,
      actorType: "agent",
      actorId: agentId,
      action: "vault.sign.typed_data.authorized",
      resourceType: "transaction",
      resourceId: txId,
      metadata: {
        chainId: signRequest.chainId,
        primaryType: body.primaryType,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
        policyResults: evaluation.results,
      },
    });

    const typedDataSignRequest = {
      agentId,
      tenantId,
      domain: body.domain,
      types: body.types,
      primaryType: body.primaryType,
      value: body.value,
    };
    const executionTarget = await vault.resolveExecutionTarget({
      tenantId,
      agentId,
      chainId: signRequest.chainId,
    });
    const payloadDigest = executionPayloadDigestForTypedData(typedDataSignRequest);
    const executionAuthorization = await mintExecutionAuthorization({
      requestId: c.get("requestId") || txId,
      tenantId,
      agentId,
      capability: "wallet.sign_typed_data",
      payloadDigest,
      backend: executionTarget.backend,
      backendIdentityDigest: executionTarget.backendIdentityDigest,
      policyRevisionHash: policyRevisionHashForPolicySet(policySet),
    });
    const governedVault = new GovernedVault(vault, async (authorization, expected) => {
      await consumeExecutionAuthorization(authorization, expected);
    });

    const signature = await governedVault.signTypedDataAuthorized(typedDataSignRequest, {
      executionAuthorization,
      executionPayloadDigest: payloadDigest,
    });

    await db.insert(transactions).values({
      id: txId,
      agentId,
      status: "signed",
      toAddress: signRequest.to,
      value: signRequest.value,
      chainId: signRequest.chainId,
      policyResults: evaluation.results,
      signedAt: new Date(),
    });

    await writeVaultAudit(c, {
      tenantId,
      actorType: "agent",
      actorId: agentId,
      action: "vault.sign.typed_data",
      resourceType: "transaction",
      resourceId: txId,
      metadata: {
        chainId: signRequest.chainId,
        primaryType: body.primaryType,
        ...signerAuthAuditMetadata(signerAuthorization.auth),
      },
    });

    dispatchWebhook(tenantId, agentId, "tx_signed", { txId });

    setNoStoreHeaders(c);
    return c.json<ApiResponse<{ signature: string; txId: string }>>({
      ok: true,
      data: { signature, txId },
    });
  } catch (e: unknown) {
    const frozen = frozenSigningResponse(c, e);
    if (frozen) return frozen;
    const requestId = c.get("requestId") || "unknown";
    const failureMessage = "Typed data signing failed";
    console.error(
      `[${requestId}] Sign typed data failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );

    dispatchWebhook(tenantId, agentId, "tx_failed", {
      txId,
      error: failureMessage,
      requestId,
    });

    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// ─── ERC-4337 User Operation Signing ─────────────────────────────────────────

vaultRoutes.post("/:agentId/sign-user-operation", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(c, "User operation signing");
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!allowUnsafeUserOperationSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "User operation signing is disabled because policy fields cannot be trusted until callData decoding and sender ownership checks are implemented. Set STEWARD_ALLOW_UNSAFE_USER_OPERATION_SIGNING=true only for audited compatibility flows.",
      },
      403,
    );
  }

  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Unsafe user operation signing requires owner or admin session with recent MFA",
      },
      403,
    );
  }
  if (!userOperationPolicyModelAvailable()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "User operation signing is disabled because policy fields cannot be trusted until callData decoding and sender ownership checks are implemented.",
      },
      403,
    );
  }

  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_user_operation",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const body = await safeJsonParse<{
    userOperation?: unknown;
    entryPoint?: string;
    chainId?: number;
    to?: string;
    value?: string;
    referenceId?: unknown;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  const userOperation = parseUserOperation(body.userOperation);
  if (typeof userOperation === "string") {
    return c.json<ApiResponse>({ ok: false, error: userOperation }, 400);
  }
  if (body.entryPoint !== undefined && !isValidAddress(body.entryPoint)) {
    return c.json<ApiResponse>({ ok: false, error: "entryPoint must be an Ethereum address" }, 400);
  }
  if (!Number.isSafeInteger(body.chainId) || !body.chainId || body.chainId <= 0) {
    return c.json<ApiResponse>(
      { ok: false, error: "chainId is required and must be a positive integer" },
      400,
    );
  }
  if (!isNonEmptyString(body.to) || !isValidAddress(body.to)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "'to' is required for policy evaluation and must be an Ethereum address",
      },
      400,
    );
  }
  if (!isNonEmptyString(body.value) || !isUint256DecimalString(body.value)) {
    return c.json<ApiResponse>(
      { ok: false, error: "'value' is required for policy evaluation as a uint256 wei string" },
      400,
    );
  }
  const referenceId = parseReferenceId(body.referenceId);
  if (referenceId === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "referenceId must be a non-empty string up to 128 characters" },
      400,
    );
  }

  const signRequest: SignRequest = {
    agentId,
    tenantId,
    to: body.to,
    value: body.value,
    data: userOperation.callData,
    chainId: body.chainId,
    broadcast: false,
  };
  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
  }

  return withAgentSpendLock(agentId, async () => {
    const stats = await getTransactionStats(agentId, signRequest.chainId);
    const evaluation = await policyEngine.evaluate(policySet, {
      request: signRequest,
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
    });
    const txId = crypto.randomUUID();

    if (!evaluation.approved) {
      const status: "pending" | "rejected" = evaluation.requiresManualApproval
        ? "pending"
        : "rejected";
      const transactionRow = {
        id: txId,
        agentId,
        status,
        toAddress: signRequest.to,
        value: signRequest.value,
        data: signRequest.data,
        chainId: signRequest.chainId,
        policyResults: evaluation.results,
        actionType: "user_operation",
        actionPayload: {
          type: "user_operation",
          entryPoint: body.entryPoint ?? ENTRY_POINT_V07,
          sender: userOperation.sender,
          ...(referenceId ? { referenceId } : {}),
        },
      };

      if (evaluation.requiresManualApproval) {
        await db.transaction(async (tx) => {
          await tx.insert(transactions).values(transactionRow);
          await tx
            .insert(approvalQueue)
            .values(approvalQueueValues(c, agentId, txId, signerAuthorization.auth));
        });
      } else {
        await db.insert(transactions).values(transactionRow);
      }

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: evaluation.requiresManualApproval
          ? "vault.sign.user_operation.queued_for_approval"
          : "vault.sign.user_operation.rejected_by_policy",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          to: signRequest.to,
          value: signRequest.value,
          sender: userOperation.sender,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });

      dispatchWebhook(
        tenantId,
        agentId,
        evaluation.requiresManualApproval ? "approval_required" : "tx_rejected",
        { txId, results: evaluation.results },
      );
      if (evaluation.requiresManualApproval) {
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: txId,
          actionType: "user_operation",
          status: "pending",
          referenceId,
          policyResults: evaluation.results,
        });
      }

      return c.json<ApiResponse>(
        {
          ok: false,
          error: evaluation.requiresManualApproval
            ? "User operation requires manual approval"
            : "User operation rejected by policy",
          data: evaluation.requiresManualApproval
            ? { txId, results: evaluation.results, status: "pending_approval" }
            : { txId, results: evaluation.results },
        },
        evaluation.requiresManualApproval ? 202 : 403,
      );
    }

    try {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? null,
        action: "vault.sign.user_operation.authorized",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          sender: userOperation.sender,
          entryPoint: body.entryPoint ?? ENTRY_POINT_V07,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          unsafeCompatibilityMode: true,
          policyResults: evaluation.results,
        },
      });
      const result = await vault.signUserOperation({
        agentId,
        tenantId,
        userOperation,
        entryPoint: (body.entryPoint as `0x${string}` | undefined) ?? ENTRY_POINT_V07,
        chainId: signRequest.chainId,
      });
      const userOperationHash = getUserOperationHash(
        packUserOperation(userOperation),
        result.entryPoint as `0x${string}`,
        result.chainId,
      );

      await db.insert(transactions).values({
        id: txId,
        agentId,
        status: "signed",
        toAddress: signRequest.to,
        value: signRequest.value,
        data: signRequest.data,
        chainId: signRequest.chainId,
        policyResults: evaluation.results,
        signedAt: new Date(),
        actionType: "user_operation",
        actionPayload: {
          type: "user_operation",
          entryPoint: result.entryPoint,
          sender: userOperation.sender,
          userOperationHash,
          ...(referenceId ? { referenceId } : {}),
        },
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? null,
        action: "vault.sign.user_operation",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          sender: userOperation.sender,
          entryPoint: result.entryPoint,
          userOperationHash,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_signed", { txId });

      setNoStoreHeaders(c);
      setNoStoreHeaders(c);
      return c.json<
        ApiResponse<{
          signature: string;
          userOperationHash: string;
          entryPoint: string;
          chainId: number;
          txId: string;
        }>
      >({
        ok: true,
        data: { ...result, userOperationHash, txId },
      });
    } catch (e: unknown) {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.user_operation.failed",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          sender: userOperation.sender,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          ...redactedThrownDiagnostics(e),
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_failed", {
        txId,
        error: "Transaction failed",
        ...redactedThrownDiagnostics(e),
      });

      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

// ─── EIP-7702 Authorization Signing ──────────────────────────────────────────

vaultRoutes.get("/:agentId/eip7702-delegation", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }

  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const chainId = Number(c.req.query("chainId"));
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    return c.json<ApiResponse>({ ok: false, error: "chainId must be a positive integer" }, 400);
  }

  if (!isValidAddress(agent.walletAddress)) {
    return c.json<ApiResponse>(
      { ok: false, error: "EIP-7702 delegation detection requires an EVM wallet address" },
      400,
    );
  }

  try {
    const status = await readEip7702Delegation({
      walletAddress: agent.walletAddress,
      chainId,
      getCode: async (address, blockTag) => {
        const codeResponse = await vault.rpcPassthrough({
          method: "eth_getCode",
          params: [address, blockTag],
          chainId,
        });
        if (codeResponse.error) {
          throw new Error("eth_getCode returned an RPC error");
        }
        return codeResponse.result;
      },
    });

    return c.json<ApiResponse<typeof status>>({ ok: true, data: status });
  } catch {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "EIP-7702 delegation status cannot be read until account code is verified",
      },
      502,
    );
  }
});

vaultRoutes.post("/:agentId/sign-authorization", async (c) => {
  const protectedDirectBlock = await rejectProtectedAgentDirectAccess(
    c,
    "EIP-7702 authorization signing",
  );
  if (protectedDirectBlock) return protectedDirectBlock;
  if (!allowUnsafeAuthorizationSigning()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "EIP-7702 authorization signing is disabled because delegation can bypass transaction policy controls. Set STEWARD_ALLOW_UNSAFE_AUTHORIZATION_SIGNING=true only for audited break-glass flows.",
      },
      403,
    );
  }

  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Unsafe authorization signing requires owner or admin session with recent MFA",
      },
      403,
    );
  }
  if (!authorizationPolicyModelAvailable()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "EIP-7702 authorization signing is disabled because delegation can bypass transaction policy controls.",
      },
      403,
    );
  }

  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_authorization",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const body = await safeJsonParse<{
    contractAddress?: string;
    chainId?: number;
    nonce?: number;
    referenceId?: unknown;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (!isValidAddress(body.contractAddress)) {
    return c.json<ApiResponse>(
      { ok: false, error: "contractAddress must be an Ethereum address" },
      400,
    );
  }
  if (
    typeof body.chainId !== "number" ||
    !Number.isSafeInteger(body.chainId) ||
    body.chainId <= 0
  ) {
    return c.json<ApiResponse>({ ok: false, error: "chainId must be a positive integer" }, 400);
  }
  if (typeof body.nonce !== "number" || !Number.isSafeInteger(body.nonce) || body.nonce < 0) {
    return c.json<ApiResponse>({ ok: false, error: "nonce must be a non-negative integer" }, 400);
  }
  const referenceId = parseReferenceId(body.referenceId);
  if (referenceId === null) {
    return c.json<ApiResponse>(
      { ok: false, error: "referenceId must be a non-empty string up to 128 characters" },
      400,
    );
  }
  const contractAddress = body.contractAddress as `0x${string}`;
  const chainId = body.chainId as number;
  const nonce = body.nonce as number;

  const signRequest: SignRequest = {
    agentId,
    tenantId,
    to: contractAddress,
    value: "0",
    chainId,
    broadcast: false,
  };
  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(agentId, policySet);
  if (!rateLimitResult.allowed) {
    if (rateLimitResult.headers) {
      for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
    }
    return c.json<ApiResponse>(
      { ok: false, error: rateLimitResult.reason || "Rate limit exceeded" },
      429,
    );
  }
  if (rateLimitResult.headers) {
    for (const [key, value] of Object.entries(rateLimitResult.headers)) c.header(key, value);
  }

  return withAgentSpendLock(agentId, async () => {
    const stats = await getTransactionStats(agentId, signRequest.chainId);
    const evaluation = await policyEngine.evaluate(policySet, {
      request: signRequest,
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
    });
    const txId = crypto.randomUUID();

    if (!evaluation.approved) {
      const status: "pending" | "rejected" = evaluation.requiresManualApproval
        ? "pending"
        : "rejected";
      const transactionRow = {
        id: txId,
        agentId,
        status,
        toAddress: signRequest.to,
        value: signRequest.value,
        chainId: signRequest.chainId,
        policyResults: evaluation.results,
        actionType: "authorization",
        actionPayload: {
          type: "eip7702_authorization",
          contractAddress,
          nonce,
          ...(referenceId ? { referenceId } : {}),
        },
      };

      if (evaluation.requiresManualApproval) {
        await db.transaction(async (tx) => {
          await tx.insert(transactions).values(transactionRow);
          await tx
            .insert(approvalQueue)
            .values(approvalQueueValues(c, agentId, txId, signerAuthorization.auth));
        });
      } else {
        await db.insert(transactions).values(transactionRow);
      }

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: evaluation.requiresManualApproval
          ? "vault.sign.authorization.queued_for_approval"
          : "vault.sign.authorization.rejected_by_policy",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          contractAddress,
          nonce,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });

      dispatchWebhook(
        tenantId,
        agentId,
        evaluation.requiresManualApproval ? "approval_required" : "tx_rejected",
        { txId, results: evaluation.results },
      );
      if (evaluation.requiresManualApproval) {
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: txId,
          actionType: "authorization",
          status: "pending",
          referenceId,
          policyResults: evaluation.results,
        });
      }

      return c.json<ApiResponse>(
        {
          ok: false,
          error: evaluation.requiresManualApproval
            ? "Authorization requires manual approval"
            : "Authorization rejected by policy",
          data: evaluation.requiresManualApproval
            ? { txId, results: evaluation.results, status: "pending_approval" }
            : { txId, results: evaluation.results },
        },
        evaluation.requiresManualApproval ? 202 : 403,
      );
    }

    try {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? null,
        action: "vault.sign.authorization.authorized",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          contractAddress,
          nonce,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          unsafeCompatibilityMode: true,
          policyResults: evaluation.results,
        },
      });
      const authorization = await vault.signAuthorization(tenantId, agentId, {
        contractAddress,
        chainId,
        nonce,
      });

      await db.insert(transactions).values({
        id: txId,
        agentId,
        status: "signed",
        toAddress: signRequest.to,
        value: signRequest.value,
        chainId: signRequest.chainId,
        policyResults: evaluation.results,
        signedAt: new Date(),
        actionType: "authorization",
        actionPayload: {
          type: "eip7702_authorization",
          contractAddress,
          nonce,
          ...(referenceId ? { referenceId } : {}),
        },
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? null,
        action: "vault.sign.authorization",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          contractAddress,
          nonce,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_signed", { txId });

      setNoStoreHeaders(c);
      return c.json<ApiResponse<{ authorization: typeof authorization; txId: string }>>({
        ok: true,
        data: { authorization, txId },
      });
    } catch (e: unknown) {
      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.authorization.failed",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId: signRequest.chainId,
          contractAddress,
          nonce,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          ...redactedThrownDiagnostics(e),
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_failed", {
        txId,
        error: "Transaction failed",
        ...redactedThrownDiagnostics(e),
      });

      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

// ─── Solana Transaction Signing ───────────────────────────────────────────────

/**
 * Blind-signing fallback for Solana transactions that could NOT be fully decoded
 * into policy fields. Only reachable when STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING
 * is set. Policy is evaluated against the CALLER-SUPPLIED (unverifiable) envelope,
 * which is why this path is opt-in only — the platform cannot guarantee the signed
 * bytes match the envelope. The vault's single-transfer byte assertion is still
 * applied via expectedTo/expectedValue as a best-effort last line of defense
 * (it succeeds for single native transfers and throws for anything else).
 */
async function signSolanaBlind(
  c: Context<{ Variables: AppVariables }>,
  args: {
    agentId: string;
    tenantId: string;
    transaction: string;
    chainId: number;
    broadcast?: boolean;
    lastValidBlockHeight?: number;
    to: string;
    value: string;
    unparsedReason: string;
  },
): Promise<Response> {
  const { agentId, tenantId, chainId, to: toAddress, value: txValue } = args;
  const shouldBroadcast = args.broadcast !== false;
  const idempotencyResponse = requireBroadcastActionIdempotency(
    c,
    shouldBroadcast,
    "Broadcast Solana signing requests",
  );
  if (idempotencyResponse) return idempotencyResponse;

  const signRequest = { agentId, tenantId, to: toAddress, value: txValue, chainId };
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);

  const rl = await enforceRateLimit(agentId, policySet);
  if (!rl.allowed) {
    if (rl.headers) {
      for (const [key, value] of Object.entries(rl.headers)) c.header(key, value);
    }
    return c.json<ApiResponse>({ ok: false, error: rl.reason || "Rate limit exceeded" }, 429);
  }

  // Same per-agent advisory spend lock as the parsed path: serialize eval+sign+
  // commit so concurrent blind-sign requests cannot race the spend cap.
  return withAgentSpendLock(agentId, async () => {
    const stats = await getTransactionStats(agentId, signRequest.chainId);
    const evaluation = await policyEngine.evaluate(policySet, {
      request: signRequest,
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
    });

    if (!evaluation.approved) {
      const txId = crypto.randomUUID();
      const manual = evaluation.requiresManualApproval;
      const queuedBinding = manual
        ? createSolanaRecoveryBinding(c, {
            routeFamily: "sign-solana",
            tenantId,
            agentId,
            transaction: args.transaction,
            chainId,
            toAddress,
            value: txValue,
            broadcastRequested: shouldBroadcast,
            blindSigned: true,
          })
        : null;
      const transactionValues: typeof transactions.$inferInsert = {
        id: txId,
        agentId,
        status: manual ? "pending" : "rejected",
        toAddress,
        value: txValue,
        data: manual ? args.transaction : undefined,
        chainId,
        policyResults: evaluation.results,
        actionType: manual ? "solana_transaction" : undefined,
        actionPayload: manual
          ? {
              type: "solana_transaction",
              recoveryType: "solana_transaction",
              recoveryActionType: "solana_transaction",
              broadcast: shouldBroadcast,
              signingMode: "blind",
              blindSigned: true,
              unparsedReason: args.unparsedReason,
              idempotencyKeyDigest: queuedBinding?.idempotencyKeyDigest,
              requestDigest: queuedBinding?.requestDigest,
            }
          : undefined,
      };
      if (manual) {
        await db.transaction(async (tx) => {
          await tx.insert(transactions).values(transactionValues);
          await tx
            .insert(approvalQueue)
            .values(approvalQueueValues(c, agentId, txId, signerAuthorization.auth));
        });
      } else {
        await db.insert(transactions).values(transactionValues);
      }
      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: manual
          ? "vault.sign.solana.blind.queued_for_approval"
          : "vault.sign.solana.blind.rejected_by_policy",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId,
          to: toAddress,
          value: txValue,
          blindSigned: true,
          unparsedReason: args.unparsedReason,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });
      dispatchWebhook(tenantId, agentId, manual ? "approval_required" : "tx_rejected", {
        txId,
        results: evaluation.results,
      });
      return c.json<ApiResponse>(
        {
          ok: false,
          error: manual ? "Transaction requires manual approval" : "Transaction rejected by policy",
          data: { txId, results: evaluation.results },
        },
        manual ? 202 : 403,
      );
    }

    const binding = createSolanaRecoveryBinding(c, {
      routeFamily: "sign-solana",
      tenantId,
      agentId,
      transaction: args.transaction,
      chainId,
      toAddress,
      value: txValue,
      broadcastRequested: shouldBroadcast,
      blindSigned: true,
    });
    const { txId } = binding;
    let executionToken: string | null = null;
    let completedResult: {
      txId: string;
      signature: string;
      broadcast: boolean;
      chainId: number;
      caip2?: string;
    } | null = null;
    try {
      const staged = await stageSolanaRecoveryAnchor({
        agentId,
        transaction: args.transaction,
        chainId,
        toAddress,
        value: txValue,
        broadcastRequested: shouldBroadcast,
        blindSigned: true,
        policyResults: evaluation.results,
        binding,
      });
      if (!staged.executionToken) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }
      const ownerToken = staged.executionToken;
      executionToken = ownerToken;
      const result = await vault.signSolanaTransaction({
        agentId,
        tenantId,
        transaction: args.transaction,
        chainId,
        broadcast: args.broadcast,
        lastValidBlockHeight: args.lastValidBlockHeight,
        expectedTo: toAddress,
        expectedValue: txValue,
        onBroadcastPrepared: (checkpoint) =>
          checkpointSolanaBroadcastSubmission(txId, agentId, ownerToken, checkpoint),
      });
      completedResult = {
        txId,
        signature: result.signature,
        broadcast: result.broadcast,
        chainId: result.chainId,
        caip2: result.caip2,
      };
      if (!(await finalizeSolanaRecoveryAnchor(txId, agentId, ownerToken, result))) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }
      if (result.broadcast) {
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: result.signature,
        });
      }
      if (!result.broadcast) {
        recordVaultSpend(agentId, tenantId, txValue, chainId).catch((err) =>
          console.error("[vault] Failed to record Solana spend", redactedThrownDiagnostics(err)),
        );
        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.sign.solana.blind",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            chainId,
            to: toAddress,
            value: txValue,
            blindSigned: true,
            unparsedReason: args.unparsedReason,
            broadcast: false,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
          },
        });
        dispatchWebhook(tenantId, agentId, "tx_signed", { txId });
      }
      return c.json<
        ApiResponse<{
          txId: string;
          signature: string;
          broadcast: boolean;
          chainId: number;
          caip2?: string;
        }>
      >({ ok: true, data: completedResult });
    } catch (e: unknown) {
      const requestId = c.get("requestId") || "unknown";
      console.error(
        `[${requestId}] Solana blind sign failed for agent ${agentId}`,
        redactedThrownDiagnostics(e),
      );
      if (completedResult?.broadcast) {
        console.error(
          `[${requestId}] Solana blind sign completed before bookkeeping failed for agent ${agentId}, tx ${txId}; returning completed result to prevent duplicate retry`,
        );
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: completedResult.signature,
        });
        setNoStoreHeaders(c);
        return c.json<
          ApiResponse<{
            txId: string;
            signature: string;
            broadcast: boolean;
            chainId: number;
            caip2?: string;
          }>
        >({ ok: true, data: completedResult });
      }
      if (e instanceof SolanaIdempotencyConflictError) {
        return c.json<ApiResponse>({ ok: false, error: e.message }, 409);
      }
      if (e instanceof SolanaBroadcastNotSubmittedError) {
        const marked = await markSolanaBroadcastNotSubmitted(
          tenantId,
          txId,
          agentId,
          executionToken,
          e.transactionHash,
        );
        if (!marked) return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
        return c.json<ApiResponse>(
          { ok: false, error: "Solana RPC preflight rejected the transaction", data: { txId } },
          502,
        );
      }
      if (e instanceof ExternalBroadcastOutcomeUnknownError) {
        const preserved = await preserveUnknownSolanaOutcome(
          txId,
          agentId,
          executionToken,
          e.transactionHash,
        );
        if (!preserved) {
          return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
        }
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: e.transactionHash,
        });
        return externalBroadcastOutcomeUnknownResponse(c, e, txId) as Response;
      }
      if (
        shouldBroadcast &&
        !(await markSolanaRecoveryAnchorFailed(txId, agentId, executionToken))
      ) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }
      const frozen = frozenSigningResponse(c, e);
      if (frozen) return frozen;
      dispatchWebhook(tenantId, agentId, "tx_failed", {
        error: "Transaction failed",
        ...redactedThrownDiagnostics(e),
        requestId,
      });
      if (isRpcError(e)) {
        return c.json<ApiResponse>({ ok: false, error: extractRpcErrorMessage(e) }, 502);
      }
      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
}

type SolanaSigningResult = {
  signature: string;
  broadcast: boolean;
  chainId: number;
  caip2?: string;
  artifactSignature?: string;
  recentBlockhash?: string;
  blockhashKind?: "recent" | "durable_nonce" | "unknown";
  lastValidBlockHeight?: number;
  durableNonceAccount?: string;
  durableNonceAuthority?: string;
  signer?: string;
  rawIntentDigest?: string;
};

type SolanaRecoveryBinding = {
  txId: string;
  idempotencyKeyDigest?: string;
  requestDigest?: string;
};

type SolanaCallerIntent = {
  route: "transfer" | "sign" | "sign-solana";
  tenantId: string;
  agentId: string;
  chainId: number;
  broadcast: boolean;
  signingMode: "native" | "spl" | "parsed" | "blind";
  to: string;
  value: string;
  token?: string;
  referenceId?: string;
  sponsor?: boolean;
  messageDigest?: string;
  parsedEffects?: GovernedSolanaParsedEffects;
};

function solanaCallerIntentDigest(intent: SolanaCallerIntent): string {
  // Bind every caller-controlled message byte except signatures and the recent
  // blockhash. A blockhash refresh is the same request, while memo, compute-
  // budget, account, program, and instruction changes are distinct requests.
  return sha256(canonicalJsonStringify(intent));
}

function resolveSolanaRpcUrlForChain(chainId: number): string {
  if (chainId === 102) {
    return process.env.SOLANA_DEVNET_RPC_URL?.trim() || "https://api.devnet.solana.com";
  }
  return process.env.SOLANA_RPC_URL?.trim() || "https://api.mainnet-beta.solana.com";
}

/**
 * Resolve any v0 Address Lookup Tables exclusively from Steward's configured
 * Solana RPC (never from caller request payloads). Returns `undefined` with no
 * network call when the transaction references no lookup tables.
 */
async function resolveServerSolanaLookupTables(
  serialized: string,
  chainId: number,
): Promise<Record<string, string[]> | undefined> {
  if (extractSolanaLookupTableAddresses(serialized).length === 0) {
    return undefined;
  }
  return resolveSolanaLookupTables(serialized, resolveSolanaRpcUrlForChain(chainId));
}

function solanaParsedEffects(derived: DerivedSolanaPolicyFields): GovernedSolanaParsedEffects {
  return {
    movesNativeSol: derived.movesNativeSol,
    programIds: derived.programIds,
    tokenTransfers: derived.summary.tokenTransfers.map((transfer) => ({
      mint: transfer.mint,
      destination: transfer.destination,
      amount: transfer.amount,
    })),
    ...(derived.summary.swaps.length > 0
      ? {
          swaps: derived.summary.swaps.map((swap) => ({
            programId: swap.programId,
            inputMint: swap.inputMint,
            outputMint: swap.outputMint,
            inputAmount: swap.inputAmount,
            minimumOutput: swap.minimumOutput,
            slippageBps: swap.slippageBps,
            venues: swap.venues,
          })),
        }
      : {}),
  };
}

function assertQueuedParsedSolanaIntent(input: {
  tenantId: string;
  agentId: string;
  transaction: string;
  chainId: number;
  toAddress: string | null;
  value: string | null;
  actionType: string | null;
  metadata: Record<string, unknown>;
  lookupTables?: Readonly<Record<string, readonly string[]>>;
}): GovernedSolanaParsedEffects {
  const summary = input.lookupTables
    ? parseSolanaTransaction(input.transaction, { lookupTables: input.lookupTables })
    : parseSolanaTransaction(input.transaction);
  assertSolanaPriorityFeeWithinCap(summary);
  const derived = deriveSolanaPolicyFields(summary);
  if (!derived.fullyParsed || !input.toAddress || input.value === null) {
    throw new SolanaExecutionLeaseConflictError(
      "Approved parsed Solana transaction is no longer fully policy-verifiable",
    );
  }
  const parsedEffects = solanaParsedEffects(derived);
  const isTransfer = input.actionType === "transfer";
  const token =
    isTransfer && typeof input.metadata.token === "string" ? input.metadata.token : null;
  if (isTransfer && (!token || token === "native")) {
    throw new SolanaExecutionLeaseConflictError(
      "Approved parsed Solana transfer has no reviewed token binding",
    );
  }
  const expectedDigest = solanaCallerIntentDigest({
    route: isTransfer ? "transfer" : "sign-solana",
    tenantId: input.tenantId,
    agentId: input.agentId,
    chainId: input.chainId,
    broadcast: input.metadata.broadcast !== false,
    signingMode: isTransfer ? "spl" : "parsed",
    to: input.toAddress,
    value: input.value,
    ...(isTransfer
      ? {
          token: token!,
          referenceId:
            typeof input.metadata.referenceId === "string" ? input.metadata.referenceId : undefined,
          sponsor:
            input.metadata.sponsorship !== null &&
            typeof input.metadata.sponsorship === "object" &&
            (input.metadata.sponsorship as Record<string, unknown>).requested === true,
        }
      : {}),
    messageDigest: normalizedSolanaMessageDigest(input.transaction),
    parsedEffects,
  });
  if (
    input.metadata.blindSigned !== false ||
    canonicalJsonStringify(input.metadata.parsedEffects) !==
      canonicalJsonStringify(parsedEffects) ||
    (isTransfer ? input.metadata.reviewedRequestDigest : input.metadata.requestDigest) !==
      expectedDigest
  ) {
    throw new SolanaExecutionLeaseConflictError(
      "Approved parsed Solana transaction no longer matches its reviewed policy effects",
    );
  }
  return parsedEffects;
}

function createSolanaTransferRecoveryBinding(
  c: Context<{ Variables: AppVariables }>,
  input: {
    tenantId: string;
    agentId: string;
    chainId: number;
    to: string;
    token: string;
    value: string;
    referenceId?: string;
    sponsor?: boolean;
  },
): SolanaRecoveryBinding {
  const key = c.req.header("Idempotency-Key");
  if (!key) throw new Error("Idempotency-Key is required for Solana broadcast");
  const scope = `${input.tenantId}\0${input.agentId}\0actions/transfer\0${key}`;
  return {
    txId: `solana_transfer_${sha256(scope).slice(0, 47)}`,
    idempotencyKeyDigest: sha256(scope),
    requestDigest: solanaCallerIntentDigest({
      route: "transfer",
      agentId: input.agentId,
      broadcast: true,
      chainId: input.chainId,
      referenceId: input.referenceId,
      sponsor: input.sponsor,
      signingMode: input.token === "native" ? "native" : "spl",
      tenantId: input.tenantId,
      to: input.to,
      token: input.token,
      value: input.value,
    }),
  };
}

const SOLANA_SIGNING_ATTEMPT_LEASE_MS = 2 * 60 * 1000;

class SolanaIdempotencyConflictError extends Error {
  constructor() {
    super("Idempotency-Key was already used for a different Solana transaction");
    this.name = "SolanaIdempotencyConflictError";
  }
}

class SolanaExecutionLeaseConflictError extends Error {
  constructor(message = "Approved Solana execution is already owned by another attempt") {
    super(message);
    this.name = "SolanaExecutionLeaseConflictError";
  }
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function createSolanaRecoveryBinding(
  c: Context<{ Variables: AppVariables }>,
  input: {
    routeFamily: "sign" | "sign-solana";
    tenantId: string;
    agentId: string;
    transaction: string;
    chainId: number;
    toAddress: string;
    value: string;
    broadcastRequested: boolean;
    blindSigned: boolean;
    parsedEffects?: SolanaCallerIntent["parsedEffects"];
  },
): SolanaRecoveryBinding {
  const requestDigest = solanaCallerIntentDigest({
    route: input.routeFamily,
    agentId: input.agentId,
    broadcast: input.broadcastRequested,
    chainId: input.chainId,
    signingMode: input.blindSigned ? "blind" : "parsed",
    tenantId: input.tenantId,
    to: input.toAddress,
    value: input.value,
    parsedEffects: input.parsedEffects,
    messageDigest:
      input.routeFamily === "sign" ? undefined : normalizedSolanaMessageDigest(input.transaction),
  });
  if (!input.broadcastRequested) return { txId: crypto.randomUUID(), requestDigest };
  const key = c.req.header("Idempotency-Key");
  if (!key) throw new Error("Idempotency-Key is required for Solana broadcast");
  const scope = `${input.tenantId}\0${input.agentId}\0${input.routeFamily}\0${key}`;
  return {
    txId: `solana_${sha256(scope).slice(0, 56)}`,
    idempotencyKeyDigest: sha256(scope),
    requestDigest,
  };
}

type SolanaRecoveryRow = {
  id: string;
  agentId: string;
  status: string;
  txHash: string | null;
  chainId: number;
  actionPayload: unknown;
  signedArtifactEvidence?: unknown;
  actionType?: string | null;
};

function readSolanaRecoveryMetadata(payload: unknown): Record<string, unknown> {
  return payload && typeof payload === "object" ? (payload as Record<string, unknown>) : {};
}

function solanaReplayResponse(
  c: Context<{ Variables: AppVariables }>,
  row: SolanaRecoveryRow,
): Response {
  if (row.status === "approved") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "A matching Solana signing attempt is already in progress",
        data: { txId: row.id, status: "processing" },
      },
      409,
    );
  }
  if (row.status === "outcome_unknown" && row.txHash) {
    return externalBroadcastOutcomeUnknownResponse(
      c,
      new ExternalBroadcastOutcomeUnknownError(row.txHash),
      row.id,
    ) as Response;
  }
  if ((row.status === "broadcast" || row.status === "confirmed") && row.txHash) {
    const evidence = isSignedArtifactEvidence(row.signedArtifactEvidence)
      ? row.signedArtifactEvidence
      : null;
    return c.json<ApiResponse<SolanaSigningResult & { txId: string }>>({
      ok: true,
      data: {
        txId: row.id,
        signature: row.txHash,
        broadcast: true,
        chainId: row.chainId,
        caip2: toCaip2(row.chainId),
        ...(evidence?.chainFamily === "solana"
          ? {
              artifactSignature: evidence.artifactSignature,
              signer: evidence.signer,
              recentBlockhash: evidence.recentBlockhash,
              blockhashKind: evidence.blockhashKind,
              ...(evidence.lastValidBlockHeight === undefined
                ? {}
                : { lastValidBlockHeight: evidence.lastValidBlockHeight }),
              ...(evidence.durableNonceAccount === undefined
                ? {}
                : { durableNonceAccount: evidence.durableNonceAccount }),
              ...(evidence.durableNonceAuthority === undefined
                ? {}
                : { durableNonceAuthority: evidence.durableNonceAuthority }),
              rawIntentDigest: evidence.rawIntentDigest,
            }
          : {}),
      },
    });
  }
  return c.json<ApiResponse>(
    {
      ok: false,
      error: "The prior Solana request did not complete; use a new Idempotency-Key",
      data: { txId: row.id, status: row.status },
    },
    409,
  );
}

function solanaNativeSignReplayResponse(
  c: Context<{ Variables: AppVariables }>,
  row: SolanaRecoveryRow,
): Response {
  if (row.status === "approved") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "A matching Solana signing attempt is already in progress",
        data: { txId: row.id, status: "processing" },
      },
      409,
    );
  }
  if (row.status === "outcome_unknown" && row.txHash) {
    return externalBroadcastOutcomeUnknownResponse(
      c,
      new ExternalBroadcastOutcomeUnknownError(row.txHash),
      row.id,
    ) as Response;
  }
  if ((row.status === "broadcast" || row.status === "confirmed") && row.txHash) {
    return c.json<ApiResponse<{ txId: string; txHash: string }>>({
      ok: true,
      data: { txId: row.id, txHash: row.txHash },
    });
  }
  return c.json<ApiResponse>(
    {
      ok: false,
      error: "The prior Solana request did not complete; use a new Idempotency-Key",
      data: { txId: row.id, status: row.status },
    },
    409,
  );
}

function solanaApprovalReplayResponse(
  c: Context<{ Variables: AppVariables }>,
  row: SolanaRecoveryRow,
): Response {
  if (row.status === "approved") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "The approved Solana execution is already in progress",
        data: { txId: row.id, status: "processing" },
      },
      409,
    );
  }
  if (row.status === "outcome_unknown" && row.txHash) {
    return externalBroadcastOutcomeUnknownResponse(
      c,
      new ExternalBroadcastOutcomeUnknownError(row.txHash),
      row.id,
    ) as Response;
  }
  if ((row.status === "broadcast" || row.status === "confirmed") && row.txHash) {
    return c.json<ApiResponse<{ txId: string; txHash: string }>>({
      ok: true,
      data: { txId: row.id, txHash: row.txHash },
    });
  }
  return c.json<ApiResponse>(
    { ok: false, error: "The approved Solana execution cannot be replayed" },
    409,
  );
}

async function solanaLostOwnershipResponse(
  c: Context<{ Variables: AppVariables }>,
  txId: string,
  agentId: string,
  routeFamily: "approval" | "sign" | "sign-solana" | "transfer",
): Promise<Response> {
  const [row] = await db
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .limit(1);
  if (!row) {
    return c.json<ApiResponse>(
      { ok: false, error: "The Solana execution lease is no longer owned by this request" },
      409,
    );
  }
  if (
    row.txHash &&
    (row.status === "outcome_unknown" || row.status === "broadcast" || row.status === "confirmed")
  ) {
    await tryCompleteSolanaRecoveryEffects({
      tenantId: c.get("tenantId"),
      agentId,
      txId,
      signature: row.txHash,
    });
  }
  if (routeFamily === "approval") return solanaApprovalReplayResponse(c, row);
  if (routeFamily === "transfer") return solanaTransferReplayResponse(c, row);
  if (routeFamily === "sign") return solanaNativeSignReplayResponse(c, row);
  return solanaReplayResponse(c, row);
}

function solanaTransferReplayResponse(
  c: Context<{ Variables: AppVariables }>,
  row: SolanaRecoveryRow,
): Response {
  if (row.status === "pending") {
    return c.json<ApiResponse>(
      {
        ok: true,
        data: transferActionResponseFromTransaction(
          row as unknown as typeof transactions.$inferSelect,
        ),
      },
      202,
    );
  }
  if (row.status === "rejected") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Transfer rejected by policy",
        data: transferActionResponseFromTransaction(
          row as unknown as typeof transactions.$inferSelect,
        ),
      },
      403,
    );
  }
  if (row.status === "approved") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "A matching Solana transfer is already in progress",
        data: { actionId: row.id, status: "processing" },
      },
      409,
    );
  }
  if (row.status === "outcome_unknown" && row.txHash) {
    return externalBroadcastOutcomeUnknownResponse(
      c,
      new ExternalBroadcastOutcomeUnknownError(row.txHash),
      row.id,
    ) as Response;
  }
  if ((row.status === "broadcast" || row.status === "confirmed") && row.txHash) {
    return c.json<ApiResponse>({
      ok: true,
      data: transferActionResponseFromTransaction(
        row as unknown as typeof transactions.$inferSelect,
      ),
    });
  }
  return c.json<ApiResponse>(
    {
      ok: false,
      error: "The prior Solana transfer did not complete; use a new Idempotency-Key",
      data: { actionId: row.id, status: row.status },
    },
    409,
  );
}

// Null is intentional: blind, legacy or unpriced history cannot authorize rolling USD spend.
function solanaDebits(
  value: string,
  parsedBlob?: string,
  blind = false,
): Record<string, string> | null {
  if (blind) return null;
  if (!parsedBlob) return { native: value };
  const summary = parseSolanaTransaction(parsedBlob);
  if (!summary.fullyParsed) return null;
  const debits: Record<string, string> = { native: summary.totalLamports };
  for (const { mint, amount } of summary.tokenTransfers) {
    if (!mint) return null;
    debits[mint] = (BigInt(debits[mint] ?? "0") + BigInt(amount)).toString();
  }
  return debits;
}

async function stageSolanaRecoveryAnchor(input: {
  executionRef?: string;
  tenantId?: string;
  agentId: string;
  transaction?: string;
  chainId: number;
  toAddress: string;
  value: string;
  broadcastRequested: boolean;
  blindSigned: boolean;
  policyResults: PolicyResult[];
  binding: SolanaRecoveryBinding;
  actionType?: string;
  actionPayload?: Record<string, unknown>;
  parsedAuthorization?: {
    messageDigest: string;
    parsedEffects: GovernedSolanaParsedEffects;
    policyRevisionHash: string;
  };
}): Promise<{ row: SolanaRecoveryRow; executionToken: string | null }> {
  const executionToken = crypto.randomUUID();
  const attemptLeaseUntil = new Date(Date.now() + SOLANA_SIGNING_ATTEMPT_LEASE_MS).toISOString();
  let parsedAuthorizationPayload: Record<string, unknown> = {};
  if (input.parsedAuthorization) {
    if (!input.tenantId || !input.transaction) {
      throw new SolanaExecutionLeaseConflictError(
        "Parsed Solana execution staging requires tenant and transaction bindings",
      );
    }
    const executionPayloadDigest = executionPayloadDigestForGovernedSolanaParsedSign(
      {
        agentId: input.agentId,
        tenantId: input.tenantId,
        transaction: input.transaction,
        chainId: input.chainId,
        broadcast: input.broadcastRequested,
      },
      input.parsedAuthorization,
    );
    parsedAuthorizationPayload = {
      messageDigest: input.parsedAuthorization.messageDigest,
      parsedEffects: input.parsedAuthorization.parsedEffects,
      policyRevisionHash: input.parsedAuthorization.policyRevisionHash,
      parsedExecutionPayloadDigest: executionPayloadDigest,
      parsedExecutionClaimDigest: executionClaimDigestForGovernedSolanaParsedSign({
        executionPayloadDigest,
        executionToken,
        txId: input.binding.txId,
      }),
    };
  }
  const inserted = await db
    .insert(transactions)
    .values({
      id: input.binding.txId,
      executionRef: input.executionRef,
      agentId: input.agentId,
      status: "approved",
      toAddress: input.toAddress,
      value: input.value,
      data: input.transaction,
      chainId: input.chainId,
      actionType: input.actionType ?? "solana_transaction",
      actionPayload: {
        ...input.actionPayload,
        solanaDebits: solanaDebits(
          input.value,
          input.parsedAuthorization ? input.transaction : undefined,
          input.blindSigned,
        ),
        type: input.actionPayload?.type ?? "solana_transaction",
        recoveryType: "solana_transaction",
        recoveryActionType: input.actionType ?? "solana_transaction",
        broadcast: input.broadcastRequested,
        blindSigned: input.blindSigned,
        recoveryAnchor: true,
        idempotencyKeyDigest: input.binding.idempotencyKeyDigest,
        requestDigest: input.binding.requestDigest,
        executionToken,
        attemptLeaseUntil,
        ...parsedAuthorizationPayload,
      },
      policyResults: input.policyResults,
    })
    .onConflictDoNothing()
    .returning();
  if (inserted[0]) return { row: inserted[0] as SolanaRecoveryRow, executionToken };

  const [existing] = await db
    .select()
    .from(transactions)
    .where(eq(transactions.id, input.binding.txId))
    .limit(1);
  const metadata = readSolanaRecoveryMetadata(existing?.actionPayload);
  if (
    !existing ||
    existing.executionRef !== (input.executionRef ?? null) ||
    existing.agentId !== input.agentId ||
    (metadata.recoveryType ?? metadata.type) !== "solana_transaction" ||
    (metadata.recoveryActionType ??
      (metadata.type === "solana_transaction" ? "solana_transaction" : null)) !==
      (input.actionType ?? "solana_transaction") ||
    metadata.idempotencyKeyDigest !== input.binding.idempotencyKeyDigest ||
    metadata.requestDigest !== input.binding.requestDigest
  ) {
    throw new SolanaIdempotencyConflictError();
  }
  if (existing.status !== "approved") {
    return { row: existing as SolanaRecoveryRow, executionToken: null };
  }
  if (input.parsedAuthorization && metadata.parsedClaimConsumedAt !== undefined) {
    return { row: existing as SolanaRecoveryRow, executionToken: null };
  }

  const priorLeaseUntil =
    typeof metadata.attemptLeaseUntil === "string"
      ? Date.parse(metadata.attemptLeaseUntil)
      : Number.NaN;
  if (Number.isFinite(priorLeaseUntil) && priorLeaseUntil > Date.now()) {
    return { row: existing as SolanaRecoveryRow, executionToken: null };
  }

  const priorToken = typeof metadata.executionToken === "string" ? metadata.executionToken : null;
  const tokenPredicate = priorToken
    ? sql`${transactions.actionPayload}->>'executionToken' = ${priorToken}`
    : sql`${transactions.actionPayload}->>'executionToken' is null`;
  const [takenOver] = await db
    .update(transactions)
    .set({
      actionPayload: {
        ...metadata,
        executionToken,
        attemptLeaseUntil,
        ...parsedAuthorizationPayload,
      },
    })
    .where(
      and(
        eq(transactions.id, input.binding.txId),
        eq(transactions.agentId, input.agentId),
        eq(transactions.status, "approved"),
        tokenPredicate,
      ),
    )
    .returning();
  if (takenOver) return { row: takenOver as SolanaRecoveryRow, executionToken };

  const [winner] = await db
    .select()
    .from(transactions)
    .where(eq(transactions.id, input.binding.txId))
    .limit(1);
  return { row: (winner ?? existing) as SolanaRecoveryRow, executionToken: null };
}

async function consumeParsedSolanaExecutionClaim(
  expected: GovernedSolanaParsedExecutionClaim,
): Promise<void> {
  const [row] = await db
    .select({ transaction: transactions })
    .from(transactions)
    .innerJoin(
      agents,
      and(eq(agents.id, transactions.agentId), eq(agents.tenantId, expected.tenantId)),
    )
    .where(and(eq(transactions.id, expected.txId), eq(transactions.agentId, expected.agentId)))
    .limit(1);
  const claimedTransaction = row?.transaction;
  if (
    !claimedTransaction ||
    !claimedTransaction.data ||
    claimedTransaction.chainId !== expected.chainId
  ) {
    throw new SolanaExecutionLeaseConflictError("Parsed Solana execution claim is unavailable");
  }
  const metadata = readSolanaRecoveryMetadata(claimedTransaction.actionPayload);
  if (
    normalizedSolanaMessageDigest(claimedTransaction.data) !== expected.messageDigest ||
    metadata.messageDigest !== expected.messageDigest ||
    metadata.policyRevisionHash !== expected.policyRevisionHash ||
    metadata.parsedExecutionPayloadDigest !== expected.executionPayloadDigest ||
    metadata.parsedExecutionClaimDigest !== expected.executionClaimDigest ||
    canonicalJsonStringify(metadata.parsedEffects) !==
      canonicalJsonStringify(expected.parsedEffects) ||
    metadata.broadcast !== expected.broadcast
  ) {
    throw new SolanaExecutionLeaseConflictError(
      "Parsed Solana execution claim no longer matches its reviewed authority",
    );
  }

  const [consumed] = await db
    .update(transactions)
    .set({
      actionPayload: {
        ...metadata,
        parsedClaimConsumedAt: new Date().toISOString(),
      },
    })
    .where(
      and(
        eq(transactions.id, expected.txId),
        eq(transactions.agentId, expected.agentId),
        sql`${transactions.status} in ('approved', 'pending')`,
        sql`${transactions.actionPayload}->>'executionToken' = ${expected.executionToken}`,
        sql`${transactions.actionPayload}->>'parsedExecutionClaimDigest' = ${expected.executionClaimDigest}`,
        sql`${transactions.actionPayload}->>'parsedClaimConsumedAt' is null`,
      ),
    )
    .returning({ id: transactions.id });
  if (!consumed) {
    throw new SolanaExecutionLeaseConflictError(
      "Parsed Solana execution claim was already consumed or ownership changed",
    );
  }
}

async function checkpointSolanaBroadcastSubmission(
  txId: string,
  agentId: string,
  executionToken: string,
  checkpoint: {
    signature: string;
    recentBlockhash: string;
    blockhashKind: "recent" | "durable_nonce" | "unknown";
  },
): Promise<void> {
  const [existing] = await db
    .select({ actionPayload: transactions.actionPayload })
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .limit(1);
  const rows = await db
    .update(transactions)
    .set({
      status: "outcome_unknown",
      txHash: checkpoint.signature,
      signedAt: new Date(),
      actionPayload: {
        ...readSolanaRecoveryMetadata(existing?.actionPayload),
        artifactSignature: checkpoint.signature,
        recentBlockhash: checkpoint.recentBlockhash,
        blockhashKind: checkpoint.blockhashKind,
      },
    })
    .where(
      and(
        eq(transactions.id, txId),
        eq(transactions.agentId, agentId),
        sql`${transactions.status} in ('approved', 'pending')`,
        sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
      ),
    )
    .returning({ id: transactions.id });
  if (rows.length !== 1) {
    throw new Error("Solana recovery anchor was not available for broadcast checkpoint");
  }
}

async function assertApprovedSolanaExecutionClaim(expected: {
  tenantId: string;
  agentId: string;
  txId: string;
  executionToken: string;
  executionClaimDigest: string;
  payloadDigest: string;
}): Promise<void> {
  const [row] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.id, expected.txId),
        eq(transactions.agentId, expected.agentId),
        sql`${transactions.status} in ('approved', 'pending')`,
        sql`${transactions.actionPayload}->>'executionToken' = ${expected.executionToken}`,
        sql`${transactions.actionPayload}->>'executionDigest' = ${expected.executionClaimDigest}`,
      ),
    )
    .limit(1);
  if (!row) throw new SolanaExecutionLeaseConflictError();
  const storedPayloadDigest = executionPayloadDigestForGovernedSolanaNativeSign({
    ...toSignRequest(row),
    tenantId: expected.tenantId,
    broadcast: readSolanaRecoveryMetadata(row.actionPayload).broadcast !== false,
  });
  if (storedPayloadDigest !== expected.payloadDigest) {
    throw new SolanaExecutionLeaseConflictError(
      "Approved Solana native transfer changed after execution was claimed",
    );
  }
}

export async function claimApprovedSolanaExecution(
  row: typeof transactions.$inferSelect,
  options: {
    takeover: boolean;
    resolver: ApprovalPrincipal;
    approvePendingQueue?: { resolvedAt: Date };
    parsedAuthorization?: {
      tenantId: string;
      messageDigest: string;
      parsedEffects: GovernedSolanaParsedEffects;
      policyRevisionHash: string;
    };
  },
): Promise<{ executionToken: string; actionPayload: Record<string, unknown> }> {
  const prior = readSolanaRecoveryMetadata(row.actionPayload);
  const stableActionPayload = Object.fromEntries(
    Object.entries(prior).filter(
      ([key]) =>
        ![
          "attemptLeaseUntil",
          "solanaDebits",
          "executionToken",
          "recoveryAnchor",
          "recoveryActionType",
          "recoveryType",
          "executionDigest",
        ].includes(key),
    ),
  );
  const executionDigest = sha256(
    canonicalJsonStringify({
      actionPayload: stableActionPayload,
      actionType: row.actionType,
      agentId: row.agentId,
      chainId: row.chainId,
      data: row.data,
      id: row.id,
      toAddress: row.toAddress,
      value: row.value,
    }),
  );
  const priorToken = typeof prior.executionToken === "string" ? prior.executionToken : null;
  const priorLeaseUntil =
    typeof prior.attemptLeaseUntil === "string" ? Date.parse(prior.attemptLeaseUntil) : Number.NaN;
  if (options.takeover) {
    const legacyExecutionDigest = sha256(
      canonicalJsonStringify({
        actionPayload: Object.fromEntries(
          Object.entries(prior).filter(
            ([key]) =>
              ![
                "attemptLeaseUntil",
                "executionToken",
                "recoveryAnchor",
                "recoveryActionType",
                "recoveryType",
                "requestDigest",
              ].includes(key),
          ),
        ),
        actionType: row.actionType,
        agentId: row.agentId,
        chainId: row.chainId,
        data: row.data,
        id: row.id,
        toAddress: row.toAddress,
        value: row.value,
      }),
    );
    if (
      prior.recoveryType !== "solana_transaction" ||
      prior.recoveryActionType !== (row.actionType ?? "transaction") ||
      (prior.executionDigest !== undefined
        ? prior.executionDigest !== executionDigest
        : prior.requestDigest !== legacyExecutionDigest) ||
      !priorToken ||
      !Number.isFinite(priorLeaseUntil) ||
      priorLeaseUntil > Date.now()
    ) {
      throw new SolanaExecutionLeaseConflictError();
    }
  } else if (priorToken) {
    throw new SolanaExecutionLeaseConflictError();
  }
  const executionToken = crypto.randomUUID();
  let parsedAuthorizationPayload: Record<string, unknown> = {};
  if (options.parsedAuthorization) {
    if (!row.data || prior.parsedClaimConsumedAt !== undefined) {
      throw new SolanaExecutionLeaseConflictError(
        "Approved parsed Solana authority is unavailable or was already consumed",
      );
    }
    const executionPayloadDigest = executionPayloadDigestForGovernedSolanaParsedSign(
      {
        agentId: row.agentId,
        tenantId: options.parsedAuthorization.tenantId,
        transaction: row.data,
        chainId: row.chainId,
        broadcast: prior.broadcast !== false,
      },
      options.parsedAuthorization,
    );
    parsedAuthorizationPayload = {
      messageDigest: options.parsedAuthorization.messageDigest,
      parsedEffects: options.parsedAuthorization.parsedEffects,
      policyRevisionHash: options.parsedAuthorization.policyRevisionHash,
      parsedExecutionPayloadDigest: executionPayloadDigest,
      parsedExecutionClaimDigest: executionClaimDigestForGovernedSolanaParsedSign({
        executionPayloadDigest,
        executionToken,
        txId: row.id,
      }),
    };
  }
  const actionPayload = {
    ...prior,
    solanaDebits: options.takeover
      ? prior.solanaDebits
      : solanaDebits(
          row.value,
          options.parsedAuthorization ? (row.data ?? undefined) : undefined,
          prior.blindSigned === true,
        ),
    recoveryType: "solana_transaction",
    recoveryActionType: row.actionType ?? "transaction",
    recoveryAnchor: true,
    executionDigest,
    executionToken,
    attemptLeaseUntil: new Date(Date.now() + SOLANA_SIGNING_ATTEMPT_LEASE_MS).toISOString(),
    ...parsedAuthorizationPayload,
  };
  return db.transaction(async (tx) => {
    const [claimed] = await tx
      .update(transactions)
      .set({ status: "approved", actionPayload })
      .where(
        and(
          eq(transactions.id, row.id),
          eq(transactions.agentId, row.agentId),
          eq(transactions.status, row.status),
          priorToken
            ? sql`${transactions.actionPayload}->>'executionToken' = ${priorToken}`
            : sql`${transactions.actionPayload}->>'executionToken' is null`,
        ),
      )
      .returning({ id: transactions.id });
    if (!claimed) throw new SolanaExecutionLeaseConflictError();

    if (options.takeover) {
      const [transferred] = await tx
        .update(approvalQueue)
        .set({
          resolvedAt: new Date(),
          resolvedBy: `${options.resolver.type}:${options.resolver.id}`,
          resolvedByType: options.resolver.type,
          resolvedById: options.resolver.id,
        })
        .where(
          and(
            eq(approvalQueue.txId, row.id),
            eq(approvalQueue.agentId, row.agentId),
            eq(approvalQueue.status, "approved"),
          ),
        )
        .returning({ id: approvalQueue.id });
      if (!transferred) throw new SolanaExecutionLeaseConflictError();
    } else if (options.approvePendingQueue) {
      const [approved] = await tx
        .update(approvalQueue)
        .set({
          status: "approved",
          resolvedAt: options.approvePendingQueue.resolvedAt,
          resolvedBy: `${options.resolver.type}:${options.resolver.id}`,
          resolvedByType: options.resolver.type,
          resolvedById: options.resolver.id,
        })
        .where(
          and(
            eq(approvalQueue.txId, row.id),
            eq(approvalQueue.agentId, row.agentId),
            eq(approvalQueue.status, "pending"),
          ),
        )
        .returning({ id: approvalQueue.id });
      if (!approved) throw new SolanaExecutionLeaseConflictError();
    }

    return { executionToken, actionPayload };
  });
}

class SolanaApprovalResetCasLostError extends Error {}

async function resetSolanaApprovalRecoveryAnchor(
  tenantId: string,
  txId: string,
  agentId: string,
  executionToken: string,
  originalActionPayload: unknown,
  resolverType: string,
  resolverId: string,
): Promise<boolean> {
  try {
    return await withTenantAuditedTransaction(tenantId, async (rawTx) => {
      const tx = rawTx as typeof db;
      const [released] = await tx
        .update(transactions)
        .set({
          status: "pending",
          txHash: null,
          signedAt: null,
          actionPayload: originalActionPayload as Record<string, unknown>,
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            eq(transactions.status, "approved"),
            sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
          ),
        )
        .returning({ id: transactions.id });
      if (!released) return false;
      const [reopened] = await tx
        .update(approvalQueue)
        .set({
          status: "pending",
          resolvedAt: null,
          resolvedBy: null,
          resolvedByType: null,
          resolvedById: null,
        })
        .where(
          and(
            eq(approvalQueue.txId, txId),
            eq(approvalQueue.agentId, agentId),
            eq(approvalQueue.status, "approved"),
            eq(approvalQueue.resolvedByType, resolverType),
            eq(approvalQueue.resolvedById, resolverId),
          ),
        )
        .returning({ id: approvalQueue.id });
      if (!reopened) throw new SolanaApprovalResetCasLostError();
      return true;
    });
  } catch (error) {
    if (error instanceof SolanaApprovalResetCasLostError) return false;
    throw error;
  }
}

async function resetSolanaApprovalBroadcastNotSubmitted(
  tenantId: string,
  txId: string,
  agentId: string,
  executionToken: string,
  signature: string,
  originalActionPayload: unknown,
  resolverType: string,
  resolverId: string,
): Promise<boolean> {
  try {
    return await withTenantAuditedTransaction(tenantId, async (rawTx, appendRequiredAudit) => {
      const tx = rawTx as typeof db;
      const [reset] = await tx
        .update(transactions)
        .set({
          status: "pending",
          txHash: null,
          signedAt: null,
          actionPayload: originalActionPayload as Record<string, unknown>,
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            eq(transactions.status, "outcome_unknown"),
            eq(transactions.txHash, signature),
            sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
          ),
        )
        .returning({ id: transactions.id });
      if (!reset) return false;
      const [reopened] = await tx
        .update(approvalQueue)
        .set({
          status: "pending",
          resolvedAt: null,
          resolvedBy: null,
          resolvedByType: null,
          resolvedById: null,
        })
        .where(
          and(
            eq(approvalQueue.txId, txId),
            eq(approvalQueue.agentId, agentId),
            eq(approvalQueue.status, "approved"),
            eq(approvalQueue.resolvedByType, resolverType),
            eq(approvalQueue.resolvedById, resolverId),
          ),
        )
        .returning({ id: approvalQueue.id });
      if (!reopened) throw new SolanaApprovalResetCasLostError();
      await appendRequiredAudit({
        tenantId,
        actorType: "system",
        actorId: "solana-rpc-preflight",
        action: "vault.sign.solana.not_submitted",
        resourceType: "transaction",
        resourceId: txId,
        metadata: { previousStatus: "outcome_unknown", status: "pending", signature },
      });
      return true;
    });
  } catch (error) {
    if (error instanceof SolanaApprovalResetCasLostError) return false;
    throw error;
  }
}

async function finalizeSolanaRecoveryAnchor(
  txId: string,
  agentId: string,
  executionToken: string,
  result: SolanaSigningResult,
): Promise<boolean> {
  const [existing] = await db
    .select({ actionPayload: transactions.actionPayload })
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .limit(1);
  const metadata = readSolanaRecoveryMetadata(existing?.actionPayload);
  if (
    !result.artifactSignature ||
    !result.signer ||
    !result.recentBlockhash ||
    !result.rawIntentDigest ||
    (result.blockhashKind !== "recent" && result.blockhashKind !== "durable_nonce") ||
    (result.blockhashKind === "recent" && !Number.isSafeInteger(result.lastValidBlockHeight)) ||
    (result.blockhashKind === "durable_nonce" &&
      (!result.durableNonceAccount || !result.durableNonceAuthority))
  ) {
    throw new Error("Signed Solana artifact evidence is incomplete");
  }
  const signedArtifactEvidence = {
    version: 1 as const,
    chainFamily: "solana" as const,
    artifactSignature: result.artifactSignature,
    signer: result.signer,
    recentBlockhash: result.recentBlockhash,
    blockhashKind: result.blockhashKind,
    ...(result.lastValidBlockHeight === undefined
      ? {}
      : { lastValidBlockHeight: result.lastValidBlockHeight }),
    ...(result.durableNonceAccount === undefined
      ? {}
      : { durableNonceAccount: result.durableNonceAccount }),
    ...(result.durableNonceAuthority === undefined
      ? {}
      : { durableNonceAuthority: result.durableNonceAuthority }),
    rawIntentDigest: result.rawIntentDigest,
  };
  const rows = await db
    .update(transactions)
    .set({
      status: result.broadcast ? "broadcast" : "signed",
      // `signature` contains signed bytes for the offline response. Persist
      // only the deterministic public signature used for exact-chain status
      // checks; signed bytes never enter durable metadata or logs.
      txHash: result.artifactSignature ?? (result.broadcast ? result.signature : null),
      signedAt: new Date(),
      signedArtifactEvidence,
      signedArtifactEvidenceDigest: sha256(canonicalJsonStringify(signedArtifactEvidence)),
      actionPayload: {
        ...metadata,
        artifactSignature: result.artifactSignature ?? metadata.artifactSignature ?? null,
        recentBlockhash: result.recentBlockhash ?? metadata.recentBlockhash ?? null,
        blockhashKind: result.blockhashKind ?? metadata.blockhashKind ?? "unknown",
      },
    })
    .where(
      and(
        eq(transactions.id, txId),
        eq(transactions.agentId, agentId),
        result.broadcast
          ? and(
              eq(transactions.status, "outcome_unknown"),
              eq(transactions.txHash, result.signature),
            )
          : eq(transactions.status, "approved"),
        sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
      ),
    )
    .returning({ id: transactions.id });
  return rows.length === 1;
}

async function preserveUnknownSolanaOutcome(
  txId: string,
  agentId: string,
  executionToken: string | null,
  signature: string,
): Promise<boolean> {
  if (!executionToken) return false;
  try {
    const rows = await db
      .update(transactions)
      .set({ status: "outcome_unknown", txHash: signature, signedAt: new Date() })
      .where(
        and(
          eq(transactions.id, txId),
          eq(transactions.agentId, agentId),
          sql`${transactions.status} in ('approved', 'outcome_unknown')`,
          sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
        ),
      )
      .returning({ id: transactions.id });
    return rows.length === 1;
  } catch (error) {
    // The pre-sign approved row is already durable. Preserve the typed 202
    // response even when the database cannot enrich it with the known hash.
    console.error(
      "[vault] Failed to persist ambiguous Solana broadcast hash",
      redactedThrownDiagnostics(error),
    );
    return false;
  }
}

async function markSolanaRecoveryAnchorFailed(
  txId: string,
  agentId: string,
  executionToken: string | null,
): Promise<boolean> {
  if (!executionToken) return false;
  try {
    const rows = await db
      .update(transactions)
      .set({ status: "failed" })
      .where(
        and(
          eq(transactions.id, txId),
          eq(transactions.agentId, agentId),
          eq(transactions.status, "approved"),
          sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
        ),
      )
      .returning({ id: transactions.id });
    return rows.length === 1;
  } catch (error) {
    console.error(
      "[vault] Failed to mark Solana recovery anchor as failed",
      redactedThrownDiagnostics(error),
    );
    return false;
  }
}

async function markSolanaBroadcastNotSubmitted(
  tenantId: string,
  txId: string,
  agentId: string,
  executionToken: string | null,
  signature: string,
): Promise<boolean> {
  if (!executionToken) return false;
  return withTenantAuditedTransaction(tenantId, async (rawTx, appendRequiredAudit) => {
    const tx = rawTx as typeof db;
    const [updated] = await tx
      .update(transactions)
      .set({ status: "failed" })
      .where(
        and(
          eq(transactions.id, txId),
          eq(transactions.agentId, agentId),
          eq(transactions.status, "outcome_unknown"),
          eq(transactions.txHash, signature),
          sql`${transactions.actionPayload}->>'executionToken' = ${executionToken}`,
        ),
      )
      .returning({ id: transactions.id });
    if (!updated) return false;
    await appendRequiredAudit({
      tenantId,
      actorType: "system",
      actorId: "solana-rpc-preflight",
      action: "vault.sign.solana.not_submitted",
      resourceType: "transaction",
      resourceId: txId,
      metadata: { previousStatus: "outcome_unknown", status: "failed", signature },
    });
    return true;
  });
}

async function tryCompleteSolanaRecoveryEffects(input: {
  tenantId: string;
  agentId: string;
  txId: string;
  signature: string;
}): Promise<boolean> {
  try {
    return await completeSolanaRecoveryEffects(input);
  } catch (error) {
    // The broadcast/result is already durably anchored. Never turn a
    // telemetry/accounting outage into a retryable signing response: leave the
    // effects claim pending so a replay or reconciliation can finish it once
    // the dependency recovers.
    console.error(
      `[vault] Deferred Solana recovery effects for ${input.txId}`,
      redactedThrownDiagnostics(error),
    );
    return false;
  }
}

async function completeSolanaRecoveryEffects(input: {
  tenantId: string;
  agentId: string;
  txId: string;
  signature: string;
}): Promise<boolean> {
  const [row] = await db
    .select()
    .from(transactions)
    .where(
      and(
        eq(transactions.id, input.txId),
        eq(transactions.agentId, input.agentId),
        eq(transactions.txHash, input.signature),
        sql`${transactions.status} in ('outcome_unknown', 'broadcast', 'confirmed')`,
      ),
    )
    .limit(1);
  if (!row) return false;
  const metadata = readSolanaRecoveryMetadata(row.actionPayload);
  if (metadata.recoveryEffectsState === "complete") return true;
  const claimToken = crypto.randomUUID();
  const claimLeaseUntil = new Date(Date.now() + 60_000).toISOString();
  const claimableBefore = new Date().toISOString();
  const [claimed] = await db
    .update(transactions)
    .set({
      actionPayload: sql`jsonb_set(jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"processing"'::jsonb), '{recoveryEffectsToken}', ${JSON.stringify(claimToken)}::jsonb), '{recoveryEffectsLeaseUntil}', ${JSON.stringify(claimLeaseUntil)}::jsonb)`,
    })
    .where(
      and(
        eq(transactions.id, input.txId),
        eq(transactions.agentId, input.agentId),
        eq(transactions.txHash, input.signature),
        eq(transactions.status, row.status),
        sql`(
          coalesce(${transactions.actionPayload}->>'recoveryEffectsState', 'pending') = 'pending'
          or (
            ${transactions.actionPayload}->>'recoveryEffectsState' = 'accounted_unknown'
            and ${row.status} in ('broadcast', 'confirmed')
          )
          or (
            ${transactions.actionPayload}->>'recoveryEffectsState' = 'processing'
            and coalesce(${transactions.actionPayload}->>'recoveryEffectsLeaseUntil', '') <= ${claimableBefore}
          )
        )`,
      ),
    )
    .returning({ id: transactions.id });
  if (!claimed) return false;

  try {
    await solanaRecoveryEffectsClaimHookForTests?.({
      txId: input.txId,
      status: row.status,
      claimToken,
    });
    if (isRedisConfigured() && !isRedisAvailable()) {
      throw new Error("Configured Redis accounting backend is unavailable");
    }
    const occurredAt = row.signedAt ?? row.createdAt;
    const transferPayload = getTransferActionPayload(row.actionPayload);
    const tokenAddress =
      transferPayload?.token && transferPayload.token !== "native"
        ? transferPayload.token
        : undefined;
    if (isRedisAvailable()) {
      await recordVaultSpend(input.agentId, input.tenantId, row.value, row.chainId, {
        eventId: `solana:${input.txId}:${input.signature}`,
        occurredAt,
        throwOnError: true,
        tokenAddress,
      });
      await recordAggregationEvent({
        eventId: `solana:${input.txId}:${input.signature}`,
        agentId: input.agentId,
        // Aggregation value_sum is native-base-unit denominated. Preserve
        // counts for SPL transfers without folding token units into lamports.
        valueRaw: tokenAddress ? "0" : row.value,
        to: row.toAddress,
        chainId: row.chainId,
        timestamp: occurredAt.getTime(),
      });
    }
    if (row.status === "outcome_unknown") {
      return await withTenantAuditedTransaction(
        input.tenantId,
        async (rawTx, appendRequiredAudit) => {
          const tx = rawTx as typeof db;
          const [accounted] = await tx
            .update(transactions)
            .set({
              actionPayload: sql`jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"accounted_unknown"'::jsonb), '{recoveryAmbiguousAccountingAt}', ${JSON.stringify(new Date().toISOString())}::jsonb) - 'recoveryEffectsToken' - 'recoveryEffectsLeaseUntil'`,
            })
            .where(
              and(
                eq(transactions.id, input.txId),
                eq(transactions.agentId, input.agentId),
                eq(transactions.txHash, input.signature),
                eq(transactions.status, "outcome_unknown"),
                sql`${transactions.actionPayload}->>'recoveryEffectsToken' = ${claimToken}`,
              ),
            )
            .returning({ id: transactions.id });
          if (!accounted) return false;
          await appendRequiredAudit({
            tenantId: input.tenantId,
            actorType: "system",
            actorId: "solana-recovery",
            action: "vault.sign.solana.outcome_unknown_accounted",
            resourceType: "transaction",
            resourceId: input.txId,
            metadata: { signature: input.signature, status: row.status },
          });
          return true;
        },
      );
    }
    if (transferPayload) {
      await recordSponsoredActionIfNeeded({
        sponsorship: transferPayload.sponsorship,
        tenantId: input.tenantId,
        agentId: input.agentId,
        txId: input.txId,
        chainId: row.chainId,
        caip2: toCaip2(row.chainId),
        txHash: input.signature,
        actionType: "transfer",
        status: "submitted",
      });
      await dispatchWebhookDurably(
        input.tenantId,
        input.agentId,
        "wallet_action.transfer.succeeded",
        { actionId: input.txId, txHash: input.signature },
        `solana:${input.txId}:${input.signature}`,
      );
    } else {
      await dispatchWebhookDurably(
        input.tenantId,
        input.agentId,
        "tx_signed",
        {
          txId: input.txId,
          txHash: input.signature,
        },
        `solana:${input.txId}:${input.signature}`,
      );
    }
    return await withTenantAuditedTransaction(
      input.tenantId,
      async (rawTx, appendRequiredAudit) => {
        const tx = rawTx as typeof db;
        const [completed] = await tx
          .update(transactions)
          .set({
            actionPayload: sql`jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"complete"'::jsonb), '{recoveryEffectsCompletedAt}', ${JSON.stringify(new Date().toISOString())}::jsonb) - 'recoveryEffectsToken' - 'recoveryEffectsLeaseUntil'`,
          })
          .where(
            and(
              eq(transactions.id, input.txId),
              eq(transactions.agentId, input.agentId),
              eq(transactions.txHash, input.signature),
              eq(transactions.status, row.status),
              sql`${transactions.actionPayload}->>'recoveryEffectsToken' = ${claimToken}`,
            ),
          )
          .returning({ id: transactions.id });
        if (!completed) return false;
        await appendRequiredAudit({
          tenantId: input.tenantId,
          actorType: "system",
          actorId: "solana-recovery",
          action: transferPayload
            ? "wallet_action.transfer.succeeded"
            : "vault.sign.solana.effects_completed",
          resourceType: transferPayload ? "wallet_action" : "transaction",
          resourceId: input.txId,
          metadata: { signature: input.signature, status: row.status },
        });
        return true;
      },
    );
  } catch (error) {
    await db
      .update(transactions)
      .set({
        actionPayload: sql`jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{recoveryEffectsState}', '"pending"'::jsonb) - 'recoveryEffectsToken' - 'recoveryEffectsLeaseUntil'`,
      })
      .where(
        and(
          eq(transactions.id, input.txId),
          eq(transactions.status, row.status),
          sql`${transactions.actionPayload}->>'recoveryEffectsToken' = ${claimToken}`,
        ),
      );
    // SKIP LOCKED refused before recording or sending. With the claim
    // released, reconcile can return its retryable 409 without re-signing.
    if (error instanceof WebhookConfigBusyError) return false;
    throw error;
  }
}

vaultRoutes.post("/:agentId/sign-solana", async (c) => {
  // Serialized Solana signing is now enabled by default for transactions whose
  // instructions can be fully decoded into authoritative policy fields (see
  // parseSolanaTransaction below). Transactions that cannot be fully parsed are
  // rejected unless STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING is explicitly set.
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Solana signing");
  if (protectedBlock) return protectedBlock;

  const body = await safeJsonParse<{
    transaction: string;
    chainId?: number;
    broadcast?: boolean;
    lastValidBlockHeight?: number;
    to?: string;
    value?: string;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  const shouldBroadcast = body.broadcast !== false;
  const idempotencyResponse = requireBroadcastActionIdempotency(
    c,
    shouldBroadcast,
    "Broadcast Solana signing requests",
  );
  if (idempotencyResponse) return idempotencyResponse;

  if (!isNonEmptyString(body.transaction)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "'transaction' is required (base64-encoded serialized Solana transaction)",
      },
      400,
    );
  }

  // Caller-supplied 'to'/'value' are ADVISORY ONLY. The authoritative policy
  // fields are derived from the serialized transaction bytes below. We still
  // validate their shape if present so a malformed hint is rejected early.
  if (body.to !== undefined && body.to !== "") {
    if (!isValidSolanaAddress(body.to) && !isValidAddress(body.to)) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "'to' must be a valid Solana address (base58, 32–44 chars) or Ethereum address",
        },
        400,
      );
    }
  }
  if (body.value !== undefined && body.value !== "") {
    if (!isUint256DecimalString(body.value)) {
      return c.json<ApiResponse>(
        { ok: false, error: "'value' must be a uint256 lamports string" },
        400,
      );
    }
  }

  const chainId = body.chainId ?? 101;
  if (!isSolanaActionChain(chainId)) {
    return c.json<ApiResponse>(
      { ok: false, error: "'chainId' must be 101 (Solana mainnet) or 102 (Solana devnet)" },
      400,
    );
  }

  // ── Derive authoritative policy fields from the transaction bytes ───────────
  // This is the core spoof-resistance control: nothing the caller claims about
  // the transaction is trusted. We decode the real recipient(s), lamports, and
  // token transfers from the serialized message itself.
  let derived: DerivedSolanaPolicyFields;
  try {
    const lookupTables = await resolveServerSolanaLookupTables(body.transaction, chainId);
    const summary = lookupTables
      ? parseSolanaTransaction(body.transaction, { lookupTables })
      : parseSolanaTransaction(body.transaction);
    try {
      assertSolanaPriorityFeeWithinCap(summary);
    } catch (feeErr) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: feeErr instanceof Error ? feeErr.message : "Solana priority fee exceeds cap",
        },
        422,
      );
    }
    derived = deriveSolanaPolicyFields(summary);
  } catch (parseErr) {
    // The payload could not even be deserialized into a transaction. Fail closed
    // unless blind-signing is explicitly opted into.
    if (!allowUnsafeSolanaBlindSigning()) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            "Solana transaction could not be decoded for policy evaluation and was rejected. Set STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING=true only for audited blind-signing flows.",
        },
        422,
      );
    }
    // Blind-signing path requires caller-supplied policy fields (legacy envelope).
    if (!body.to || !body.value || !isUint256DecimalString(body.value)) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            "Blind Solana signing requires caller-supplied 'to' and uint256 'value' because the transaction could not be parsed",
        },
        400,
      );
    }
    return await signSolanaBlind(c, {
      agentId,
      tenantId,
      transaction: body.transaction,
      chainId,
      broadcast: body.broadcast,
      lastValidBlockHeight: body.lastValidBlockHeight,
      to: body.to,
      value: body.value,
      unparsedReason: parseErr instanceof Error ? parseErr.message : "undecodable transaction",
    });
  }

  // ── Fail-closed gate: any instruction we could not decode ───────────────────
  if (!derived.fullyParsed) {
    if (!allowUnsafeSolanaBlindSigning()) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            "Solana transaction contains instruction(s) that could not be verified against policy and was rejected (fail-closed). Set STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING=true only for audited blind-signing flows.",
          data: { unparsedReasons: derived.summary.unparsedReasons },
        },
        422,
      );
    }
    if (!body.to || !body.value || !isUint256DecimalString(body.value)) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error:
            "Blind Solana signing requires caller-supplied 'to' and uint256 'value' because the transaction is not fully parseable",
        },
        400,
      );
    }
    return await signSolanaBlind(c, {
      agentId,
      tenantId,
      transaction: body.transaction,
      chainId,
      broadcast: body.broadcast,
      lastValidBlockHeight: body.lastValidBlockHeight,
      to: body.to,
      value: body.value,
      unparsedReason: derived.summary.unparsedReasons.join("; "),
    });
  }

  // ── Spoof check: caller hints must not CONFLICT with the parsed truth ───────
  const conflicts = detectSolanaPolicyConflicts(derived, { to: body.to, value: body.value });
  if (conflicts.length > 0) {
    await writeVaultAudit(c, {
      tenantId,
      actorType: "agent",
      actorId: agentId,
      action: "vault.sign.solana.rejected_spoofed_fields",
      resourceType: "transaction",
      resourceId: agentId,
      metadata: {
        chainId,
        callerTo: body.to,
        callerValue: body.value,
        derivedTo: derived.to,
        derivedValue: derived.value,
        conflicts,
      },
    });
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Caller-supplied policy fields conflict with the serialized transaction and were rejected",
        data: { conflicts },
      },
      422,
    );
  }

  // Authoritative recipient/value come from the parser, NOT from the caller.
  // For transactions with no derivable recipient (e.g. close-account only) we
  // fall back to the agent's own Solana address so policy still evaluates a
  // value of 0 against a stable, non-spoofable target.
  const toAddress = derived.to ?? agent.walletAddresses?.solana ?? agent.walletAddress;
  const txValue = derived.value;

  const signRequest = {
    agentId,
    tenantId,
    to: toAddress,
    value: txValue,
    chainId,
  };
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const policySet = await getScopedPolicySet(tenantId, agentId, c.get("agentPolicyIds"));
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);

  // ── Redis rate-limit check (Solana) ────────────────────────────────────────
  const solRlResult = await enforceRateLimit(agentId, policySet);
  if (!solRlResult.allowed) {
    if (solRlResult.headers) {
      for (const [key, value] of Object.entries(solRlResult.headers)) {
        c.header(key, value);
      }
    }
    return c.json<ApiResponse>(
      { ok: false, error: solRlResult.reason || "Rate limit exceeded" },
      429,
    );
  }

  // Hold the per-agent advisory spend lock across policy evaluation, signing,
  // and the signed-transaction commit so concurrent Solana sign requests cannot
  // race the spend cap. Without it, two concurrent requests can both read the
  // same `spentToday`/`spentThisWeek`, each pass a spending-limit policy, and
  // both sign — overspending the cap. This mirrors the EVM sign/transfer/
  // user-operation/authorization paths, which all wrap eval+sign under the lock.
  return withAgentSpendLock(agentId, async () => {
    const stats = await getTransactionStats(agentId, chainId);

    const evaluation = await policyEngine.evaluate(policySet, {
      request: signRequest,
      solanaAssets: derived.summary,
      recentTxCount1h: stats.recentTxCount1h,
      recentTxCount24h: stats.recentTxCount24h,
      spentToday: stats.spentToday,
      spentThisWeek: stats.spentThisWeek,
      solanaUsdHistory: stats.solanaUsdHistory,
      additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
      additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
      priceOracle,
      conditionSets,
    });

    if (!evaluation.approved) {
      const txId = crypto.randomUUID();

      if (evaluation.requiresManualApproval) {
        const queuedBinding = createSolanaRecoveryBinding(c, {
          routeFamily: "sign-solana",
          tenantId,
          agentId,
          transaction: body.transaction,
          chainId,
          toAddress,
          value: txValue,
          broadcastRequested: shouldBroadcast,
          blindSigned: false,
          parsedEffects: solanaParsedEffects(derived),
        });
        await db.transaction(async (tx) => {
          await tx.insert(transactions).values({
            id: txId,
            agentId,
            status: "pending",
            toAddress,
            value: txValue,
            data: body.transaction,
            chainId,
            policyResults: evaluation.results,
            actionType: "solana_transaction",
            actionPayload: {
              type: "solana_transaction",
              recoveryType: "solana_transaction",
              recoveryActionType: "solana_transaction",
              broadcast: shouldBroadcast,
              signingMode: "parsed",
              blindSigned: false,
              parsedEffects: solanaParsedEffects(derived),
              idempotencyKeyDigest: queuedBinding.idempotencyKeyDigest,
              requestDigest: queuedBinding.requestDigest,
            },
          });
          await tx
            .insert(approvalQueue)
            .values(approvalQueueValues(c, agentId, txId, signerAuthorization.auth));
        });

        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.sign.solana.queued_for_approval",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            chainId,
            to: toAddress,
            value: txValue,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            policyResults: evaluation.results,
          },
        });

        dispatchWebhook(tenantId, agentId, "approval_required", {
          txId,
          results: evaluation.results,
        });
        dispatchIntentWebhook(tenantId, agentId, "intent.created", {
          intentId: txId,
          status: "pending",
          policyResults: evaluation.results,
        });

        return c.json<ApiResponse>(
          {
            ok: false,
            error: "Transaction requires manual approval",
            data: {
              txId,
              results: evaluation.results,
              status: "pending_approval",
            },
          },
          202,
        );
      }

      await db.insert(transactions).values({
        id: txId,
        agentId,
        status: "rejected",
        toAddress,
        value: txValue,
        chainId,
        policyResults: evaluation.results,
      });

      await writeVaultAudit(c, {
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.solana.rejected_by_policy",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          chainId,
          to: toAddress,
          value: txValue,
          ...signerAuthAuditMetadata(signerAuthorization.auth),
          policyResults: evaluation.results,
        },
      });

      dispatchWebhook(tenantId, agentId, "tx_rejected", {
        txId,
        results: evaluation.results,
      });

      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Transaction rejected by policy",
          data: { txId, results: evaluation.results },
        },
        403,
      );
    }

    const binding = createSolanaRecoveryBinding(c, {
      routeFamily: "sign-solana",
      tenantId,
      agentId,
      transaction: body.transaction,
      chainId,
      toAddress,
      value: txValue,
      broadcastRequested: shouldBroadcast,
      blindSigned: false,
      parsedEffects: solanaParsedEffects(derived),
    });
    const { txId } = binding;
    let executionToken: string | null = null;
    let completedResult: {
      txId: string;
      signature: string;
      broadcast: boolean;
      chainId: number;
      caip2?: string;
    } | null = null;
    try {
      // The vault's defense-in-depth envelope check (assertSolanaTransferTransactionMatches)
      // only models a single native SOL transfer. The instruction parser is the
      // authoritative policy check for ALL transaction shapes, so we only pass the
      // legacy envelope for the single-SystemProgram-transfer case (where it adds a
      // redundant byte-level assertion). For token / multi-instruction transactions
      // the parser already verified the effects against policy above and the
      // parsed-mode flag keeps that authority distinct from unsafe blind signing.
      const isSingleNativeTransfer =
        derived.movesNativeSol &&
        derived.summary.tokenTransfers.length === 0 &&
        derived.summary.instructions.length === 1 &&
        derived.summary.instructions[0].instructionType === "system:Transfer" &&
        derived.to !== undefined;

      const staged = await stageSolanaRecoveryAnchor({
        tenantId,
        agentId,
        transaction: body.transaction,
        chainId,
        toAddress,
        value: txValue,
        broadcastRequested: shouldBroadcast,
        blindSigned: false,
        policyResults: evaluation.results,
        binding,
        ...(!isSingleNativeTransfer
          ? {
              parsedAuthorization: {
                messageDigest: normalizedSolanaMessageDigest(body.transaction),
                parsedEffects: solanaParsedEffects(derived),
                policyRevisionHash: policyRevisionHashForPolicySet(policySet),
              },
            }
          : {}),
      });
      if (!staged.executionToken) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }
      const ownerToken = staged.executionToken;
      executionToken = ownerToken;
      const result = isSingleNativeTransfer
        ? await vault.signSolanaTransaction({
            agentId,
            tenantId,
            transaction: body.transaction,
            chainId,
            broadcast: body.broadcast,
            lastValidBlockHeight: body.lastValidBlockHeight,
            expectedTo: toAddress,
            expectedValue: txValue,
            onBroadcastPrepared: (checkpoint) =>
              checkpointSolanaBroadcastSubmission(txId, agentId, ownerToken, checkpoint),
          })
        : await (async () => {
            const parsedEffects = solanaParsedEffects(derived);
            const messageDigest = normalizedSolanaMessageDigest(body.transaction);
            const policyRevisionHash = policyRevisionHashForPolicySet(policySet);
            const executionPayloadDigest = executionPayloadDigestForGovernedSolanaParsedSign(
              {
                agentId,
                tenantId,
                transaction: body.transaction,
                chainId,
                broadcast: body.broadcast,
              },
              { messageDigest, parsedEffects, policyRevisionHash },
            );
            return new GovernedVault(vault, async () => {
              throw new GovernedVaultError(
                "EVM execution authorization is unavailable on the Solana gateway",
                "unsupported_chain_family",
              );
            }).signSolanaParsedTransactionAuthorized(
              {
                agentId,
                tenantId,
                transaction: body.transaction,
                chainId,
                broadcast: body.broadcast,
                lastValidBlockHeight: body.lastValidBlockHeight,
                onBroadcastPrepared: (checkpoint) =>
                  checkpointSolanaBroadcastSubmission(txId, agentId, ownerToken, checkpoint),
              },
              {
                txId,
                executionToken: ownerToken,
                executionClaimDigest: executionClaimDigestForGovernedSolanaParsedSign({
                  executionPayloadDigest,
                  executionToken: ownerToken,
                  txId,
                }),
                executionPayloadDigest,
                messageDigest,
                parsedEffects,
                policyRevisionHash,
                consumeExecutionClaim: consumeParsedSolanaExecutionClaim,
              },
            );
          })();
      completedResult = { txId, ...result };

      if (!(await finalizeSolanaRecoveryAnchor(txId, agentId, ownerToken, result))) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }

      if (result.broadcast) {
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: result.signature,
        });
      }
      if (!result.broadcast) {
        recordVaultSpend(agentId, tenantId, txValue, chainId).catch((err) =>
          console.error("[vault] Failed to record Solana spend", redactedThrownDiagnostics(err)),
        );
        await writeVaultAudit(c, {
          tenantId,
          actorType: "agent",
          actorId: agentId,
          action: "vault.sign.solana",
          resourceType: "transaction",
          resourceId: txId,
          metadata: {
            chainId,
            to: toAddress,
            value: txValue,
            broadcast: false,
            ...signerAuthAuditMetadata(signerAuthorization.auth),
            derivedFromTransaction: true,
            movesNativeSol: derived.movesNativeSol,
            programIds: derived.programIds,
            tokenTransfers: derived.summary.tokenTransfers.map((transfer) => ({
              mint: transfer.mint,
              destination: transfer.destination,
              amount: transfer.amount,
            })),
          },
        });
        dispatchWebhook(tenantId, agentId, "tx_signed", { txId });
      }

      setNoStoreHeaders(c);
      return c.json<
        ApiResponse<{
          txId: string;
          signature: string;
          broadcast: boolean;
          chainId: number;
          caip2?: string;
        }>
      >({
        ok: true,
        data: completedResult,
      });
    } catch (e: unknown) {
      const requestId = c.get("requestId") || "unknown";
      console.error(
        `[${requestId}] Solana sign failed for agent ${agentId}`,
        redactedThrownDiagnostics(e),
      );
      if (completedResult?.broadcast) {
        console.error(
          `[${requestId}] Solana sign completed before bookkeeping failed for agent ${agentId}, tx ${txId}; returning completed result to prevent duplicate retry`,
        );
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: completedResult.signature,
        });
        setNoStoreHeaders(c);
        return c.json<
          ApiResponse<{
            txId: string;
            signature: string;
            broadcast: boolean;
            chainId: number;
            caip2?: string;
          }>
        >({ ok: true, data: completedResult });
      }

      if (e instanceof SolanaIdempotencyConflictError) {
        return c.json<ApiResponse>({ ok: false, error: e.message }, 409);
      }
      if (e instanceof SolanaBroadcastNotSubmittedError) {
        const marked = await markSolanaBroadcastNotSubmitted(
          tenantId,
          txId,
          agentId,
          executionToken,
          e.transactionHash,
        );
        if (!marked) return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
        return c.json<ApiResponse>(
          { ok: false, error: "Solana RPC preflight rejected the transaction", data: { txId } },
          502,
        );
      }
      if (e instanceof ExternalBroadcastOutcomeUnknownError) {
        const preserved = await preserveUnknownSolanaOutcome(
          txId,
          agentId,
          executionToken,
          e.transactionHash,
        );
        if (!preserved) {
          return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
        }
        await tryCompleteSolanaRecoveryEffects({
          tenantId,
          agentId,
          txId,
          signature: e.transactionHash,
        });
        return externalBroadcastOutcomeUnknownResponse(c, e, txId) as Response;
      }
      if (
        shouldBroadcast &&
        !(await markSolanaRecoveryAnchorFailed(txId, agentId, executionToken))
      ) {
        return solanaLostOwnershipResponse(c, txId, agentId, "sign-solana");
      }
      const frozen = frozenSigningResponse(c, e);
      if (frozen) return frozen;

      dispatchWebhook(tenantId, agentId, "tx_failed", {
        error: "Transaction failed",
        ...redactedThrownDiagnostics(e),
        requestId,
      });

      if (isRpcError(e)) {
        return c.json<ApiResponse>({ ok: false, error: extractRpcErrorMessage(e) }, 502);
      }
      return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
    }
  });
});

vaultRoutes.post("/:agentId/transactions/:txId/retire-signed", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  if (!hasTenantAdminSession(c) || !hasRecentSessionMfa(c)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Signed-artifact retirement requires owner or admin session with recent MFA",
      },
      403,
    );
  }

  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  if (!(await ensureAgentForTenant(tenantId, agentId))) {
    return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  }
  const body = await safeJsonParse<{ reason?: unknown }>(c);
  const reason = typeof body?.reason === "string" ? body.reason.trim() : "";
  if (!reason || reason.length > 500) {
    return c.json<ApiResponse>(
      { ok: false, error: "reason must be a non-empty string up to 500 characters" },
      400,
    );
  }

  const [row] = await db
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .limit(1);
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Transaction not found" }, 404);
  if (row.status !== "signed") {
    return c.json<ApiResponse>(
      { ok: false, error: "Only signed transactions can enter artifact retirement" },
      409,
    );
  }
  const evidence = row.signedArtifactEvidence;
  const evidenceDigest = row.signedArtifactEvidenceDigest;
  if (
    !isSignedArtifactEvidence(evidence) ||
    !evidenceDigest ||
    sha256(canonicalJsonStringify(evidence)) !== evidenceDigest
  ) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Signed artifact lacks complete, digest-bound evidence and cannot be retired",
      },
      409,
    );
  }
  const artifactId =
    evidence.chainFamily === "solana" ? evidence.artifactSignature : evidence.artifactHash;
  let inspectionResult:
    | "landed_confirmed"
    | "landed_broadcast"
    | "landed_failed"
    | "absent_live"
    | "absent_expired"
    | "absent_nonce_consumed";
  try {
    inspectionResult =
      evidence.chainFamily === "solana"
        ? (
            await vault.inspectSolanaSignedArtifact({
              signature: evidence.artifactSignature,
              recentBlockhash: evidence.recentBlockhash,
              chainId: row.chainId,
              blockhashKind: evidence.blockhashKind,
              lastValidBlockHeight: evidence.lastValidBlockHeight,
              durableNonceAccount: evidence.durableNonceAccount,
              durableNonceAuthority: evidence.durableNonceAuthority,
            })
          ).result
        : (
            await vault.inspectEvmSignedArtifact({
              artifactHash: evidence.artifactHash,
              signer: evidence.signer,
              nonce: evidence.nonce,
              chainId: row.chainId,
            })
          ).result;
  } catch (error) {
    console.error("[vault] Signed artifact inspection failed", redactedThrownDiagnostics(error));
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Authoritative signed-artifact status is unavailable; retirement blocked",
      },
      502,
    );
  }

  if (inspectionResult === "absent_live") {
    return c.json<ApiResponse>(
      { ok: false, error: "Signed artifact is still broadcastable; retirement blocked" },
      409,
    );
  }

  const checkedAt = new Date();
  const landedStatus =
    inspectionResult === "landed_confirmed"
      ? "confirmed"
      : inspectionResult === "landed_broadcast"
        ? "broadcast"
        : inspectionResult === "landed_failed"
          ? "failed"
          : null;
  const nextStatus = landedStatus ?? "retired";
  // Chain-authoritative reconciliation is the one writer outside the claim
  // machinery that may land a claimed protected row: the exact artifact was
  // inspected on chain. A protected signed-only claim staged no debit, so a
  // landed result stages the stable debit intent in this same UPDATE; the
  // claim-aware retry completes it if the completion below does not.
  // Lock order: linked transaction row first, audit chain deferred after it.
  let stagedProtectedDebit = false;
  const transitioned = await withTenantAuditedTransactionOnDb(
    getDb(),
    tenantId,
    async (rawTx, appendRequiredAudit) => {
      const tx = rawTx as typeof db;
      const locked = await lockRowForNonClaimWrite(tx, agentId, txId);
      if (!locked.row) return false;
      stagedProtectedDebit =
        locked.claimOwned &&
        row.chainId !== 101 &&
        row.chainId !== 102 &&
        (nextStatus === "confirmed" || nextStatus === "broadcast");
      const livePayload = stagedProtectedDebit
        ? stageNonSolanaAccountingEffects(locked.row.actionPayload, {
            txId,
            occurredAt: locked.row.signedAt ?? checkedAt,
            shouldAccount: true,
          })
        : readSolanaRecoveryMetadata(locked.row.actionPayload);
      const [updated] = await tx
        .update(transactions)
        .set({
          status: nextStatus,
          txHash: artifactId,
          confirmedAt: nextStatus === "confirmed" ? checkedAt : row.confirmedAt,
          actionPayload: {
            ...livePayload,
            signedArtifactResolution: {
              checkedAt: checkedAt.toISOString(),
              evidence:
                inspectionResult === "absent_expired"
                  ? "solana_exact_signature_absent_and_lifetime_expired"
                  : inspectionResult === "absent_nonce_consumed"
                    ? "evm_exact_hash_absent_and_finalized_nonce_consumed"
                    : "exact_artifact_chain_status",
              result: inspectionResult,
              reason,
            },
          },
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            eq(transactions.status, "signed"),
            eq(transactions.signedArtifactEvidenceDigest, evidenceDigest),
          ),
        )
        .returning({ id: transactions.id });
      if (!updated) return false;
      await appendRequiredAudit({
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: landedStatus ? "vault.signed_artifact.reconciled" : "vault.signed_artifact.retired",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          previousStatus: "signed",
          status: nextStatus,
          chainFamily: evidence.chainFamily,
          artifactId,
          signedArtifactEvidence: evidence,
          evidenceDigest,
          inspectionResult,
          reason,
          ...(stagedProtectedDebit ? { protectedDebitStaged: true } : {}),
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      });
      return true;
    },
    undefined,
    true,
  );
  if (!transitioned) {
    return c.json<ApiResponse>(
      { ok: false, error: "Transaction state changed concurrently; retirement did not commit" },
      409,
    );
  }

  // Best effort: the staged intent is durable, and a same-proposal officer
  // retry repairs it through the recorded claim branch if this fails.
  if (stagedProtectedDebit) await completeNonSolanaAccountingEffects({ tenantId, agentId, txId });

  if (landedStatus) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "The exact signed artifact was found on chain and was reconciled instead of retired",
        data: { txId, status: landedStatus, artifactId },
      },
      409,
    );
  }
  return c.json<ApiResponse>({
    ok: true,
    data: { txId, status: "retired", artifactId, retiredAt: checkedAt.toISOString() },
  });
});

vaultRoutes.post("/:agentId/transactions/:txId/reconcile-solana", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const txId = c.req.param("txId");
  if (!(await ensureAgentForTenant(tenantId, agentId))) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const signerAuthorization = await requireSignerPermission(
    c,
    tenantId,
    agentId,
    "sign_transaction",
  );
  if (!signerAuthorization.ok) return signerAuthorization.response;

  const [row] = await db
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .limit(1);
  const metadata = readSolanaRecoveryMetadata(row?.actionPayload);
  if (
    !row ||
    (metadata.recoveryType ?? metadata.type) !== "solana_transaction" ||
    (metadata.recoveryActionType ??
      (row.actionType === "solana_transaction" ? "solana_transaction" : null)) !==
      (row.actionType ?? "transaction")
  ) {
    return c.json<ApiResponse>({ ok: false, error: "Solana transaction not found" }, 404);
  }
  if ((row.status === "broadcast" || row.status === "confirmed") && isNonEmptyString(row.txHash)) {
    if (
      !(await completeSolanaRecoveryEffects({
        tenantId,
        agentId,
        txId,
        signature: row.txHash,
      }))
    ) {
      return c.json<ApiResponse>(
        { ok: false, error: "Solana recovery accounting is being completed; retry" },
        409,
      );
    }
    return c.json<ApiResponse>({
      ok: true,
      data: { txId, signature: row.txHash, status: row.status },
    });
  }
  if (row.status !== "outcome_unknown") {
    return c.json<ApiResponse>(
      { ok: false, error: "Only outcome_unknown Solana transactions can be reconciled" },
      409,
    );
  }
  if (!isNonEmptyString(row.txHash) || !isNonEmptyString(metadata.recentBlockhash)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Solana recovery checkpoint is incomplete" },
      409,
    );
  }
  const signature = row.txHash;
  const recentBlockhash = metadata.recentBlockhash;

  const nextStatus = await vault.reconcileSolanaBroadcast({
    signature,
    recentBlockhash,
    chainId: row.chainId,
  });
  if (nextStatus === "outcome_unknown") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Solana broadcast outcome is still unknown",
        data: { txId, signature: row.txHash, status: nextStatus },
      },
      202,
    );
  }

  const transitioned = await withTenantAuditedTransaction(
    tenantId,
    async (rawTx, appendRequiredAudit) => {
      const tx = rawTx as typeof db;
      const [updated] = await tx
        .update(transactions)
        .set({
          status: nextStatus,
          confirmedAt: nextStatus === "confirmed" ? new Date() : row.confirmedAt,
          actionPayload: sql`jsonb_set(jsonb_set(coalesce(${transactions.actionPayload}, '{}'::jsonb), '{reconciledAt}', ${JSON.stringify(new Date().toISOString())}::jsonb), '{reconciliationResult}', ${JSON.stringify(nextStatus)}::jsonb)`,
        })
        .where(
          and(
            eq(transactions.id, txId),
            eq(transactions.agentId, agentId),
            eq(transactions.status, "outcome_unknown"),
            eq(transactions.txHash, signature),
            sql`(
              coalesce(${transactions.actionPayload}->>'recoveryEffectsState', 'pending') <> 'processing'
              or coalesce(${transactions.actionPayload}->>'recoveryEffectsLeaseUntil', '') <= ${new Date().toISOString()}
            )`,
          ),
        )
        .returning({ id: transactions.id });
      if (!updated) return false;
      await appendRequiredAudit({
        tenantId,
        actorType: "agent",
        actorId: agentId,
        action: "vault.sign.solana.reconciled",
        resourceType: "transaction",
        resourceId: txId,
        metadata: {
          previousStatus: "outcome_unknown",
          status: nextStatus,
          signature: row.txHash,
          evidence: "solana_signature_status",
          ...signerAuthAuditMetadata(signerAuthorization.auth),
        },
      });
      return true;
    },
  );
  if (!transitioned) {
    const [winner] = await db
      .select({ status: transactions.status, txHash: transactions.txHash })
      .from(transactions)
      .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
      .limit(1);
    if (
      winner?.txHash === signature &&
      (winner.status === "broadcast" || winner.status === "confirmed")
    ) {
      if (!(await completeSolanaRecoveryEffects({ tenantId, agentId, txId, signature }))) {
        return c.json<ApiResponse>(
          { ok: false, error: "Solana recovery accounting is being completed; retry" },
          409,
        );
      }
      return c.json<ApiResponse>({
        ok: true,
        data: { txId, signature, status: winner.status },
      });
    }
    return c.json<ApiResponse>({ ok: false, error: "Transaction state changed; retry" }, 409);
  }
  if (
    nextStatus !== "failed" &&
    !(await completeSolanaRecoveryEffects({
      tenantId,
      agentId,
      txId,
      signature,
    }))
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Solana recovery accounting is being completed; retry" },
      409,
    );
  }
  return c.json<ApiResponse>({
    ok: true,
    data: { txId, signature: row.txHash, status: nextStatus },
  });
});

// ─── Generic RPC Passthrough ──────────────────────────────────────────────────

vaultRoutes.post("/:agentId/rpc", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<RpcRequest>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  if (!isNonEmptyString(body.method)) {
    return c.json<ApiResponse>({ ok: false, error: "'method' is required" }, 400);
  }
  if (!isRuntimeVaultRpcMethodAllowed(body.method)) {
    return c.json<ApiResponse>({ ok: false, error: "RPC method is not allowlisted" }, 403);
  }

  if (!body.chainId || typeof body.chainId !== "number") {
    return c.json<ApiResponse>(
      { ok: false, error: "'chainId' is required and must be a number" },
      400,
    );
  }

  try {
    const result = await vault.rpcPassthrough(body);
    return c.json<ApiResponse<RpcResponse>>({
      ok: true,
      data: result,
    });
  } catch (e: unknown) {
    const requestId = c.get("requestId") || "unknown";
    if (isChainRpcNotConfiguredError(e)) {
      console.error(
        `[${requestId}] RPC passthrough failed for agent ${agentId}: endpoint not configured for chainId ${body.chainId}`,
      );
      return c.json<ApiResponse>(
        { ok: false, error: publicChainRpcNotConfiguredMessage(e.chainId) },
        503,
      );
    }
    // Passthrough errors can name the endpoint: redact for the response body.
    const message = redactRpcMessage(e instanceof Error ? e.message : "Unknown error");
    console.error(
      `[${requestId}] RPC passthrough failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: message }, 400);
  }
});

// ─── Multi-Wallet Address List ────────────────────────────────────────────────

vaultRoutes.get("/:agentId/addresses", async (c) => {
  if (!requireAgentAccess(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Forbidden: token scope does not match agent" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  try {
    const addresses = await vault.getAddresses(tenantId, agentId);
    return c.json<
      ApiResponse<{
        agentId: string;
        addresses: Array<{
          chainFamily: "evm" | "solana" | "bitcoin" | "monero";
          address: string;
        }>;
      }>
    >({
      ok: true,
      data: { agentId, addresses },
    });
  } catch (e: unknown) {
    const requestId = c.get("requestId") || "unknown";
    console.error(
      `[${requestId}] getAddresses failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// ─── Key Import ───────────────────────────────────────────────────────────────

function encryptedImportDisabledResponse(c: Context<{ Variables: AppVariables }>): Response | null {
  if (allowPrivateKeyImport() && allowVaultPrivateKeyImport()) return null;
  return c.json<ApiResponse>(
    {
      ok: false,
      error:
        "Encrypted private key import is disabled. Set STEWARD_ALLOW_PRIVATE_KEY_IMPORT=true and STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT=true only for audited import operations.",
    },
    403,
  );
}

async function requireEncryptedImportAccess(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  agentId: string,
): Promise<Response | null> {
  const disabled = encryptedImportDisabledResponse(c);
  if (disabled) return disabled;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Encrypted key import requires tenant-level authentication" },
      403,
    );
  }
  if (!hasTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Encrypted key import requires tenant admin session authentication" },
      403,
    );
  }
  const mfaPolicy = await readTenantMfaPolicy(tenantId);
  if (tenantMfaDisabledFor(mfaPolicy, "keyImport")) {
    return c.json<ApiResponse>(
      { ok: false, error: "Private key import is disabled by tenant MFA policy" },
      403,
    );
  }
  if (!(await hasRecentTenantSessionMfa(c, tenantId, "keyImport"))) {
    return c.json<ApiResponse>(
      { ok: false, error: "Encrypted key import requires a recent MFA step-up session" },
      403,
    );
  }
  if (!isValidAgentId(agentId)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Invalid agent id — must be 1-128 alphanumeric characters (plus _ - . :)",
      },
      400,
    );
  }
  return null;
}

vaultRoutes.post("/:agentId/import/init", async (c) => {
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const accessError = await requireEncryptedImportAccess(c, tenantId, agentId);
  if (accessError) return accessError;

  const body = await safeJsonParse<{ chain?: unknown }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  const chain = body.chain;
  if (chain !== "evm" && chain !== "solana") {
    return c.json<ApiResponse>({ ok: false, error: "chain must be 'evm' or 'solana'" }, 400);
  }

  // The generation is read BEFORE the existence and posture checks, so the
  // session is bound to a value no later than the one those checks saw. Any
  // later modification or replacement of the agent advances it, and submit
  // then refuses under the lock (#966).
  const agentGeneration = await vault.getAgentGeneration(tenantId, agentId);
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent || agentGeneration === null) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Key import");
  if (protectedBlock) return protectedBlock;

  const session = await createEncryptedImportSession({
    tenantId,
    agentId,
    chain,
    createdBy: c.get("userId") ?? null,
    agentGeneration,
  });
  await writeVaultAudit(c, {
    tenantId,
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "vault.key.import_encrypted.initialized",
    resourceType: "agent",
    resourceId: agentId,
    metadata: {
      chain,
      importSessionId: session.id,
      expiresAt: new Date(session.expiresAt).toISOString(),
    },
  });

  return c.json<
    ApiResponse<{
      importSessionId: string;
      publicKey: string;
      algorithm: "X25519-HKDF-SHA256-AES-256-GCM";
      expiresAt: string;
      aad: { importSessionId: string; tenantId: string; agentId: string; chain: "evm" | "solana" };
    }>
  >({
    ok: true,
    data: {
      importSessionId: session.id,
      publicKey: session.publicKey,
      algorithm: "X25519-HKDF-SHA256-AES-256-GCM",
      expiresAt: new Date(session.expiresAt).toISOString(),
      aad: { importSessionId: session.id, tenantId, agentId, chain },
    },
  });
});

vaultRoutes.post("/:agentId/import/submit", async (c) => {
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");
  const accessError = await requireEncryptedImportAccess(c, tenantId, agentId);
  if (accessError) return accessError;

  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  // Unlocked posture read. It must NOT pre-empt a valid session (#966): an
  // agent protected after init has a newer generation, and the answer for a
  // stale session is the generation conflict decided on the locked row, not
  // this 403. It is still the answer when there is no valid session to bind.
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Key import");

  const body = await safeJsonParse<{
    importSessionId?: unknown;
    ephemeralPublicKey?: unknown;
    iv?: unknown;
    ciphertext?: unknown;
    tag?: unknown;
    privateKey?: unknown;
  }>(c);
  if (!body) {
    if (protectedBlock) return protectedBlock;
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }
  if (body.privateKey !== undefined) {
    if (protectedBlock) return protectedBlock;
    return c.json<ApiResponse>(
      { ok: false, error: "Plaintext privateKey is not accepted by encrypted import submit" },
      400,
    );
  }

  const session = await takeEncryptedImportSession(body.importSessionId, tenantId, agentId);
  if (typeof session === "string") {
    if (protectedBlock) return protectedBlock;
    return c.json<ApiResponse>({ ok: false, error: session }, 400);
  }
  // From here a valid session exists: the locked unit decides.

  let privateKey: string | null = null;
  try {
    privateKey = decryptEncryptedImportPrivateKey(session, body);
  } catch {
    privateKey = null;
  }
  if (!privateKey || !isNonEmptyString(privateKey)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Encrypted private key payload could not be decrypted" },
      400,
    );
  }

  try {
    await commitPreflightAudit(
      {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.key.import_encrypted.authorized",
        resourceType: "agent",
        resourceId: agentId,
        metadata: { chain: session.chain, importSessionId: session.id },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      },
      { authType: c.get("authType"), userId: c.get("userId") },
    );
    // Attempt evidence commits independently; the key mutation and its
    // completion audit share the vault's ordered unit, and the import is
    // existing-only for the generation this request authorized (#966).
    const result = await vault.importKey(tenantId, agentId, privateKey, session.chain, {
      // Existing-only, two requests (#966). The session was issued for one
      // agent generation; the row the vault locks and keeps locked through
      // the write must still show it. A modified or replaced agent, a missing
      // one, and a session issued before generations existed are a conflict.
      expectedGeneration: {
        kind: "existing",
        authorize: lockedRowIsAuthoritative(),
        sessionGeneration: session.agentGeneration,
      },
      withinUnit: (tx, outcome) =>
        appendRequiredAuditOnTransaction(tx, {
          tenantId,
          actorType: "user",
          actorId: c.get("userId") ?? c.get("authType") ?? null,
          action: "vault.key.import_encrypted",
          resourceType: "agent",
          resourceId: agentId,
          metadata: { chain: session.chain, walletAddress: outcome.walletAddress },
          ipAddress: c.req.header("x-forwarded-for") ?? null,
          userAgent: c.req.header("user-agent") ?? null,
          requestId: c.get("requestId") ?? null,
        }),
    });

    return c.json<ApiResponse<{ agentId: string; walletAddress: string; chain: string }>>({
      ok: true,
      data: { agentId, walletAddress: result.walletAddress, chain: session.chain },
    });
  } catch (e: unknown) {
    if (e instanceof ProtectedAgentCustodyError) {
      // The row locked by the vault unit is protected: same refusal as the
      // unlocked precheck (rejectIfProtectedAgent).
      return c.json<ApiResponse & { code: "PROTECTED_AGENT_IMMUTABLE" }>(
        {
          ok: false,
          code: "PROTECTED_AGENT_IMMUTABLE",
          error: "Key import is forbidden for protected signer agents",
        },
        403,
      );
    }
    if (e instanceof AgentChangedError) {
      return c.json<ApiResponse & { code: "AGENT_GENERATION_CONFLICT" }>(
        {
          ok: false,
          code: "AGENT_GENERATION_CONFLICT",
          error: "Agent changed since the import session was issued; restart the import",
        },
        409,
      );
    }
    const requestId = c.get("requestId") || "unknown";
    console.error(
      `[${requestId}] Encrypted key import failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

vaultRoutes.post("/:agentId/import", async (c) => {
  if (!allowPrivateKeyImport() || !allowVaultPrivateKeyImport()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Private key import is disabled. Set STEWARD_ALLOW_PRIVATE_KEY_IMPORT=true and STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT=true only for audited break-glass operations.",
      },
      403,
    );
  }

  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key import requires tenant-level authentication" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");

  if (!hasTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key import requires tenant admin session authentication" },
      403,
    );
  }
  const mfaPolicy = await readTenantMfaPolicy(tenantId);
  if (tenantMfaDisabledFor(mfaPolicy, "keyImport")) {
    return c.json<ApiResponse>(
      { ok: false, error: "Private key import is disabled by tenant MFA policy" },
      403,
    );
  }
  if (!(await hasRecentTenantSessionMfa(c, tenantId, "keyImport"))) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key import requires a recent MFA step-up session" },
      403,
    );
  }

  if (!isValidAgentId(agentId)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Invalid agent id — must be 1-128 alphanumeric characters (plus _ - . :)",
      },
      400,
    );
  }
  // Early refusal only. The authoritative existence and posture decision is
  // made on the row the vault unit locks (#966); nothing read here is bound.
  const agent = await ensureAgentForTenant(tenantId, agentId);
  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }

  const body = await safeJsonParse<{
    privateKey: string;
    chain: "evm" | "solana";
  }>(c);
  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  if (!isNonEmptyString(body.privateKey)) {
    return c.json<ApiResponse>({ ok: false, error: "privateKey is required" }, 400);
  }

  if (body.chain !== "evm" && body.chain !== "solana") {
    return c.json<ApiResponse>({ ok: false, error: "chain must be 'evm' or 'solana'" }, 400);
  }

  try {
    await commitPreflightAudit(
      {
        tenantId,
        actorType: "user",
        actorId: c.get("userId") ?? c.get("authType") ?? null,
        action: "vault.key.import.authorized",
        resourceType: "agent",
        resourceId: agentId,
        metadata: { chain: body.chain },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      },
      { authType: c.get("authType"), userId: c.get("userId") },
    );
    // Attempt evidence commits independently; the key mutation and its
    // completion audit share the vault's ordered unit, and the import is
    // existing-only for the generation this request authorized (#966).
    const result = await vault.importKey(tenantId, agentId, body.privateKey, body.chain, {
      // Existing-only, locked-first (#966): this single request names its
      // target by tenant and agent id and has no earlier incarnation to
      // preserve, so the row the vault locks and keeps locked through the
      // write is the authority. Missing there is 404, protected there is 403.
      expectedGeneration: { kind: "existing", authorize: lockedRowIsAuthoritative() },
      withinUnit: (tx, outcome) =>
        appendRequiredAuditOnTransaction(tx, {
          tenantId,
          actorType: "user",
          actorId: c.get("userId") ?? c.get("authType") ?? null,
          action: "vault.key.import",
          resourceType: "agent",
          resourceId: agentId,
          metadata: { chain: body.chain, walletAddress: outcome.walletAddress },
          ipAddress: c.req.header("x-forwarded-for") ?? null,
          userAgent: c.req.header("user-agent") ?? null,
          requestId: c.get("requestId") ?? null,
        }),
    });

    return c.json<ApiResponse<{ agentId: string; walletAddress: string; chain: string }>>({
      ok: true,
      data: { agentId, walletAddress: result.walletAddress, chain: body.chain },
    });
  } catch (e: unknown) {
    if (e instanceof ProtectedAgentCustodyError) {
      // The row locked by the vault unit is protected: same refusal as the
      // unlocked precheck (rejectIfProtectedAgent).
      return c.json<ApiResponse & { code: "PROTECTED_AGENT_IMMUTABLE" }>(
        {
          ok: false,
          code: "PROTECTED_AGENT_IMMUTABLE",
          error: "Key import is forbidden for protected signer agents",
        },
        403,
      );
    }
    if (e instanceof AgentChangedError) {
      // Locked-first: the only way this single request raises it is a target
      // that no longer exists under the lock.
      return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
    }
    const requestId = c.get("requestId") || "unknown";
    console.error(
      `[${requestId}] Key import failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});

// ─── Key Export ──────────────────────────────────────────────────────────

vaultRoutes.post("/:agentId/export", async (c) => {
  if (!allowPrivateKeyExport() || !allowVaultPrivateKeyExport()) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Private key export is disabled. Set STEWARD_ALLOW_KEY_EXPORT=true, STEWARD_ALLOW_PRIVATE_KEY_EXPORT=true, and STEWARD_ALLOW_VAULT_PRIVATE_KEY_EXPORT=true only for audited break-glass operations.",
      },
      403,
    );
  }

  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key export requires tenant-level authentication" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const agentId = c.req.param("agentId");

  if (!hasTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key export requires tenant admin session authentication" },
      403,
    );
  }
  const mfaPolicy = await readTenantMfaPolicy(tenantId);
  if (tenantMfaDisabledFor(mfaPolicy, "keyExport")) {
    return c.json<ApiResponse>(
      { ok: false, error: "Private key export is disabled by tenant MFA policy" },
      403,
    );
  }
  if (!(await hasRecentTenantSessionMfa(c, tenantId, "keyExport"))) {
    return c.json<ApiResponse>(
      { ok: false, error: "Key export requires a recent MFA step-up session" },
      403,
    );
  }
  const body = await safeJsonParse(c);
  const plaintextGateError = plaintextKeyExportResponseGateError(body);
  if (plaintextGateError) {
    return c.json<ApiResponse>({ ok: false, error: plaintextGateError }, 403);
  }

  const agent = await ensureAgentForTenant(tenantId, agentId);

  if (!agent) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  const protectedBlock = await rejectIfProtectedAgent(c, tenantId, agentId, "Private key export");
  if (protectedBlock) return protectedBlock;

  try {
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.private_key_export.authorized",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: { breakGlass: true },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    });
    const keys = await vault.exportPrivateKey(tenantId, agentId, {
      breakGlass: true,
      actorId: c.get("userId") ?? c.get("authType") ?? "unknown",
      reason: "tenant-admin break-glass export",
    });
    const exportedFamilies = [
      keys.evm ? "evm" : null,
      keys.solana ? "solana" : null,
      keys.bitcoin && keys.bitcoin.length > 0 ? "bitcoin" : null,
    ].filter((family): family is string => Boolean(family));
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "vault.private_key_export.succeeded",
      resourceType: "wallet",
      resourceId: agentId,
      metadata: {
        breakGlass: true,
        chainFamilies: exportedFamilies,
        bitcoinWalletCount: keys.bitcoin?.length ?? 0,
      },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    });
    dispatchWebhook(tenantId, agentId, "private_key.exported", {
      agentId,
      breakGlass: true,
    });

    c.header("Cache-Control", "no-store, max-age=0");
    c.header("Pragma", "no-cache");
    c.header("Expires", "0");
    return c.json<
      ApiResponse<
        ExportPrivateKeyResult & {
          warning: string;
        }
      >
    >({
      ok: true,
      data: {
        ...keys,
        warning: "This key controls real funds. Store securely.",
      },
    });
  } catch (e: unknown) {
    const requestId = c.get("requestId") || "unknown";
    console.error(
      `[${requestId}] Key export failed for agent ${agentId}`,
      redactedThrownDiagnostics(e),
    );
    return c.json<ApiResponse>({ ok: false, error: sanitizeErrorMessage(e) }, 500);
  }
});
