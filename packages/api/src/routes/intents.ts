/**
 * Privy-style generic intent routes.
 *
 * Mount: app.route("/intents", intentRoutes)
 */

import {
  LockClass,
  lockAgentAuthorities,
  lockTenantDeletionFence,
  noteRowLock,
  runInRequestLockOrderScope,
  tenants,
  toPersistedPolicyRule,
  users,
  userTenants,
  withOrderedAuditedTransaction,
  withOrderedMutation,
} from "@stwd/db";
import { type PolicyRule, redactedThrownDiagnostics } from "@stwd/shared";
import { ExternalBroadcastOutcomeUnknownError } from "@stwd/vault";
import { and, desc, eq, inArray, type SQL, sql } from "drizzle-orm";
import { type Context, Hono } from "hono";
import { enforceRateLimit, recordVaultSpend } from "../middleware/redis-enforcement";
import { type ActorType, writeAuditEvent } from "../services/audit";
import {
  type ApiResponse,
  type AppVariables,
  agentKeyQuorums,
  agentSigners,
  agents,
  db,
  getConditionSetReferenceValidationError,
  getPolicySet,
  getTransactionStats,
  intents,
  loadConditionSetsForPolicies,
  policies,
  policyEngine,
  priceOracle,
  redactRpcMessage,
  requireTenantLevel,
  safeJsonParse,
  sanitizeErrorMessage,
  toPolicyRule,
  transactions,
  vault,
  withIndependentAuthenticatedTenantDatabase,
} from "../services/context";
import { isRuntimeVaultRpcMethodAllowed } from "../services/custody-runtime";
import { redactSignedTransactions, toIntentResponse } from "../services/intent-response";
import { getPolicyRulesValidationError } from "../services/policy-validation";
import { isRecentMfaTimestamp } from "../services/recent-mfa";
import { dispatchWebhook, enqueueWebhookDurablyWithinTx } from "../services/webhook-dispatch";

export const intentRoutes = new Hono<{ Variables: AppVariables }>();
// Lock-order checker under request scope (#966): outside production every
// request on this router is one transaction for the order assertion, so an
// audit append followed by an earlier-class lock throws in mounted tests.
intentRoutes.use("*", (_c, next) => runInRequestLockOrderScope(next));

const INTENT_STATUSES = new Set([
  "pending",
  "authorized",
  "executing",
  "executed",
  "failed",
  "rejected",
  "canceled",
  "expired",
]);
const INTENT_TYPES = new Set([
  "rpc",
  "transfer",
  "wallet_update",
  "policy_update",
  "policy_rule_create",
  "policy_rule_delete",
  "policy_rule_update",
  "quorum_update",
  "wallet_action",
]);
const HUMAN_APPROVER_INTENT_TYPES = new Set([
  "wallet_update",
  "policy_update",
  "policy_rule_create",
  "policy_rule_delete",
  "policy_rule_update",
  "quorum_update",
]);
const MAX_INTENT_LIST_LIMIT = 200;
const MAX_INTENT_PAYLOAD_BYTES = 32_768;
const MAX_AUTHORIZATION_DETAILS = 50;
const MAX_AGENT_KEY_QUORUM_MEMBERS = 32;
const MAX_AGENT_SIGNER_PERMISSIONS = 32;
const MAX_AGENT_SIGNER_METADATA_BYTES = 8_192;
const DEFAULT_INTENT_TTL_SECONDS = 24 * 60 * 60;
const MAX_INTENT_TTL_SECONDS = 7 * 24 * 60 * 60;
const AGENT_KEY_QUORUM_STATUSES = new Set(["active", "paused", "revoked"]);
const MAX_UINT256_DECIMAL =
  "115792089237316195423570985008687907853269984665640564039457584007913129639935";
const MAX_UINT256_DECIMAL_DIGITS = 78;

type IntentHttpStatus = 400 | 403 | 404 | 409 | 429 | 500 | 502;
type IntentSignRequest = {
  tenantId: string;
  agentId: string;
  to: string;
  value: string;
  data?: string;
  chainId: number;
  nonce?: number;
  gasLimit?: string;
  broadcast?: boolean;
};

type IntentSendCall = {
  to: string;
  value: string;
  data?: string;
};

type IntentAuthorizationBaseline = {
  kind: "policy-set" | "quorum";
  hash: string;
};

type IntentExecutionRecoveryEnvelope = {
  recoveryVersion: 1;
  state: "reserved" | "completed" | "outcome_unknown";
  reservationId: string;
  intentVersion: string;
  intentDigest: string;
  executionDigest: string;
  authorizationBaseline: IntentAuthorizationBaseline | null;
  reservedBy: string;
  reservedActorType: ActorType;
  requestId: string | null;
  reservedAt: string;
  result?: Record<string, unknown>;
  resultDigest?: string;
  outcomeReason?: string;
  outcomeHash?: string | null;
  outcomeDigest?: string;
};

const AUTHORIZATION_BASELINE_KEY = "__authorizationBaseline";

function requireHumanIntentApprover(c: Context<{ Variables: AppVariables }>): boolean {
  const role = c.get("tenantRole");
  return (
    (c.get("authType") === "session-jwt" || c.get("authType") === "dashboard-jwt") &&
    Boolean(c.get("userId")) &&
    (role === "owner" || role === "admin")
  );
}

async function hasCurrentTenantReviewerMembership(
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

function hasRecentSessionMfa(c: Context<{ Variables: AppVariables }>, maxAgeMs = 5 * 60_000) {
  return isRecentMfaTimestamp(c.get("sessionMfaVerifiedAt"), maxAgeMs);
}

function parseListLimit(value: string | undefined): number | null {
  if (!value) return 50;
  if (!/^\d+$/.test(value)) return null;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_INTENT_LIST_LIMIT) return null;
  return parsed;
}

function parseListOffset(value: string | undefined): number | null {
  if (!value) return 0;
  if (!/^\d+$/.test(value)) return null;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 100_000) return null;
  return parsed;
}

function normalizeOptionalText(value: unknown, field: string, maxLength: number): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || !value.trim()) throw new Error(`${field} must be a string`);
  const normalized = value.trim();
  if (normalized.length > maxLength) throw new Error(`${field} is too long`);
  return normalized;
}

function normalizeIntentType(value: unknown): string {
  const intentType = normalizeOptionalText(value, "intentType", 64)?.toLowerCase();
  if (!intentType) throw new Error("intentType is required");
  if (!INTENT_TYPES.has(intentType)) {
    throw new Error(`intentType must be one of: ${[...INTENT_TYPES].join(", ")}`);
  }
  return intentType;
}

function normalizeJsonObject(value: unknown, field: string, fallback: Record<string, unknown>) {
  if (value === undefined) return fallback;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${field} must be an object`);
  }
  if (JSON.stringify(value).length > MAX_INTENT_PAYLOAD_BYTES) {
    throw new Error(`${field} is too large`);
  }
  return value as Record<string, unknown>;
}

async function parseOptionalJsonObjectBody(
  c: Context<{ Variables: AppVariables }>,
): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; error: string }> {
  const raw = await c.req.text();
  if (!raw.trim()) return { ok: true, body: {} };
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: "Request body must be a JSON object" };
    }
    return { ok: true, body: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, error: "Malformed JSON request body" };
  }
}

function normalizeAuthorizationDetails(value: unknown): Array<Record<string, unknown>> {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error("authorizationDetails must be an array");
  if (value.length > MAX_AUTHORIZATION_DETAILS) {
    throw new Error(`authorizationDetails cannot exceed ${MAX_AUTHORIZATION_DETAILS} entries`);
  }
  for (const detail of value) {
    if (!detail || typeof detail !== "object" || Array.isArray(detail)) {
      throw new Error("authorizationDetails entries must be objects");
    }
  }
  if (JSON.stringify(value).length > MAX_INTENT_PAYLOAD_BYTES) {
    throw new Error("authorizationDetails is too large");
  }
  return value as Array<Record<string, unknown>>;
}

function hasAuthorizationRequirements(value: unknown): boolean {
  return Array.isArray(value) && value.length > 0;
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (!value || typeof value !== "object") return JSON.stringify(value);
  const entries = Object.entries(value as Record<string, unknown>).sort(([left], [right]) =>
    left.localeCompare(right),
  );
  return `{${entries.map(([key, nested]) => `${JSON.stringify(key)}:${stableJson(nested)}`).join(",")}}`;
}

async function hashStableJson(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(stableJson(value)));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function payloadWithoutAuthorizationBaseline(payload: Record<string, unknown>) {
  const { [AUTHORIZATION_BASELINE_KEY]: _baseline, ...rest } = payload;
  return rest;
}

function intentNotExpiredPredicate() {
  // Keep the parentheses: drizzle's and() does not wrap each element, so an
  // unparenthesized OR here would bind looser than the id/tenant/status
  // guards and match every intent with a future expiry.
  return sql`(${intents.expiresAt} is null or ${intents.expiresAt} > now())`;
}

function normalizeIntentExpiry(value: unknown, ttlSeconds: unknown): Date | null {
  const now = Date.now();
  if (ttlSeconds !== undefined) {
    if (!Number.isSafeInteger(ttlSeconds) || Number(ttlSeconds) < 1) {
      throw new Error("ttlSeconds must be a positive integer");
    }
    if (Number(ttlSeconds) > MAX_INTENT_TTL_SECONDS) {
      throw new Error(`ttlSeconds cannot exceed ${MAX_INTENT_TTL_SECONDS}`);
    }
    return new Date(now + Number(ttlSeconds) * 1000);
  }
  if (value === undefined || value === null || value === "") {
    return new Date(now + DEFAULT_INTENT_TTL_SECONDS * 1000);
  }
  if (typeof value !== "string") throw new Error("expiresAt must be an ISO timestamp");
  const expiresAt = new Date(value);
  if (!Number.isFinite(expiresAt.getTime())) throw new Error("expiresAt must be an ISO timestamp");
  if (expiresAt.getTime() <= now) throw new Error("expiresAt must be in the future");
  if (expiresAt.getTime() > now + MAX_INTENT_TTL_SECONDS * 1000) {
    throw new Error(
      `expiresAt cannot be more than ${MAX_INTENT_TTL_SECONDS} seconds in the future`,
    );
  }
  return expiresAt;
}

function isEvmAddress(value: unknown): value is string {
  return typeof value === "string" && /^0x[a-fA-F0-9]{40}$/.test(value);
}

function isHex(value: unknown): value is `0x${string}` {
  return typeof value === "string" && /^0x(?:[0-9a-fA-F]{2})*$/.test(value);
}

function hasContractCalldata(data: string | undefined): boolean {
  return Boolean(data && data !== "0x");
}

function hasEnabledContractAllowlistPolicy(policySet: PolicyRule[]): boolean {
  return policySet.some((policy) => policy.enabled && policy.type === "contract-allowlist");
}

function isUint256DecimalString(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return false;
  const normalized = value.replace(/^0+/, "") || "0";
  if (normalized.length > MAX_UINT256_DECIMAL_DIGITS) return false;
  return normalized.length < MAX_UINT256_DECIMAL_DIGITS || normalized <= MAX_UINT256_DECIMAL;
}

function normalizeChainId(value: unknown): number {
  if (!Number.isSafeInteger(value) || Number(value) <= 0) {
    throw new Error("chainId must be a positive integer");
  }
  return Number(value);
}

function normalizeRequiredText(value: unknown, field: string, maxLength: number): string {
  const normalized = normalizeOptionalText(value, field, maxLength);
  if (!normalized) throw new Error(`${field} is required`);
  return normalized;
}

function isValidPolicyRuleId(value: string): boolean {
  return /^[A-Za-z0-9_.:-]{1,64}$/.test(value);
}

function normalizePolicyRuleInput(value: unknown): PolicyRule {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Policy rule must be an object");
  }
  const raw = value as Record<string, unknown>;
  const id = typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : crypto.randomUUID();
  if (!isValidPolicyRuleId(id)) {
    throw new Error("Policy rule id must be 1-64 characters using letters, numbers, _, -, ., or :");
  }
  return {
    id,
    type: raw.type as PolicyRule["type"],
    enabled: raw.enabled === undefined ? true : (raw.enabled as boolean),
    config: raw.config as Record<string, unknown>,
  };
}

function normalizePolicyRulePatch(existing: PolicyRule, value: unknown): PolicyRule {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Policy rule update must be an object");
  }
  const raw = value as Record<string, unknown>;
  if (raw.id !== undefined && raw.id !== existing.id) {
    throw new Error("Policy rule id cannot be changed");
  }
  return {
    ...existing,
    type: raw.type === undefined ? existing.type : (raw.type as PolicyRule["type"]),
    enabled: raw.enabled === undefined ? existing.enabled : (raw.enabled as boolean),
    config: raw.config === undefined ? existing.config : (raw.config as Record<string, unknown>),
  };
}

function normalizeSignerPermissions(value: unknown): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error("permissions must be an array of strings");
  if (value.length > MAX_AGENT_SIGNER_PERMISSIONS) {
    throw new Error(`permissions cannot contain more than ${MAX_AGENT_SIGNER_PERMISSIONS} entries`);
  }
  return [
    ...new Set(
      value.map((permission) => {
        if (typeof permission !== "string" || !permission.trim()) {
          throw new Error("permissions must be non-empty strings");
        }
        const normalized = permission.trim();
        if (normalized.length > 128)
          throw new Error("permissions entries must be 128 chars or less");
        return normalized;
      }),
    ),
  ];
}

function normalizeSignerMetadata(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("metadata must be an object");
  }
  if (JSON.stringify(value).length > MAX_AGENT_SIGNER_METADATA_BYTES) {
    throw new Error(`metadata cannot exceed ${MAX_AGENT_SIGNER_METADATA_BYTES} bytes`);
  }
  return value as Record<string, unknown>;
}

function normalizeQuorumMemberSignerIds(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error("memberSignerIds must be a non-empty array");
  }
  if (value.length > MAX_AGENT_KEY_QUORUM_MEMBERS) {
    throw new Error(`memberSignerIds cannot contain more than ${MAX_AGENT_KEY_QUORUM_MEMBERS}`);
  }
  return [
    ...new Set(
      value.map((id) => {
        if (typeof id !== "string" || !id.trim()) {
          throw new Error("memberSignerIds must contain non-empty strings");
        }
        return id.trim();
      }),
    ),
  ];
}

function normalizeQuorumThreshold(value: unknown, memberCount: number): number {
  if (!Number.isSafeInteger(value) || Number(value) < 1) {
    throw new Error("threshold must be a positive integer");
  }
  const threshold = Number(value);
  if (threshold > memberCount) throw new Error("threshold cannot exceed member count");
  return threshold;
}

async function validateQuorumMembers(
  tenantId: string,
  agentId: string,
  memberSignerIds: string[],
): Promise<string | null> {
  const rows = await db
    .select({ id: agentSigners.id, status: agentSigners.status })
    .from(agentSigners)
    .where(and(eq(agentSigners.tenantId, tenantId), eq(agentSigners.agentId, agentId)));
  const byId = new Map(rows.map((row) => [row.id, row.status]));
  for (const id of memberSignerIds) {
    const status = byId.get(id);
    if (!status) return `memberSignerIds contains unknown signer ${id}`;
    if (status !== "active") return `memberSignerIds contains inactive signer ${id}`;
  }
  return null;
}

function toAgentKeyQuorumResponse(row: typeof agentKeyQuorums.$inferSelect) {
  return {
    id: row.id,
    tenantId: row.tenantId,
    agentId: row.agentId,
    name: row.name,
    threshold: row.threshold,
    memberSignerIds: row.memberSignerIds,
    permissions: row.permissions,
    metadata: row.metadata,
    status: row.status,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function normalizeTransferIntentPayload(row: typeof intents.$inferSelect): IntentSignRequest & {
  referenceId?: string;
} {
  const payload =
    row.intentType === "wallet_action" &&
    row.payload.action === "transfer" &&
    row.payload.transfer &&
    typeof row.payload.transfer === "object" &&
    !Array.isArray(row.payload.transfer)
      ? (row.payload.transfer as Record<string, unknown>)
      : row.payload;
  const value = typeof payload.value === "string" ? payload.value : payload.amountWei;
  const referenceId = normalizeOptionalText(
    payload.referenceId ?? payload.reference_id,
    "referenceId",
    128,
  );
  if (!isEvmAddress(payload.to))
    throw new IntentExecutionError("transfer.to must be an EVM address");
  if (!isUint256DecimalString(value)) {
    throw new IntentExecutionError("transfer value must be a uint256 wei string");
  }
  if (payload.data !== undefined && !isHex(payload.data)) {
    throw new IntentExecutionError("transfer.data must be hex");
  }
  if (payload.data && payload.data !== "0x") {
    throw new IntentExecutionError(
      "Contract-call transfer intent execution is disabled until selector policies are enforced",
      403,
    );
  }
  return {
    tenantId: row.tenantId,
    agentId: intentAgentId(row),
    to: payload.to,
    value,
    data: payload.data === "0x" ? undefined : payload.data,
    chainId: normalizeChainId(payload.chainId),
    nonce:
      payload.nonce === undefined
        ? undefined
        : Number.isSafeInteger(payload.nonce) && Number(payload.nonce) >= 0
          ? Number(payload.nonce)
          : (() => {
              throw new IntentExecutionError("transfer.nonce must be a non-negative integer");
            })(),
    gasLimit:
      payload.gasLimit === undefined
        ? undefined
        : isUint256DecimalString(payload.gasLimit)
          ? payload.gasLimit
          : (() => {
              throw new IntentExecutionError("transfer.gasLimit must be a uint256 decimal string");
            })(),
    broadcast: payload.broadcast !== false,
    ...(referenceId ? { referenceId } : {}),
  };
}

function normalizeSendCallsIntentPayload(row: typeof intents.$inferSelect): {
  tenantId: string;
  agentId: string;
  calls: IntentSendCall[];
  chainId: number;
  broadcast: boolean;
  totalValue: string;
  referenceId?: string;
} {
  const payload =
    row.intentType === "wallet_action" &&
    row.payload.action === "send_calls" &&
    row.payload.sendCalls &&
    typeof row.payload.sendCalls === "object" &&
    !Array.isArray(row.payload.sendCalls)
      ? (row.payload.sendCalls as Record<string, unknown>)
      : row.payload;
  if (!Array.isArray(payload.calls) || payload.calls.length === 0) {
    throw new IntentExecutionError("send_calls.calls must be a non-empty array");
  }
  if (payload.calls.length > 25) {
    throw new IntentExecutionError("send_calls.calls must contain at most 25 entries");
  }
  const chainId = normalizeChainId(payload.chainId);
  const referenceId = normalizeOptionalText(
    payload.referenceId ?? payload.reference_id,
    "referenceId",
    128,
  );
  let totalValue = 0n;
  const calls = payload.calls.map((rawCall, index) => {
    if (!rawCall || typeof rawCall !== "object" || Array.isArray(rawCall)) {
      throw new IntentExecutionError(`send_calls.calls[${index}] must be an object`);
    }
    const call = rawCall as Record<string, unknown>;
    const value = call.value === undefined ? "0" : call.value;
    if (!isEvmAddress(call.to)) {
      throw new IntentExecutionError(`send_calls.calls[${index}].to must be an EVM address`);
    }
    if (!isUint256DecimalString(value)) {
      throw new IntentExecutionError(
        `send_calls.calls[${index}].value must be a uint256 wei string`,
      );
    }
    if (call.data !== undefined && !isHex(call.data)) {
      throw new IntentExecutionError(`send_calls.calls[${index}].data must be hex`);
    }
    totalValue += BigInt(value);
    return {
      to: call.to,
      value,
      data: call.data === "0x" || call.data === undefined ? undefined : call.data,
    };
  });
  return {
    tenantId: row.tenantId,
    agentId: intentAgentId(row),
    calls,
    chainId,
    broadcast: payload.broadcast !== false,
    totalValue: totalValue.toString(),
    ...(referenceId ? { referenceId } : {}),
  };
}

async function executeTransferIntent(row: typeof intents.$inferSelect) {
  const request = normalizeTransferIntentPayload(row);
  const policySet = await getPolicySet(row.tenantId, request.agentId);
  const conditionSets = await loadConditionSetsForPolicies(row.tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(request.agentId, policySet);
  if (!rateLimitResult.allowed) {
    throw new IntentExecutionError(rateLimitResult.reason || "Rate limit exceeded", 429);
  }

  return withAgentSpendLock(request.agentId, async () => {
    const stats = await getTransactionStats(request.agentId, request.chainId);
    const evaluation = await policyEngine.evaluate(policySet, {
      request,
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
    if (!evaluation.approved && !evaluation.requiresManualApproval) {
      throw new IntentExecutionError("Transfer rejected by policy", 403);
    }

    const txId = row.id;
    let completedResult: Record<string, unknown> | null = null;
    try {
      const signed = await vault.signTransaction(request, {
        txId,
        policyResults: evaluation.results,
        status: request.broadcast === false ? "signed" : "broadcast",
      });
      completedResult = {
        handler: row.intentType === "wallet_action" ? "wallet_action.transfer" : "transfer",
        actionId: txId,
        status: request.broadcast === false ? "signed" : "broadcast",
        chainId: request.chainId,
        to: request.to,
        value: request.value,
        policyResults: evaluation.results,
        ...(request.broadcast === false ? { signedTx: signed } : { txHash: signed }),
      };
      await db
        .update(transactions)
        .set({
          actionType: "transfer",
          actionPayload: {
            type: "transfer",
            token: "native",
            broadcast: request.broadcast !== false,
            ...(request.referenceId ? { referenceId: request.referenceId } : {}),
            sourceIntentId: row.id,
          },
        })
        .where(eq(transactions.id, txId));
      if (request.broadcast !== false) {
        recordVaultSpend(request.agentId, row.tenantId, request.value, request.chainId).catch(
          (error) =>
            console.error(
              "[intents] Failed to record transfer intent spend",
              redactedThrownDiagnostics(error),
            ),
        );
      }
      return completedResult;
    } catch (error) {
      if (completedResult) {
        console.error(
          "[intents] Post-transfer intent bookkeeping failed after signing",
          redactedThrownDiagnostics(error),
        );
        return completedResult;
      }
      if (error instanceof ExternalBroadcastOutcomeUnknownError) throw error;
      // A signer/broadcast failure may follow external acceptance. The durable
      // execution reservation owns classification; never emit a definite
      // failure effect from inside the still-uncommitted execution unit.
      throw new IntentExecutionError("Transfer execution failed", 502);
    }
  });
}

async function executeSendCallsIntent(row: typeof intents.$inferSelect) {
  const request = normalizeSendCallsIntentPayload(row);
  if (request.broadcast) {
    throw new IntentExecutionError(
      "Broadcasted send_calls intent execution is disabled until idempotent batch nonce tracking is implemented",
      403,
    );
  }
  const policySet = await getPolicySet(row.tenantId, request.agentId);
  if (
    request.calls.some((call) => hasContractCalldata(call.data)) &&
    !hasEnabledContractAllowlistPolicy(policySet)
  ) {
    throw new IntentExecutionError(
      "Contract-call send_calls intent execution requires an enabled contract-allowlist policy",
      403,
    );
  }
  const conditionSets = await loadConditionSetsForPolicies(row.tenantId, policySet);
  const rateLimitResult = await enforceRateLimit(request.agentId, policySet);
  if (!rateLimitResult.allowed) {
    throw new IntentExecutionError(rateLimitResult.reason || "Rate limit exceeded", 429);
  }

  return withAgentSpendLock(request.agentId, async () => {
    const stats = await getTransactionStats(request.agentId, request.chainId);
    let runningSpentToday = BigInt(stats.spentToday);
    let runningSpentThisWeek = BigInt(stats.spentThisWeek);
    const evaluations = [];
    for (const call of request.calls) {
      const signRequest: IntentSignRequest = {
        tenantId: row.tenantId,
        agentId: request.agentId,
        to: call.to,
        value: call.value,
        data: call.data,
        chainId: request.chainId,
        broadcast: request.broadcast,
      };
      evaluations.push(
        await policyEngine.evaluate(policySet, {
          request: signRequest,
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

    const hardRejected = evaluations.some(
      (evaluation) => !evaluation.approved && !evaluation.requiresManualApproval,
    );
    const policyResults = evaluations.flatMap((evaluation, index) =>
      evaluation.results.map((result) => ({ ...result, callIndex: index })),
    );
    if (hardRejected) {
      throw new IntentExecutionError("Batch calls rejected by policy", 403);
    }

    const signedCalls = [];
    try {
      for (const [index, call] of request.calls.entries()) {
        const txId = `${row.id}:${index}`;
        const signed = await vault.signTransaction(
          {
            tenantId: row.tenantId,
            agentId: request.agentId,
            to: call.to,
            value: call.value,
            data: call.data,
            chainId: request.chainId,
            broadcast: request.broadcast,
          },
          {
            txId,
            policyResults: policyResults.filter((result) => result.callIndex === index),
            status: request.broadcast === false ? "signed" : "broadcast",
          },
        );
        await db
          .update(transactions)
          .set({
            actionType: "send_calls",
            actionPayload: {
              type: "send_calls",
              parentIntentId: row.id,
              callIndex: index,
              broadcast: request.broadcast,
              totalValue: request.totalValue,
              calls: request.calls,
              ...(request.referenceId ? { referenceId: request.referenceId } : {}),
            },
          })
          .where(eq(transactions.id, txId));
        signedCalls.push({
          txId,
          callIndex: index,
          to: call.to,
          value: call.value,
          ...(request.broadcast === false ? { signedTx: signed } : { txHash: signed }),
        });
      }
      if (request.broadcast) {
        recordVaultSpend(request.agentId, row.tenantId, request.totalValue, request.chainId).catch(
          (error) =>
            console.error(
              "[intents] Failed to record send-calls intent spend",
              redactedThrownDiagnostics(error),
            ),
        );
      }
      return {
        handler: "wallet_action.send_calls",
        actionId: row.id,
        status: request.broadcast ? "broadcast" : "signed",
        chainId: request.chainId,
        callCount: request.calls.length,
        totalValue: request.totalValue,
        policyResults,
        signedCalls,
      };
    } catch (_error) {
      // Do not publish a failure before the autonomous execution unit has
      // durably classified the outcome.
      throw new IntentExecutionError("Batch call execution failed", 502);
    }
  });
}

async function executeRpcIntent(row: typeof intents.$inferSelect) {
  const method = normalizeRequiredText(row.payload.method, "method", 128);
  if (!isRuntimeVaultRpcMethodAllowed(method)) {
    throw new IntentExecutionError("RPC method is not allowlisted", 403);
  }
  const request = {
    method,
    params: Array.isArray(row.payload.params) ? row.payload.params : undefined,
    chainId: normalizeChainId(row.payload.chainId),
  };
  try {
    const result = await vault.rpcPassthrough(request);
    return {
      handler: "rpc",
      method,
      chainId: request.chainId,
      result,
    };
  } catch (error) {
    throw new IntentExecutionError(
      redactRpcMessage(error instanceof Error ? error.message : "RPC intent execution failed"),
      502,
    );
  }
}

function actorId(c: Context<{ Variables: AppVariables }>): string {
  return c.get("userId") ?? `${c.get("authType") ?? "tenant"}:${c.get("tenantId")}`;
}

function actorType(c: Context<{ Variables: AppVariables }>): string {
  return c.get("userId") ? "user" : (c.get("authType") ?? "api");
}

function auditActorType(c: Context<{ Variables: AppVariables }>): ActorType {
  if (c.get("userId")) return "user";
  if (c.get("authType") === "agent-token") return "agent";
  if (c.get("authType") === "api-key") return "api-key";
  return "platform";
}

async function ensureIntentAgent(tenantId: string, agentId: string | null) {
  if (!agentId) return true;
  const [agent] = await db
    .select({ id: agents.id })
    .from(agents)
    .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)));
  return Boolean(agent);
}

async function policySetAuthorizationBaseline(
  tenantId: string,
  agentId: string,
): Promise<IntentAuthorizationBaseline> {
  const rows = await db.select().from(policies).where(eq(policies.agentId, agentId));
  const policySet =
    rows.length > 0 ? rows.map(toPolicyRule) : await getPolicySet(tenantId, agentId);
  const conditionSets = await loadConditionSetsForPolicies(tenantId, policySet);
  const normalizedConditionSets = Object.fromEntries(
    Object.entries(conditionSets)
      .map(([id, values]) => [id, [...values].sort()] as const)
      .sort(([left], [right]) => left.localeCompare(right)),
  );
  const normalized = rows
    .map((row) => ({
      id: row.id,
      type: row.type,
      enabled: row.enabled,
      config: row.config,
      updatedAt: row.updatedAt?.getTime?.() ?? null,
    }))
    .sort((left, right) => left.id.localeCompare(right.id));
  return {
    kind: "policy-set",
    hash: await hashStableJson({
      tenantId,
      agentId,
      policies:
        normalized.length > 0
          ? normalized
          : policySet
              .map((policy) => ({
                id: policy.id,
                type: policy.type,
                enabled: policy.enabled,
                config: policy.config,
              }))
              .sort((left, right) => left.id.localeCompare(right.id)),
      conditionSets: normalizedConditionSets,
    }),
  };
}

async function quorumAuthorizationBaseline(
  tenantId: string,
  agentId: string,
  quorumId: string | null,
  memberSignerIds?: string[],
): Promise<IntentAuthorizationBaseline> {
  const [row] = quorumId
    ? await db
        .select()
        .from(agentKeyQuorums)
        .where(
          and(
            eq(agentKeyQuorums.id, quorumId),
            eq(agentKeyQuorums.tenantId, tenantId),
            eq(agentKeyQuorums.agentId, agentId),
          ),
        )
    : [];
  const signerIds = [...new Set(memberSignerIds ?? row?.memberSignerIds ?? [])].sort();
  const signerRows =
    signerIds.length === 0
      ? []
      : await db
          .select()
          .from(agentSigners)
          .where(
            and(
              eq(agentSigners.tenantId, tenantId),
              eq(agentSigners.agentId, agentId),
              inArray(agentSigners.id, signerIds),
            ),
          );
  const signers = signerRows
    .map((signer) => ({
      id: signer.id,
      signerType: signer.signerType,
      subjectType: signer.subjectType,
      subjectId: signer.subjectId,
      address: signer.address,
      chainFamily: signer.chainFamily,
      permissions: signer.permissions,
      metadata: signer.metadata,
      status: signer.status,
      updatedAt: signer.updatedAt?.getTime?.() ?? null,
    }))
    .sort((left, right) => left.id.localeCompare(right.id));
  return {
    kind: "quorum",
    hash: await hashStableJson({
      tenantId,
      agentId,
      quorumId,
      quorum: row
        ? {
            id: row.id,
            name: row.name,
            threshold: row.threshold,
            memberSignerIds: row.memberSignerIds,
            permissions: row.permissions,
            metadata: row.metadata,
            status: row.status,
            updatedAt: row.updatedAt?.getTime?.() ?? null,
          }
        : null,
      signerIds,
      signers,
    }),
  };
}

async function buildIntentAuthorizationBaseline(
  row: typeof intents.$inferSelect,
): Promise<IntentAuthorizationBaseline | null> {
  const agentId = row.agentId;
  if (!agentId) return null;
  if (
    row.intentType === "policy_update" ||
    row.intentType === "policy_rule_create" ||
    row.intentType === "policy_rule_delete" ||
    row.intentType === "policy_rule_update" ||
    row.intentType === "transfer" ||
    (row.intentType === "wallet_action" &&
      (row.payload.action === "transfer" || row.payload.action === "send_calls"))
  ) {
    return policySetAuthorizationBaseline(row.tenantId, agentId);
  }
  if (row.intentType === "quorum_update") {
    const action = normalizeRequiredText(row.payload.action, "action", 32);
    if (action === "create") {
      return quorumAuthorizationBaseline(
        row.tenantId,
        agentId,
        null,
        normalizeQuorumMemberSignerIds(row.payload.memberSignerIds),
      );
    }
    const quorumId = normalizeRequiredText(
      row.payload.quorumId ?? row.payload.quorum_id,
      "quorumId",
      64,
    );
    const [quorum] = await db
      .select({ memberSignerIds: agentKeyQuorums.memberSignerIds })
      .from(agentKeyQuorums)
      .where(
        and(
          eq(agentKeyQuorums.id, quorumId),
          eq(agentKeyQuorums.tenantId, row.tenantId),
          eq(agentKeyQuorums.agentId, agentId),
        ),
      );
    const memberSignerIds =
      row.payload.memberSignerIds === undefined
        ? quorum?.memberSignerIds
        : normalizeQuorumMemberSignerIds(row.payload.memberSignerIds);
    return quorumAuthorizationBaseline(row.tenantId, agentId, quorumId, memberSignerIds);
  }
  return null;
}

function intentAuthorizationBaseline(
  row: typeof intents.$inferSelect,
): IntentAuthorizationBaseline | null {
  const baseline = row.payload[AUTHORIZATION_BASELINE_KEY];
  if (!baseline || typeof baseline !== "object" || Array.isArray(baseline)) return null;
  const value = baseline as Record<string, unknown>;
  if (
    (value.kind !== "policy-set" && value.kind !== "quorum") ||
    typeof value.hash !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.hash)
  ) {
    return null;
  }
  return { kind: value.kind, hash: value.hash };
}

async function payloadWithIntentAuthorizationBaseline(row: typeof intents.$inferSelect) {
  const payload = payloadWithoutAuthorizationBaseline(row.payload);
  const baseline = await buildIntentAuthorizationBaseline({ ...row, payload });
  return baseline ? { ...payload, [AUTHORIZATION_BASELINE_KEY]: baseline } : payload;
}

async function assertIntentAuthorizationBaselineCurrent(row: typeof intents.$inferSelect) {
  const authorizedBaseline = intentAuthorizationBaseline(row);
  if (!authorizedBaseline) return;
  const currentBaseline = await buildIntentAuthorizationBaseline({
    ...row,
    payload: payloadWithoutAuthorizationBaseline(row.payload),
  });
  if (
    !currentBaseline ||
    currentBaseline.kind !== authorizedBaseline.kind ||
    currentBaseline.hash !== authorizedBaseline.hash
  ) {
    throw new IntentExecutionError(
      "Intent authorized state is stale; recreate and reauthorize",
      409,
    );
  }
}

function parseIntentExecutionRecovery(value: unknown): IntentExecutionRecoveryEnvelope | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const candidate = value as Record<string, unknown>;
  if (
    candidate.recoveryVersion !== 1 ||
    (candidate.state !== "reserved" &&
      candidate.state !== "completed" &&
      candidate.state !== "outcome_unknown") ||
    typeof candidate.reservationId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      candidate.reservationId,
    ) ||
    typeof candidate.intentVersion !== "string" ||
    !Number.isFinite(Date.parse(candidate.intentVersion)) ||
    typeof candidate.intentDigest !== "string" ||
    !/^[a-f0-9]{64}$/.test(candidate.intentDigest) ||
    typeof candidate.executionDigest !== "string" ||
    !/^[a-f0-9]{64}$/.test(candidate.executionDigest) ||
    typeof candidate.reservedBy !== "string" ||
    candidate.reservedBy.length === 0 ||
    !["user", "agent", "api-key", "platform"].includes(String(candidate.reservedActorType)) ||
    typeof candidate.reservedAt !== "string" ||
    !Number.isFinite(Date.parse(candidate.reservedAt)) ||
    (candidate.requestId !== null && typeof candidate.requestId !== "string")
  ) {
    return null;
  }
  const baseline = candidate.authorizationBaseline;
  if (
    baseline !== null &&
    (!baseline ||
      typeof baseline !== "object" ||
      Array.isArray(baseline) ||
      ((baseline as Record<string, unknown>).kind !== "policy-set" &&
        (baseline as Record<string, unknown>).kind !== "quorum") ||
      typeof (baseline as Record<string, unknown>).hash !== "string" ||
      !/^[a-f0-9]{64}$/.test(String((baseline as Record<string, unknown>).hash)))
  ) {
    return null;
  }
  if (
    candidate.state === "completed" &&
    (!candidate.result ||
      typeof candidate.result !== "object" ||
      Array.isArray(candidate.result) ||
      typeof candidate.resultDigest !== "string" ||
      !/^[a-f0-9]{64}$/.test(candidate.resultDigest))
  ) {
    return null;
  }
  if (
    (candidate.state === "reserved" &&
      (candidate.result !== undefined ||
        candidate.resultDigest !== undefined ||
        candidate.outcomeReason !== undefined ||
        candidate.outcomeHash !== undefined ||
        candidate.outcomeDigest !== undefined)) ||
    (candidate.state === "completed" &&
      (candidate.outcomeReason !== undefined ||
        candidate.outcomeHash !== undefined ||
        candidate.outcomeDigest !== undefined)) ||
    (candidate.state === "outcome_unknown" &&
      (candidate.result !== undefined ||
        candidate.resultDigest !== undefined ||
        typeof candidate.outcomeReason !== "string" ||
        candidate.outcomeReason.length === 0 ||
        (candidate.outcomeHash !== null &&
          (typeof candidate.outcomeHash !== "string" ||
            !/^0x[0-9a-f]{64}$/i.test(candidate.outcomeHash))) ||
        typeof candidate.outcomeDigest !== "string" ||
        !/^[a-f0-9]{64}$/.test(candidate.outcomeDigest)))
  ) {
    return null;
  }
  return candidate as IntentExecutionRecoveryEnvelope;
}

async function intentExecutionBindingDigest(
  recovery: Omit<IntentExecutionRecoveryEnvelope, "executionDigest" | "state" | "result">,
): Promise<string> {
  return hashStableJson({
    domain: "steward.intent-execution-reservation.v1",
    recoveryVersion: recovery.recoveryVersion,
    reservationId: recovery.reservationId,
    intentVersion: recovery.intentVersion,
    intentDigest: recovery.intentDigest,
    authorizationBaseline: recovery.authorizationBaseline,
    reservedBy: recovery.reservedBy,
    reservedActorType: recovery.reservedActorType,
    requestId: recovery.requestId,
    reservedAt: recovery.reservedAt,
  });
}

async function intentExecutionDigest(
  row: typeof intents.$inferSelect,
  intentVersion = row.updatedAt.toISOString(),
): Promise<string> {
  const payload = {
    recoveryVersion: 1,
    intentVersion,
    id: row.id,
    tenantId: row.tenantId,
    agentId: row.agentId,
    intentType: row.intentType,
    resourceType: row.resourceType,
    resourceId: row.resourceId,
    authorizationDetails: row.authorizationDetails,
    payload: row.payload,
    authorizedBy: row.authorizedBy,
    authorizedAt: row.authorizedAt?.toISOString() ?? null,
    authorizationBaseline: intentAuthorizationBaseline(row),
  };
  return hashStableJson(payload);
}

async function assertIntentExecutionRecoveryBinding(
  row: typeof intents.$inferSelect,
  recovery: IntentExecutionRecoveryEnvelope,
): Promise<void> {
  const digest = await intentExecutionDigest(row, recovery.intentVersion);
  if (digest !== recovery.intentDigest) {
    throw new IntentExecutionError("Intent execution recovery binding is invalid", 409);
  }
  const baseline = intentAuthorizationBaseline(row);
  if (stableJson(baseline) !== stableJson(recovery.authorizationBaseline)) {
    throw new IntentExecutionError("Intent execution recovery baseline is invalid", 409);
  }
  const executionDigest = await intentExecutionBindingDigest(recovery);
  if (executionDigest !== recovery.executionDigest) {
    throw new IntentExecutionError("Intent execution recovery envelope is invalid", 409);
  }
  if (
    recovery.state === "completed" &&
    (await hashStableJson(recovery.result)) !== recovery.resultDigest
  ) {
    throw new IntentExecutionError("Intent execution recovery result is invalid", 409);
  }
  if (
    recovery.state === "outcome_unknown" &&
    (await hashStableJson({
      domain: "steward.intent-execution-outcome.v1",
      reservationId: recovery.reservationId,
      executionDigest: recovery.executionDigest,
      outcomeReason: recovery.outcomeReason,
      outcomeHash: recovery.outcomeHash,
    })) !== recovery.outcomeDigest
  ) {
    throw new IntentExecutionError("Intent execution recovery outcome is invalid", 409);
  }
}

function intentExecutionRecoveryCas(
  recovery: IntentExecutionRecoveryEnvelope,
  state: IntentExecutionRecoveryEnvelope["state"],
): SQL {
  const baseline = stableJson(recovery.authorizationBaseline);
  return sql`
    ${intents.executionResult}->>'recoveryVersion' = '1'
    and ${intents.executionResult}->>'state' = ${state}
    and ${intents.executionResult}->>'reservationId' = ${recovery.reservationId}
    and ${intents.executionResult}->>'intentVersion' = ${recovery.intentVersion}
    and ${intents.executionResult}->>'intentDigest' = ${recovery.intentDigest}
    and ${intents.executionResult}->>'executionDigest' = ${recovery.executionDigest}
    and ${intents.executionResult}->'authorizationBaseline' = ${baseline}::jsonb
    and ${intents.executionResult}->>'reservedBy' = ${recovery.reservedBy}
    and ${intents.executionResult}->>'reservedActorType' = ${recovery.reservedActorType}
    and ${intents.executionResult}->>'reservedAt' = ${recovery.reservedAt}
    and (
      (${recovery.requestId}::text is null and ${intents.executionResult}->'requestId' = 'null'::jsonb)
      or ${intents.executionResult}->>'requestId' = ${recovery.requestId}
    )
  `;
}

function tenantTransactionUserId(c: Context<{ Variables: AppVariables }>): string | undefined {
  const userId = c.get("userId");
  return userId &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId)
    ? userId
    : undefined;
}

function withIndependentIntentDatabase<T>(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  intentId: string,
  callback: () => Promise<T>,
): Promise<T> {
  return withIndependentAuthenticatedTenantDatabase(
    tenantId,
    c.get("authType") ?? "intent-execution",
    c.get("agentSubject") ?? c.get("userId") ?? intentId,
    callback,
    tenantTransactionUserId(c),
  );
}

async function writeIntentAudit(
  c: Context<{ Variables: AppVariables }>,
  action: string,
  intentId: string,
  metadata: Record<string, unknown>,
) {
  await writeAuditEvent({
    tenantId: c.get("tenantId"),
    actorType: auditActorType(c),
    actorId: actorId(c),
    action,
    resourceType: "intent",
    resourceId: intentId,
    metadata,
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  });
}

function dispatchIntentWebhook(
  tenantId: string,
  agentId: string | null,
  type:
    | "intent.created"
    | "intent.authorized"
    | "intent.executed"
    | "intent.failed"
    | "intent.rejected"
    | "intent.canceled"
    | "intent.expired",
  row: typeof intents.$inferSelect,
) {
  if (!agentId) return;
  dispatchWebhook(tenantId, agentId, type, {
    intent_id: row.id,
    wallet_id: agentId,
    action_type: row.intentType,
    status: row.status,
    resource_id: row.resourceId,
    authorization_details: row.authorizationDetails,
    execution_result: redactSignedTransactions(row.executionResult),
    rejection_reason: row.rejectionReason,
    cancellation_reason: row.cancellationReason,
    failure_reason: row.failureReason,
  });
}

async function enqueueIntentSuccessWebhooksWithinTx(
  tx: typeof db,
  tenantId: string,
  agentId: string | null,
  executionResult: Record<string, unknown>,
  row: typeof intents.$inferSelect,
) {
  if (!agentId) return;
  const keyPrefix = `intent:${row.id}:executed`;
  let predecessor:
    | {
        type: "wallet_action.transfer.succeeded" | "wallet_action.send_calls.succeeded";
        idempotencyKey: string;
      }
    | undefined;
  if (executionResult.handler === "wallet_action.transfer") {
    predecessor = {
      type: "wallet_action.transfer.succeeded",
      idempotencyKey: `${keyPrefix}:wallet_action.transfer.succeeded`,
    };
    await enqueueWebhookDurablyWithinTx(
      tx,
      tenantId,
      agentId,
      "wallet_action.transfer.succeeded",
      {
        actionId: executionResult.actionId,
        intent_id: executionResult.actionId,
        txHash: executionResult.txHash,
        signedTx: executionResult.signedTx ? "[redacted]" : undefined,
      },
      predecessor.idempotencyKey,
    );
  }
  if (executionResult.handler === "wallet_action.send_calls") {
    predecessor = {
      type: "wallet_action.send_calls.succeeded",
      idempotencyKey: `${keyPrefix}:wallet_action.send_calls.succeeded`,
    };
    await enqueueWebhookDurablyWithinTx(
      tx,
      tenantId,
      agentId,
      "wallet_action.send_calls.succeeded",
      {
        actionId: executionResult.actionId,
        intent_id: executionResult.actionId,
        signedCalls: redactSignedTransactions(executionResult.signedCalls),
      },
      predecessor.idempotencyKey,
    );
  }
  await enqueueWebhookDurablyWithinTx(
    tx,
    tenantId,
    agentId,
    "intent.executed",
    {
      intent_id: row.id,
      wallet_id: agentId,
      action_type: row.intentType,
      status: row.status,
      resource_id: row.resourceId,
      authorization_details: row.authorizationDetails,
      execution_result: redactSignedTransactions(row.executionResult),
      rejection_reason: row.rejectionReason,
      cancellation_reason: row.cancellationReason,
      failure_reason: row.failureReason,
    },
    `${keyPrefix}:intent.executed`,
    predecessor ? { predecessor } : undefined,
  );
}

/** The success outbox exactly as finalization runs it, for lock-order proofs. */
export const __enqueueIntentSuccessWebhooksForTests = enqueueIntentSuccessWebhooksWithinTx;

class IntentExecutionError extends Error {
  constructor(
    message: string,
    readonly status: IntentHttpStatus = 400,
  ) {
    super(message);
  }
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

function intentAgentId(row: typeof intents.$inferSelect): string {
  if (!row.agentId) throw new IntentExecutionError("Intent execution requires agentId");
  return row.agentId;
}

async function executeWalletUpdateIntent(row: typeof intents.$inferSelect) {
  const payload = row.payload;
  const updates: Partial<typeof agents.$inferInsert> = {};
  if (payload.name !== undefined || payload.displayName !== undefined) {
    updates.name = normalizeRequiredText(payload.name ?? payload.displayName, "name", 255);
  }
  if (payload.platformId !== undefined) {
    updates.platformId = normalizeOptionalText(payload.platformId, "platformId", 255);
  }
  if (payload.erc8004TokenId !== undefined) {
    updates.erc8004TokenId = normalizeOptionalText(payload.erc8004TokenId, "erc8004TokenId", 255);
  }

  if (Object.keys(updates).length === 0) {
    throw new IntentExecutionError(
      "wallet_update payload must include at least one updatable field",
    );
  }

  const [updated] = await db
    .update(agents)
    .set({ ...updates, updatedAt: new Date() })
    .where(and(eq(agents.id, intentAgentId(row)), eq(agents.tenantId, row.tenantId)))
    .returning();
  if (!updated) throw new IntentExecutionError("Agent not found", 404);
  return {
    handler: "wallet_update",
    agentId: updated.id,
    updatedFields: Object.keys(updates),
  };
}

async function executePolicyUpdateIntent(row: typeof intents.$inferSelect) {
  const agentId = intentAgentId(row);
  const payload = row.payload;
  const nextPolicies = payload.policies;
  if (!Array.isArray(nextPolicies)) {
    throw new IntentExecutionError("policy_update payload.policies must be an array");
  }
  if (nextPolicies.length === 0 && payload.allowClearAllPolicies !== true) {
    throw new IntentExecutionError(
      "policy_update clearing all policies requires allowClearAllPolicies=true",
      403,
    );
  }

  const policyValidationError = getPolicyRulesValidationError(nextPolicies);
  if (policyValidationError) throw new IntentExecutionError(policyValidationError);
  const conditionSetValidationError = await getConditionSetReferenceValidationError(
    row.tenantId,
    nextPolicies,
  );
  if (conditionSetValidationError) throw new IntentExecutionError(conditionSetValidationError);

  const storedPolicies = await db.transaction(async (tx) => {
    await tx.delete(policies).where(eq(policies.agentId, agentId));
    if (nextPolicies.length > 0) {
      const persistedPolicies = (nextPolicies as PolicyRule[]).map(toPersistedPolicyRule);
      await tx.insert(policies).values(
        persistedPolicies.map((policy) => ({
          id: policy.id || crypto.randomUUID(),
          agentId,
          type: policy.type,
          enabled: policy.enabled,
          config: policy.config,
        })),
      );
    }
    return tx.select().from(policies).where(eq(policies.agentId, agentId));
  });

  return {
    handler: "policy_update",
    agentId,
    policies: storedPolicies.map(toPolicyRule),
  };
}

async function executePolicyRuleUpdateIntent(row: typeof intents.$inferSelect) {
  const agentId = intentAgentId(row);
  const payload = row.payload;
  const action =
    row.intentType === "policy_rule_create"
      ? "create"
      : row.intentType === "policy_rule_delete"
        ? "delete"
        : normalizeRequiredText(payload.action, "action", 32);
  if (!["create", "update", "delete"].includes(action)) {
    throw new IntentExecutionError(
      "policy_rule_update payload.action must be create, update, or delete",
    );
  }

  const currentRows = await db.select().from(policies).where(eq(policies.agentId, agentId));
  if (action === "delete") {
    const ruleId = normalizeRequiredText(payload.ruleId ?? payload.rule_id, "ruleId", 64);
    const existing = currentRows.find((rule) => rule.id === ruleId);
    if (!existing) throw new IntentExecutionError("Policy rule not found", 404);
    if (currentRows.length === 1 && payload.allowDeleteLastPolicy !== true) {
      throw new IntentExecutionError(
        "Deleting the final policy rule requires allowDeleteLastPolicy=true",
        403,
      );
    }
    const [deleted] = await db
      .delete(policies)
      .where(and(eq(policies.agentId, agentId), eq(policies.id, ruleId)))
      .returning();
    return { handler: row.intentType, action, agentId, rule: toPolicyRule(deleted) };
  }

  let nextRule: PolicyRule;
  if (action === "create") {
    nextRule = normalizePolicyRuleInput(payload.rule);
    const [existingRuleId] = await db
      .select({ id: policies.id })
      .from(policies)
      .where(eq(policies.id, nextRule.id));
    if (existingRuleId) throw new IntentExecutionError("Policy rule id already exists", 409);
    const nextRules = [...currentRows.map(toPolicyRule), nextRule];
    const policyValidationError = getPolicyRulesValidationError(nextRules);
    if (policyValidationError) throw new IntentExecutionError(policyValidationError);
    const conditionSetValidationError = await getConditionSetReferenceValidationError(
      row.tenantId,
      nextRules,
    );
    if (conditionSetValidationError) throw new IntentExecutionError(conditionSetValidationError);
    const persistedRule = toPersistedPolicyRule(nextRule);
    await db.insert(policies).values({
      id: persistedRule.id,
      agentId,
      type: persistedRule.type,
      enabled: persistedRule.enabled,
      config: persistedRule.config,
    });
    return { handler: row.intentType, action, agentId, rule: nextRule };
  }

  const ruleId = normalizeRequiredText(payload.ruleId ?? payload.rule_id, "ruleId", 64);
  const existing = currentRows.find((rule) => rule.id === ruleId);
  if (!existing) throw new IntentExecutionError("Policy rule not found", 404);
  nextRule = normalizePolicyRulePatch(toPolicyRule(existing), payload.patch ?? payload.rule);
  const nextRules = currentRows.map((rule) => (rule.id === ruleId ? nextRule : toPolicyRule(rule)));
  const policyValidationError = getPolicyRulesValidationError(nextRules);
  if (policyValidationError) throw new IntentExecutionError(policyValidationError);
  const conditionSetValidationError = await getConditionSetReferenceValidationError(
    row.tenantId,
    nextRules,
  );
  if (conditionSetValidationError) throw new IntentExecutionError(conditionSetValidationError);

  const persistedRule = toPersistedPolicyRule(nextRule);
  const [updated] = await db
    .update(policies)
    .set({
      type: persistedRule.type,
      enabled: persistedRule.enabled,
      config: persistedRule.config,
      updatedAt: new Date(),
    })
    .where(and(eq(policies.agentId, agentId), eq(policies.id, ruleId)))
    .returning();
  if (!updated) throw new IntentExecutionError("Policy rule not found", 404);
  return { handler: row.intentType, action, agentId, rule: toPolicyRule(updated) };
}

async function executeQuorumUpdateIntent(row: typeof intents.$inferSelect) {
  const agentId = intentAgentId(row);
  const payload = row.payload;
  const action = normalizeRequiredText(payload.action, "action", 32);
  if (!["create", "update", "revoke"].includes(action)) {
    throw new IntentExecutionError(
      "quorum_update payload.action must be create, update, or revoke",
    );
  }

  if (action === "create") {
    const name = normalizeRequiredText(payload.name, "name", 255);
    const memberSignerIds = normalizeQuorumMemberSignerIds(payload.memberSignerIds);
    const threshold = normalizeQuorumThreshold(payload.threshold, memberSignerIds.length);
    const permissions = normalizeSignerPermissions(payload.permissions);
    const metadata = normalizeSignerMetadata(payload.metadata);
    const memberError = await validateQuorumMembers(row.tenantId, agentId, memberSignerIds);
    if (memberError) throw new IntentExecutionError(memberError);
    const [created] = await db
      .insert(agentKeyQuorums)
      .values({
        tenantId: row.tenantId,
        agentId,
        name,
        threshold,
        memberSignerIds,
        permissions,
        metadata,
        status: "active",
        createdBy: row.authorizedBy,
      })
      .returning();
    return { handler: "quorum_update", action, quorum: toAgentKeyQuorumResponse(created) };
  }

  const quorumId = normalizeRequiredText(payload.quorumId ?? payload.quorum_id, "quorumId", 64);
  const [existing] = await db
    .select()
    .from(agentKeyQuorums)
    .where(
      and(
        eq(agentKeyQuorums.id, quorumId),
        eq(agentKeyQuorums.tenantId, row.tenantId),
        eq(agentKeyQuorums.agentId, agentId),
      ),
    );
  if (!existing) throw new IntentExecutionError("Key quorum not found", 404);

  if (action === "revoke") {
    const [revoked] = await db
      .update(agentKeyQuorums)
      .set({ status: "revoked", updatedAt: new Date() })
      .where(
        and(
          eq(agentKeyQuorums.id, quorumId),
          eq(agentKeyQuorums.tenantId, row.tenantId),
          eq(agentKeyQuorums.agentId, agentId),
        ),
      )
      .returning();
    return { handler: "quorum_update", action, quorum: toAgentKeyQuorumResponse(revoked) };
  }

  const updates: Partial<typeof agentKeyQuorums.$inferInsert> = {};
  if (payload.name !== undefined) updates.name = normalizeRequiredText(payload.name, "name", 255);
  const nextMemberSignerIds =
    payload.memberSignerIds === undefined
      ? existing.memberSignerIds
      : normalizeQuorumMemberSignerIds(payload.memberSignerIds);
  if (payload.memberSignerIds !== undefined) updates.memberSignerIds = nextMemberSignerIds;
  if (payload.threshold !== undefined) {
    updates.threshold = normalizeQuorumThreshold(payload.threshold, nextMemberSignerIds.length);
  } else if (
    payload.memberSignerIds !== undefined &&
    existing.threshold > nextMemberSignerIds.length
  ) {
    throw new IntentExecutionError("threshold cannot exceed member count");
  }
  if (payload.permissions !== undefined)
    updates.permissions = normalizeSignerPermissions(payload.permissions);
  if (payload.metadata !== undefined) updates.metadata = normalizeSignerMetadata(payload.metadata);
  if (payload.status !== undefined) {
    const status = normalizeRequiredText(payload.status, "status", 32);
    if (!AGENT_KEY_QUORUM_STATUSES.has(status)) {
      throw new IntentExecutionError("status must be one of: active, paused, revoked");
    }
    updates.status = status;
  }
  if (payload.memberSignerIds !== undefined) {
    const memberError = await validateQuorumMembers(row.tenantId, agentId, nextMemberSignerIds);
    if (memberError) throw new IntentExecutionError(memberError);
  }
  if (Object.keys(updates).length === 0) {
    throw new IntentExecutionError("No key quorum updates provided");
  }

  const [updated] = await db
    .update(agentKeyQuorums)
    .set({ ...updates, updatedAt: new Date() })
    .where(
      and(
        eq(agentKeyQuorums.id, quorumId),
        eq(agentKeyQuorums.tenantId, row.tenantId),
        eq(agentKeyQuorums.agentId, agentId),
      ),
    )
    .returning();
  return { handler: "quorum_update", action, quorum: toAgentKeyQuorumResponse(updated) };
}

const AUTHORITY_INTENT_TYPES = new Set([
  "wallet_update",
  "policy_update",
  "policy_rule_create",
  "policy_rule_delete",
  "policy_rule_update",
  "quorum_update",
]);

/** Authority mutations take the shared agent-authority key and the agent row
 * before any child write, the same order as direct admin writers, so the later
 * checkpoint audit on this unit never waits behind an admin that holds the
 * agent (#966). The savepoint's locks persist until the unit commits. */
async function lockIntentAgentAuthority(row: typeof intents.$inferSelect): Promise<void> {
  const agentId = intentAgentId(row);
  await db.transaction(async (txRaw) => {
    const tx = txRaw as unknown as typeof db;
    // Child inserts (quorums, policies) take an implicit tenant FK key share;
    // take it first so it precedes the agent locks, as tenant deletion does.
    noteRowLock(tx, LockClass.tenantParent);
    const [parent] = await tx
      .select({ id: tenants.id })
      .from(tenants)
      .where(eq(tenants.id, row.tenantId))
      .for("key share");
    if (!parent) throw new IntentExecutionError("Tenant not found", 404);
    await lockAgentAuthorities(tx, row.tenantId, [agentId]);
    noteRowLock(tx, LockClass.agentRow);
    const [locked] = await tx
      .select({ id: agents.id, isProtected: agents.isProtected })
      .from(agents)
      .where(and(eq(agents.id, agentId), eq(agents.tenantId, row.tenantId)))
      .for("update");
    if (!locked) throw new IntentExecutionError("Agent not found", 404);
    // Protected posture is immutable; enforce it on the row actually locked.
    if (locked.isProtected) {
      throw new IntentExecutionError("Protected agents cannot be changed by intents", 403);
    }
  });
  // Recheck the live policy/quorum baseline now that the authority key and
  // the agent row are held, immediately before the mutation (#966). An admin
  // write committed between the reservation and this lock changes the
  // baseline: the intent fails with the documented 409 and the admin state is
  // retained. No writer can change the baseline after this point, because
  // every direct and template writer takes the same authority key first.
  await assertIntentAuthorizationBaselineCurrent(row);
  await intentAfterAuthorityLockForTests?.();
}

/** Barriers are process-global, so installing one is refused outside an
 * explicit test runtime. Clearing (null) is always allowed. */
function assertTestBarrierRuntime(hook: unknown): void {
  if (hook !== null && process.env.NODE_ENV !== "test") {
    throw new Error("Test barriers can only be installed when NODE_ENV is test");
  }
}

let intentAfterAuthorityLockForTests: (() => Promise<void>) | null = null;
let intentReservationAfterFenceForTests: (() => Promise<void>) | null = null;

/** Test-only barrier after the REAL executor has taken its ordered authority
 * locks and rechecked the baseline, before the mutation and the checkpoint.
 * The real-Postgres suite uses it to queue a production admin write behind
 * the executor's backend. */
export function __setIntentAfterAuthorityLockForTests(hook: (() => Promise<void>) | null): void {
  assertTestBarrierRuntime(hook);
  intentAfterAuthorityLockForTests = hook;
}

/** Test-only barrier inside the REAL reservation unit, while it holds the
 * tenant deletion fence and the agent key share and before the intent CAS. */
export function __setIntentReservationAfterFenceForTests(hook: (() => Promise<void>) | null): void {
  assertTestBarrierRuntime(hook);
  intentReservationAfterFenceForTests = hook;
}

async function executeTypedIntent(
  row: typeof intents.$inferSelect,
): Promise<Record<string, unknown>> {
  if (AUTHORITY_INTENT_TYPES.has(row.intentType)) await lockIntentAgentAuthority(row);
  if (row.intentType === "wallet_update") return executeWalletUpdateIntent(row);
  if (row.intentType === "policy_update") return executePolicyUpdateIntent(row);
  if (
    row.intentType === "policy_rule_create" ||
    row.intentType === "policy_rule_delete" ||
    row.intentType === "policy_rule_update"
  ) {
    return executePolicyRuleUpdateIntent(row);
  }
  if (row.intentType === "quorum_update") return executeQuorumUpdateIntent(row);
  if (row.intentType === "transfer") return executeTransferIntent(row);
  if (row.intentType === "rpc") return executeRpcIntent(row);
  if (row.intentType === "wallet_action") {
    if (row.payload.action === "transfer") return executeTransferIntent(row);
    if (row.payload.action === "send_calls") return executeSendCallsIntent(row);
    throw new IntentExecutionError(
      "Only wallet_action transfer and send_calls intent execution is currently supported",
      403,
    );
  }
  throw new IntentExecutionError(`No typed executor is available for ${row.intentType}`);
}

async function reserveIntentExecution(
  c: Context<{ Variables: AppVariables }>,
  existing: typeof intents.$inferSelect,
): Promise<typeof intents.$inferSelect | null> {
  return withIndependentIntentDatabase(c, existing.tenantId, existing.id, async () => {
    const [current] = await db
      .select()
      .from(intents)
      .where(and(eq(intents.id, existing.id), eq(intents.tenantId, existing.tenantId)));
    if (!current || current.status !== "authorized") return null;
    await assertIntentAuthorizationBaselineCurrent(current);

    const reservedAt = new Date();
    const intentVersion = current.updatedAt.toISOString();
    const recoveryBinding = {
      recoveryVersion: 1,
      reservationId: crypto.randomUUID(),
      intentVersion,
      intentDigest: await intentExecutionDigest(current, intentVersion),
      authorizationBaseline: intentAuthorizationBaseline(current),
      reservedBy: actorId(c),
      reservedActorType: auditActorType(c),
      requestId: c.get("requestId") ?? null,
      reservedAt: reservedAt.toISOString(),
    } as const;
    const recovery: IntentExecutionRecoveryEnvelope = {
      ...recoveryBinding,
      state: "reserved",
      executionDigest: await intentExecutionBindingDigest(recoveryBinding),
    };

    // Canonical order (#966): deletion fence, agent row, intent row, then the
    // audit chain on the first append of this same handle.
    const claimedId = await withOrderedAuditedTransaction(
      existing.tenantId,
      async (txRaw, appendRequiredAudit) => {
        const tx = txRaw as typeof db;
        // Agent retirement takes the same tenant fence before locking the
        // parent agent. Holding a key-share lock through the reservation commit
        // prevents deletion from cascading away the non-replay fence between
        // authorization and external execution.
        await lockTenantDeletionFence(tx, existing.tenantId);
        noteRowLock(tx, LockClass.agentRow);
        if (current.agentId) {
          const [executionAgent] = await tx
            .select({ id: agents.id })
            .from(agents)
            .where(and(eq(agents.id, current.agentId), eq(agents.tenantId, current.tenantId)))
            .for("key share");
          if (!executionAgent) return null;
        }
        await intentReservationAfterFenceForTests?.();
        noteRowLock(tx, LockClass.childRows);
        await tx
          .update(intents)
          .set({
            status: "executing",
            executionResult: recovery,
            updatedAt: reservedAt,
            executedBy: actorId(c),
          })
          .where(
            and(
              eq(intents.id, existing.id),
              eq(intents.tenantId, existing.tenantId),
              eq(intents.status, "authorized"),
              eq(intents.updatedAt, current.updatedAt),
              intentNotExpiredPredicate(),
            ),
          );
        const [claimed] = await tx
          .select({ id: intents.id })
          .from(intents)
          .where(
            and(
              eq(intents.id, existing.id),
              eq(intents.tenantId, existing.tenantId),
              eq(intents.status, "executing"),
              intentExecutionRecoveryCas(recovery, "reserved"),
            ),
          );
        if (!claimed) return null;
        const claimedId = claimed.id;
        await appendRequiredAudit({
          tenantId: existing.tenantId,
          actorType: auditActorType(c),
          actorId: actorId(c),
          action: "intent.execute.authorized",
          resourceType: "intent",
          resourceId: existing.id,
          metadata: {
            agentId: existing.agentId,
            intentType: existing.intentType,
            reservationId: recovery.reservationId,
            intentDigest: recovery.intentDigest,
            executionDigest: recovery.executionDigest,
          },
          ipAddress: c.req.header("x-forwarded-for") ?? null,
          userAgent: c.req.header("user-agent") ?? null,
          requestId: c.get("requestId") ?? null,
        });
        return claimedId;
      },
    );
    if (!claimedId) return null;
    const [claimed] = await db
      .select()
      .from(intents)
      .where(and(eq(intents.id, claimedId), eq(intents.tenantId, existing.tenantId)));
    return claimed ?? null;
  });
}

async function executeReservedIntent(
  c: Context<{ Variables: AppVariables }>,
  claimed: typeof intents.$inferSelect,
  recovery: IntentExecutionRecoveryEnvelope,
): Promise<{
  executionResult: Record<string, unknown>;
  recovery: IntentExecutionRecoveryEnvelope;
}> {
  return withIndependentIntentDatabase(c, claimed.tenantId, claimed.id, async () => {
    const [current] = await db
      .select()
      .from(intents)
      .where(and(eq(intents.id, claimed.id), eq(intents.tenantId, claimed.tenantId)));
    const currentRecovery = parseIntentExecutionRecovery(current?.executionResult);
    if (
      !current ||
      current.status !== "executing" ||
      !currentRecovery ||
      currentRecovery.state !== "reserved" ||
      currentRecovery.reservationId !== recovery.reservationId
    ) {
      throw new IntentExecutionError("Intent execution reservation is no longer active", 409);
    }
    await assertIntentExecutionRecoveryBinding(current, currentRecovery);

    // All database evidence produced by the executor shares this autonomous
    // tenant transaction. It commits before the request-owned transaction can
    // acknowledge/finalize, so a later outer rollback cannot erase it.
    const executionResult = await executeTypedIntent(current);
    const storedResult = redactSignedTransactions(executionResult) as Record<string, unknown>;
    const completed: IntentExecutionRecoveryEnvelope = {
      ...currentRecovery,
      state: "completed",
      result: storedResult,
      resultDigest: await hashStableJson(storedResult),
    };
    const checkpointed = await withOrderedAuditedTransaction(
      current.tenantId,
      async (txRaw, appendRequiredAudit) => {
        const tx = txRaw as typeof db;
        const checkpointedAt = new Date();
        await tx
          .update(intents)
          .set({ executionResult: completed, updatedAt: checkpointedAt })
          .where(
            and(
              eq(intents.id, current.id),
              eq(intents.tenantId, current.tenantId),
              eq(intents.status, "executing"),
              intentExecutionRecoveryCas(currentRecovery, "reserved"),
            ),
          );
        const [updated] = await tx
          .select({ id: intents.id })
          .from(intents)
          .where(
            and(
              eq(intents.id, current.id),
              eq(intents.tenantId, current.tenantId),
              eq(intents.status, "executing"),
              eq(intents.updatedAt, checkpointedAt),
              intentExecutionRecoveryCas(completed, "completed"),
              sql`${intents.executionResult}->>'resultDigest' = ${completed.resultDigest}`,
            ),
          );
        if (!updated) return false;
        await appendRequiredAudit({
          tenantId: current.tenantId,
          actorType: auditActorType(c),
          actorId: actorId(c),
          action: "intent.execution.checkpointed",
          resourceType: "intent",
          resourceId: current.id,
          metadata: {
            agentId: current.agentId,
            intentType: current.intentType,
            reservationId: currentRecovery.reservationId,
            intentDigest: currentRecovery.intentDigest,
            executionDigest: currentRecovery.executionDigest,
          },
          ipAddress: c.req.header("x-forwarded-for") ?? null,
          userAgent: c.req.header("user-agent") ?? null,
          requestId: c.get("requestId") ?? null,
        });
        return true;
      },
    );
    if (!checkpointed) {
      throw new IntentExecutionError("Intent execution reservation is no longer active", 409);
    }
    return { executionResult, recovery: completed };
  });
}

async function markReservedIntentFailed(
  c: Context<{ Variables: AppVariables }>,
  claimed: typeof intents.$inferSelect,
  recovery: IntentExecutionRecoveryEnvelope,
  failureReason: string,
): Promise<typeof intents.$inferSelect | null> {
  return withIndependentIntentDatabase(c, claimed.tenantId, claimed.id, () =>
    withOrderedAuditedTransaction(claimed.tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as typeof db;
      const failedAt = new Date();
      await tx
        .update(intents)
        .set({
          status: "failed",
          executionResult: null,
          updatedAt: failedAt,
          failedAt,
          failedBy: actorId(c),
          failureReason,
        })
        .where(
          and(
            eq(intents.id, claimed.id),
            eq(intents.tenantId, claimed.tenantId),
            eq(intents.status, "executing"),
            intentExecutionRecoveryCas(recovery, "reserved"),
          ),
        );
      const [failed] = await tx
        .select()
        .from(intents)
        .where(
          and(
            eq(intents.id, claimed.id),
            eq(intents.tenantId, claimed.tenantId),
            eq(intents.status, "failed"),
            eq(intents.updatedAt, failedAt),
            eq(intents.failedBy, actorId(c)),
          ),
        );
      if (!failed) return null;
      await appendRequiredAudit({
        tenantId: claimed.tenantId,
        actorType: auditActorType(c),
        actorId: actorId(c),
        action: "intent.failed",
        resourceType: "intent",
        resourceId: claimed.id,
        metadata: {
          agentId: claimed.agentId,
          intentType: claimed.intentType,
          reason: failureReason,
          reservationId: recovery.reservationId,
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      });
      return failed;
    }),
  );
}

/** Thrown inside the outcome-unknown unit when the intent CAS loses, so the
 * evidence row written before it rolls back with the same boundary. */
class IntentOutcomeCasLost extends Error {}

async function markReservedIntentOutcomeUnknown(
  c: Context<{ Variables: AppVariables }>,
  claimed: typeof intents.$inferSelect,
  recovery: IntentExecutionRecoveryEnvelope,
  outcomeHash: string | null,
): Promise<typeof intents.$inferSelect | null> {
  const outcomeReason = "Execution crossed its durable reservation without a provable outcome";
  const outcomeDigest = await hashStableJson({
    domain: "steward.intent-execution-outcome.v1",
    reservationId: recovery.reservationId,
    executionDigest: recovery.executionDigest,
    outcomeReason,
    outcomeHash,
  });
  const unknown: IntentExecutionRecoveryEnvelope = {
    ...recovery,
    state: "outcome_unknown",
    outcomeReason,
    outcomeHash,
    outcomeDigest,
  };
  const evidenceRequest =
    (claimed.intentType === "transfer" || claimed.intentType === "wallet_action") &&
    claimed.payload.action !== "send_calls"
      ? normalizeTransferIntentPayload(claimed)
      : null;
  const writesEvidence = evidenceRequest !== null && evidenceRequest.broadcast !== false;
  const run = () =>
    withOrderedMutation(
      claimed.tenantId,
      // Canonical order (#966): the agent key share the evidence FK needs
      // (7), then the linked transaction evidence (8), then the intent CAS
      // (9), then the audit chain (10). One unit: a lost CAS throws, so the
      // evidence row never commits without its intent transition.
      writesEvidence && evidenceRequest
        ? { agentRows: { ids: [evidenceRequest.agentId], mode: "key share" } }
        : {},
      async (txOrdered) => {
        const tx = txOrdered as unknown as typeof db;
        if (writesEvidence && evidenceRequest) {
          const request = evidenceRequest;
          noteRowLock(tx, LockClass.linkedTransaction);
          await tx
            .insert(transactions)
            .values({
              id: claimed.id,
              agentId: request.agentId,
              status: "outcome_unknown",
              txHash: outcomeHash,
              toAddress: request.to,
              value: request.value,
              data: request.data,
              chainId: request.chainId,
              actionType: "transfer",
              actionPayload: {
                type: "transfer",
                token: "native",
                broadcast: true,
                sourceIntentId: claimed.id,
                intentExecutionReservationId: recovery.reservationId,
                intentExecutionDigest: recovery.executionDigest,
                intentOutcomeDigest: outcomeDigest,
              },
              policyResults: [],
              signedAt: new Date(),
            })
            .onConflictDoNothing();
          const [evidence] = await tx
            .select({
              id: transactions.id,
              agentId: transactions.agentId,
              status: transactions.status,
              txHash: transactions.txHash,
              actionPayload: transactions.actionPayload,
            })
            .from(transactions)
            .where(eq(transactions.id, claimed.id))
            .for("update");
          const actionPayload = evidence?.actionPayload as Record<string, unknown> | null;
          if (
            !evidence ||
            evidence.agentId !== request.agentId ||
            evidence.status !== "outcome_unknown" ||
            evidence.txHash !== outcomeHash ||
            actionPayload?.intentExecutionReservationId !== recovery.reservationId ||
            actionPayload?.intentExecutionDigest !== recovery.executionDigest ||
            actionPayload?.intentOutcomeDigest !== outcomeDigest
          ) {
            throw new Error("Intent outcome-unknown evidence conflict");
          }
        }
        noteRowLock(tx, LockClass.childRows);
        const unknownAt = new Date();
        await tx
          .update(intents)
          .set({ executionResult: unknown, updatedAt: unknownAt })
          .where(
            and(
              eq(intents.id, claimed.id),
              eq(intents.tenantId, claimed.tenantId),
              eq(intents.status, "executing"),
              intentExecutionRecoveryCas(recovery, "reserved"),
            ),
          );
        const [updated] = await tx
          .select()
          .from(intents)
          .where(
            and(
              eq(intents.id, claimed.id),
              eq(intents.tenantId, claimed.tenantId),
              eq(intents.status, "executing"),
              eq(intents.updatedAt, unknownAt),
              intentExecutionRecoveryCas(unknown, "outcome_unknown"),
            ),
          );
        if (!updated) throw new IntentOutcomeCasLost();
        return updated;
      },
      () => ({
        tenantId: claimed.tenantId,
        actorType: auditActorType(c),
        actorId: actorId(c),
        action: "intent.execution.outcome_unknown",
        resourceType: "intent",
        resourceId: claimed.id,
        metadata: {
          agentId: claimed.agentId,
          intentType: claimed.intentType,
          reservationId: recovery.reservationId,
          intentDigest: recovery.intentDigest,
          executionDigest: recovery.executionDigest,
          outcomeHash,
          outcomeDigest,
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      }),
    );
  return withIndependentIntentDatabase(c, claimed.tenantId, claimed.id, async () => {
    try {
      return await run();
    } catch (error) {
      if (error instanceof IntentOutcomeCasLost) return null;
      throw error;
    }
  });
}

intentRoutes.get("/", async (c) => {
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }
  const tenantId = c.get("tenantId");
  const limit = parseListLimit(c.req.query("limit"));
  const offset = parseListOffset(c.req.query("offset"));
  if (limit === null || offset === null) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid limit or offset" }, 400);
  }
  const status = c.req.query("status");
  if (status && !INTENT_STATUSES.has(status)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid intent status" }, 400);
  }
  const intentType = c.req.query("intentType") ?? c.req.query("intent_type") ?? c.req.query("type");
  if (intentType && !INTENT_TYPES.has(intentType)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid intent type" }, 400);
  }
  const agentId = c.req.query("agentId") ?? c.req.query("wallet_id");

  const conditions: SQL[] = [eq(intents.tenantId, tenantId)];
  if (status) conditions.push(eq(intents.status, status));
  if (intentType) conditions.push(eq(intents.intentType, intentType));
  if (agentId) conditions.push(eq(intents.agentId, agentId));

  const rows = await db
    .select()
    .from(intents)
    .where(and(...conditions))
    .orderBy(desc(intents.createdAt))
    .limit(limit)
    .offset(offset);

  return c.json<ApiResponse>({
    ok: true,
    data: { intents: rows.map(toIntentResponse), limit, offset },
  });
});

intentRoutes.post("/", async (c) => {
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }
  const tenantId = c.get("tenantId");
  const body = await safeJsonParse<Record<string, unknown>>(c);
  if (!body) return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);

  let intentType: string;
  let agentId: string | null;
  let resourceType: string | null;
  let resourceId: string | null;
  let authorizationDetails: Array<Record<string, unknown>>;
  let payload: Record<string, unknown>;
  let expiresAt: Date | null;
  try {
    intentType = normalizeIntentType(body.intentType ?? body.intent_type);
    agentId = normalizeOptionalText(body.agentId ?? body.wallet_id, "agentId", 64);
    resourceType = normalizeOptionalText(
      body.resourceType ?? body.resource_type,
      "resourceType",
      64,
    );
    resourceId = normalizeOptionalText(body.resourceId ?? body.resource_id, "resourceId", 255);
    authorizationDetails = normalizeAuthorizationDetails(
      body.authorizationDetails ?? body.authorization_details,
    );
    payload = payloadWithoutAuthorizationBaseline(normalizeJsonObject(body.payload, "payload", {}));
    expiresAt = normalizeIntentExpiry(body.expiresAt ?? body.expires_at, body.ttlSeconds);
  } catch (error) {
    return c.json<ApiResponse>(
      { ok: false, error: error instanceof Error ? error.message : "Invalid intent payload" },
      400,
    );
  }
  if (!(await ensureIntentAgent(tenantId, agentId))) {
    return c.json<ApiResponse>({ ok: false, error: "Agent not found" }, 404);
  }
  if (c.get("authType") === "api-key" && HUMAN_APPROVER_INTENT_TYPES.has(intentType)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Control-plane intents require a human owner/admin session as creator",
      },
      403,
    );
  }
  if (hasAuthorizationRequirements(authorizationDetails)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "authorizationDetails are not supported until multi-approver enforcement is implemented",
      },
      400,
    );
  }

  const id = crypto.randomUUID();
  const [row] = await db
    .insert(intents)
    .values({
      id,
      tenantId,
      agentId,
      intentType,
      status: "pending",
      resourceType,
      resourceId,
      createdByType: actorType(c),
      createdById: actorId(c),
      createdByDisplayName: normalizeOptionalText(
        body.createdByDisplayName ?? body.created_by_display_name,
        "createdByDisplayName",
        255,
      ),
      authorizationDetails,
      payload,
      expiresAt,
    })
    .returning();

  await writeIntentAudit(c, "intent.create", row.id, {
    agentId,
    intentType,
    resourceType,
    resourceId,
  });
  dispatchIntentWebhook(tenantId, agentId, "intent.created", row);

  return c.json<ApiResponse>({ ok: true, data: toIntentResponse(row) }, 201);
});

intentRoutes.get("/:intentId", async (c) => {
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }
  const [row] = await db
    .select()
    .from(intents)
    .where(and(eq(intents.id, c.req.param("intentId")), eq(intents.tenantId, c.get("tenantId"))));
  if (!row) return c.json<ApiResponse>({ ok: false, error: "Intent not found" }, 404);
  return c.json<ApiResponse>({ ok: true, data: toIntentResponse(row) });
});

async function updateIntentStatus(
  c: Context<{ Variables: AppVariables }>,
  status: "authorized" | "executed" | "failed" | "rejected" | "canceled" | "expired",
) {
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }
  const tenantId = c.get("tenantId");
  const intentId = c.req.param("intentId");
  if (!intentId) return c.json<ApiResponse>({ ok: false, error: "Intent id is required" }, 400);
  const parsedBody = await parseOptionalJsonObjectBody(c);
  if (!parsedBody.ok) return c.json<ApiResponse>({ ok: false, error: parsedBody.error }, 400);
  const body = parsedBody.body;
  const [existing] = await db
    .select()
    .from(intents)
    .where(and(eq(intents.id, intentId), eq(intents.tenantId, tenantId)));
  if (!existing) return c.json<ApiResponse>({ ok: false, error: "Intent not found" }, 404);

  // N50/I1/I4/I12: a governed provider-action intent's lifecycle is owned
  // exclusively by the provider approval service + its companion binding/queue.
  // The generic intent status endpoint MUST NOT set authorized/executed/etc on a
  // provider action (that would bypass the exact approval + safe-resume state
  // machine). Reject before any status change.
  if (existing.intentType === "provider-action") {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Provider-action intents transition only through /v2/provider-actions approval + execute",
      },
      409,
    );
  }

  if (
    status === "authorized" ||
    status === "rejected" ||
    status === "executed" ||
    status === "failed" ||
    status === "canceled" ||
    status === "expired"
  ) {
    if (!requireHumanIntentApprover(c)) {
      const action =
        status === "executed" ||
        status === "failed" ||
        status === "canceled" ||
        status === "expired"
          ? "finalization"
          : "authorization";
      return c.json<ApiResponse>(
        { ok: false, error: `Intent ${action} requires owner or admin user session` },
        403,
      );
    }
    if (!hasRecentSessionMfa(c)) {
      const action =
        status === "executed" ||
        status === "failed" ||
        status === "canceled" ||
        status === "expired"
          ? "finalization"
          : "authorization";
      return c.json<ApiResponse>(
        { ok: false, error: `Intent ${action} requires recent MFA verification` },
        403,
      );
    }
    if (!(await hasCurrentTenantReviewerMembership(tenantId, c.get("userId")))) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: "Intent review requires an active owner or admin tenant membership at review time",
        },
        403,
      );
    }
  }

  if (
    status !== "expired" &&
    existing.expiresAt &&
    existing.expiresAt.getTime() <= Date.now() &&
    ["pending", "authorized"].includes(existing.status)
  ) {
    const now = new Date();
    const [expired] = await db
      .update(intents)
      .set({
        status: "expired",
        updatedAt: now,
        expiredAt: now,
        expiredBy: "system:expires_at",
      })
      .where(
        and(
          eq(intents.id, intentId),
          eq(intents.tenantId, tenantId),
          inArray(intents.status, ["pending", "authorized"]),
        ),
      )
      .returning();
    if (!expired) return c.json<ApiResponse>({ ok: false, error: "Intent is terminal" }, 409);
    await writeIntentAudit(c, "intent.expired", expired.id, {
      agentId: expired.agentId,
      intentType: expired.intentType,
    });
    dispatchIntentWebhook(tenantId, expired.agentId, "intent.expired", expired);
    return c.json<ApiResponse>(
      { ok: false, error: "Intent has expired", data: toIntentResponse(expired) },
      409,
    );
  }

  if ((status === "authorized" || status === "rejected") && existing.status !== "pending") {
    return c.json<ApiResponse>({ ok: false, error: "Intent is no longer pending" }, 409);
  }
  if (
    status === "authorized" &&
    existing.createdByType === "user" &&
    existing.createdById === actorId(c)
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Intent authorization requires a different approver" },
      403,
    );
  }
  if (
    (status === "authorized" || status === "executed") &&
    hasAuthorizationRequirements(existing.authorizationDetails)
  ) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error:
          "Intent authorization requirements are not enforceable by this route; recreate without authorizationDetails or use a supported approval flow",
      },
      409,
    );
  }
  const executionRecovery = parseIntentExecutionRecovery(existing.executionResult);
  if (status === "executed" && executionRecovery) {
    try {
      await assertIntentExecutionRecoveryBinding(existing, executionRecovery);
    } catch (error) {
      if (error instanceof IntentExecutionError) {
        return c.json<ApiResponse>({ ok: false, error: error.message }, error.status);
      }
      throw error;
    }
  }
  const hasLegacyExecutionCheckpoint =
    status === "executed" &&
    existing.status === "executing" &&
    !executionRecovery &&
    existing.executionResult !== null &&
    typeof existing.executionResult === "object" &&
    !Array.isArray(existing.executionResult);
  const hasCompletedExecutionCheckpoint =
    hasLegacyExecutionCheckpoint || executionRecovery?.state === "completed";
  if (
    status === "executed" &&
    existing.status === "executing" &&
    executionRecovery &&
    executionRecovery.state !== "completed"
  ) {
    return c.json<ApiResponse>(
      {
        ok: true,
        data: {
          ...toIntentResponse(existing),
          executionState: executionRecovery.state,
          recoveryRequired: true,
        },
      },
      202,
    );
  }
  if (
    status === "executed" &&
    existing.status !== "authorized" &&
    !hasCompletedExecutionCheckpoint
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Intent must be authorized before execution" },
      409,
    );
  }
  if (status === "executed" && !hasCompletedExecutionCheckpoint) {
    try {
      await assertIntentAuthorizationBaselineCurrent(existing);
    } catch (error) {
      if (error instanceof IntentExecutionError) {
        return c.json<ApiResponse>({ ok: false, error: error.message }, error.status);
      }
      throw error;
    }
  }
  if (status === "failed" && !["pending", "authorized"].includes(existing.status)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Only pending or authorized intents can be failed" },
      409,
    );
  }
  if (status === "canceled" && !["pending", "authorized"].includes(existing.status)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Only pending or authorized intents can be canceled" },
      409,
    );
  }
  if (status === "expired" && !["pending", "authorized"].includes(existing.status)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Only pending or authorized intents can expire" },
      409,
    );
  }
  if (status === "executed") {
    let executionResult: Record<string, unknown>;
    let finalizationRecovery: IntentExecutionRecoveryEnvelope | null = null;
    if (executionRecovery?.state === "completed") {
      executionResult = executionRecovery.result as Record<string, unknown>;
      finalizationRecovery = executionRecovery;
    } else if (hasLegacyExecutionCheckpoint) {
      executionResult = existing.executionResult as Record<string, unknown>;
    } else {
      const claimed = await reserveIntentExecution(c, existing);
      if (!claimed) {
        return c.json<ApiResponse>({ ok: false, error: "Intent lifecycle conflict" }, 409);
      }
      const reserved = parseIntentExecutionRecovery(claimed.executionResult);
      if (!reserved || reserved.state !== "reserved") {
        throw new Error("Intent execution reservation was not persisted");
      }

      try {
        const executed = await executeReservedIntent(c, claimed, reserved);
        executionResult = executed.executionResult;
        finalizationRecovery = executed.recovery;
      } catch (error) {
        const failureReason = sanitizeErrorMessage(error);
        if (error instanceof IntentExecutionError && error.status !== 502) {
          const failed = await markReservedIntentFailed(c, claimed, reserved, failureReason);
          if (failed) dispatchIntentWebhook(tenantId, failed.agentId, "intent.failed", failed);
        } else {
          const unknown = await markReservedIntentOutcomeUnknown(
            c,
            claimed,
            reserved,
            error instanceof ExternalBroadcastOutcomeUnknownError ? error.transactionHash : null,
          );
          if (!unknown) {
            return c.json<ApiResponse>({ ok: false, error: "Intent lifecycle conflict" }, 409);
          }
          return c.json<ApiResponse>(
            {
              ok: true,
              data: {
                ...toIntentResponse(unknown),
                executionState: "outcome_unknown",
                recoveryRequired: true,
              },
            },
            202,
          );
        }
        if (error instanceof IntentExecutionError) {
          if (error.status === 403) {
            return c.json<ApiResponse>({ ok: false, error: error.message }, 403);
          }
          if (error.status === 404) {
            return c.json<ApiResponse>({ ok: false, error: error.message }, 404);
          }
          if (error.status === 409) {
            return c.json<ApiResponse>({ ok: false, error: error.message }, 409);
          }
          if (error.status === 429) {
            return c.json<ApiResponse>({ ok: false, error: error.message }, 429);
          }
          return c.json<ApiResponse>({ ok: false, error: error.message }, 400);
        }
        return c.json<ApiResponse>({ ok: false, error: failureReason }, 400);
      }
    }

    const storedExecutionResult = redactSignedTransactions(executionResult) as Record<
      string,
      unknown
    >;
    let row: typeof intents.$inferSelect | null;
    try {
      row = await withOrderedAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
        const tx = txRaw as typeof db;
        const now = new Date();
        await tx
          .update(intents)
          .set({
            status: "executed",
            executionResult: storedExecutionResult,
            updatedAt: now,
            executedAt: now,
            executedBy: finalizationRecovery?.reservedBy ?? actorId(c),
          })
          .where(
            and(
              eq(intents.id, intentId),
              eq(intents.tenantId, tenantId),
              eq(intents.status, "executing"),
              finalizationRecovery?.state === "completed"
                ? and(
                    intentExecutionRecoveryCas(finalizationRecovery, "completed"),
                    sql`${intents.executionResult}->>'resultDigest' = ${finalizationRecovery.resultDigest}`,
                  )
                : sql`${intents.executionResult} is not null`,
            ),
          );
        const [finalized] = await tx
          .select()
          .from(intents)
          .where(
            and(
              eq(intents.id, intentId),
              eq(intents.tenantId, tenantId),
              eq(intents.status, "executed"),
              eq(intents.updatedAt, now),
              eq(intents.executedAt, now),
              eq(intents.executedBy, finalizationRecovery?.reservedBy ?? actorId(c)),
            ),
          );
        if (!finalized) return null;

        // Webhook enqueue inserts delivery rows and key-shares their config
        // rows (class 9, ascending config id); it never writes a config row.
        // It precedes the final append on this same transaction so the audit
        // chain is the last lock (#966).
        noteRowLock(tx, LockClass.childRows);
        await enqueueIntentSuccessWebhooksWithinTx(
          tx,
          tenantId,
          finalized.agentId,
          storedExecutionResult,
          finalized,
        );
        await appendRequiredAudit({
          tenantId,
          actorType: auditActorType(c),
          actorId: actorId(c),
          action: "intent.executed",
          resourceType: "intent",
          resourceId: finalized.id,
          metadata: {
            agentId: finalized.agentId,
            intentType: finalized.intentType,
            ...(finalizationRecovery
              ? {
                  reservationId: finalizationRecovery.reservationId,
                  intentDigest: finalizationRecovery.intentDigest,
                  executionDigest: finalizationRecovery.executionDigest,
                  resultDigest: finalizationRecovery.resultDigest,
                }
              : {}),
          },
          ipAddress: c.req.header("x-forwarded-for") ?? null,
          userAgent: c.req.header("user-agent") ?? null,
          requestId: c.get("requestId") ?? null,
        });
        return finalized;
      });
    } catch (error) {
      console.error("[intents] execution finalization failed", redactedThrownDiagnostics(error));
      return c.json<ApiResponse>({ ok: false, error: "Intent finalization failed" }, 500);
    }
    if (!row) return c.json<ApiResponse>({ ok: false, error: "Intent lifecycle conflict" }, 409);

    // Network delivery is performed only by the persistent queue after this
    // transaction commits. Delivery is intentionally at-least-once: stable
    // delivery ids let receivers deduplicate an ambiguous acknowledged send.
    return c.json<ApiResponse>({
      ok: true,
      data: {
        ...toIntentResponse(row),
        executionResult,
        execution_result: executionResult,
      },
    });
  }

  const lifecycleStatus = status as "authorized" | "failed" | "rejected" | "canceled" | "expired";
  const allowedStatuses =
    lifecycleStatus === "failed" || lifecycleStatus === "canceled" || lifecycleStatus === "expired"
      ? ["pending", "authorized"]
      : ["pending"];

  const executionResult =
    lifecycleStatus === "failed"
      ? normalizeJsonObject(body.executionResult ?? body.execution_result, "executionResult", {})
      : existing.executionResult;
  const now = new Date();
  const reason = typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : null;
  const payload =
    lifecycleStatus === "authorized"
      ? await payloadWithIntentAuthorizationBaseline(existing)
      : existing.payload;
  // Guarded transition first, evidence after (#966): the intent row lock
  // (class 9) precedes the audit chain, the same order as reservation.
  noteRowLock(db, LockClass.childRows);
  const [row] = await db
    .update(intents)
    .set({
      status: lifecycleStatus,
      payload,
      executionResult,
      updatedAt: now,
      authorizedAt: lifecycleStatus === "authorized" ? now : existing.authorizedAt,
      authorizedBy: lifecycleStatus === "authorized" ? actorId(c) : existing.authorizedBy,
      executedAt: existing.executedAt,
      executedBy: existing.executedBy,
      canceledAt: lifecycleStatus === "canceled" ? now : existing.canceledAt,
      canceledBy: lifecycleStatus === "canceled" ? actorId(c) : existing.canceledBy,
      cancellationReason: lifecycleStatus === "canceled" ? reason : existing.cancellationReason,
      expiredAt: lifecycleStatus === "expired" ? now : existing.expiredAt,
      expiredBy: lifecycleStatus === "expired" ? "system:manual" : existing.expiredBy,
      rejectedAt: lifecycleStatus === "rejected" ? now : existing.rejectedAt,
      rejectedBy: lifecycleStatus === "rejected" ? actorId(c) : existing.rejectedBy,
      rejectionReason: lifecycleStatus === "rejected" ? reason : existing.rejectionReason,
      failedAt: lifecycleStatus === "failed" ? now : existing.failedAt,
      failedBy: lifecycleStatus === "failed" ? actorId(c) : existing.failedBy,
      failureReason: lifecycleStatus === "failed" ? reason : existing.failureReason,
    })
    .where(
      and(
        eq(intents.id, intentId),
        eq(intents.tenantId, tenantId),
        inArray(intents.status, allowedStatuses),
        lifecycleStatus !== "expired" ? intentNotExpiredPredicate() : undefined,
      ),
    )
    .returning();
  // Attempt evidence is recorded whether or not the transition won.
  const writeAttemptAudit = () =>
    writeIntentAudit(c, `intent.${lifecycleStatus}.authorized`, existing.id, {
      agentId: existing.agentId,
      intentType: existing.intentType,
      previousStatus: existing.status,
      reason: reason ?? undefined,
    });
  if (!row) {
    if (lifecycleStatus !== "expired") {
      const [expired] = await db
        .update(intents)
        .set({
          status: "expired",
          updatedAt: new Date(),
          expiredAt: new Date(),
          expiredBy: "system:expires_at",
        })
        .where(
          and(
            eq(intents.id, intentId),
            eq(intents.tenantId, tenantId),
            inArray(intents.status, allowedStatuses),
            sql`${intents.expiresAt} is not null and ${intents.expiresAt} <= now()`,
          ),
        )
        .returning();
      if (expired) {
        await writeAttemptAudit();
        await writeIntentAudit(c, "intent.expired", expired.id, {
          agentId: expired.agentId,
          intentType: expired.intentType,
        });
        dispatchIntentWebhook(tenantId, expired.agentId, "intent.expired", expired);
        return c.json<ApiResponse>(
          { ok: false, error: "Intent has expired", data: toIntentResponse(expired) },
          409,
        );
      }
    }
    await writeAttemptAudit();
    return c.json<ApiResponse>({ ok: false, error: "Intent lifecycle conflict" }, 409);
  }

  await writeAttemptAudit();
  await writeIntentAudit(c, `intent.${lifecycleStatus}`, row.id, {
    agentId: row.agentId,
    intentType: row.intentType,
    reason: reason ?? undefined,
  });
  dispatchIntentWebhook(
    tenantId,
    row.agentId,
    lifecycleStatus === "authorized"
      ? "intent.authorized"
      : lifecycleStatus === "failed"
        ? "intent.failed"
        : lifecycleStatus === "canceled"
          ? "intent.canceled"
          : lifecycleStatus === "expired"
            ? "intent.expired"
            : "intent.rejected",
    row,
  );

  return c.json<ApiResponse>({ ok: true, data: toIntentResponse(row) });
}

intentRoutes.post("/:intentId/authorize", (c) => updateIntentStatus(c, "authorized"));
intentRoutes.post("/:intentId/approve", (c) => updateIntentStatus(c, "authorized"));
intentRoutes.post("/:intentId/reject", (c) => updateIntentStatus(c, "rejected"));
intentRoutes.post("/:intentId/execute", (c) => updateIntentStatus(c, "executed"));
intentRoutes.post("/:intentId/fail", (c) => updateIntentStatus(c, "failed"));
intentRoutes.post("/:intentId/cancel", (c) => updateIntentStatus(c, "canceled"));
intentRoutes.post("/:intentId/expire", (c) => updateIntentStatus(c, "expired"));
