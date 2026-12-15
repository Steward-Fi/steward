/**
 * Application principals and proposal lifecycle service.
 *
 * Security boundaries:
 * - Application principals (`apk_`) can ONLY submit proposals for their
 *   allowlisted `(agentId, chainId)` pairs and read back exact proposal IDs
 *   they created (non-enumerating: 404 for unknown, other-tenant, or
 *   other-principal IDs).
 * - Proposal submission is idempotent per `(tenantId, principalId, idempotencyKey)`.
 *   Replaying the same key with an identical payload digest returns the
 *   existing proposal; replaying with a different payload fails closed with 409.
 * - Approval and execution are separate, tenant-admin + recent-MFA operations.
 * - Execution uses an atomic guarded transition (`approved -> executing`) so
 *   concurrent or repeated execution calls cannot sign/broadcast twice, checks
 *   principal revocation + digest integrity + current agent policies, and
 *   signs strictly through `GovernedVault` with single-use execution
 *   authorization.
 */

import { createHash, randomUUID } from "node:crypto";
import {
  type ApplicationPrincipalRow,
  type ApplicationProposalRow,
  agents,
  applicationPrincipals,
  applicationProposals,
  getDb,
  inArray,
} from "@stwd/db";
import {
  type ApplicationPrincipalContext,
  canonicalJsonStringify,
  redactedThrownDiagnostics,
  type SignRequest,
} from "@stwd/shared";
import { GovernedVault } from "@stwd/vault";
import { and, desc, eq } from "drizzle-orm";
import { generateApplicationPrincipalKey } from "../middleware/application-principal";
import {
  getPolicySet,
  getTransactionStats,
  loadConditionSetsForPolicies,
  policyEngine,
  priceOracle,
  vault,
} from "./context";
import {
  consumeExecutionAuthorization,
  executionPayloadDigestForEvmSign,
  mintExecutionAuthorization,
  policyRevisionHashForAgent,
} from "./execution-authorization";

const EVM_ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const HEX_DATA_PATTERN = /^0x([0-9a-fA-F]{2})*$/;
const DECIMAL_VALUE_PATTERN = /^(0|[1-9][0-9]{0,77})$/;
const MAX_IDEMPOTENCY_KEY_LEN = 255;
const MAX_DATA_HEX_LEN = 131_074; // 64 KiB calldata cap

export type ApplicationProposalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "executing"
  | "executed"
  | "failed";

export class ApplicationPrincipalError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409 | 502,
    readonly code: string,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "ApplicationPrincipalError";
  }
}

export type SanitizedApplicationPrincipal = {
  id: string;
  tenantId: string;
  name: string;
  allowedAgentIds: string[];
  allowedChainIds: number[];
  status: "active" | "revoked";
  createdBy: string | null;
  revokedAt: string | null;
  createdAt: string;
};

export type ApplicationProposalView = {
  id: string;
  tenantId: string;
  principalId: string;
  agentId: string;
  chainId: number;
  to: string;
  value: string;
  data: string;
  idempotencyKey: string;
  proposalDigest: string;
  status: ApplicationProposalStatus;
  approvedBy: string | null;
  approvedAt: string | null;
  executedBy: string | null;
  executedAt: string | null;
  executionTxHash: string | null;
  executionError: string | null;
  createdAt: string;
  updatedAt: string;
};

export function sanitizeApplicationPrincipal(
  row: ApplicationPrincipalRow,
): SanitizedApplicationPrincipal {
  return {
    id: row.id,
    tenantId: row.tenantId,
    name: row.name,
    allowedAgentIds: Array.isArray(row.allowedAgentIds) ? [...row.allowedAgentIds] : [],
    allowedChainIds: Array.isArray(row.allowedChainIds) ? [...row.allowedChainIds] : [],
    status: row.status === "revoked" ? "revoked" : "active",
    createdBy: row.createdBy ?? null,
    revokedAt: row.revokedAt ? row.revokedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export function toApplicationProposalView(row: ApplicationProposalRow): ApplicationProposalView {
  return {
    id: row.id,
    tenantId: row.tenantId,
    principalId: row.principalId,
    agentId: row.agentId,
    chainId: row.chainId,
    to: row.toAddress,
    value: row.value,
    data: row.data,
    idempotencyKey: row.idempotencyKey,
    proposalDigest: row.proposalDigest,
    status: row.status as ApplicationProposalStatus,
    approvedBy: row.approvedBy ?? null,
    approvedAt: row.approvedAt ? row.approvedAt.toISOString() : null,
    executedBy: row.executedBy ?? null,
    executedAt: row.executedAt ? row.executedAt.toISOString() : null,
    executionTxHash: row.executionTxHash ?? null,
    executionError: row.executionError ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function computeProposalDigest(input: {
  tenantId: string;
  principalId: string;
  agentId: string;
  chainId: number;
  to: string;
  value: string;
  data: string;
}): string {
  const normalizedData = input.data ? input.data.toLowerCase() : "0x";
  const canonical = canonicalJsonStringify({
    version: 1,
    tenantId: input.tenantId,
    principalId: input.principalId,
    agentId: input.agentId,
    chainId: input.chainId,
    to: input.to.toLowerCase(),
    value: input.value,
    data: normalizedData,
  });
  return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
}

function normalizePositiveIntList(values: unknown, fieldName: string): number[] {
  if (!Array.isArray(values) || values.length === 0) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_CONFIGURATION",
      `${fieldName} must be a non-empty array of positive integers`,
    );
  }
  const seen = new Set<number>();
  for (const raw of values) {
    if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
      throw new ApplicationPrincipalError(
        400,
        "INVALID_CONFIGURATION",
        `${fieldName} entries must be positive safe integers`,
      );
    }
    seen.add(raw);
  }
  return [...seen].sort((a, b) => a - b);
}

function normalizeStringList(values: unknown, fieldName: string): string[] {
  if (!Array.isArray(values) || values.length === 0) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_CONFIGURATION",
      `${fieldName} must be a non-empty array of strings`,
    );
  }
  const seen = new Set<string>();
  for (const raw of values) {
    if (typeof raw !== "string" || raw.trim().length === 0 || raw.trim().length > 64) {
      throw new ApplicationPrincipalError(
        400,
        "INVALID_CONFIGURATION",
        `${fieldName} entries must be non-empty strings (max 64 chars)`,
      );
    }
    seen.add(raw.trim());
  }
  return [...seen].sort();
}

export async function createApplicationPrincipal(input: {
  tenantId: string;
  name: unknown;
  allowedAgentIds: unknown;
  allowedChainIds: unknown;
  createdBy: string;
}): Promise<{ principal: SanitizedApplicationPrincipal; apiKey: string }> {
  if (
    typeof input.name !== "string" ||
    input.name.trim().length === 0 ||
    input.name.trim().length > 255
  ) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_NAME",
      "name must be a non-empty string (max 255 chars)",
    );
  }
  const name = input.name.trim();
  const allowedAgentIds = normalizeStringList(input.allowedAgentIds, "allowedAgentIds");
  const allowedChainIds = normalizePositiveIntList(input.allowedChainIds, "allowedChainIds");

  // Verify every allowlisted agent belongs to this tenant.
  const existingAgents = await getDb()
    .select({ id: agents.id })
    .from(agents)
    .where(and(eq(agents.tenantId, input.tenantId), inArray(agents.id, allowedAgentIds)));
  const foundIds = new Set(existingAgents.map((a) => a.id));
  const missing = allowedAgentIds.filter((id) => !foundIds.has(id));
  if (missing.length > 0) {
    throw new ApplicationPrincipalError(
      404,
      "AGENT_NOT_FOUND",
      `Allowlisted agent(s) not found in tenant: ${missing.join(", ")}`,
    );
  }

  const principalId = `apr_${randomUUID()}`;
  const { rawKey, keyHash } = generateApplicationPrincipalKey(input.tenantId, principalId);

  const [inserted] = await getDb()
    .insert(applicationPrincipals)
    .values({
      id: principalId,
      tenantId: input.tenantId,
      name,
      keyHash,
      allowedAgentIds,
      allowedChainIds,
      status: "active",
      createdBy: input.createdBy,
    })
    .returning();

  return {
    principal: sanitizeApplicationPrincipal(inserted),
    apiKey: rawKey,
  };
}

export async function listApplicationPrincipals(
  tenantId: string,
): Promise<SanitizedApplicationPrincipal[]> {
  const rows = await getDb()
    .select()
    .from(applicationPrincipals)
    .where(eq(applicationPrincipals.tenantId, tenantId))
    .orderBy(desc(applicationPrincipals.createdAt));
  return rows.map(sanitizeApplicationPrincipal);
}

export async function revokeApplicationPrincipal(
  tenantId: string,
  principalId: string,
): Promise<SanitizedApplicationPrincipal> {
  const [existing] = await getDb()
    .select()
    .from(applicationPrincipals)
    .where(
      and(eq(applicationPrincipals.id, principalId), eq(applicationPrincipals.tenantId, tenantId)),
    )
    .limit(1);

  if (!existing) {
    throw new ApplicationPrincipalError(
      404,
      "PRINCIPAL_NOT_FOUND",
      "Application principal not found",
    );
  }
  if (existing.status === "revoked") {
    return sanitizeApplicationPrincipal(existing);
  }

  const [updated] = await getDb()
    .update(applicationPrincipals)
    .set({
      status: "revoked",
      revokedAt: new Date(),
    })
    .where(
      and(eq(applicationPrincipals.id, principalId), eq(applicationPrincipals.tenantId, tenantId)),
    )
    .returning();

  return sanitizeApplicationPrincipal(updated);
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const candidate = error as { code?: unknown; cause?: { code?: unknown } };
  return candidate.code === "23505" || candidate.cause?.code === "23505";
}

export async function submitApplicationProposal(
  principal: ApplicationPrincipalContext,
  input: {
    agentId: unknown;
    chainId: unknown;
    to: unknown;
    value?: unknown;
    data?: unknown;
    idempotencyKey: unknown;
  },
): Promise<{ proposal: ApplicationProposalView; created: boolean }> {
  if (typeof input.agentId !== "string" || input.agentId.trim().length === 0) {
    throw new ApplicationPrincipalError(400, "INVALID_AGENT_ID", "agentId is required");
  }
  const agentId = input.agentId.trim();
  if (!principal.allowedAgentIds.includes(agentId)) {
    throw new ApplicationPrincipalError(
      403,
      "AGENT_NOT_ALLOWED",
      "Application principal is not authorized to propose transactions for this agent",
    );
  }

  if (
    typeof input.chainId !== "number" ||
    !Number.isSafeInteger(input.chainId) ||
    input.chainId <= 0
  ) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_CHAIN_ID",
      "chainId must be a positive integer",
    );
  }
  const chainId = input.chainId;
  if (!principal.allowedChainIds.includes(chainId)) {
    throw new ApplicationPrincipalError(
      403,
      "CHAIN_NOT_ALLOWED",
      "Application principal is not authorized to propose transactions on this chain",
    );
  }

  if (typeof input.to !== "string" || !EVM_ADDRESS_PATTERN.test(input.to.trim())) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_RECIPIENT",
      "to must be a valid 20-byte 0x-prefixed EVM address",
    );
  }
  const to = input.to.trim().toLowerCase();

  const rawValue =
    input.value === undefined || input.value === null ? "0" : String(input.value).trim();
  if (!DECIMAL_VALUE_PATTERN.test(rawValue)) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_VALUE",
      "value must be a non-negative base-10 integer string",
    );
  }

  const rawData =
    input.data === undefined || input.data === null || input.data === ""
      ? "0x"
      : typeof input.data === "string"
        ? input.data.trim().toLowerCase()
        : null;
  if (rawData === null || !HEX_DATA_PATTERN.test(rawData) || rawData.length > MAX_DATA_HEX_LEN) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_DATA",
      "data must be an even-length 0x-prefixed hex string within size limits",
    );
  }

  if (
    typeof input.idempotencyKey !== "string" ||
    input.idempotencyKey.trim().length === 0 ||
    input.idempotencyKey.trim().length > MAX_IDEMPOTENCY_KEY_LEN
  ) {
    throw new ApplicationPrincipalError(
      400,
      "INVALID_IDEMPOTENCY_KEY",
      "idempotencyKey (header Idempotency-Key or body idempotencyKey) is required (max 255 chars)",
    );
  }
  const idempotencyKey = input.idempotencyKey.trim();

  // Verify the target agent still exists in this tenant.
  const [agentRow] = await getDb()
    .select({ id: agents.id })
    .from(agents)
    .where(and(eq(agents.id, agentId), eq(agents.tenantId, principal.tenantId)))
    .limit(1);
  if (!agentRow) {
    throw new ApplicationPrincipalError(404, "AGENT_NOT_FOUND", "Target agent not found");
  }

  const proposalDigest = computeProposalDigest({
    tenantId: principal.tenantId,
    principalId: principal.id,
    agentId,
    chainId,
    to,
    value: rawValue,
    data: rawData,
  });

  const checkExisting = async () => {
    const [existing] = await getDb()
      .select()
      .from(applicationProposals)
      .where(
        and(
          eq(applicationProposals.tenantId, principal.tenantId),
          eq(applicationProposals.principalId, principal.id),
          eq(applicationProposals.idempotencyKey, idempotencyKey),
        ),
      )
      .limit(1);
    if (!existing) return null;
    if (existing.proposalDigest !== proposalDigest) {
      throw new ApplicationPrincipalError(
        409,
        "IDEMPOTENCY_KEY_CONFLICT",
        "Idempotency key was already used for a different proposal payload",
      );
    }
    return { proposal: toApplicationProposalView(existing), created: false };
  };

  const replay = await checkExisting();
  if (replay) return replay;

  const proposalId = `prp_${randomUUID()}`;
  try {
    const [inserted] = await getDb()
      .insert(applicationProposals)
      .values({
        id: proposalId,
        tenantId: principal.tenantId,
        principalId: principal.id,
        agentId,
        chainId,
        toAddress: to,
        value: rawValue,
        data: rawData,
        idempotencyKey,
        proposalDigest,
        status: "pending",
      })
      .returning();
    return { proposal: toApplicationProposalView(inserted), created: true };
  } catch (error) {
    if (isUniqueConstraintError(error)) {
      const raced = await checkExisting();
      if (raced) return raced;
    }
    throw error;
  }
}

/**
 * Exact-record, non-enumerating status read for an application principal.
 * Returns 404 whenever the proposal does not exist, belongs to another tenant,
 * or belongs to a different application principal within the same tenant.
 */
export async function getApplicationProposalForPrincipal(
  principal: ApplicationPrincipalContext,
  proposalId: string,
): Promise<ApplicationProposalView> {
  if (!proposalId || proposalId.length > 64) {
    throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
  }
  const [row] = await getDb()
    .select()
    .from(applicationProposals)
    .where(
      and(
        eq(applicationProposals.id, proposalId),
        eq(applicationProposals.tenantId, principal.tenantId),
        eq(applicationProposals.principalId, principal.id),
      ),
    )
    .limit(1);

  if (!row) {
    throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
  }
  return toApplicationProposalView(row);
}

export async function listTenantApplicationProposals(
  tenantId: string,
  filters?: { status?: string; principalId?: string; limit?: number },
): Promise<ApplicationProposalView[]> {
  const conditions = [eq(applicationProposals.tenantId, tenantId)];
  if (filters?.status) {
    conditions.push(eq(applicationProposals.status, filters.status));
  }
  if (filters?.principalId) {
    conditions.push(eq(applicationProposals.principalId, filters.principalId));
  }
  const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 200);
  const rows = await getDb()
    .select()
    .from(applicationProposals)
    .where(and(...conditions))
    .orderBy(desc(applicationProposals.createdAt))
    .limit(limit);
  return rows.map(toApplicationProposalView);
}

export async function getTenantApplicationProposal(
  tenantId: string,
  proposalId: string,
): Promise<ApplicationProposalView> {
  const [row] = await getDb()
    .select()
    .from(applicationProposals)
    .where(
      and(eq(applicationProposals.id, proposalId), eq(applicationProposals.tenantId, tenantId)),
    )
    .limit(1);
  if (!row) {
    throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
  }
  return toApplicationProposalView(row);
}

export async function approveApplicationProposal(input: {
  tenantId: string;
  proposalId: string;
  actorId: string;
}): Promise<ApplicationProposalView> {
  const now = new Date();
  const [updated] = await getDb()
    .update(applicationProposals)
    .set({
      status: "approved",
      approvedBy: input.actorId,
      approvedAt: now,
      updatedAt: now,
    })
    .where(
      and(
        eq(applicationProposals.id, input.proposalId),
        eq(applicationProposals.tenantId, input.tenantId),
        eq(applicationProposals.status, "pending"),
      ),
    )
    .returning();

  if (updated) {
    return toApplicationProposalView(updated);
  }

  const [existing] = await getDb()
    .select()
    .from(applicationProposals)
    .where(
      and(
        eq(applicationProposals.id, input.proposalId),
        eq(applicationProposals.tenantId, input.tenantId),
      ),
    )
    .limit(1);
  if (!existing) {
    throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
  }
  throw new ApplicationPrincipalError(
    409,
    "PROPOSAL_INVALID_STATE",
    `Proposal cannot be approved from status '${existing.status}'`,
  );
}

export async function rejectApplicationProposal(input: {
  tenantId: string;
  proposalId: string;
  actorId: string;
  reason?: string;
}): Promise<ApplicationProposalView> {
  const now = new Date();
  const [updated] = await getDb()
    .update(applicationProposals)
    .set({
      status: "rejected",
      approvedBy: input.actorId,
      approvedAt: now,
      executionError: input.reason?.trim() ? input.reason.trim().slice(0, 500) : null,
      updatedAt: now,
    })
    .where(
      and(
        eq(applicationProposals.id, input.proposalId),
        eq(applicationProposals.tenantId, input.tenantId),
        inArray(applicationProposals.status, ["pending", "approved"]),
      ),
    )
    .returning();

  if (updated) {
    return toApplicationProposalView(updated);
  }

  const [existing] = await getDb()
    .select()
    .from(applicationProposals)
    .where(
      and(
        eq(applicationProposals.id, input.proposalId),
        eq(applicationProposals.tenantId, input.tenantId),
      ),
    )
    .limit(1);
  if (!existing) {
    throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
  }
  throw new ApplicationPrincipalError(
    409,
    "PROPOSAL_INVALID_STATE",
    `Proposal cannot be rejected from status '${existing.status}'`,
  );
}

export async function executeApplicationProposal(input: {
  tenantId: string;
  proposalId: string;
  actorId: string;
  requestId: string;
  broadcast: boolean;
  expectedDigest?: string;
}): Promise<{ proposal: ApplicationProposalView; txHash?: string; signedTx?: string }> {
  const now = new Date();

  // 1. Atomic single-winner claim: approved -> executing.
  const [claimed] = await getDb()
    .update(applicationProposals)
    .set({
      status: "executing",
      executedBy: input.actorId,
      executedAt: now,
      updatedAt: now,
    })
    .where(
      and(
        eq(applicationProposals.id, input.proposalId),
        eq(applicationProposals.tenantId, input.tenantId),
        eq(applicationProposals.status, "approved"),
      ),
    )
    .returning();

  if (!claimed) {
    const [existing] = await getDb()
      .select()
      .from(applicationProposals)
      .where(
        and(
          eq(applicationProposals.id, input.proposalId),
          eq(applicationProposals.tenantId, input.tenantId),
        ),
      )
      .limit(1);
    if (!existing) {
      throw new ApplicationPrincipalError(404, "PROPOSAL_NOT_FOUND", "Proposal not found");
    }
    if (existing.status === "executed") {
      throw new ApplicationPrincipalError(
        409,
        "PROPOSAL_ALREADY_EXECUTED",
        "Proposal has already been executed",
      );
    }
    if (existing.status === "executing") {
      throw new ApplicationPrincipalError(
        409,
        "PROPOSAL_EXECUTION_IN_PROGRESS",
        "Proposal execution is already in progress",
      );
    }
    throw new ApplicationPrincipalError(
      409,
      "PROPOSAL_NOT_APPROVED",
      `Proposal must be approved before execution (current status: '${existing.status}')`,
    );
  }

  const markFailed = async (reason: string) => {
    await getDb()
      .update(applicationProposals)
      .set({
        status: "failed",
        executionError: reason.slice(0, 1000),
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(applicationProposals.id, claimed.id),
          eq(applicationProposals.tenantId, input.tenantId),
        ),
      );
  };

  // 2. Verify principal is still active (fail closed if revoked post-approval).
  const [principalRow] = await getDb()
    .select()
    .from(applicationPrincipals)
    .where(
      and(
        eq(applicationPrincipals.id, claimed.principalId),
        eq(applicationPrincipals.tenantId, input.tenantId),
      ),
    )
    .limit(1);
  if (!principalRow || principalRow.status !== "active" || principalRow.revokedAt !== null) {
    await markFailed("Application principal is revoked");
    throw new ApplicationPrincipalError(
      409,
      "PRINCIPAL_REVOKED",
      "Cannot execute proposal because its application principal has been revoked",
    );
  }

  // 3. Recompute digest and verify integrity (plus optional caller-supplied digest).
  const recomputedDigest = computeProposalDigest({
    tenantId: claimed.tenantId,
    principalId: claimed.principalId,
    agentId: claimed.agentId,
    chainId: claimed.chainId,
    to: claimed.toAddress,
    value: claimed.value,
    data: claimed.data,
  });
  if (recomputedDigest !== claimed.proposalDigest) {
    await markFailed("Proposal digest integrity check failed");
    throw new ApplicationPrincipalError(
      409,
      "PROPOSAL_DIGEST_MISMATCH",
      "Stored proposal digest does not match proposal fields",
    );
  }
  if (input.expectedDigest !== undefined && input.expectedDigest !== claimed.proposalDigest) {
    // Caller passed a wrong digest before signing — revert to approved so an
    // operator typo does not brick an unexecuted proposal.
    await getDb()
      .update(applicationProposals)
      .set({
        status: "approved",
        executedBy: null,
        executedAt: null,
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(applicationProposals.id, claimed.id),
          eq(applicationProposals.tenantId, input.tenantId),
          eq(applicationProposals.status, "executing"),
        ),
      );
    throw new ApplicationPrincipalError(
      409,
      "PROPOSAL_DIGEST_MISMATCH",
      "Provided proposalDigest does not match the approved proposal",
    );
  }

  // 4. Evaluate current agent policy set before crossing into signing.
  const signRequest: SignRequest = {
    agentId: claimed.agentId,
    tenantId: claimed.tenantId,
    to: claimed.toAddress,
    value: claimed.value,
    data: claimed.data === "0x" ? undefined : claimed.data,
    chainId: claimed.chainId,
    broadcast: input.broadcast,
  };

  const currentPolicies = await getPolicySet(claimed.tenantId, claimed.agentId);
  const conditionSets = await loadConditionSetsForPolicies(claimed.tenantId, currentPolicies);
  const stats = await getTransactionStats(claimed.agentId, claimed.chainId);
  const evaluation = await policyEngine.evaluate(currentPolicies, {
    request: signRequest,
    recentTxCount1h: stats.recentTxCount1h,
    recentTxCount24h: stats.recentTxCount24h,
    spentToday: stats.spentToday,
    spentThisWeek: stats.spentThisWeek,
    additionalUsdSpentTodayMicros: stats.additionalUsdSpentTodayMicros,
    additionalUsdSpentThisWeekMicros: stats.additionalUsdSpentThisWeekMicros,
    priceOracle,
    conditionSets,
  });

  if (!evaluation.approved && !evaluation.requiresManualApproval) {
    await markFailed("Rejected by current agent policy");
    throw new ApplicationPrincipalError(
      403,
      "POLICY_REJECTED",
      "Approved proposal no longer satisfies current agent policy",
      { results: evaluation.results },
    );
  }

  // 5. Execute through GovernedVault with a single-use execution authorization.
  try {
    const executionTarget = await vault.resolveExecutionTarget({
      tenantId: claimed.tenantId,
      agentId: claimed.agentId,
      chainId: claimed.chainId,
    });
    const payloadDigest = executionPayloadDigestForEvmSign(signRequest);
    const policyRevisionHash = await policyRevisionHashForAgent(claimed.agentId);
    const executionAuthorization = await mintExecutionAuthorization({
      requestId: input.requestId,
      tenantId: claimed.tenantId,
      agentId: claimed.agentId,
      capability: "wallet.sign_transaction",
      payloadDigest,
      backend: executionTarget.backend,
      backendIdentityDigest: executionTarget.backendIdentityDigest,
      policyRevisionHash,
      approvalId: claimed.id,
      idempotencyKey: claimed.idempotencyKey,
    });

    const governedVault = new GovernedVault(vault, async (authorization, expected) => {
      await consumeExecutionAuthorization(authorization, expected);
    });

    const signingTxId = randomUUID();
    const txHashOrSigned = await governedVault.signTransactionAuthorized(signRequest, {
      txId: signingTxId,
      policyResults: evaluation.results,
      status: input.broadcast ? "broadcast" : "signed",
      executionAuthorization,
      executionPayloadDigest: payloadDigest,
    });

    const [finalRow] = await getDb()
      .update(applicationProposals)
      .set({
        status: "executed",
        executionTxHash: txHashOrSigned,
        executionError: null,
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(applicationProposals.id, claimed.id),
          eq(applicationProposals.tenantId, input.tenantId),
        ),
      )
      .returning();

    return {
      proposal: toApplicationProposalView(finalRow),
      ...(input.broadcast ? { txHash: txHashOrSigned } : { signedTx: txHashOrSigned }),
    };
  } catch (error) {
    const diagnostics = redactedThrownDiagnostics(error);
    const safeReason = diagnostics.errorCode
      ? `Proposal execution failed (${diagnostics.errorCode})`
      : "Proposal execution failed";
    await markFailed(safeReason);
    throw new ApplicationPrincipalError(502, "EXECUTION_FAILED", "Proposal execution failed");
  }
}
