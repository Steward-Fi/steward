/**
 * Safe (v1.3.0 / v1.4.1+) multisig orchestration routes.
 *
 * Mount: app.route("/safe", safeRoutes) behind tenant auth.
 *
 *   POST /safe/accounts                               register a Safe (live on-chain preflight)
 *   GET  /safe/accounts                               list registered Safes
 *   GET  /safe/accounts/:id                           one Safe
 *   POST /safe/accounts/:id/refresh                   re-read owners/threshold from chain
 *   POST /safe/accounts/:id/proposals                 propose a SafeTx
 *   GET  /safe/accounts/:id/proposals                 list proposals
 *   GET  /safe/proposals/:proposalId                  proposal + EIP-712 typed data
 *   POST /safe/proposals/:proposalId/signatures       add a hybrid (Steward/external) signature
 *   POST /safe/proposals/:proposalId/execution-payload packed signatures + execTransaction calldata
 *   POST /safe/proposals/:proposalId/cancel           cancel a non-executed proposal
 *
 * Security model (fail closed):
 *   - Owners, threshold, and version are ALWAYS read from chain. The request
 *     body can only attach role/custody metadata to owners that exist on chain.
 *   - Every signature is verified against the canonical safeTxHash (ECDSA
 *     recover or ERC-1271), deduplicated per owner, and the proposal is only
 *     marked ready after a fresh on-chain preflight confirms owners/threshold
 *     have not drifted and the nonce has not been consumed.
 *   - Delegatecall proposals are rejected unless the Safe's policyConfig sets
 *     allowDelegateCall=true. Governance changes (owner/threshold/module/guard)
 *     are flagged in the decoded summary.
 *   - The signer independence policy (policy-engine) is enforced at
 *     registration (configuration-level) and before ready (approval-level).
 *   - This router never broadcasts. It returns the execTransaction payload for
 *     a separate, governed execution path.
 */

import {
  type SafeAccountOwnerRow,
  type SafeAccountRow,
  type SafeProposalRow,
  type SafeProposalSignatureRow,
  safeAccounts,
  safeProposals,
} from "@stwd/db";
import {
  evaluateSignerIndependence,
  parseSignerIndependenceConfig,
  type SignerIndependenceConfig,
  type SignerIndependenceSigner,
  type SignerIndependenceViolation,
} from "@stwd/policy-engine";
import { redactedThrownDiagnostics } from "@stwd/shared";
import {
  buildSafeTxTypedData,
  computeSafeTxHash,
  createErc1271Verifier,
  decodeSafeTransactionCalldata,
  isSupportedSafeVersion,
  MAX_SAFE_TX_DATA_BYTES,
  normalizeSafeTransaction,
  packSafeSignatures,
  SafeOrchestratorError,
  type SafeReadClient,
  type SafeSignatureInput,
  type SafeSignerKind,
  type SafeTransactionData,
  safeDomain,
  type VerifiedSafeSignature,
  verifySafeOnchainGovernance,
  verifySafeSignature,
} from "@stwd/vault";
import { and, desc, eq, sql } from "drizzle-orm";
import { type Context, Hono } from "hono";
import { encodeFunctionData, getAddress, type Hex, isAddress, parseAbi } from "viem";
import { withTenantAuditedTransaction, writeAuditEvent } from "../services/audit";
import { type ApiResponse, type AppVariables, db, safeJsonParse } from "../services/context";
import { defaultPublicClientFactory } from "../services/eip1271";
import { isRecentMfaTimestamp } from "../services/recent-mfa";

type SafeContext = Context<{ Variables: AppVariables }>;

export const safeRoutes = new Hono<{ Variables: AppVariables }>();

// ─── Chain client injection ──────────────────────────────────────────────────

export type SafeReadClientFactory = (chainId: number) => SafeReadClient | null;

const defaultSafeReadClientFactory: SafeReadClientFactory = (chainId) =>
  defaultPublicClientFactory(chainId) as unknown as SafeReadClient | null;

let safeReadClientFactory: SafeReadClientFactory = defaultSafeReadClientFactory;

/** Test seam: swap the per-chain read client. Pass null to restore the default. */
export function setSafeReadClientFactoryForTests(factory: SafeReadClientFactory | null): void {
  safeReadClientFactory = factory ?? defaultSafeReadClientFactory;
}

// ─── Limits ──────────────────────────────────────────────────────────────────

const MAX_SAFE_ACCOUNTS_PER_TENANT = 200;
const MAX_SIGNER_ROLES = 64;
const MAX_ROLES_PER_SIGNER = 16;
const MAX_LABEL_LENGTH = 128;
const MAX_PHYSICAL_SIGNER_ID_LENGTH = 128;
const MAX_LIST_LIMIT = 100;
const MAX_REQUEST_BODY_BYTES = MAX_SAFE_TX_DATA_BYTES * 2 + 16 * 1024;
const ROLE_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SIGNER_KINDS: ReadonlySet<SafeSignerKind> = new Set([
  "local",
  "kms",
  "hsm",
  "hardware",
  "passkey",
  "external-eoa",
  "contract",
]);

const EXEC_TRANSACTION_ABI = parseAbi([
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool success)",
]);

class SafeRouteError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 403 | 404 | 409 | 422 | 503 = 400,
    readonly code = "invalid_request",
  ) {
    super(message);
    this.name = "SafeRouteError";
  }
}

// ─── Auth helpers ────────────────────────────────────────────────────────────

function isAdminSession(c: SafeContext): boolean {
  const role = c.get("tenantRole");
  return c.get("authType") === "session-jwt" && (role === "owner" || role === "admin");
}

function requireAdmin(c: SafeContext, action: string, requireMfa: boolean) {
  if (!isAdminSession(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: `${action} requires owner or admin session` },
      403,
    );
  }
  if (requireMfa && !isRecentMfaTimestamp(c.get("sessionMfaVerifiedAt"), 5 * 60_000)) {
    return c.json<ApiResponse>(
      { ok: false, error: `${action} requires recent MFA verification` },
      403,
    );
  }
  return null;
}

function auditContext(c: SafeContext) {
  const tenantId = c.get("tenantId");
  return {
    tenantId,
    actorType: "user" as const,
    actorId: c.get("userId") ?? tenantId,
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  };
}

async function readBoundedJson<T>(c: SafeContext): Promise<T | null> {
  const declared = Number(c.req.header("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > MAX_REQUEST_BODY_BYTES) {
    throw new SafeRouteError("request body too large", 400, "body_too_large");
  }
  return safeJsonParse<T>(c);
}

function routeError(c: SafeContext, error: unknown) {
  if (error instanceof SafeRouteError) {
    return c.json<ApiResponse>({ ok: false, error: error.message }, error.status);
  }
  if (error instanceof SafeOrchestratorError) {
    return c.json<ApiResponse>({ ok: false, error: error.message }, 400);
  }
  console.error("[safe] request failed", redactedThrownDiagnostics(error));
  return c.json<ApiResponse>({ ok: false, error: "Internal server error" }, 500);
}

function iso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function shouldUsePostgresAdvisoryLocks(): boolean {
  return process.env.STEWARD_DB_MODE !== "pglite" && process.env.STEWARD_PGLITE_MEMORY !== "true";
}

// ─── Parsing ─────────────────────────────────────────────────────────────────

function parseChainId(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new SafeRouteError("chainId must be a positive integer");
  }
  return value;
}

function parseAddressField(value: unknown, field: string): string {
  if (typeof value !== "string" || !isAddress(value, { strict: false })) {
    throw new SafeRouteError(`${field} must be an EVM address`);
  }
  return getAddress(value);
}

function parseOptionalBoundedText(value: unknown, field: string, max: number): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new SafeRouteError(`${field} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > max) throw new SafeRouteError(`${field} must not exceed ${max} characters`);
  return trimmed;
}

/**
 * Parse caller-supplied role metadata. Only owners actually present on chain
 * may be annotated; owners without metadata default to external custody with
 * no roles (the conservative choice for independence checks).
 */
function parseSignerRoles(value: unknown, onchainOwners: readonly string[]): SafeAccountOwnerRow[] {
  if (value === undefined || value === null) value = [];
  if (!Array.isArray(value)) throw new SafeRouteError("signerRoles must be an array");
  if (value.length > MAX_SIGNER_ROLES) {
    throw new SafeRouteError(`signerRoles must not exceed ${MAX_SIGNER_ROLES} entries`);
  }
  const ownerSet = new Set(onchainOwners.map((owner) => owner.toLowerCase()));
  const byOwner = new Map<string, SafeAccountOwnerRow>();
  for (const raw of value) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new SafeRouteError("each signerRoles entry must be an object");
    }
    const entry = raw as Record<string, unknown>;
    const address = parseAddressField(entry.address, "signerRoles[].address");
    if (!ownerSet.has(address.toLowerCase())) {
      throw new SafeRouteError(`signer ${address} is not an on-chain owner of this Safe`, 422);
    }
    if (byOwner.has(address.toLowerCase())) {
      throw new SafeRouteError(`duplicate signerRoles entry for ${address}`);
    }
    if (entry.custody !== "steward" && entry.custody !== "external") {
      throw new SafeRouteError("signerRoles[].custody must be steward or external");
    }
    const signerKind = entry.signerKind ?? (entry.custody === "steward" ? "kms" : "external-eoa");
    if (typeof signerKind !== "string" || !SIGNER_KINDS.has(signerKind as SafeSignerKind)) {
      throw new SafeRouteError("signerRoles[].signerKind is not supported");
    }
    const rolesRaw = entry.roles ?? [];
    if (!Array.isArray(rolesRaw) || rolesRaw.length > MAX_ROLES_PER_SIGNER) {
      throw new SafeRouteError(
        `signerRoles[].roles must be an array of <= ${MAX_ROLES_PER_SIGNER}`,
      );
    }
    const roles = [...new Set(rolesRaw)].map((role) => {
      if (typeof role !== "string" || !ROLE_PATTERN.test(role)) {
        throw new SafeRouteError("signerRoles[].roles entries must match ^[a-z][a-z0-9_-]{0,63}$");
      }
      return role;
    });
    const physicalSignerId = parseOptionalBoundedText(
      entry.physicalSignerId,
      "signerRoles[].physicalSignerId",
      MAX_PHYSICAL_SIGNER_ID_LENGTH,
    );
    const label = parseOptionalBoundedText(entry.label, "signerRoles[].label", MAX_LABEL_LENGTH);
    byOwner.set(address.toLowerCase(), {
      address,
      custody: entry.custody,
      signerKind,
      roles,
      ...(physicalSignerId ? { physicalSignerId } : {}),
      ...(label ? { label } : {}),
    });
  }
  return onchainOwners.map(
    (owner) =>
      byOwner.get(owner.toLowerCase()) ?? {
        address: getAddress(owner),
        custody: "external",
        signerKind: "external-eoa",
        roles: [],
      },
  );
}

interface SafePolicyConfig {
  allowDelegateCall: boolean;
  signerIndependence: SignerIndependenceConfig;
}

function parsePolicyConfig(value: unknown): SafePolicyConfig {
  if (value === undefined || value === null) {
    return { allowDelegateCall: false, signerIndependence: {} };
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new SafeRouteError("policyConfig must be an object");
  }
  const record = value as Record<string, unknown>;
  const allowed = new Set(["allowDelegateCall", "signerIndependence"]);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) throw new SafeRouteError(`policyConfig.${key} is not supported`);
  }
  if (record.allowDelegateCall !== undefined && typeof record.allowDelegateCall !== "boolean") {
    throw new SafeRouteError("policyConfig.allowDelegateCall must be a boolean");
  }
  let signerIndependence: SignerIndependenceConfig;
  try {
    signerIndependence = parseSignerIndependenceConfig(record.signerIndependence);
  } catch (error) {
    throw new SafeRouteError(
      error instanceof Error
        ? `policyConfig.signerIndependence: ${error.message}`
        : "invalid policy",
    );
  }
  return { allowDelegateCall: record.allowDelegateCall === true, signerIndependence };
}

function storedPolicyConfig(row: SafeAccountRow): SafePolicyConfig {
  try {
    return parsePolicyConfig(row.policyConfig);
  } catch {
    // Stored config that no longer parses must never relax enforcement.
    return {
      allowDelegateCall: false,
      signerIndependence: { requireDistinctPhysicalSigners: true },
    };
  }
}

function independenceSigners(row: Pick<SafeAccountRow, "signerRoles">): SignerIndependenceSigner[] {
  return (row.signerRoles ?? []).map((signer) => ({
    address: signer.address,
    roles: signer.roles,
    custody: signer.custody,
    ...(signer.physicalSignerId ? { physicalSignerId: signer.physicalSignerId } : {}),
  }));
}

// ─── Serialization ───────────────────────────────────────────────────────────

function accountResponse(row: SafeAccountRow) {
  return {
    id: row.id,
    tenantId: row.tenantId,
    chainId: row.chainId,
    safeAddress: row.safeAddress,
    version: row.version,
    threshold: row.threshold,
    owners: row.owners,
    signerRoles: row.signerRoles,
    policyConfig: row.policyConfig,
    createdAt: iso(row.createdAt),
    updatedAt: iso(row.updatedAt),
  };
}

function proposalTx(row: SafeProposalRow): SafeTransactionData {
  return normalizeSafeTransaction({
    to: row.toAddress,
    value: row.value,
    data: row.data,
    operation: row.operation,
    safeTxGas: row.safeTxGas,
    baseGas: row.baseGas,
    gasPrice: row.gasPrice,
    gasToken: row.gasToken,
    refundReceiver: row.refundReceiver,
    nonce: row.nonce,
  });
}

function jsonSafeTypedData(typedData: ReturnType<typeof buildSafeTxTypedData>) {
  return JSON.parse(
    JSON.stringify(typedData, (_key, value) =>
      typeof value === "bigint" ? value.toString() : value,
    ),
  ) as Record<string, unknown>;
}

function proposalResponse(row: SafeProposalRow, account?: SafeAccountRow) {
  const base = {
    id: row.id,
    safeAccountId: row.safeAccountId,
    safeTxHash: row.safeTxHash,
    status: row.status,
    requiredThreshold: row.requiredThreshold,
    transaction: {
      to: row.toAddress,
      value: String(row.value),
      data: row.data,
      operation: row.operation,
      safeTxGas: String(row.safeTxGas),
      baseGas: String(row.baseGas),
      gasPrice: String(row.gasPrice),
      gasToken: row.gasToken,
      refundReceiver: row.refundReceiver,
      nonce: String(row.nonce),
    },
    decodedSummary: row.decodedSummary,
    signatures: (row.signatures ?? []).map((signature) => ({
      owner: signature.owner,
      kind: signature.kind,
      source: signature.source,
      signerKind: signature.signerKind,
      ...(signature.physicalSignerId ? { physicalSignerId: signature.physicalSignerId } : {}),
      addedAt: signature.addedAt,
    })),
    proposedBy: row.proposedBy,
    executionTxHash: row.executionTxHash,
    createdAt: iso(row.createdAt),
    updatedAt: iso(row.updatedAt),
  };
  if (!account) return base;
  return {
    ...base,
    typedData: jsonSafeTypedData(
      buildSafeTxTypedData(safeDomain(account.chainId, account.safeAddress), proposalTx(row)),
    ),
  };
}

// ─── Data access ─────────────────────────────────────────────────────────────

function parseUuidParam(value: string | undefined, field: string): string {
  if (!value || !UUID_PATTERN.test(value)) throw new SafeRouteError(`${field} not found`, 404);
  return value.toLowerCase();
}

async function loadAccount(tenantId: string, id: string): Promise<SafeAccountRow> {
  const [row] = await db
    .select()
    .from(safeAccounts)
    .where(and(eq(safeAccounts.tenantId, tenantId), eq(safeAccounts.id, id)));
  if (!row) throw new SafeRouteError("Safe account not found", 404);
  return row;
}

async function loadProposalWithAccount(tenantId: string, proposalId: string) {
  const [proposal] = await db
    .select()
    .from(safeProposals)
    .where(and(eq(safeProposals.tenantId, tenantId), eq(safeProposals.id, proposalId)));
  if (!proposal) throw new SafeRouteError("Safe proposal not found", 404);
  const account = await loadAccount(tenantId, proposal.safeAccountId);
  return { proposal, account };
}

async function lockProposal(tx: typeof db, tenantId: string, proposalId: string) {
  if (shouldUsePostgresAdvisoryLocks()) {
    await tx.execute(
      sql`select pg_advisory_xact_lock(hashtextextended(${`safe_proposal:${tenantId}:${proposalId}`}, 0))`,
    );
  }
  const query = tx
    .select()
    .from(safeProposals)
    .where(and(eq(safeProposals.tenantId, tenantId), eq(safeProposals.id, proposalId)));
  const [row] = shouldUsePostgresAdvisoryLocks() ? await query.for("update") : await query;
  if (!row) throw new SafeRouteError("Safe proposal not found", 404);
  return row;
}

async function readLiveGovernance(args: {
  chainId: number;
  safeAddress: string;
  expectedOwners: readonly string[];
  expectedThreshold: number;
  proposalNonce?: bigint;
  expectedVersion?: string;
}) {
  return verifySafeOnchainGovernance({
    client: safeReadClientFactory(args.chainId),
    ...args,
  });
}

function preflightFailure(result: { reason: string; detail?: string }): SafeRouteError {
  if (result.reason === "rpc_unavailable" || result.reason === "chain_mismatch") {
    return new SafeRouteError(
      `Safe on-chain preflight unavailable (${result.reason}); refusing to proceed`,
      503,
      result.reason,
    );
  }
  return new SafeRouteError(
    `Safe on-chain preflight failed (${result.reason}); refresh the Safe before continuing`,
    409,
    result.reason,
  );
}

// ─── Accounts ────────────────────────────────────────────────────────────────

safeRoutes.post("/accounts", async (c) => {
  const denied = requireAdmin(c, "Safe registration", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const body = await readBoundedJson<Record<string, unknown>>(c);
    if (!body || typeof body !== "object") throw new SafeRouteError("Invalid JSON in request body");
    const chainId = parseChainId(body.chainId);
    const safeAddress = parseAddressField(body.safeAddress, "safeAddress");
    const policyConfig = parsePolicyConfig(body.policyConfig);

    // Discover live owners/threshold first (expected values are placeholders;
    // a drift result still carries the live owners/threshold we need).
    const discovery = await readLiveGovernance({
      chainId,
      safeAddress,
      expectedOwners: [],
      expectedThreshold: 0,
    });
    let owners: string[];
    let threshold: number;
    if (discovery.ok) {
      owners = discovery.owners;
      threshold = discovery.threshold;
    } else if (
      (discovery.reason === "owners_drift" || discovery.reason === "threshold_drift") &&
      discovery.owners &&
      typeof discovery.threshold === "number"
    ) {
      owners = discovery.owners;
      threshold = discovery.threshold;
    } else {
      throw preflightFailure(discovery);
    }
    if (owners.length === 0 || threshold < 1 || threshold > owners.length) {
      throw new SafeRouteError("Safe on-chain owner/threshold configuration is invalid", 422);
    }

    const versionResult = await readLiveGovernance({
      chainId,
      safeAddress,
      expectedOwners: owners,
      expectedThreshold: threshold,
      expectedVersion: typeof body.version === "string" ? body.version : "1.4.1",
    });
    let version: string | null = null;
    if (versionResult.ok) version = versionResult.version;
    else if (versionResult.reason === "version_mismatch") {
      const match = /on-chain VERSION (.+)$/.exec(versionResult.detail ?? "");
      version = match && match[1] !== "unknown" ? match[1] : null;
    } else throw preflightFailure(versionResult);
    if (!version || !isSupportedSafeVersion(version)) {
      throw new SafeRouteError(`Unsupported Safe version ${version ?? "unknown"}`, 422);
    }

    const signerRoles = parseSignerRoles(body.signerRoles, owners);
    const independence = evaluateSignerIndependence({
      config: policyConfig.signerIndependence,
      signers: independenceSigners({ signerRoles }),
      threshold,
    });
    if (!independence.passed) {
      return c.json<ApiResponse<{ violations: typeof independence.violations }>>(
        {
          ok: false,
          error: "Safe configuration violates the signer independence policy",
          data: { violations: independence.violations },
        },
        422,
      );
    }

    const created = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
      const tx = txRaw as typeof db;
      if (shouldUsePostgresAdvisoryLocks()) {
        await tx.execute(
          sql`select pg_advisory_xact_lock(hashtextextended(${`safe_accounts:${tenantId}`}, 0))`,
        );
      }
      const [{ total } = { total: 0 }] = await tx
        .select({ total: sql<number>`count(*)` })
        .from(safeAccounts)
        .where(eq(safeAccounts.tenantId, tenantId));
      if (Number(total) >= MAX_SAFE_ACCOUNTS_PER_TENANT) {
        throw new SafeRouteError(
          `tenant cannot register more than ${MAX_SAFE_ACCOUNTS_PER_TENANT} Safes`,
          409,
        );
      }
      const [existing] = await tx
        .select({ id: safeAccounts.id })
        .from(safeAccounts)
        .where(
          and(
            eq(safeAccounts.tenantId, tenantId),
            eq(safeAccounts.chainId, chainId),
            eq(safeAccounts.safeAddress, safeAddress),
          ),
        );
      if (existing) throw new SafeRouteError("Safe is already registered", 409);
      const [row] = await tx
        .insert(safeAccounts)
        .values({
          tenantId,
          chainId,
          safeAddress,
          version,
          threshold,
          owners,
          signerRoles,
          policyConfig: policyConfig as unknown as Record<string, unknown>,
        })
        .returning();
      await appendAudit({
        ...auditContext(c),
        action: "safe_account.register",
        resourceType: "safe_account",
        resourceId: row.id,
        metadata: { chainId, safeAddress, version, threshold, ownerCount: owners.length },
      });
      return row;
    });
    return c.json<ApiResponse<ReturnType<typeof accountResponse>>>(
      { ok: true, data: accountResponse(created) },
      201,
    );
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.get("/accounts", async (c) => {
  const denied = requireAdmin(c, "Safe access", false);
  if (denied) return denied;
  const rows = await db
    .select()
    .from(safeAccounts)
    .where(eq(safeAccounts.tenantId, c.get("tenantId")))
    .orderBy(desc(safeAccounts.createdAt))
    .limit(MAX_SAFE_ACCOUNTS_PER_TENANT);
  return c.json<ApiResponse<ReturnType<typeof accountResponse>[]>>({
    ok: true,
    data: rows.map(accountResponse),
  });
});

safeRoutes.get("/accounts/:id", async (c) => {
  const denied = requireAdmin(c, "Safe access", false);
  if (denied) return denied;
  try {
    const row = await loadAccount(
      c.get("tenantId"),
      parseUuidParam(c.req.param("id"), "Safe account"),
    );
    return c.json<ApiResponse<ReturnType<typeof accountResponse>>>({
      ok: true,
      data: accountResponse(row),
    });
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.post("/accounts/:id/refresh", async (c) => {
  const denied = requireAdmin(c, "Safe refresh", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const account = await loadAccount(tenantId, parseUuidParam(c.req.param("id"), "Safe account"));
    const result = await readLiveGovernance({
      chainId: account.chainId,
      safeAddress: account.safeAddress,
      expectedOwners: account.owners,
      expectedThreshold: account.threshold,
    });
    let owners = account.owners;
    let threshold = account.threshold;
    if (!result.ok) {
      if (
        (result.reason === "owners_drift" || result.reason === "threshold_drift") &&
        result.owners &&
        typeof result.threshold === "number"
      ) {
        owners = result.owners;
        threshold = result.threshold;
      } else {
        throw preflightFailure(result);
      }
    }
    const ownerSet = new Set(owners.map((owner) => owner.toLowerCase()));
    // Keep metadata only for owners still on chain; new owners default to external.
    const signerRoles = parseSignerRoles(
      (account.signerRoles ?? []).filter((signer) => ownerSet.has(signer.address.toLowerCase())),
      owners,
    );
    const changed =
      threshold !== account.threshold ||
      owners.length !== account.owners.length ||
      owners.some((owner) => !account.owners.some((o) => o.toLowerCase() === owner.toLowerCase()));

    const updated = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
      const tx = txRaw as typeof db;
      const [row] = await tx
        .update(safeAccounts)
        .set({ owners, threshold, signerRoles, updatedAt: new Date() })
        .where(and(eq(safeAccounts.tenantId, tenantId), eq(safeAccounts.id, account.id)))
        .returning();
      if (changed) {
        // Signatures collected against the old owner set are no longer trustworthy.
        await tx
          .update(safeProposals)
          .set({ status: "rejected", updatedAt: new Date() })
          .where(
            and(
              eq(safeProposals.tenantId, tenantId),
              eq(safeProposals.safeAccountId, account.id),
              sql`${safeProposals.status} in ('pending','ready')`,
            ),
          );
      }
      await appendAudit({
        ...auditContext(c),
        action: "safe_account.refresh",
        resourceType: "safe_account",
        resourceId: account.id,
        metadata: { changed, threshold, ownerCount: owners.length },
      });
      return row;
    });
    return c.json<ApiResponse<ReturnType<typeof accountResponse> & { changed: boolean }>>({
      ok: true,
      data: { ...accountResponse(updated), changed },
    });
  } catch (error) {
    return routeError(c, error);
  }
});

// ─── Proposals ───────────────────────────────────────────────────────────────

safeRoutes.post("/accounts/:id/proposals", async (c) => {
  const denied = requireAdmin(c, "Safe proposal", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const account = await loadAccount(tenantId, parseUuidParam(c.req.param("id"), "Safe account"));
    const body = await readBoundedJson<Record<string, unknown>>(c);
    if (!body || typeof body !== "object") throw new SafeRouteError("Invalid JSON in request body");
    if (body.nonce === undefined) throw new SafeRouteError("nonce is required");
    const tx = normalizeSafeTransaction(body as never);
    const policy = storedPolicyConfig(account);
    const summary = decodeSafeTransactionCalldata(tx);
    if ((tx.operation === 1 || summary.delegateCall) && !policy.allowDelegateCall) {
      throw new SafeRouteError(
        "delegatecall proposals are disabled for this Safe (policyConfig.allowDelegateCall)",
        422,
        "delegatecall_disabled",
      );
    }

    const live = await readLiveGovernance({
      chainId: account.chainId,
      safeAddress: account.safeAddress,
      expectedOwners: account.owners,
      expectedThreshold: account.threshold,
      proposalNonce: tx.nonce,
    });
    if (!live.ok) throw preflightFailure(live);

    const domain = safeDomain(account.chainId, account.safeAddress);
    const safeTxHash = computeSafeTxHash(domain, tx);
    const proposedBy = c.get("userId") ?? tenantId;

    const created = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
      const dbTx = txRaw as typeof db;
      const [existing] = await dbTx
        .select({ id: safeProposals.id })
        .from(safeProposals)
        .where(
          and(
            eq(safeProposals.tenantId, tenantId),
            eq(safeProposals.safeAccountId, account.id),
            eq(safeProposals.safeTxHash, safeTxHash),
          ),
        );
      if (existing) throw new SafeRouteError("an identical proposal already exists", 409);
      const [row] = await dbTx
        .insert(safeProposals)
        .values({
          tenantId,
          safeAccountId: account.id,
          safeTxHash,
          nonce: tx.nonce.toString(),
          toAddress: tx.to,
          value: tx.value.toString(),
          data: tx.data,
          operation: tx.operation,
          safeTxGas: tx.safeTxGas.toString(),
          baseGas: tx.baseGas.toString(),
          gasPrice: tx.gasPrice.toString(),
          gasToken: tx.gasToken,
          refundReceiver: tx.refundReceiver,
          decodedSummary: summary as unknown as Record<string, unknown>,
          signatures: [],
          requiredThreshold: account.threshold,
          status: "pending",
          proposedBy,
        })
        .returning();
      await appendAudit({
        ...auditContext(c),
        action: "safe_proposal.create",
        resourceType: "safe_proposal",
        resourceId: row.id,
        metadata: {
          safeAccountId: account.id,
          safeTxHash,
          nonce: tx.nonce.toString(),
          kind: summary.kind,
          governanceChange: summary.governanceChange,
          delegateCall: summary.delegateCall,
        },
      });
      return row;
    });
    return c.json<ApiResponse<ReturnType<typeof proposalResponse>>>(
      { ok: true, data: proposalResponse(created, account) },
      201,
    );
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.get("/accounts/:id/proposals", async (c) => {
  const denied = requireAdmin(c, "Safe access", false);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const account = await loadAccount(tenantId, parseUuidParam(c.req.param("id"), "Safe account"));
    const status = c.req.query("status");
    if (status && !["pending", "ready", "executed", "cancelled", "rejected"].includes(status)) {
      throw new SafeRouteError("status filter is not supported");
    }
    const rows = await db
      .select()
      .from(safeProposals)
      .where(
        and(
          eq(safeProposals.tenantId, tenantId),
          eq(safeProposals.safeAccountId, account.id),
          ...(status ? [eq(safeProposals.status, status)] : []),
        ),
      )
      .orderBy(desc(safeProposals.createdAt))
      .limit(MAX_LIST_LIMIT);
    return c.json<ApiResponse<ReturnType<typeof proposalResponse>[]>>({
      ok: true,
      data: rows.map((row) => proposalResponse(row)),
    });
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.get("/proposals/:proposalId", async (c) => {
  const denied = requireAdmin(c, "Safe access", false);
  if (denied) return denied;
  try {
    const { proposal, account } = await loadProposalWithAccount(
      c.get("tenantId"),
      parseUuidParam(c.req.param("proposalId"), "Safe proposal"),
    );
    return c.json<ApiResponse<ReturnType<typeof proposalResponse>>>({
      ok: true,
      data: proposalResponse(proposal, account),
    });
  } catch (error) {
    return routeError(c, error);
  }
});

function parseSignatureInput(body: Record<string, unknown>): SafeSignatureInput {
  const kind = body.kind;
  if (kind !== "eip712" && kind !== "eth_sign" && kind !== "contract") {
    throw new SafeRouteError("kind must be eip712, eth_sign, or contract");
  }
  if (typeof body.signature !== "string") throw new SafeRouteError("signature must be hex");
  if (body.signature.length > MAX_SAFE_TX_DATA_BYTES * 2 + 2) {
    throw new SafeRouteError("signature is too large");
  }
  if (body.source !== "steward" && body.source !== "external") {
    throw new SafeRouteError("source must be steward or external");
  }
  if (typeof body.signerKind !== "string" || !SIGNER_KINDS.has(body.signerKind as SafeSignerKind)) {
    throw new SafeRouteError("signerKind is not supported");
  }
  if (typeof body.owner !== "string") throw new SafeRouteError("owner must be an EVM address");
  const physicalSignerId = parseOptionalBoundedText(
    body.physicalSignerId,
    "physicalSignerId",
    MAX_PHYSICAL_SIGNER_ID_LENGTH,
  );
  return {
    owner: body.owner,
    kind,
    signature: body.signature,
    source: body.source,
    signerKind: body.signerKind as SafeSignerKind,
    ...(physicalSignerId ? { physicalSignerId } : {}),
  };
}

function toVerified(row: SafeProposalSignatureRow): VerifiedSafeSignature {
  return {
    owner: getAddress(row.owner),
    kind: row.kind,
    signature: row.signature as Hex,
    source: row.source,
    signerKind: row.signerKind as SafeSignerKind,
    ...(row.physicalSignerId ? { physicalSignerId: row.physicalSignerId } : {}),
  };
}

function evaluateQuorum(account: SafeAccountRow, signatures: readonly SafeProposalSignatureRow[]) {
  const policy = storedPolicyConfig(account);
  return evaluateSignerIndependence({
    config: policy.signerIndependence,
    signers: independenceSigners(account),
    threshold: account.threshold,
    approvals: signatures.map((signature) => ({
      address: signature.owner,
      custody: signature.source,
      ...(signature.physicalSignerId ? { physicalSignerId: signature.physicalSignerId } : {}),
    })),
  });
}

safeRoutes.post("/proposals/:proposalId/signatures", async (c) => {
  const denied = requireAdmin(c, "Safe signature submission", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const proposalId = parseUuidParam(c.req.param("proposalId"), "Safe proposal");
    const { proposal, account } = await loadProposalWithAccount(tenantId, proposalId);
    if (proposal.status !== "pending" && proposal.status !== "ready") {
      throw new SafeRouteError(`proposal is ${proposal.status}`, 409);
    }
    const body = await readBoundedJson<Record<string, unknown>>(c);
    if (!body || typeof body !== "object") throw new SafeRouteError("Invalid JSON in request body");
    const input = parseSignatureInput(body);

    // A signer configured as Steward custody may not be presented as external
    // (and vice versa); the independence policy relies on this attribution.
    const configured = (account.signerRoles ?? []).find(
      (signer) => signer.address.toLowerCase() === input.owner.toLowerCase(),
    );
    if (configured && configured.custody !== input.source) {
      throw new SafeRouteError(
        `owner is configured as ${configured.custody} custody; signature source must match`,
        422,
      );
    }
    if (configured?.physicalSignerId && input.physicalSignerId === undefined) {
      input.physicalSignerId = configured.physicalSignerId;
    }

    const tx = proposalTx(proposal);
    const domain = safeDomain(account.chainId, account.safeAddress);
    if (computeSafeTxHash(domain, tx).toLowerCase() !== proposal.safeTxHash.toLowerCase()) {
      throw new SafeRouteError("stored proposal hash does not match its transaction", 409);
    }
    const verified = await verifySafeSignature({
      domain,
      tx,
      owners: account.owners,
      input,
      safeVersion: account.version,
      erc1271Verifier: createErc1271Verifier((chainId) => safeReadClientFactory(chainId)),
    });

    const updated = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
      const dbTx = txRaw as typeof db;
      const locked = await lockProposal(dbTx, tenantId, proposalId);
      if (locked.status !== "pending" && locked.status !== "ready") {
        throw new SafeRouteError(`proposal is ${locked.status}`, 409);
      }
      const existing = locked.signatures ?? [];
      if (
        existing.some((signature) => signature.owner.toLowerCase() === verified.owner.toLowerCase())
      ) {
        throw new SafeRouteError("owner has already signed this proposal", 409);
      }
      const signatures: SafeProposalSignatureRow[] = [
        ...existing,
        {
          owner: verified.owner,
          kind: verified.kind,
          signature: verified.signature,
          source: verified.source,
          signerKind: verified.signerKind,
          ...(verified.physicalSignerId ? { physicalSignerId: verified.physicalSignerId } : {}),
          addedAt: new Date().toISOString(),
        },
      ];
      const quorum = evaluateQuorum(account, signatures);
      const [row] = await dbTx
        .update(safeProposals)
        .set({ signatures, status: "pending", updatedAt: new Date() })
        .where(and(eq(safeProposals.tenantId, tenantId), eq(safeProposals.id, proposalId)))
        .returning();
      await appendAudit({
        ...auditContext(c),
        action: "safe_proposal.signature.add",
        resourceType: "safe_proposal",
        resourceId: proposalId,
        metadata: {
          owner: verified.owner,
          kind: verified.kind,
          source: verified.source,
          signerKind: verified.signerKind,
          collected: signatures.length,
          threshold: account.threshold,
          quorumSatisfied: quorum.quorum?.satisfied === true && quorum.passed,
        },
      });
      return { row, quorum };
    });

    return await checkReadiness(c, account, updated.row, {
      quorum: updated.quorum,
      nonce: tx.nonce,
    });
  } catch (error) {
    return routeError(c, error);
  }
});

/** Signature fields that signer independence and quorum evaluate. */
function evaluatedApprovals(signatures: readonly SafeProposalSignatureRow[]): string[] {
  return signatures.map((signature) =>
    JSON.stringify([
      signature.owner.toLowerCase(),
      signature.source,
      signature.physicalSignerId ?? null,
    ]),
  );
}

/** True when the locked row still holds exactly the approvals that were evaluated. */
export type SafePromotionSetCheck = (
  locked: readonly SafeProposalSignatureRow[],
  evaluated: readonly SafeProposalSignatureRow[],
) => boolean;

const evaluatedSetUnchanged: SafePromotionSetCheck = (locked, evaluated) => {
  const current = evaluatedApprovals(locked);
  const checked = evaluatedApprovals(evaluated);
  return current.length === checked.length && current.every((entry, i) => entry === checked[i]);
};

let promotionSetCheck: SafePromotionSetCheck = evaluatedSetUnchanged;

/** Replay seam: substitute the promotion set check. Pass null to restore it.
 * Installing a substitute is refused outside an explicit test runtime. */
export function setSafePromotionSetCheckForTests(check: SafePromotionSetCheck | null): void {
  if (check !== null && process.env.NODE_ENV !== "test") {
    throw new Error("Safe promotion check substitutes require NODE_ENV=test");
  }
  promotionSetCheck = check ?? evaluatedSetUnchanged;
}

// Signature submission already evaluated the committed approvals for its audit.
async function checkReadiness(
  c: SafeContext,
  account: SafeAccountRow,
  proposal: SafeProposalRow,
  committed?: { quorum: ReturnType<typeof evaluateQuorum>; nonce: bigint },
) {
  const tenantId = c.get("tenantId");
  const proposalId = proposal.id;
  const quorum = committed?.quorum ?? evaluateQuorum(account, proposal.signatures ?? []);
  let row = proposal;
  let readiness: {
    ready: boolean;
    reason?: string;
    violations?: SignerIndependenceViolation[];
  } = { ready: false };
  if (proposal.status === "ready") {
    readiness = { ready: true };
  } else if (quorum.passed && quorum.quorum?.satisfied) {
    // Fresh on-chain preflight before declaring the proposal executable.
    const live = await readLiveGovernance({
      chainId: account.chainId,
      safeAddress: account.safeAddress,
      expectedOwners: account.owners,
      expectedThreshold: account.threshold,
      proposalNonce: committed?.nonce ?? proposalTx(proposal).nonce,
    });
    if (live.ok) {
      const promotion = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
        const dbTx = txRaw as typeof db;
        const locked = await lockProposal(dbTx, tenantId, proposalId);
        if (locked.status !== "pending") {
          if (!committed && locked.status !== "ready") {
            throw new SafeRouteError(`proposal is ${locked.status}`, 409);
          }
          return { row: locked, changed: false };
        }
        // A concurrent append can invalidate independence during the RPC.
        // `proposal` holds the evaluated set: the stored row for a re-check,
        // or the row returned by this submission's own append. Promote only
        // that set. The re-check refuses with 409. A submission already
        // committed its signature, so it reports pending for a later re-check.
        if (!promotionSetCheck(locked.signatures ?? [], proposal.signatures ?? [])) {
          if (!committed) {
            throw new SafeRouteError("proposal signatures changed; retry readiness", 409);
          }
          return { row: locked, changed: true };
        }
        const [result] = await dbTx
          .update(safeProposals)
          .set({ status: "ready", updatedAt: new Date() })
          .where(and(eq(safeProposals.tenantId, tenantId), eq(safeProposals.id, proposalId)))
          .returning();
        await appendAudit({
          ...auditContext(c),
          action: "safe_proposal.ready",
          resourceType: "safe_proposal",
          resourceId: proposalId,
          metadata: { safeTxHash: proposal.safeTxHash, collected: locked.signatures.length },
        });
        return { row: result, changed: false };
      });
      row = promotion.row;
      readiness = promotion.changed
        ? { ready: false, reason: "signatures_changed" }
        : { ready: row.status === "ready" };
    } else {
      readiness = { ready: false, reason: live.reason };
    }
  } else if (!quorum.passed) {
    readiness = {
      ready: false,
      reason: "signer_independence",
      violations: quorum.violations,
    };
  }

  return c.json<ApiResponse<ReturnType<typeof proposalResponse> & { readiness: typeof readiness }>>(
    { ok: true, data: { ...proposalResponse(row), readiness } },
  );
}

safeRoutes.post("/proposals/:proposalId/readiness", async (c) => {
  const denied = requireAdmin(c, "Safe proposal readiness", true);
  if (denied) return denied;
  try {
    const proposalId = parseUuidParam(c.req.param("proposalId"), "Safe proposal");
    const { proposal, account } = await loadProposalWithAccount(c.get("tenantId"), proposalId);
    if (proposal.status !== "pending" && proposal.status !== "ready") {
      throw new SafeRouteError(`proposal is ${proposal.status}`, 409);
    }
    return await checkReadiness(c, account, proposal);
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.post("/proposals/:proposalId/execution-payload", async (c) => {
  const denied = requireAdmin(c, "Safe execution payload", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const { proposal, account } = await loadProposalWithAccount(
      tenantId,
      parseUuidParam(c.req.param("proposalId"), "Safe proposal"),
    );
    if (proposal.status !== "ready") {
      throw new SafeRouteError(`proposal is ${proposal.status}, not ready`, 409);
    }
    const tx = proposalTx(proposal);
    const live = await readLiveGovernance({
      chainId: account.chainId,
      safeAddress: account.safeAddress,
      expectedOwners: account.owners,
      expectedThreshold: account.threshold,
      proposalNonce: tx.nonce,
    });
    if (!live.ok) throw preflightFailure(live);
    if (live.nonce !== tx.nonce) {
      throw new SafeRouteError(
        `Safe nonce is ${live.nonce.toString()}; proposal nonce ${tx.nonce.toString()} is not next`,
        409,
        "nonce_not_next",
      );
    }
    const quorum = evaluateQuorum(account, proposal.signatures ?? []);
    if (!quorum.passed || !quorum.quorum?.satisfied) {
      throw new SafeRouteError("proposal no longer satisfies the signer policy", 409);
    }
    const packed = packSafeSignatures({
      signatures: (proposal.signatures ?? []).map(toVerified),
      owners: account.owners,
      threshold: account.threshold,
    });
    const data = encodeFunctionData({
      abi: EXEC_TRANSACTION_ABI,
      functionName: "execTransaction",
      args: [
        tx.to,
        tx.value,
        tx.data,
        tx.operation,
        tx.safeTxGas,
        tx.baseGas,
        tx.gasPrice,
        tx.gasToken,
        tx.refundReceiver,
        packed.signatures,
      ],
    });
    await writeAuditEvent({
      ...auditContext(c),
      action: "safe_proposal.execution_payload",
      resourceType: "safe_proposal",
      resourceId: proposal.id,
      metadata: { safeTxHash: proposal.safeTxHash, signers: packed.signers },
    });
    return c.json<
      ApiResponse<{
        chainId: number;
        to: string;
        value: string;
        data: Hex;
        safeTxHash: string;
        signatures: Hex;
        signers: string[];
      }>
    >({
      ok: true,
      data: {
        chainId: account.chainId,
        to: account.safeAddress,
        value: "0",
        data,
        safeTxHash: proposal.safeTxHash,
        signatures: packed.signatures,
        signers: packed.signers,
      },
    });
  } catch (error) {
    return routeError(c, error);
  }
});

safeRoutes.post("/proposals/:proposalId/cancel", async (c) => {
  const denied = requireAdmin(c, "Safe proposal cancellation", true);
  if (denied) return denied;
  const tenantId = c.get("tenantId");
  try {
    const proposalId = parseUuidParam(c.req.param("proposalId"), "Safe proposal");
    await loadProposalWithAccount(tenantId, proposalId);
    const row = await withTenantAuditedTransaction(tenantId, async (txRaw, appendAudit) => {
      const dbTx = txRaw as typeof db;
      const locked = await lockProposal(dbTx, tenantId, proposalId);
      if (locked.status !== "pending" && locked.status !== "ready") {
        throw new SafeRouteError(`proposal is ${locked.status}`, 409);
      }
      const [updated] = await dbTx
        .update(safeProposals)
        .set({ status: "cancelled", updatedAt: new Date() })
        .where(and(eq(safeProposals.tenantId, tenantId), eq(safeProposals.id, proposalId)))
        .returning();
      await appendAudit({
        ...auditContext(c),
        action: "safe_proposal.cancel",
        resourceType: "safe_proposal",
        resourceId: proposalId,
        metadata: { safeTxHash: locked.safeTxHash, previousStatus: locked.status },
      });
      return updated;
    });
    return c.json<ApiResponse<ReturnType<typeof proposalResponse>>>({
      ok: true,
      data: proposalResponse(row),
    });
  } catch (error) {
    return routeError(c, error);
  }
});
