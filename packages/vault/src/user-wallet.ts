/**
 * user-wallet.ts — User wallet auto-provisioning
 *
 * When a user is created (via any auth method), this module provisions a
 * Steward-managed embedded wallet for them. The wallet is a standard Steward
 * agent scoped to a personal tenant (`personal-<userId>`), with sensible
 * default policies pre-applied.
 */

import {
  agents,
  agentWallets,
  and,
  eq,
  getDb,
  isNull,
  policies,
  type policyTypeEnum,
} from "@stwd/db";
import type {
  AgentIdentity,
  ContractAllowlistConfig,
  HostedWalletCustodyTier,
  PolicyRule,
} from "@stwd/shared";
import { isAddress, parseEther } from "viem";

import { type EnvSource, getUserWalletRateLimitConfig, type WarnFn } from "./user-wallet-config";
import type { CustodyUnitOutcome, CustodyUnitTx, Vault } from "./vault";

// ─── Types ────────────────────────────────────────────────────────────────────

export interface InstitutionalSafeCoSignerConfig {
  mode: "2-of-2" | "2-of-3";
  safeAddress?: string;
  recoveryKeyAddress?: string;
}

export interface HostedWalletTierOptions {
  tier?: HostedWalletCustodyTier;
  /**
   * Required for `institutional-kms` unless `allowLocalEnvelopeFallback` is set
   * explicitly for dev/test environments.
   */
  externalKeyHandle?: {
    providerId: string;
    keyId: string;
    region?: string;
    version?: string;
  };
  /** Explicit dev/test escape hatch when KMS external custody is not wired. */
  allowLocalEnvelopeFallback?: boolean;
  /** Required configuration when `tier === "institutional-safe"`. */
  safeConfig?: InstitutionalSafeCoSignerConfig;
  /** Optional approved ERC-20/protocol contracts for institutional default contract-allowlist. */
  approvedContracts?: ContractAllowlistConfig["contracts"];
  /** Optional global cap (decimal uint256 string) on ERC-20 approvals. */
  maxApprovalAmount?: string;
  /** Optional override for non-exportable custody flag (defaults true on institutional tiers). */
  nonExportable?: boolean;
}

export interface InstitutionalWalletProfile {
  tier: HostedWalletCustodyTier;
  nonExportable: boolean;
  custodyMode: "standard-local" | "external-kms" | "local-envelope-fallback" | "safe-cosigner";
  externalKeyHandle?: {
    providerId: string;
    keyId: string;
    region?: string;
    version?: string;
  };
  safeConfig?: InstitutionalSafeCoSignerConfig;
  provisionedAt: string;
}

export interface UserWalletResult {
  userId: string;
  agentId: string; // Steward agent ID backing this wallet
  tenantId: string; // personal tenant scoping this wallet
  walletAddress: string;
  chainType: "evm";
  walletIndex: number;
  tier?: HostedWalletCustodyTier;
  nonExportable?: boolean;
}

export interface UserWalletRestoreResult extends UserWalletResult {
  restoredExisting: boolean;
}

// ─── Default policies ─────────────────────────────────────────────────────────

type PersistedPolicyType = (typeof policyTypeEnum.enumValues)[number];
type PersistedPolicyRule = Omit<PolicyRule, "type"> & {
  type: PersistedPolicyType;
};

/** Stable policy-id prefix for the user-wallet rate-limit rule. */
export const USER_WALLET_RATE_LIMIT_POLICY_ID = "user-rate-limit";

/** Build the user-wallet rate-limit rule from env (see user-wallet-config.ts). */
export function buildUserWalletRateLimitPolicy(
  env: EnvSource = process.env,
  warn?: WarnFn,
): PersistedPolicyRule {
  const { maxTxPerHour, maxTxPerDay } = getUserWalletRateLimitConfig(env, warn);
  return {
    id: USER_WALLET_RATE_LIMIT_POLICY_ID,
    type: "rate-limit",
    enabled: true,
    config: { maxTxPerHour, maxTxPerDay },
  };
}

/**
 * Sensible default policies for a user's personal wallet, resolved from env.
 *
 * - Spending limits: 0.5 ETH/tx, 2 ETH/day, 10 ETH/week
 * - Rate limits: STEWARD_USER_WALLET_MAX_TX_PER_HOUR (default 10) tx/hr,
 *   STEWARD_USER_WALLET_MAX_TX_PER_DAY (default 50) tx/day
 */
export function buildUserWalletDefaultPolicies(
  env: EnvSource = process.env,
  warn?: WarnFn,
): PersistedPolicyRule[] {
  return [
    {
      id: "user-spend-limit",
      type: "spending-limit",
      enabled: true,
      config: {
        maxPerTx: parseEther("0.5").toString(), // 0.5 ETH per transaction
        maxPerDay: parseEther("2.0").toString(), // 2 ETH daily
        maxPerWeek: parseEther("10.0").toString(), // 10 ETH weekly
      },
    },
    buildUserWalletRateLimitPolicy(env, warn),
  ];
}

/**
 * Default policies resolved from env at module load. Kept for existing
 * importers (API preview / fallback). Provisioning re-resolves env per call
 * via `buildUserWalletDefaultPolicies()`.
 */
export const USER_WALLET_DEFAULT_POLICIES: PersistedPolicyRule[] = buildUserWalletDefaultPolicies();

/**
 * Stricter default policy baseline for institutional hosted user wallets.
 * Caps native ETH spend tightly and pairs with ERC-20/calldata approval guards
 * when approved contracts are configured.
 */
export const INSTITUTIONAL_WALLET_DEFAULT_POLICIES: PersistedPolicyRule[] = [
  {
    id: "inst-spend",
    type: "spending-limit",
    enabled: true,
    config: {
      maxPerTx: parseEther("0.25").toString(),
      maxPerDay: parseEther("1.0").toString(),
      maxPerWeek: parseEther("5.0").toString(),
    },
  },
  {
    id: "inst-rate",
    type: "rate-limit",
    enabled: true,
    config: {
      maxTxPerHour: 5,
      maxTxPerDay: 20,
    },
  },
];

export function buildInstitutionalWalletPolicies(
  options?: Pick<HostedWalletTierOptions, "approvedContracts" | "maxApprovalAmount">,
): PersistedPolicyRule[] {
  const rules: PersistedPolicyRule[] = INSTITUTIONAL_WALLET_DEFAULT_POLICIES.map((rule) => ({
    ...rule,
    config: { ...rule.config },
  }));
  if (options?.approvedContracts && options.approvedContracts.length > 0) {
    const allowlistConfig: ContractAllowlistConfig = {
      blockUnlimitedApprovals: true,
      ...(options.maxApprovalAmount !== undefined
        ? { maxApprovalAmount: options.maxApprovalAmount }
        : {}),
      contracts: options.approvedContracts,
    };
    rules.push({
      id: "inst-calldata",
      type: "contract-allowlist",
      enabled: true,
      config: allowlistConfig as unknown as Record<string, unknown>,
    });
  }
  return rules;
}

function validateHostedWalletTierOptions(
  options?: HostedWalletTierOptions,
): InstitutionalWalletProfile | null {
  const tier = options?.tier ?? "standard";
  if (tier === "standard") return null;

  if (tier === "institutional-kms") {
    const hasExternalHandle = Boolean(
      options?.externalKeyHandle?.providerId?.trim() && options?.externalKeyHandle?.keyId?.trim(),
    );
    if (!hasExternalHandle && !options?.allowLocalEnvelopeFallback) {
      throw new Error(
        "institutional-kms tier requires externalKeyHandle (or explicit allowLocalEnvelopeFallback for non-production environments)",
      );
    }
    return {
      tier,
      nonExportable: options?.nonExportable ?? true,
      custodyMode: hasExternalHandle ? "external-kms" : "local-envelope-fallback",
      ...(hasExternalHandle ? { externalKeyHandle: options?.externalKeyHandle } : {}),
      provisionedAt: new Date().toISOString(),
    };
  }

  if (tier === "institutional-safe") {
    const safeConfig = options?.safeConfig;
    if (!safeConfig || (safeConfig.mode !== "2-of-2" && safeConfig.mode !== "2-of-3")) {
      throw new Error("institutional-safe tier requires safeConfig with mode '2-of-2' or '2-of-3'");
    }
    if (safeConfig.safeAddress && !isAddress(safeConfig.safeAddress, { strict: false })) {
      throw new Error("institutional-safe safeConfig.safeAddress must be a valid EVM address");
    }
    if (safeConfig.mode === "2-of-3") {
      if (
        !safeConfig.recoveryKeyAddress ||
        !isAddress(safeConfig.recoveryKeyAddress, { strict: false })
      ) {
        throw new Error(
          "institutional-safe 2-of-3 mode requires a valid EVM safeConfig.recoveryKeyAddress",
        );
      }
    }
    return {
      tier,
      nonExportable: options?.nonExportable ?? true,
      custodyMode: "safe-cosigner",
      safeConfig,
      provisionedAt: new Date().toISOString(),
    };
  }

  throw new Error(`Unsupported hosted wallet tier: ${String(tier)}`);
}

async function persistInstitutionalProfile(
  agentId: string,
  profile: InstitutionalWalletProfile,
): Promise<void> {
  const db = getDb();
  const [walletRow] = await db
    .select({ id: agentWallets.id, metadata: agentWallets.metadata })
    .from(agentWallets)
    .where(
      and(
        eq(agentWallets.agentId, agentId),
        eq(agentWallets.chainFamily, "evm"),
        isNull(agentWallets.venue),
      ),
    )
    .limit(1);

  if (walletRow) {
    const nextMetadata: Record<string, unknown> = {
      ...(walletRow.metadata ?? {}),
      institutionalHostedWallet: profile,
      nonExportable: profile.nonExportable,
    };
    await db
      .update(agentWallets)
      .set({ metadata: nextMetadata })
      .where(eq(agentWallets.id, walletRow.id));
  }
}

export async function getUserWalletInstitutionalProfile(
  agentId: string,
): Promise<InstitutionalWalletProfile | null> {
  const db = getDb();
  const [walletRow] = await db
    .select({ metadata: agentWallets.metadata })
    .from(agentWallets)
    .where(
      and(
        eq(agentWallets.agentId, agentId),
        eq(agentWallets.chainFamily, "evm"),
        isNull(agentWallets.venue),
      ),
    )
    .limit(1);

  const raw = walletRow?.metadata?.institutionalHostedWallet;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const record = raw as Record<string, unknown>;
  if (
    record.tier !== "standard" &&
    record.tier !== "institutional-kms" &&
    record.tier !== "institutional-safe"
  ) {
    return null;
  }
  return record as unknown as InstitutionalWalletProfile;
}

export async function isNonExportableUserWallet(agentId: string): Promise<boolean> {
  const db = getDb();
  const [walletRow] = await db
    .select({ metadata: agentWallets.metadata })
    .from(agentWallets)
    .where(
      and(
        eq(agentWallets.agentId, agentId),
        eq(agentWallets.chainFamily, "evm"),
        isNull(agentWallets.venue),
      ),
    )
    .limit(1);

  if (!walletRow?.metadata) return false;
  if (walletRow.metadata.nonExportable === true) return true;
  const profile = walletRow.metadata.institutionalHostedWallet as
    | Record<string, unknown>
    | undefined;
  if (profile?.nonExportable === true) return true;
  if (profile?.tier === "institutional-kms" || profile?.tier === "institutional-safe") {
    return profile.nonExportable !== false;
  }
  return false;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Deterministic agent/tenant IDs from a userId so lookups are cheap. */
export function normalizeUserWalletIndex(value: unknown): number {
  if (value === undefined || value === null || value === "") return 0;
  const parsed =
    typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 255) {
    throw new Error("walletIndex must be an integer between 0 and 255");
  }
  return parsed;
}

function agentIdFor(userId: string, walletIndex = 0): string {
  return walletIndex === 0 ? `user-wallet-${userId}` : `user-wallet-${userId}-${walletIndex}`;
}

function tenantIdFor(userId: string, overrideTenantId?: string): string {
  return overrideTenantId ?? `personal-${userId}`;
}

// ─── Core functions ───────────────────────────────────────────────────────────

/**
 * Provision a Steward-managed wallet for a new user.
 *
 * - Creates a Steward agent scoped to the user's personal tenant.
 * - Applies the env-resolved default policies automatically.
 * - Idempotent: if the agent already exists, returns its existing identity
 *   without throwing.
 *
 * @param vault        The Vault instance to use for agent creation.
 * @param userId       The application user ID (UUID or opaque string).
 * @param displayName  Human-readable name for the wallet (e.g. "Alice's Wallet").
 * @param tenantId     Optional tenant to scope to. Defaults to `personal-<userId>`.
 */
export async function provisionUserWallet(
  vault: Vault,
  userId: string,
  displayName: string,
  tenantId?: string,
  walletIndex = 0,
  options?: HostedWalletTierOptions,
): Promise<UserWalletResult> {
  if (!userId || userId.trim().length === 0) {
    throw new Error("userId is required");
  }
  if (!displayName || displayName.trim().length === 0) {
    throw new Error("displayName is required");
  }

  const institutionalProfile = validateHostedWalletTierOptions(options);
  const normalizedWalletIndex = normalizeUserWalletIndex(walletIndex);
  const agentId = agentIdFor(userId, normalizedWalletIndex);
  const resolvedTenantId = tenantIdFor(userId, tenantId);

  let agent: AgentIdentity;

  // Try to create; fall through if already exists
  try {
    agent = await vault.createAgent(
      resolvedTenantId,
      agentId,
      `${displayName}'s Wallet`,
      `user:${userId}`,
    );

    if (institutionalProfile) {
      await persistInstitutionalProfile(agentId, institutionalProfile);
      await applyInstitutionalWalletPolicies(
        userId,
        resolvedTenantId,
        normalizedWalletIndex,
        options,
      );
    } else {
      // Apply default policies for newly-provisioned wallet
      await applyUserWalletDefaults(userId, resolvedTenantId, normalizedWalletIndex);
    }

    console.log(
      `[UserWallet] Provisioned wallet for user "${userId}" (tier=${institutionalProfile?.tier ?? "standard"}) — address ${agent.walletAddress}`,
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes("already exists")) {
      // Wallet exists — fetch it
      const existing = await vault.getAgent(resolvedTenantId, agentId);
      if (!existing) {
        throw new Error(
          `User wallet agent "${agentId}" reported as existing but could not be fetched`,
        );
      }
      agent = existing;
      console.log(
        `[UserWallet] Existing wallet found for user "${userId}" — address ${agent.walletAddress}`,
      );
    } else {
      throw err;
    }
  }

  const existingProfile =
    institutionalProfile ?? (await getUserWalletInstitutionalProfile(agent.id));

  return {
    userId,
    agentId: agent.id,
    tenantId: resolvedTenantId,
    walletAddress: agent.walletAddress,
    chainType: "evm",
    walletIndex: normalizedWalletIndex,
    ...(existingProfile
      ? { tier: existingProfile.tier, nonExportable: existingProfile.nonExportable }
      : {}),
  };
}

/**
 * Provision a user wallet whose EVM and Solana keys are derived from a BIP-39
 * mnemonic. This is only valid for new wallets; callers must refuse existing
 * random wallets instead of pretending a newly generated phrase can recover them.
 */
export async function provisionRecoverableUserWallet(
  vault: Vault,
  userId: string,
  displayName: string,
  mnemonic: string,
  tenantId?: string,
  walletIndex = 0,
  withinUnit?: (tx: CustodyUnitTx, agentId: string) => Promise<void>,
): Promise<UserWalletResult> {
  if (!userId || userId.trim().length === 0) {
    throw new Error("userId is required");
  }
  if (!displayName || displayName.trim().length === 0) {
    throw new Error("displayName is required");
  }

  const normalizedWalletIndex = normalizeUserWalletIndex(walletIndex);
  const agentId = agentIdFor(userId, normalizedWalletIndex);
  const resolvedTenantId = tenantIdFor(userId, tenantId);
  const agent = await vault.createAgentFromMnemonic(
    resolvedTenantId,
    agentId,
    `${displayName}'s Recoverable Wallet`,
    mnemonic,
    {
      platformId: `user:${userId}`,
      walletType: "recoverable_user",
      evmIndex: normalizedWalletIndex,
      solanaAccount: normalizedWalletIndex,
    },
    {
      // Defaults and completion evidence share the ordered creation unit (#966).
      withinUnit: async (tx) => {
        await applyUserWalletDefaults(userId, resolvedTenantId, normalizedWalletIndex, tx);
        await withinUnit?.(tx, agentId);
      },
    },
  );

  return {
    userId,
    agentId: agent.id,
    tenantId: resolvedTenantId,
    walletAddress: agent.walletAddress,
    chainType: "evm",
    walletIndex: normalizedWalletIndex,
  };
}

/**
 * Restore/import a mnemonic-backed user wallet.
 *
 * If no user wallet exists, this recreates the deterministic wallet from the
 * phrase. If a recoverable wallet already exists, the phrase must derive the
 * exact same wallet identity; only then are encrypted key rows refreshed.
 */
export async function restoreRecoverableUserWallet(
  vault: Vault,
  userId: string,
  displayName: string,
  mnemonic: string,
  tenantId?: string,
  walletIndex = 0,
  withinUnit?: (tx: CustodyUnitTx, agentId: string, outcome: CustodyUnitOutcome) => Promise<void>,
): Promise<UserWalletRestoreResult> {
  if (!userId || userId.trim().length === 0) {
    throw new Error("userId is required");
  }
  if (!displayName || displayName.trim().length === 0) {
    throw new Error("displayName is required");
  }

  const normalizedWalletIndex = normalizeUserWalletIndex(walletIndex);
  const agentId = agentIdFor(userId, normalizedWalletIndex);
  const resolvedTenantId = tenantIdFor(userId, tenantId);
  // Defaults and the caller's completion evidence run inside the vault's
  // ordered custody unit, on the locked generation (#966).
  const agent = await vault.restoreAgentFromMnemonic(
    resolvedTenantId,
    agentId,
    `${displayName}'s Recoverable Wallet`,
    mnemonic,
    {
      platformId: `user:${userId}`,
      walletType: "recoverable_user",
      evmIndex: normalizedWalletIndex,
      solanaAccount: normalizedWalletIndex,
    },
    {
      withinUnit: async (tx, outcome) => {
        await applyUserWalletDefaults(userId, resolvedTenantId, normalizedWalletIndex, tx);
        await withinUnit?.(tx, agentId, outcome);
      },
    },
  );

  return {
    userId,
    agentId: agent.id,
    tenantId: resolvedTenantId,
    walletAddress: agent.walletAddress,
    chainType: "evm",
    walletIndex: normalizedWalletIndex,
    restoredExisting: agent.restoredExisting,
  };
}

/**
 * Look up an existing user wallet without creating one.
 *
 * Returns the agent identity if found, or `null` if not yet provisioned.
 *
 * @param vault   The Vault instance.
 * @param userId  The application user ID.
 * @param tenantId Optional override tenant (defaults to `personal-<userId>`).
 */
export async function getUserWallet(
  vault: Vault,
  userId: string,
  tenantId?: string,
  walletIndex = 0,
): Promise<AgentIdentity | null> {
  const agentId = agentIdFor(userId, normalizeUserWalletIndex(walletIndex));
  const resolvedTenantId = tenantIdFor(userId, tenantId);

  const agent = await vault.getAgent(resolvedTenantId, agentId);
  return agent ?? null;
}

/**
 * Apply (or re-apply) the default policy set to a user's wallet.
 * Replaces any existing policies on the agent with the env-resolved defaults
 * from `buildUserWalletDefaultPolicies()`.
 *
 * @param userId    The application user ID.
 * @param tenantId  Optional override tenant (defaults to `personal-<userId>`).
 */
export async function applyUserWalletDefaults(
  userId: string,
  tenantId?: string,
  walletIndex = 0,
  tx?: CustodyUnitTx,
): Promise<void> {
  const normalizedWalletIndex = normalizeUserWalletIndex(walletIndex);
  const agentId = agentIdFor(userId, normalizedWalletIndex);
  const db = (tx ?? getDb()) as ReturnType<typeof getDb>;
  const resolvedTenantId = tenantIdFor(userId, tenantId);

  // Ensure the tenant-scoped agent exists before replacing its policies.
  const [agentRow] = await db
    .select({ id: agents.id })
    .from(agents)
    .where(and(eq(agents.id, agentId), eq(agents.tenantId, resolvedTenantId)));

  if (!agentRow) {
    throw new Error(`Cannot apply default policies: agent "${agentId}" not found in database`);
  }

  const defaults = buildUserWalletDefaultPolicies();

  // Replace policies atomically
  await db.delete(policies).where(eq(policies.agentId, agentId));
  await db.insert(policies).values(
    defaults.map((policy) => {
      const policyId =
        normalizedWalletIndex === 0
          ? `${policy.id}-${userId}`
          : `${policy.id}-${userId}-${normalizedWalletIndex}`;
      return {
        id: policyId,
        agentId,
        type: policy.type,
        enabled: policy.enabled,
        config: policy.config,
      };
    }),
  );

  console.log(
    `[UserWallet] Default policies applied for user "${userId}" (${defaults.length} rules)`,
  );
}

/**
 * Apply institutional default policies (spending cap, rate cap, and optional
 * contract allowlist with blind-approval blocking) to a user's hosted wallet.
 */
export async function applyInstitutionalWalletPolicies(
  userId: string,
  _tenantId?: string,
  walletIndex = 0,
  options?: Pick<HostedWalletTierOptions, "approvedContracts" | "maxApprovalAmount">,
): Promise<void> {
  const normalizedWalletIndex = normalizeUserWalletIndex(walletIndex);
  const agentId = agentIdFor(userId, normalizedWalletIndex);
  const db = getDb();

  const [agentRow] = await db.select({ id: agents.id }).from(agents).where(eq(agents.id, agentId));
  if (!agentRow) {
    throw new Error(
      `Cannot apply institutional policies: agent "${agentId}" not found in database`,
    );
  }

  const rules = buildInstitutionalWalletPolicies(options);
  await db.delete(policies).where(eq(policies.agentId, agentId));
  await db.insert(policies).values(
    rules.map((policy) => {
      const policyId =
        normalizedWalletIndex === 0
          ? `${policy.id}-${userId}`
          : `${policy.id}-${userId}-${normalizedWalletIndex}`;
      return {
        id: policyId,
        agentId,
        type: policy.type,
        enabled: policy.enabled,
        config: policy.config,
      };
    }),
  );
}
