/**
 * delegation.ts — pure attenuation and chain-validation helpers for
 * hierarchical delegation grants (Pillar 3-A).
 *
 * Invariants enforced here (all fail closed with a typed DelegationError):
 *  - Monotonic attenuation: a child grant's operations, resources, hosts, and
 *    chains are subsets of its parent's; expiry, budget, and maxDepth can only
 *    narrow; the parent must allow re-delegation; depth is parent.depth + 1 and
 *    bounded by both parent.maxDepth and MAX_DELEGATION_DEPTH.
 *  - Chain walk: every ancestor up to the root exists, belongs to the same
 *    tenant, is active and unexpired, and the walk detects cycles and is bounded
 *    by MAX_DELEGATION_DEPTH.
 *  - Approval-obligation union: the effective approval requirement is the OR of
 *    every ancestor's requirement and the effective quorum is the maximum, so a
 *    child can never weaken an obligation imposed above it.
 *
 * Budgets are non-negative integer strings in atomic units and are compared as
 * BigInt so wei-scale values never lose precision.
 */

/** Hard system ceiling on chain depth, independent of per-grant maxDepth. */
export const MAX_DELEGATION_DEPTH = 8;
/** Upper bound on approval quorum accepted on any grant. */
export const MAX_DELEGATION_APPROVAL_QUORUM = 64;

export const DELEGATION_GRANT_STATUSES = ["active", "revoked", "expired"] as const;
export type DelegationGrantStatus = (typeof DELEGATION_GRANT_STATUSES)[number];

export const DELEGATION_RESERVATION_STATUSES = ["reserved", "settled", "released"] as const;
export type DelegationReservationStatus = (typeof DELEGATION_RESERVATION_STATUSES)[number];

export interface DelegationResourceScope {
  operations: string[];
  resources: string[];
  hosts?: string[];
  chains?: number[];
}

/** The fields of a grant that participate in attenuation and chain checks. */
export interface DelegationGrantShape {
  id: string;
  tenantId: string;
  parentGrantId: string | null;
  rootGrantId: string;
  resourceScope: DelegationResourceScope;
  budgetLimitAtomic: string | null;
  budgetSpentAtomic?: string;
  budgetReservedAtomic?: string;
  canDelegate: boolean;
  depth: number;
  maxDepth: number;
  approvalRequired: boolean;
  approvalQuorum: number;
  status: string;
  expiresAt: Date | string | null;
}

/** Requested properties of a new child grant (before depth is assigned). */
export interface DelegationChildRequest {
  resourceScope: DelegationResourceScope;
  budgetLimitAtomic: string | null;
  maxDepth: number;
  expiresAt: Date | string | null;
  canDelegate?: boolean;
  approvalRequired?: boolean;
  approvalQuorum?: number;
}

export type DelegationErrorCode =
  | "invalid_scope"
  | "invalid_budget"
  | "scope_widened"
  | "expiry_widened"
  | "budget_widened"
  | "depth_widened"
  | "depth_exceeded"
  | "delegation_forbidden"
  | "ancestor_missing"
  | "ancestor_cross_tenant"
  | "ancestor_revoked"
  | "ancestor_expired"
  | "cycle_detected"
  | "budget_exceeded"
  | "not_found"
  | "conflict";

export class DelegationError extends Error {
  constructor(
    readonly code: DelegationErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "DelegationError";
  }
}

const ATOMIC_AMOUNT = /^(0|[1-9][0-9]{0,77})$/;
const SCOPE_TOKEN = /^[\x21-\x7e]{1,255}$/;
const MAX_SCOPE_ENTRIES = 256;

/** Parse a non-negative integer atomic amount string; throws on anything else. */
export function parseAtomicAmount(value: unknown, field = "amount"): bigint {
  if (typeof value !== "string" || !ATOMIC_AMOUNT.test(value)) {
    throw new DelegationError(
      "invalid_budget",
      `${field} must be a non-negative integer string in atomic units`,
    );
  }
  return BigInt(value);
}

function normalizeStringList(
  value: unknown,
  field: string,
  required: boolean,
): string[] | undefined {
  if (value === undefined || value === null) {
    if (required) throw new DelegationError("invalid_scope", `${field} is required`);
    return undefined;
  }
  if (!Array.isArray(value) || value.length > MAX_SCOPE_ENTRIES) {
    throw new DelegationError("invalid_scope", `${field} must be an array of at most 256 entries`);
  }
  const out = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== "string" || !SCOPE_TOKEN.test(entry)) {
      throw new DelegationError("invalid_scope", `${field} entries must be visible ASCII tokens`);
    }
    out.add(field === "hosts" ? entry.toLowerCase() : entry);
  }
  return [...out].sort();
}

/** Validate and canonicalize (dedupe + sort) a resource scope. */
export function normalizeDelegationScope(value: unknown): DelegationResourceScope {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DelegationError("invalid_scope", "resourceScope must be an object");
  }
  const raw = value as Record<string, unknown>;
  for (const key of Object.keys(raw)) {
    if (!["operations", "resources", "hosts", "chains"].includes(key)) {
      throw new DelegationError("invalid_scope", `resourceScope.${key} is not supported`);
    }
  }
  const operations = normalizeStringList(raw.operations, "operations", true) ?? [];
  const resources = normalizeStringList(raw.resources, "resources", true) ?? [];
  if (operations.length === 0) {
    throw new DelegationError("invalid_scope", "operations must not be empty");
  }
  const hosts = normalizeStringList(raw.hosts, "hosts", false);
  let chains: number[] | undefined;
  if (raw.chains !== undefined && raw.chains !== null) {
    if (!Array.isArray(raw.chains) || raw.chains.length > MAX_SCOPE_ENTRIES) {
      throw new DelegationError("invalid_scope", "chains must be an array of at most 256 entries");
    }
    const set = new Set<number>();
    for (const chain of raw.chains) {
      if (typeof chain !== "number" || !Number.isSafeInteger(chain) || chain <= 0) {
        throw new DelegationError("invalid_scope", "chains entries must be positive integers");
      }
      set.add(chain);
    }
    chains = [...set].sort((a, b) => a - b);
  }
  return {
    operations,
    resources,
    ...(hosts !== undefined ? { hosts } : {}),
    ...(chains !== undefined ? { chains } : {}),
  };
}

function toTime(value: Date | string | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  const time = value instanceof Date ? value.getTime() : Date.parse(value);
  if (!Number.isFinite(time)) {
    throw new DelegationError("invalid_scope", "expiresAt must be a valid timestamp");
  }
  return time;
}

function isSubset<T>(child: readonly T[], parent: readonly T[]): boolean {
  const allowed = new Set(parent);
  return child.every((entry) => allowed.has(entry));
}

/**
 * Optional dimension rule: an absent parent dimension means "unrestricted", so
 * any child value is a narrowing. A restricted parent dimension requires the
 * child to also restrict it (absent child = unrestricted = widening) to a subset.
 */
function optionalSubset<T>(child: readonly T[] | undefined, parent: readonly T[] | undefined) {
  if (parent === undefined) return true;
  if (child === undefined) return false;
  return isSubset(child, parent);
}

/**
 * Assert that `child` is a monotonic attenuation of `parent`. Returns the depth
 * the child grant must be stored with.
 */
export function assertAttenuatedScope(
  parent: DelegationGrantShape,
  child: DelegationChildRequest,
): { depth: number } {
  if (!parent.canDelegate) {
    throw new DelegationError("delegation_forbidden", "parent grant does not allow delegation");
  }
  const depth = parent.depth + 1;
  if (depth > parent.maxDepth || depth > MAX_DELEGATION_DEPTH) {
    throw new DelegationError("depth_exceeded", "delegation depth limit exceeded");
  }
  if (
    !Number.isSafeInteger(child.maxDepth) ||
    child.maxDepth < depth ||
    child.maxDepth > parent.maxDepth ||
    child.maxDepth > MAX_DELEGATION_DEPTH
  ) {
    throw new DelegationError(
      "depth_widened",
      "child maxDepth must be between its own depth and the parent maxDepth",
    );
  }
  if (child.canDelegate && depth >= child.maxDepth) {
    // A grant at its own depth ceiling cannot mint further children.
    throw new DelegationError("depth_exceeded", "child at its depth ceiling cannot delegate");
  }
  const p = parent.resourceScope;
  const c = child.resourceScope;
  if (!isSubset(c.operations, p.operations)) {
    throw new DelegationError("scope_widened", "child operations exceed parent operations");
  }
  if (!isSubset(c.resources, p.resources)) {
    throw new DelegationError("scope_widened", "child resources exceed parent resources");
  }
  if (!optionalSubset(c.hosts, p.hosts)) {
    throw new DelegationError("scope_widened", "child hosts exceed parent hosts");
  }
  if (!optionalSubset(c.chains, p.chains)) {
    throw new DelegationError("scope_widened", "child chains exceed parent chains");
  }
  const parentExpiry = toTime(parent.expiresAt);
  const childExpiry = toTime(child.expiresAt);
  if (parentExpiry !== null && (childExpiry === null || childExpiry > parentExpiry)) {
    throw new DelegationError("expiry_widened", "child expiresAt must not exceed parent expiresAt");
  }
  if (parent.budgetLimitAtomic !== null) {
    if (child.budgetLimitAtomic === null) {
      throw new DelegationError("budget_widened", "child of a bounded grant must be bounded");
    }
    const parentLimit = parseAtomicAmount(parent.budgetLimitAtomic, "parent budgetLimitAtomic");
    const childLimit = parseAtomicAmount(child.budgetLimitAtomic, "budgetLimitAtomic");
    if (childLimit > parentLimit) {
      throw new DelegationError("budget_widened", "child budget exceeds parent budget");
    }
  } else if (child.budgetLimitAtomic !== null) {
    parseAtomicAmount(child.budgetLimitAtomic, "budgetLimitAtomic");
  }
  const quorum = child.approvalQuorum ?? 0;
  if (!Number.isSafeInteger(quorum) || quorum < 0 || quorum > MAX_DELEGATION_APPROVAL_QUORUM) {
    throw new DelegationError("invalid_scope", "approvalQuorum must be between 0 and 64");
  }
  return { depth };
}

/**
 * Validate an ancestor chain ordered leaf-first (`chain[0]` is the grant
 * itself, `chain[chain.length - 1]` the root). Rejects missing links, tenant
 * crossings, revoked or expired ancestors, cycles, and over-deep chains.
 */
export function assertValidDelegationChain(
  chain: readonly DelegationGrantShape[],
  tenantId: string,
  now: Date = new Date(),
): void {
  if (chain.length === 0) throw new DelegationError("not_found", "grant not found");
  if (chain.length > MAX_DELEGATION_DEPTH + 1) {
    throw new DelegationError("depth_exceeded", "delegation chain exceeds maximum depth");
  }
  const visited = new Set<string>();
  const nowMs = now.getTime();
  const rootId = chain[0]?.rootGrantId;
  for (let index = 0; index < chain.length; index++) {
    const grant = chain[index] as DelegationGrantShape;
    if (visited.has(grant.id)) throw new DelegationError("cycle_detected", "delegation cycle");
    visited.add(grant.id);
    if (grant.tenantId !== tenantId) {
      throw new DelegationError("ancestor_cross_tenant", "delegation ancestor crosses tenants");
    }
    if (grant.rootGrantId !== rootId) {
      throw new DelegationError("ancestor_missing", "delegation chain root mismatch");
    }
    if (grant.depth !== chain.length - 1 - index || grant.depth > MAX_DELEGATION_DEPTH) {
      throw new DelegationError("ancestor_missing", "delegation chain depth mismatch");
    }
    if (grant.status === "revoked") {
      throw new DelegationError("ancestor_revoked", "delegation ancestor is revoked");
    }
    if (grant.status !== "active") {
      throw new DelegationError("ancestor_expired", "delegation ancestor is not active");
    }
    const expiry = toTime(grant.expiresAt);
    if (expiry !== null && expiry <= nowMs) {
      throw new DelegationError("ancestor_expired", "delegation ancestor is expired");
    }
    const next = chain[index + 1];
    if (next) {
      if (grant.parentGrantId !== next.id) {
        throw new DelegationError("ancestor_missing", "delegation ancestor is missing");
      }
    } else if (grant.parentGrantId !== null || grant.id !== grant.rootGrantId) {
      throw new DelegationError("ancestor_missing", "delegation root is missing");
    }
  }
}

/**
 * Walk a parent chain from `startId` using `lookup`, with visited-set cycle
 * detection and a strict depth bound. Returns grants ordered leaf-first.
 */
export function walkDelegationChain<T extends DelegationGrantShape>(
  startId: string,
  lookup: (id: string) => T | undefined,
): T[] {
  const chain: T[] = [];
  const visited = new Set<string>();
  let cursor: string | null = startId;
  while (cursor !== null) {
    if (visited.has(cursor)) throw new DelegationError("cycle_detected", "delegation cycle");
    if (chain.length > MAX_DELEGATION_DEPTH) {
      throw new DelegationError("depth_exceeded", "delegation chain exceeds maximum depth");
    }
    visited.add(cursor);
    const grant = lookup(cursor);
    if (!grant) {
      throw new DelegationError(
        chain.length === 0 ? "not_found" : "ancestor_missing",
        chain.length === 0 ? "grant not found" : "delegation ancestor is missing",
      );
    }
    chain.push(grant);
    cursor = grant.parentGrantId;
  }
  return chain;
}

export interface EffectiveDelegation {
  grantId: string;
  rootGrantId: string;
  depth: number;
  chain: string[];
  resourceScope: DelegationResourceScope;
  approvalRequired: boolean;
  approvalQuorum: number;
  expiresAt: string | null;
  /** Smallest remaining headroom over every bounded grant in the chain. */
  remainingBudgetAtomic: string | null;
}

/**
 * Compute effective authority over a validated leaf-first chain. Approval
 * obligations are the union of all ancestors; the expiry is the earliest
 * bounded expiry; the remaining budget is the minimum headroom.
 */
export function resolveEffectiveFromChain(
  chain: readonly DelegationGrantShape[],
): EffectiveDelegation {
  const leaf = chain[0];
  if (!leaf) throw new DelegationError("not_found", "grant not found");
  let approvalRequired = false;
  let approvalQuorum = 0;
  let expiry: number | null = null;
  let remaining: bigint | null = null;
  for (const grant of chain) {
    approvalRequired = approvalRequired || grant.approvalRequired;
    approvalQuorum = Math.max(approvalQuorum, grant.approvalQuorum);
    const time = toTime(grant.expiresAt);
    if (time !== null) expiry = expiry === null ? time : Math.min(expiry, time);
    if (grant.budgetLimitAtomic !== null) {
      const headroom =
        parseAtomicAmount(grant.budgetLimitAtomic) -
        parseAtomicAmount(grant.budgetSpentAtomic ?? "0") -
        parseAtomicAmount(grant.budgetReservedAtomic ?? "0");
      const clamped = headroom < 0n ? 0n : headroom;
      remaining = remaining === null || clamped < remaining ? clamped : remaining;
    }
  }
  if (approvalQuorum > 0) approvalRequired = true;
  if (approvalRequired && approvalQuorum < 1) approvalQuorum = 1;
  return {
    grantId: leaf.id,
    rootGrantId: leaf.rootGrantId,
    depth: leaf.depth,
    chain: chain.map((grant) => grant.id),
    resourceScope: leaf.resourceScope,
    approvalRequired,
    approvalQuorum,
    expiresAt: expiry === null ? null : new Date(expiry).toISOString(),
    remainingBudgetAtomic: remaining === null ? null : remaining.toString(),
  };
}

/**
 * Verify that reserving `amount` keeps `spent + reserved + amount <= limit` on
 * every bounded grant in the chain. Throws budget_exceeded otherwise.
 */
export function assertChainBudgetHeadroom(
  chain: readonly DelegationGrantShape[],
  amount: bigint,
): void {
  if (amount <= 0n) throw new DelegationError("invalid_budget", "amount must be positive");
  for (const grant of chain) {
    if (grant.budgetLimitAtomic === null) continue;
    const limit = parseAtomicAmount(grant.budgetLimitAtomic);
    const used =
      parseAtomicAmount(grant.budgetSpentAtomic ?? "0") +
      parseAtomicAmount(grant.budgetReservedAtomic ?? "0");
    if (used + amount > limit) {
      throw new DelegationError("budget_exceeded", "delegation budget exceeded");
    }
  }
}
