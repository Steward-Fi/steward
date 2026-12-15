/**
 * delegation-chains.ts — hierarchical delegation grants with monotonic scope
 * attenuation, atomic shared ancestor budget reservation, ancestor
 * revalidation at use, cascading revocation, and approval-obligation union.
 *
 * Concurrency contract:
 *  - Every mutation runs inside ONE tenant-audited transaction (state change and
 *    audit evidence commit or roll back together).
 *  - Grant rows are locked with SELECT ... FOR UPDATE in ascending `id` order.
 *    Reservation and settlement lock the leaf-to-root chain; revocation locks
 *    the whole root tree. Both are subsets of the same global order, so two
 *    writers can never wait on each other in opposite directions.
 *  - Budget headroom is checked against the LOCKED rows on every ancestor, so
 *    two sibling sub-grants cannot jointly exceed a shared parent budget.
 *
 * Parent pointers, root ids, and depth are immutable after insert, so a chain
 * discovered by an unlocked walk is re-verified against the locked rows before
 * any decision is made.
 */

import { randomUUID } from "node:crypto";
import {
  type AppendRequiredAudit,
  type DelegationBudgetReservationRow,
  type DelegationGrantorType,
  type DelegationGrantRow,
  delegationBudgetReservations,
  delegationGrants,
  getDb,
  withTenantAuditedTransaction,
} from "@stwd/db";
import {
  assertAttenuatedScope,
  assertChainBudgetHeadroom,
  assertValidDelegationChain,
  DelegationError,
  type DelegationResourceScope,
  type EffectiveDelegation,
  MAX_DELEGATION_APPROVAL_QUORUM,
  MAX_DELEGATION_DEPTH,
  normalizeDelegationScope,
  parseAtomicAmount,
  resolveEffectiveFromChain,
  walkDelegationChain,
} from "@stwd/shared";
import { and, asc, desc, eq, inArray, type SQL } from "drizzle-orm";

type Db = ReturnType<typeof getDb>;
type Tx = Db | Parameters<Parameters<Db["transaction"]>[0]>[0];

/**
 * Who is performing a delegation mutation. `actorId` is a principal string
 * that is only meaningful together with `actorType`: the API key acts as the
 * literal "api-key", which is also a syntactically valid agent id.
 */
export interface DelegationActor {
  tenantId: string;
  actorType: DelegationGrantorType;
  actorId: string;
  requestId?: string | null;
}

export interface CreateDelegationInput {
  parentGrantId?: string | null;
  granteeId: string;
  beneficiaryId?: string;
  resourceScope: unknown;
  budgetLimitAtomic?: string | null;
  canDelegate?: boolean;
  maxDepth?: number;
  approvalRequired?: boolean;
  approvalQuorum?: number;
  reason?: string | null;
  expiresAt?: string | null;
}

export interface ReserveDelegationInput {
  amountAtomic: string;
  executionRef: string;
  expiresAt?: string | null;
}

export interface ListDelegationFilter {
  granteeId?: string;
  beneficiaryId?: string;
  status?: string;
  parentGrantId?: string;
  limit?: number;
}

const PRINCIPAL = /^[\x21-\x7e]{1,255}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EXECUTION_REF = /^[\x21-\x7e]{1,255}$/;

function assertPrincipal(value: unknown, field: string): string {
  if (typeof value !== "string" || !PRINCIPAL.test(value)) {
    throw new DelegationError("invalid_scope", `${field} must be a visible ASCII identifier`);
  }
  return value;
}

export function isDelegationUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

function parseOptionalTimestamp(value: unknown, field: string): Date | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw new DelegationError("invalid_scope", `${field} must be an ISO timestamp`);
  }
  const time = Date.parse(value);
  if (!Number.isFinite(time)) {
    throw new DelegationError("invalid_scope", `${field} must be an ISO timestamp`);
  }
  return new Date(time);
}

function parseOptionalBudget(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  return parseAtomicAmount(value, "budgetLimitAtomic").toString();
}

function serializeGrant(row: DelegationGrantRow) {
  return {
    id: row.id,
    tenantId: row.tenantId,
    parentGrantId: row.parentGrantId,
    rootGrantId: row.rootGrantId,
    grantorId: row.grantorId,
    grantorType: row.grantorType,
    granteeId: row.granteeId,
    beneficiaryId: row.beneficiaryId,
    resourceScope: row.resourceScope,
    budgetLimitAtomic: row.budgetLimitAtomic,
    budgetSpentAtomic: row.budgetSpentAtomic,
    budgetReservedAtomic: row.budgetReservedAtomic,
    canDelegate: row.canDelegate,
    depth: row.depth,
    maxDepth: row.maxDepth,
    approvalRequired: row.approvalRequired,
    approvalQuorum: row.approvalQuorum,
    status: row.status,
    reason: row.reason,
    expiresAt: row.expiresAt?.toISOString() ?? null,
    revokedAt: row.revokedAt?.toISOString() ?? null,
    revokedBy: row.revokedBy,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

function serializeReservation(row: DelegationBudgetReservationRow) {
  return {
    id: row.id,
    tenantId: row.tenantId,
    grantId: row.grantId,
    ancestorGrantIds: row.ancestorGrantIds,
    amountAtomic: row.amountAtomic,
    executionRef: row.executionRef,
    status: row.status,
    expiresAt: row.expiresAt?.toISOString() ?? null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export type SerializedDelegationGrant = ReturnType<typeof serializeGrant>;
export type SerializedDelegationReservation = ReturnType<typeof serializeReservation>;

async function audit(
  append: AppendRequiredAudit,
  actor: DelegationActor,
  action: string,
  resourceType: string,
  resourceId: string,
  metadata: Record<string, unknown>,
): Promise<void> {
  await append({
    tenantId: actor.tenantId,
    actorType: actor.actorType,
    actorId: actor.actorId,
    action,
    resourceType,
    resourceId,
    metadata,
    requestId: actor.requestId ?? null,
  });
}

/** Unlocked leaf-first chain walk with cycle detection and a depth bound. */
async function loadChain(tx: Tx, tenantId: string, grantId: string): Promise<DelegationGrantRow[]> {
  const cache = new Map<string, DelegationGrantRow>();
  let cursor: string | null = grantId;
  const visited = new Set<string>();
  while (cursor !== null && !visited.has(cursor) && visited.size <= MAX_DELEGATION_DEPTH) {
    visited.add(cursor);
    const [row] = await tx
      .select()
      .from(delegationGrants)
      .where(and(eq(delegationGrants.tenantId, tenantId), eq(delegationGrants.id, cursor)))
      .limit(1);
    if (!row) break;
    cache.set(row.id, row);
    cursor = row.parentGrantId;
  }
  return walkDelegationChain(grantId, (id) => cache.get(id));
}

/** Lock grant rows in ascending id order and return them keyed by id. */
async function lockGrants(
  tx: Tx,
  tenantId: string,
  ids: readonly string[],
): Promise<Map<string, DelegationGrantRow>> {
  const sorted = [...new Set(ids)].sort();
  if (sorted.length === 0) return new Map();
  const rows = await tx
    .select()
    .from(delegationGrants)
    .where(and(eq(delegationGrants.tenantId, tenantId), inArray(delegationGrants.id, sorted)))
    .orderBy(asc(delegationGrants.id))
    .for("update");
  return new Map(rows.map((row) => [row.id, row]));
}

/** Lock the chain of `grantId` and return it leaf-first from the locked rows. */
async function lockChain(tx: Tx, tenantId: string, grantId: string) {
  const discovered = await loadChain(tx, tenantId, grantId);
  const locked = await lockGrants(
    tx,
    tenantId,
    discovered.map((row) => row.id),
  );
  // Re-walk on the locked snapshot. Parent pointers are immutable, so a
  // mismatch means a grant disappeared between discovery and locking.
  return walkDelegationChain(grantId, (id) => locked.get(id));
}

function toShape(row: DelegationGrantRow) {
  return row;
}

async function adjustChainBudget(
  tx: Tx,
  tenantId: string,
  chain: readonly DelegationGrantRow[],
  reservedDelta: bigint,
  spentDelta: bigint,
): Promise<void> {
  const now = new Date();
  for (const grant of chain) {
    const reserved = parseAtomicAmount(grant.budgetReservedAtomic) + reservedDelta;
    const spent = parseAtomicAmount(grant.budgetSpentAtomic) + spentDelta;
    if (reserved < 0n || spent < 0n) {
      throw new DelegationError("conflict", "delegation budget accounting underflow");
    }
    await tx
      .update(delegationGrants)
      .set({
        budgetReservedAtomic: reserved.toString(),
        budgetSpentAtomic: spent.toString(),
        updatedAt: now,
      })
      .where(and(eq(delegationGrants.tenantId, tenantId), eq(delegationGrants.id, grant.id)));
    grant.budgetReservedAtomic = reserved.toString();
    grant.budgetSpentAtomic = spent.toString();
  }
}

export class DelegationChainService {
  constructor(
    private readonly runAuditedTransaction: typeof withTenantAuditedTransaction = withTenantAuditedTransaction,
  ) {}

  /** Create a root grant (no parent) or an attenuated child grant. */
  async createDelegationGrant(
    actor: DelegationActor,
    input: CreateDelegationInput,
    authorizeParent?: (parent: DelegationGrantRow) => void,
  ): Promise<SerializedDelegationGrant> {
    const granteeId = assertPrincipal(input.granteeId, "granteeId");
    const beneficiaryId = assertPrincipal(input.beneficiaryId ?? granteeId, "beneficiaryId");
    const resourceScope: DelegationResourceScope = normalizeDelegationScope(input.resourceScope);
    const budgetLimitAtomic = parseOptionalBudget(input.budgetLimitAtomic);
    const expiryOmitted = input.expiresAt === undefined;
    let expiresAt = parseOptionalTimestamp(input.expiresAt, "expiresAt");
    if (expiresAt && expiresAt.getTime() <= Date.now()) {
      throw new DelegationError("invalid_scope", "expiresAt must be in the future");
    }
    const canDelegate = input.canDelegate === true;
    const approvalRequired = input.approvalRequired === true;
    const approvalQuorum = input.approvalQuorum ?? 0;
    if (
      !Number.isSafeInteger(approvalQuorum) ||
      approvalQuorum < 0 ||
      approvalQuorum > MAX_DELEGATION_APPROVAL_QUORUM
    ) {
      throw new DelegationError("invalid_scope", "approvalQuorum must be between 0 and 64");
    }
    const reason =
      typeof input.reason === "string" && input.reason.trim() ? input.reason.trim() : null;
    if (reason && reason.length > 1024) {
      throw new DelegationError("invalid_scope", "reason must be at most 1024 characters");
    }
    const parentGrantId = input.parentGrantId ?? null;
    if (parentGrantId !== null && !isDelegationUuid(parentGrantId)) {
      throw new DelegationError("not_found", "parent grant not found");
    }

    return this.runAuditedTransaction(actor.tenantId, async (txRaw, append) => {
      const tx = txRaw as Tx;
      const id = randomUUID();
      let depth = 0;
      let rootGrantId: string = id;
      let maxDepth = input.maxDepth ?? 3;
      if (parentGrantId === null) {
        if (!Number.isSafeInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DELEGATION_DEPTH) {
          throw new DelegationError("depth_widened", "maxDepth must be between 0 and 8");
        }
        if (canDelegate && maxDepth === 0) {
          throw new DelegationError("depth_exceeded", "a maxDepth 0 grant cannot delegate");
        }
      } else {
        // Revalidate the whole ancestor chain under lock: a revocation racing
        // this creation is either observed here or serialized after it (and
        // then cascades onto the new child).
        const chain = await lockChain(tx, actor.tenantId, parentGrantId);
        assertValidDelegationChain(chain.map(toShape), actor.tenantId);
        const parent = chain[0] as DelegationGrantRow;
        authorizeParent?.(parent);
        maxDepth = input.maxDepth ?? parent.maxDepth;
        // An omitted child expiry inherits the parent's; an explicit null is
        // "unbounded" and is rejected under a bounded parent.
        if (expiryOmitted) expiresAt = parent.expiresAt;
        ({ depth } = assertAttenuatedScope(parent, {
          resourceScope,
          budgetLimitAtomic,
          maxDepth,
          expiresAt,
          canDelegate,
          approvalRequired,
          approvalQuorum,
        }));
        rootGrantId = parent.rootGrantId;
      }
      const [row] = await tx
        .insert(delegationGrants)
        .values({
          id,
          tenantId: actor.tenantId,
          parentGrantId,
          rootGrantId,
          grantorId: actor.actorId,
          grantorType: actor.actorType,
          granteeId,
          beneficiaryId,
          resourceScope,
          budgetLimitAtomic,
          canDelegate,
          depth,
          maxDepth,
          approvalRequired,
          approvalQuorum,
          status: "active",
          reason,
          expiresAt,
        })
        .returning();
      if (!row) throw new DelegationError("conflict", "delegation grant was not created");
      await audit(append, actor, "delegation.grant.create", "delegation_grant", id, {
        parentGrantId,
        rootGrantId,
        granteeId,
        beneficiaryId,
        depth,
        maxDepth,
        canDelegate,
        budgetLimitAtomic,
        approvalRequired,
        approvalQuorum,
      });
      return serializeGrant(row);
    });
  }

  async getDelegationGrant(tenantId: string, grantId: string): Promise<DelegationGrantRow> {
    if (!isDelegationUuid(grantId)) throw new DelegationError("not_found", "grant not found");
    const [row] = await getDb()
      .select()
      .from(delegationGrants)
      .where(and(eq(delegationGrants.tenantId, tenantId), eq(delegationGrants.id, grantId)))
      .limit(1);
    if (!row) throw new DelegationError("not_found", "grant not found");
    return row;
  }

  async listDelegationGrants(
    tenantId: string,
    filter: ListDelegationFilter = {},
  ): Promise<SerializedDelegationGrant[]> {
    const clauses: SQL[] = [eq(delegationGrants.tenantId, tenantId)];
    if (filter.granteeId) clauses.push(eq(delegationGrants.granteeId, filter.granteeId));
    if (filter.beneficiaryId) {
      clauses.push(eq(delegationGrants.beneficiaryId, filter.beneficiaryId));
    }
    if (filter.status) clauses.push(eq(delegationGrants.status, filter.status));
    if (filter.parentGrantId) {
      if (!isDelegationUuid(filter.parentGrantId)) return [];
      clauses.push(eq(delegationGrants.parentGrantId, filter.parentGrantId));
    }
    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    const rows = await getDb()
      .select()
      .from(delegationGrants)
      .where(and(...clauses))
      .orderBy(desc(delegationGrants.createdAt), asc(delegationGrants.id))
      .limit(limit);
    return rows.map(serializeGrant);
  }

  /**
   * Resolve effective authority by walking every ancestor to the root. Throws
   * if any ancestor is missing, cross-tenant, revoked, or expired. Approval
   * requirement is the OR and quorum the MAX over the whole chain.
   */
  async resolveEffectiveDelegation(
    tenantId: string,
    grantId: string,
    now: Date = new Date(),
  ): Promise<EffectiveDelegation> {
    if (!isDelegationUuid(grantId)) throw new DelegationError("not_found", "grant not found");
    const chain = await loadChain(getDb(), tenantId, grantId);
    assertValidDelegationChain(chain.map(toShape), tenantId, now);
    return resolveEffectiveFromChain(chain.map(toShape));
  }

  /**
   * Atomically reserve `amountAtomic` against the grant and EVERY ancestor.
   * Idempotent on (tenant, executionRef): a replay with the same grant and
   * amount returns the original reservation; any other reuse is a conflict.
   */
  async reserveDelegationBudget(
    actor: DelegationActor,
    grantId: string,
    input: ReserveDelegationInput,
    authorizeLeaf?: (leaf: DelegationGrantRow) => void,
  ): Promise<{ reservation: SerializedDelegationReservation; replayed: boolean }> {
    if (!isDelegationUuid(grantId)) throw new DelegationError("not_found", "grant not found");
    const amount = parseAtomicAmount(input.amountAtomic, "amountAtomic");
    if (amount <= 0n) throw new DelegationError("invalid_budget", "amountAtomic must be positive");
    if (typeof input.executionRef !== "string" || !EXECUTION_REF.test(input.executionRef)) {
      throw new DelegationError("invalid_scope", "executionRef must be 1-255 visible ASCII");
    }
    const expiresAt = parseOptionalTimestamp(input.expiresAt, "expiresAt");

    return this.runAuditedTransaction(actor.tenantId, async (txRaw, append) => {
      const tx = txRaw as Tx;
      const chain = await lockChain(tx, actor.tenantId, grantId);
      const leaf = chain[0] as DelegationGrantRow;
      authorizeLeaf?.(leaf);
      const [existing] = await tx
        .select()
        .from(delegationBudgetReservations)
        .where(
          and(
            eq(delegationBudgetReservations.tenantId, actor.tenantId),
            eq(delegationBudgetReservations.executionRef, input.executionRef),
          ),
        )
        .limit(1);
      if (existing) {
        if (existing.grantId !== grantId || existing.amountAtomic !== amount.toString()) {
          throw new DelegationError(
            "conflict",
            "executionRef already used for another reservation",
          );
        }
        return { reservation: serializeReservation(existing), replayed: true };
      }
      // Ancestor revalidation at use: every ancestor must still be active,
      // unexpired, same-tenant, and correctly linked at reservation time.
      assertValidDelegationChain(chain.map(toShape), actor.tenantId);
      const effectiveExpiry = resolveEffectiveFromChain(chain.map(toShape)).expiresAt;
      if (expiresAt && effectiveExpiry && expiresAt.getTime() > Date.parse(effectiveExpiry)) {
        throw new DelegationError("expiry_widened", "reservation outlives the delegation chain");
      }
      assertChainBudgetHeadroom(chain.map(toShape), amount);
      await adjustChainBudget(tx, actor.tenantId, chain, amount, 0n);
      const ancestorGrantIds = chain.slice(1).map((grant) => grant.id);
      const [reservation] = await tx
        .insert(delegationBudgetReservations)
        .values({
          tenantId: actor.tenantId,
          grantId,
          ancestorGrantIds,
          amountAtomic: amount.toString(),
          executionRef: input.executionRef,
          status: "reserved",
          expiresAt: expiresAt ?? (effectiveExpiry ? new Date(effectiveExpiry) : null),
        })
        .returning();
      if (!reservation) throw new DelegationError("conflict", "reservation was not created");
      await audit(
        append,
        actor,
        "delegation.budget.reserve",
        "delegation_budget_reservation",
        reservation.id,
        { grantId, ancestorGrantIds, amountAtomic: amount.toString() },
      );
      return { reservation: serializeReservation(reservation), replayed: false };
    });
  }

  private async finishReservation(
    actor: DelegationActor,
    reservationId: string,
    outcome: "settled" | "released",
    authorize?: (leaf: DelegationGrantRow) => void,
  ): Promise<SerializedDelegationReservation> {
    if (!isDelegationUuid(reservationId)) {
      throw new DelegationError("not_found", "reservation not found");
    }
    return this.runAuditedTransaction(actor.tenantId, async (txRaw, append) => {
      const tx = txRaw as Tx;
      const [peek] = await tx
        .select()
        .from(delegationBudgetReservations)
        .where(
          and(
            eq(delegationBudgetReservations.tenantId, actor.tenantId),
            eq(delegationBudgetReservations.id, reservationId),
          ),
        )
        .limit(1);
      if (!peek) throw new DelegationError("not_found", "reservation not found");
      // Lock grants first (global id order), then the reservation row.
      const locked = await lockGrants(tx, actor.tenantId, [peek.grantId, ...peek.ancestorGrantIds]);
      const [reservation] = await tx
        .select()
        .from(delegationBudgetReservations)
        .where(
          and(
            eq(delegationBudgetReservations.tenantId, actor.tenantId),
            eq(delegationBudgetReservations.id, reservationId),
          ),
        )
        .limit(1)
        .for("update");
      if (!reservation) throw new DelegationError("not_found", "reservation not found");
      const leaf = locked.get(reservation.grantId);
      if (!leaf) throw new DelegationError("not_found", "reservation not found");
      authorize?.(leaf);
      if (reservation.status === outcome) return serializeReservation(reservation);
      if (reservation.status !== "reserved") {
        throw new DelegationError("conflict", `reservation is already ${reservation.status}`);
      }
      if (
        outcome === "settled" &&
        reservation.expiresAt &&
        reservation.expiresAt.getTime() <= Date.now()
      ) {
        throw new DelegationError("conflict", "reservation has expired");
      }
      const chain = [reservation.grantId, ...reservation.ancestorGrantIds].map((id) => {
        const row = locked.get(id);
        if (!row) throw new DelegationError("ancestor_missing", "delegation ancestor is missing");
        return row;
      });
      const amount = parseAtomicAmount(reservation.amountAtomic);
      await adjustChainBudget(
        tx,
        actor.tenantId,
        chain,
        -amount,
        outcome === "settled" ? amount : 0n,
      );
      const [updated] = await tx
        .update(delegationBudgetReservations)
        .set({ status: outcome, updatedAt: new Date() })
        .where(
          and(
            eq(delegationBudgetReservations.tenantId, actor.tenantId),
            eq(delegationBudgetReservations.id, reservationId),
            eq(delegationBudgetReservations.status, "reserved"),
          ),
        )
        .returning();
      if (!updated) throw new DelegationError("conflict", "reservation state changed");
      await audit(
        append,
        actor,
        outcome === "settled" ? "delegation.budget.settle" : "delegation.budget.release",
        "delegation_budget_reservation",
        reservationId,
        { grantId: reservation.grantId, amountAtomic: reservation.amountAtomic },
      );
      return serializeReservation(updated);
    });
  }

  settleDelegationBudget(
    actor: DelegationActor,
    reservationId: string,
    authorize?: (leaf: DelegationGrantRow) => void,
  ) {
    return this.finishReservation(actor, reservationId, "settled", authorize);
  }

  releaseDelegationBudget(
    actor: DelegationActor,
    reservationId: string,
    authorize?: (leaf: DelegationGrantRow) => void,
  ) {
    return this.finishReservation(actor, reservationId, "released", authorize);
  }

  /**
   * Revoke a grant and ALL descendants, then release every still-reserved
   * budget reservation held by a revoked grant (decrementing the leaf and all
   * of its ancestors). Locks the whole root tree in ascending id order.
   */
  async revokeDelegationGrant(
    actor: DelegationActor,
    grantId: string,
    reason?: string | null,
    authorize?: (target: DelegationGrantRow, tree: Map<string, DelegationGrantRow>) => void,
  ): Promise<{ revokedGrantIds: string[]; releasedReservationIds: string[] }> {
    if (!isDelegationUuid(grantId)) throw new DelegationError("not_found", "grant not found");
    return this.runAuditedTransaction(actor.tenantId, async (txRaw, append) => {
      const tx = txRaw as Tx;
      const [target] = await tx
        .select()
        .from(delegationGrants)
        .where(and(eq(delegationGrants.tenantId, actor.tenantId), eq(delegationGrants.id, grantId)))
        .limit(1);
      if (!target) throw new DelegationError("not_found", "grant not found");
      const treeIds = (
        await tx
          .select({ id: delegationGrants.id })
          .from(delegationGrants)
          .where(
            and(
              eq(delegationGrants.tenantId, actor.tenantId),
              eq(delegationGrants.rootGrantId, target.rootGrantId),
            ),
          )
      ).map((row) => row.id);
      const tree = await lockGrants(tx, actor.tenantId, treeIds);
      const lockedTarget = tree.get(grantId);
      if (!lockedTarget) throw new DelegationError("not_found", "grant not found");
      authorize?.(lockedTarget, tree);

      // Descendants by bounded BFS over the locked tree.
      const children = new Map<string, string[]>();
      for (const row of tree.values()) {
        if (!row.parentGrantId) continue;
        const list = children.get(row.parentGrantId) ?? [];
        list.push(row.id);
        children.set(row.parentGrantId, list);
      }
      const revokeSet = new Set<string>([grantId]);
      const queue = [grantId];
      while (queue.length > 0) {
        const next = queue.shift() as string;
        for (const child of children.get(next) ?? []) {
          if (revokeSet.has(child)) continue;
          revokeSet.add(child);
          queue.push(child);
        }
      }
      const now = new Date();
      const newlyRevoked = [...revokeSet].filter((id) => tree.get(id)?.status === "active");
      if (newlyRevoked.length > 0) {
        await tx
          .update(delegationGrants)
          .set({ status: "revoked", revokedAt: now, revokedBy: actor.actorId, updatedAt: now })
          .where(
            and(
              eq(delegationGrants.tenantId, actor.tenantId),
              inArray(delegationGrants.id, newlyRevoked),
            ),
          );
        for (const id of newlyRevoked) {
          const row = tree.get(id) as DelegationGrantRow;
          row.status = "revoked";
        }
      }

      const pending = await tx
        .select()
        .from(delegationBudgetReservations)
        .where(
          and(
            eq(delegationBudgetReservations.tenantId, actor.tenantId),
            inArray(delegationBudgetReservations.grantId, [...revokeSet]),
            eq(delegationBudgetReservations.status, "reserved"),
          ),
        )
        .orderBy(asc(delegationBudgetReservations.id))
        .for("update");
      const releasedReservationIds: string[] = [];
      for (const reservation of pending) {
        const chain = [reservation.grantId, ...reservation.ancestorGrantIds].map((id) => {
          const row = tree.get(id);
          if (!row) throw new DelegationError("ancestor_missing", "delegation ancestor is missing");
          return row;
        });
        await adjustChainBudget(
          tx,
          actor.tenantId,
          chain,
          -parseAtomicAmount(reservation.amountAtomic),
          0n,
        );
        await tx
          .update(delegationBudgetReservations)
          .set({ status: "released", updatedAt: now })
          .where(
            and(
              eq(delegationBudgetReservations.tenantId, actor.tenantId),
              eq(delegationBudgetReservations.id, reservation.id),
            ),
          );
        releasedReservationIds.push(reservation.id);
      }
      const revokedGrantIds = [...revokeSet].sort();
      await audit(append, actor, "delegation.grant.revoke", "delegation_grant", grantId, {
        rootGrantId: target.rootGrantId,
        revokedGrantIds,
        newlyRevokedCount: newlyRevoked.length,
        releasedReservationIds,
        reason: typeof reason === "string" ? reason.slice(0, 1024) : null,
      });
      return { revokedGrantIds, releasedReservationIds };
    });
  }

  /** Read a reservation (tenant-scoped). */
  async getReservation(tenantId: string, reservationId: string) {
    if (!isDelegationUuid(reservationId)) {
      throw new DelegationError("not_found", "reservation not found");
    }
    const [row] = await getDb()
      .select()
      .from(delegationBudgetReservations)
      .where(
        and(
          eq(delegationBudgetReservations.tenantId, tenantId),
          eq(delegationBudgetReservations.id, reservationId),
        ),
      )
      .limit(1);
    if (!row) throw new DelegationError("not_found", "reservation not found");
    return row;
  }

  serializeGrant = serializeGrant;
}

export const delegationChainService = new DelegationChainService();
