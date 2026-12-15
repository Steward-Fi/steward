import { and, asc, eq, inArray, type SQL, sql } from "drizzle-orm";
import {
  type AppendRequiredAudit,
  type AuditEventInput,
  withDeletionAuditedTransaction,
} from "./audit-chain";
import { type getDb, hasPGLiteOverride } from "./client";
import { LockClass, markLockOrderSavepoint, noteLockAcquisition } from "./lock-order-tracker";
import { agents, tenants, transactions } from "./schema";
import { userTenants } from "./schema-auth";

export {
  highestHeldLockClass,
  LockClass,
  LockOrderViolation,
  markLockOrderSavepoint,
  noteLockAcquisition,
  runInLockOrderScope,
  runInRequestLockOrderScope,
  withoutLockTracking,
} from "./lock-order-tracker";

/** Any drizzle transaction or database handle. */
export interface LockTx {
  execute(query: SQL): PromiseLike<unknown>;
}

function usesAdvisoryLocks(): boolean {
  return (
    !hasPGLiteOverride() &&
    process.env.STEWARD_DB_MODE !== "pglite" &&
    process.env.STEWARD_PGLITE_MEMORY !== "true"
  );
}

/** Shared key for every writer of one agent's authority, including creation
 * and retirement, where no row exists yet to lock. */
export function agentAuthorityLockKey(tenantId: string, agentId: string): string {
  return `steward_agent_authority_${tenantId}:${agentId}`;
}

/** Shared key for one custody tuple; must stay byte-identical to the vault's. */
export function custodyLockKey(
  tenantId: string,
  agentId: string,
  chainFamily: string,
  venue: string | null,
): string {
  return JSON.stringify(["vault-custody-v1", tenantId, agentId, chainFamily, venue]);
}

export interface CustodyTuple {
  chainFamily: string;
  venue: string | null;
}

/** Sort custody by (family, venue) with a null venue first; tenant and agent
 * are fixed per call. */
export function sortCustodyTuples<T extends CustodyTuple>(tuples: readonly T[]): T[] {
  return [...tuples].sort((left, right) => {
    if (left.chainFamily !== right.chainFamily) {
      return left.chainFamily < right.chainFamily ? -1 : 1;
    }
    if (left.venue === right.venue) return 0;
    if (left.venue === null) return -1;
    if (right.venue === null) return 1;
    return left.venue < right.venue ? -1 : 1;
  });
}

export async function lockTenantDeletionFence(tx: LockTx, tenantId: string): Promise<void> {
  noteLockAcquisition(tx, LockClass.deletionFence, `fence:${tenantId}`);
  await tx.execute(sql`SELECT public.steward_lock_tenant_deletion(${tenantId})`);
}

/** Shared spend key used by ordinary signing, protected voting and
 * transaction cleanup. When both are needed, spend precedes authority. */
export async function lockAgentSpend(tx: LockTx, agentId: string): Promise<void> {
  // Same class as authority, but ordered first ("0:" < "1:"), so the checker
  // reports an authority-then-spend inversion instead of accepting it.
  noteLockAcquisition(tx, LockClass.agentAuthority, `spend:${agentId}`, `0:${agentId}`);
  if (usesAdvisoryLocks())
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${agentId},0))`);
}

/** Take the shared agent-authority advisory key for each agent, ascending. */
export async function lockAgentAuthorities(
  tx: LockTx,
  tenantId: string,
  agentIds: readonly string[],
): Promise<void> {
  const sorted = [...new Set(agentIds)].sort();
  for (const agentId of sorted) {
    noteLockAcquisition(
      tx,
      LockClass.agentAuthority,
      `authority:${tenantId}:${agentId}`,
      `1:${tenantId}:${agentId}`,
    );
  }
  if (!usesAdvisoryLocks()) return;
  for (const agentId of sorted) {
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtextextended(${agentAuthorityLockKey(tenantId, agentId)}, 0))`,
    );
  }
}

export async function lockCustodyTuples(
  tx: LockTx,
  tenantId: string,
  agentId: string,
  tuples: readonly CustodyTuple[],
): Promise<void> {
  const sorted = sortCustodyTuples(tuples);
  for (const tuple of sorted) {
    noteLockAcquisition(
      tx,
      LockClass.custody,
      `custody:${custodyLockKey(tenantId, agentId, tuple.chainFamily, tuple.venue)}`,
      custodyOrderKey(tenantId, agentId, tuple),
    );
  }
  if (!usesAdvisoryLocks()) return;
  for (const tuple of sorted) {
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtextextended(${custodyLockKey(tenantId, agentId, tuple.chainFamily, tuple.venue)}, 0))`,
    );
  }
}

/** Declare a row lock the caller takes itself (agent row, child rows), so the
 * order assertion also covers implicit UPDATE and FK locks. */
export function noteRowLock(tx: object, cls: LockClass, key?: string, order?: string): void {
  noteLockAcquisition(tx, cls, key, order);
}

/** Same-class sort key for a custody tuple: (tenant, agent, family, venue)
 * with a null venue first. */
function custodyOrderKey(tenantId: string, agentId: string, tuple: CustodyTuple): string {
  return `${tenantId}\u0000${agentId}\u0000${tuple.chainFamily}\u0000${tuple.venue === null ? "" : `\u0001${tuple.venue}`}`;
}

/** Row-lock keys shared by every caller so re-acquisition is recognized. */
export const rowLockKey = {
  tenantParent: (tenantId: string) => `tenant:${tenantId}`,
  agent: (tenantId: string, agentId: string) => `agent:${tenantId}:${agentId}`,
};

/**
 * Tenant-audited unit that defers the audit-chain lock to the first append, on
 * the same handle. Callers take every conflicting resource lock first; any
 * ordered acquisition after an append fails the order assertion.
 */
export function withOrderedAuditedTransaction<T>(
  tenantId: string,
  fn: (tx: unknown, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  // The audit chain notes class 10 on this transaction when it is taken.
  return withDeletionAuditedTransaction(tenantId, fn);
}

type OrderedDb = ReturnType<typeof getDb>;
/** A drizzle transaction (or the request-bound handle) the plan runs on. */
export type OrderedTx = Parameters<Parameters<OrderedDb["transaction"]>[0]>[0];

export interface OrderedCustodyTuple extends CustodyTuple {
  agentId: string;
}

/**
 * Every lock one mutation will hold, declared up front. Classes are acquired
 * in canonical order and keys ascending within a class, whatever order the
 * caller lists them in. Implicit acquisitions are declared too: an INSERT of
 * an agent or child row takes the tenant or agent FK key share, and an UPDATE
 * or DELETE takes the row lock, so the caller names the parent or row here
 * and the primitive takes (and annotates) it explicitly before `mutate`.
 */
export interface OrderedLockPlan {
  /** Class 2: tenant deletion fence. */
  deletionFence?: boolean;
  /** Unlocked reads that run right after the fence and may stop the plan
   * before any later class is requested (for example: refuse instead of
   * queueing behind an executor that holds the agent key share during
   * network I/O). Returning false skips every remaining class. */
  afterDeletionFence?: (tx: OrderedTx) => Promise<boolean>;
  /** Class 3: tenant parent. `key share` covers FK inserts; `update` is deletion. */
  tenantParent?: "key share" | "update";
  /** Class 4: membership rows of these users, FOR SHARE (`all` locks every
   * membership of the tenant FOR UPDATE, for tenant deletion). */
  membership?: { userIds: readonly string[] } | "all";
  /** Class 5: shared agent-authority advisory keys (also for absent agents). */
  authorities?: readonly string[];
  /** Class 6: custody tuples, sorted by (agent, family, venue). */
  custody?: readonly OrderedCustodyTuple[];
  /** Class 7: tenant-scoped agent rows. `all` locks every agent of the tenant. */
  agentRows?: { ids: readonly string[] | "all"; mode: "update" | "key share" };
  /** Class 8: linked transactions of these agents, FOR UPDATE in id order. */
  linkedTransactionsOf?: readonly string[];
  /** Class 9: approval, intent and other child rows; the callback issues the
   * row locks itself and returns what it locked. */
  children?: (tx: OrderedTx) => Promise<unknown>;
}

export interface LockedAgentRow {
  id: string;
  tenantId: string;
  isProtected: boolean;
  ownerUserId: string | null;
  walletType: string | null;
  walletAddress: string;
  platformId: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface OrderedLocks {
  /** True when `afterDeletionFence` stopped the plan; later classes were skipped. */
  stopped: boolean;
  /** False when the tenant parent was requested and no longer exists. */
  tenantPresent: boolean;
  /** Membership rows found, by user id. */
  members: Map<string, { role: string }>;
  /** Locked agent rows by id; an absent id means the row does not exist. */
  agents: Map<string, LockedAgentRow>;
  /** Ids of the locked linked transactions. */
  linkedTransactionIds: string[];
  /** Whatever `plan.children` returned. */
  children: unknown;
}

/**
 * Acquire `plan` on `tx` in canonical order. Use this directly only inside a
 * unit another module already opened (for example the vault custody unit);
 * everything else goes through `withOrderedMutation`.
 */
export async function acquireOrderedLocks(
  tx: OrderedTx,
  tenantId: string,
  plan: OrderedLockPlan,
): Promise<OrderedLocks> {
  const locks: OrderedLocks = {
    stopped: false,
    tenantPresent: true,
    members: new Map(),
    agents: new Map(),
    linkedTransactionIds: [],
    children: undefined,
  };
  if (plan.deletionFence) await lockTenantDeletionFence(tx, tenantId);
  if (plan.afterDeletionFence && !(await plan.afterDeletionFence(tx))) {
    locks.stopped = true;
    return locks;
  }
  if (plan.tenantParent) {
    noteRowLock(tx, LockClass.tenantParent, rowLockKey.tenantParent(tenantId), tenantId);
    const [parent] = await tx
      .select({ id: tenants.id })
      .from(tenants)
      .where(eq(tenants.id, tenantId))
      .for(plan.tenantParent);
    locks.tenantPresent = parent !== undefined;
    if (!parent) return locks;
  }
  if (plan.membership) {
    const all = plan.membership === "all";
    const userIds = all
      ? []
      : [...new Set((plan.membership as { userIds: readonly string[] }).userIds)].sort();
    if (all || userIds.length > 0) {
      noteRowLock(
        tx,
        LockClass.membership,
        `membership:${tenantId}:${all ? "*" : userIds.join(",")}`,
      );
      const rows = await tx
        .select({ userId: userTenants.userId, role: userTenants.role })
        .from(userTenants)
        .where(
          all
            ? eq(userTenants.tenantId, tenantId)
            : and(eq(userTenants.tenantId, tenantId), inArray(userTenants.userId, userIds)),
        )
        .orderBy(asc(userTenants.userId))
        .for(all ? "update" : "share");
      for (const row of rows) locks.members.set(row.userId, { role: row.role });
    }
  }
  if (plan.authorities && plan.authorities.length > 0) {
    await lockAgentAuthorities(tx, tenantId, plan.authorities);
  }
  if (plan.custody && plan.custody.length > 0) {
    const byAgent = new Map<string, CustodyTuple[]>();
    for (const tuple of plan.custody) {
      byAgent.set(tuple.agentId, [...(byAgent.get(tuple.agentId) ?? []), tuple]);
    }
    for (const agentId of [...byAgent.keys()].sort()) {
      await lockCustodyTuples(tx, tenantId, agentId, byAgent.get(agentId) ?? []);
    }
  }
  if (plan.agentRows) {
    const all = plan.agentRows.ids === "all";
    const ids = all ? [] : [...new Set(plan.agentRows.ids as readonly string[])].sort();
    if (all || ids.length > 0) {
      if (all) noteRowLock(tx, LockClass.agentRow, `agents:${tenantId}:*`);
      for (const id of ids) {
        // Agent ids are the primary key: ascending id is the canonical order.
        noteRowLock(tx, LockClass.agentRow, rowLockKey.agent(tenantId, id), id);
      }
      // One statement, ORDER BY id: PostgreSQL locks rows in output order.
      const rows = await tx
        .select({
          id: agents.id,
          tenantId: agents.tenantId,
          isProtected: agents.isProtected,
          ownerUserId: agents.ownerUserId,
          walletType: agents.walletType,
          walletAddress: agents.walletAddress,
          platformId: agents.platformId,
          createdAt: agents.createdAt,
          updatedAt: agents.updatedAt,
        })
        .from(agents)
        .where(
          all
            ? eq(agents.tenantId, tenantId)
            : and(eq(agents.tenantId, tenantId), inArray(agents.id, ids)),
        )
        .orderBy(asc(agents.id))
        .for(plan.agentRows.mode);
      for (const row of rows) locks.agents.set(row.id, row);
    }
  }
  if (plan.linkedTransactionsOf && plan.linkedTransactionsOf.length > 0) {
    const agentIds = [...new Set(plan.linkedTransactionsOf)].sort();
    noteRowLock(tx, LockClass.linkedTransaction);
    const rows = await tx
      .select({ id: transactions.id })
      .from(transactions)
      .where(inArray(transactions.agentId, agentIds))
      .orderBy(asc(transactions.id))
      .for("update");
    locks.linkedTransactionIds = rows.map((row) => row.id);
  }
  if (plan.children) {
    noteRowLock(tx, LockClass.childRows);
    locks.children = await plan.children(tx);
  }
  return locks;
}

/** Completion evidence for a mutation result; none means nothing is appended. */
export type OrderedCompletionAudit<T> = (
  result: T,
  locks: OrderedLocks,
) => AuditEventInput | readonly AuditEventInput[] | null | undefined;

/** Queue evidence from inside `mutate`. Nothing is appended (and the chain
 * is not locked) until `mutate` has returned; queued events are then written
 * in call order, before the completion events. */
export type QueueOrderedAudit = (event: AuditEventInput) => Promise<void>;

/**
 * The one ordered mutation primitive (#966). In a single tenant-audited unit
 * with a deferred chain lock it:
 *  1. acquires every class declared in `plan`, in canonical order with keys
 *     ascending inside each class, including the parents and rows that the
 *     mutation's INSERT/UPDATE/DELETE statements would otherwise lock
 *     implicitly;
 *  2. runs `mutate` (child reads, locks and writes: class 9). Its `queueAudit`
 *     only buffers, so no statement of `mutate` can run after an append;
 *  3. appends the queued events and then the events `completionAudit` derives
 *     from the mutation result LAST, taking the tenant audit chain (class 10)
 *     on the same handle;
 *  `afterQueuedAudit`, if given, runs between the queued and the completion
 *  events, for side effects that need the authorization evidence first.
 * A refusal that `mutate` RETURNS keeps its queued attempt evidence; a
 * failure that throws, including a failed append, rolls the whole unit back.
 * When the unit is a savepoint of a request transaction the checker's
 * observations are unwound with it.
 */
export async function withOrderedMutation<T>(
  tenantId: string,
  plan: OrderedLockPlan,
  mutate: (tx: OrderedTx, locks: OrderedLocks, queueAudit: QueueOrderedAudit) => Promise<T>,
  completionAudit?: OrderedCompletionAudit<T>,
  /** Non-transactional side effect that may only happen once the queued
   * (authorization) evidence is written, for example token revocation. Runs
   * after the queued events were appended and before the completion events;
   * it must not take database locks. A throw rolls the unit back. */
  afterQueuedAudit?: (result: T) => Promise<void>,
): Promise<T> {
  let unwind: (() => void) | undefined;
  try {
    return await withDeletionAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as OrderedTx;
      unwind = markLockOrderSavepoint(tx);
      const locks = await acquireOrderedLocks(tx, tenantId, plan);
      const queued: AuditEventInput[] = [];
      let sealed = false;
      const result = await mutate(tx, locks, async (event) => {
        if (sealed) throw new Error("withOrderedMutation: audit queued after the mutation ended");
        queued.push(event);
      });
      sealed = true;
      const completion = completionAudit?.(result, locks);
      const completionEvents: readonly AuditEventInput[] = completion
        ? Array.isArray(completion)
          ? (completion as readonly AuditEventInput[])
          : [completion as AuditEventInput]
        : [];
      for (const event of queued) await appendRequiredAudit(event);
      await afterQueuedAudit?.(result);
      for (const event of completionEvents) await appendRequiredAudit(event);
      return result;
    });
  } catch (error) {
    unwind?.();
    throw error;
  }
}
