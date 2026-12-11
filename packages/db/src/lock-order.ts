import { type SQL, sql } from "drizzle-orm";
import { type AppendRequiredAudit, withDeletionAuditedTransaction } from "./audit-chain";
import { hasPGLiteOverride } from "./client";
import { LockClass, noteLockAcquisition } from "./lock-order-tracker";

export {
  LockClass,
  LockOrderViolation,
  noteLockAcquisition,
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

/** Take the shared agent-authority advisory key for each agent, ascending. */
export async function lockAgentAuthorities(
  tx: LockTx,
  tenantId: string,
  agentIds: readonly string[],
): Promise<void> {
  const sorted = [...new Set(agentIds)].sort();
  for (const agentId of sorted) {
    noteLockAcquisition(tx, LockClass.agentAuthority, `authority:${tenantId}:${agentId}`);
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
export function noteRowLock(tx: object, cls: LockClass, key?: string): void {
  noteLockAcquisition(tx, cls, key);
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
