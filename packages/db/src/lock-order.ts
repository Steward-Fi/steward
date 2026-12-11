import { type SQL, sql } from "drizzle-orm";
import { type AppendRequiredAudit, withDeletionAuditedTransaction } from "./audit-chain";
import { hasPGLiteOverride } from "./client";

/**
 * Canonical lock order for operations that contend on one tenant agent
 * (docs/design/protected-agent-quorum-claim.md section 2). A transaction may
 * skip classes but must never acquire a class lower than one it already holds.
 * Several rows of one class are acquired in ascending key order.
 */
export const LockClass = {
  lifecycle: 1,
  deletionFence: 2,
  tenantParent: 3,
  membership: 4,
  agentAuthority: 5,
  custody: 6,
  agentRow: 7,
  linkedTransaction: 8,
  childRows: 9,
  auditChain: 10,
} as const;
export type LockClass = (typeof LockClass)[keyof typeof LockClass];

export class LockOrderViolation extends Error {
  constructor(acquiring: LockClass, held: LockClass) {
    super(`lock order violation: class ${acquiring} requested after class ${held}`);
    this.name = "LockOrderViolation";
  }
}

/** Any drizzle transaction or database handle. */
export interface LockTx {
  execute(query: SQL): PromiseLike<unknown>;
}

const highestHeld = new WeakMap<object, LockClass>();

function usesAdvisoryLocks(): boolean {
  return (
    !hasPGLiteOverride() &&
    process.env.STEWARD_DB_MODE !== "pglite" &&
    process.env.STEWARD_PGLITE_MEMORY !== "true"
  );
}

/** Record that `tx` is about to acquire `cls`. Outside production a later
 * class followed by an earlier one throws, so a reordered caller fails its
 * mounted tests instead of deadlocking under load. */
export function noteLockAcquisition(tx: object, cls: LockClass): void {
  const held = highestHeld.get(tx) ?? 0;
  if (cls < held) {
    if (process.env.NODE_ENV !== "production") {
      throw new LockOrderViolation(cls, held as LockClass);
    }
    return;
  }
  highestHeld.set(tx, cls);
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
  noteLockAcquisition(tx, LockClass.deletionFence);
  await tx.execute(sql`SELECT public.steward_lock_tenant_deletion(${tenantId})`);
}

/** Take the shared agent-authority advisory key for each agent, ascending. */
export async function lockAgentAuthorities(
  tx: LockTx,
  tenantId: string,
  agentIds: readonly string[],
): Promise<void> {
  noteLockAcquisition(tx, LockClass.agentAuthority);
  if (!usesAdvisoryLocks()) return;
  for (const agentId of [...new Set(agentIds)].sort()) {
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
  noteLockAcquisition(tx, LockClass.custody);
  if (!usesAdvisoryLocks()) return;
  for (const tuple of sortCustodyTuples(tuples)) {
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtextextended(${custodyLockKey(tenantId, agentId, tuple.chainFamily, tuple.venue)}, 0))`,
    );
  }
}

/** Declare a row lock the caller takes itself (agent row, child rows), so the
 * order assertion also covers implicit UPDATE and FK locks. */
export function noteRowLock(tx: object, cls: LockClass): void {
  noteLockAcquisition(tx, cls);
}

/**
 * Tenant-audited unit that defers the audit-chain lock to the first append, on
 * the same handle. Callers take every conflicting resource lock first; any
 * ordered acquisition after an append fails the order assertion.
 */
export function withOrderedAuditedTransaction<T>(
  tenantId: string,
  fn: (tx: unknown, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  return withDeletionAuditedTransaction(tenantId, (tx, append) =>
    fn(tx, async (event) => {
      noteLockAcquisition(tx as object, LockClass.auditChain);
      await append(event);
    }),
  );
}
