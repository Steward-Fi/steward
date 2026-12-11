import { AsyncLocalStorage } from "node:async_hooks";
import { currentTenantTransactionScope } from "./client";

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

interface ScopeState {
  highest: LockClass | 0;
  held: Set<string>;
}
const scopes = new WeakMap<object, ScopeState>();

/** Record that `tx` is about to acquire `cls`. Outside production a later
 * class followed by an earlier one throws, so a reordered caller fails its
 * mounted tests instead of deadlocking under load. Re-acquiring a lock this
 * transaction already holds (same `key`) never waits and is not checked. */
const untracked = new AsyncLocalStorage<true>();

/** Run a unit that the caller commits independently on PostgreSQL but that
 * embedded PGlite (one connection, no real locks) must run inline. Its locks
 * are not held across the caller's later acquisitions, so it is not tracked. */
export function withoutLockTracking<T>(fn: () => Promise<T>): Promise<T> {
  return untracked.run(true, fn);
}

export function noteLockAcquisition(tx: object, cls: LockClass, key?: string): void {
  if (untracked.getStore()) return;
  // Locks belong to the PostgreSQL transaction, not the JS handle: savepoints
  // and nested helpers inside one tenant transaction share its state, and a
  // released savepoint keeps its locks until the outer transaction ends.
  const scope = currentTenantTransactionScope() ?? tx;
  let state = scopes.get(scope);
  if (!state) {
    state = { highest: 0, held: new Set() };
    scopes.set(scope, state);
  }
  if (key !== undefined && state.held.has(key)) return;
  if (cls < state.highest) {
    if (process.env.NODE_ENV !== "production") {
      throw new LockOrderViolation(cls, state.highest as LockClass);
    }
    return;
  }
  state.highest = cls;
  if (key !== undefined) state.held.add(key);
}
