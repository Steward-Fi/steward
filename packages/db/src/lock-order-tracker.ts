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
  constructor(acquiring: LockClass, held: LockClass, detail?: string) {
    super(
      `lock order violation: class ${acquiring} requested after class ${held}${detail ? ` (${detail})` : ""}`,
    );
    this.name = "LockOrderViolation";
  }
}

interface ScopeState {
  highest: LockClass | 0;
  held: Set<string>;
  /** Greatest sort key acquired so far per class, for same-class ordering. */
  lastOrder: Map<LockClass, string>;
}
const scopes = new WeakMap<object, ScopeState>();

const untracked = new AsyncLocalStorage<true>();
interface ExplicitScope {
  /** Tenant transaction that was current when this scope was opened. */
  parent: object | undefined;
}
const explicitScope = new AsyncLocalStorage<ExplicitScope>();

/** Run a unit that the caller commits independently on PostgreSQL but that
 * embedded PGlite (one connection, no real locks) must run inline. Its locks
 * are not held across the caller's later acquisitions, so it is not tracked. */
export function withoutLockTracking<T>(fn: () => Promise<T>): Promise<T> {
  return untracked.run(true, fn);
}

/**
 * Treat everything `fn` does as ONE transaction for the order assertion,
 * separate from the caller's. Independent committed units use this so their
 * own order is enforced while their locks are not carried into the caller.
 */
export function runInLockOrderScope<T>(fn: () => Promise<T>): Promise<T> {
  return explicitScope.run({ parent: currentTenantTransactionScope() }, fn);
}

/**
 * Request-scope form for mounted routers: when no tenant request transaction
 * is bound (mounted tests that synthesize identity), model the request as one
 * transaction so an append followed by an earlier-class lock on any handle
 * fails exactly as it does under the real request scope. A real tenant
 * request already has that scope; production is exempt.
 */
export function runInRequestLockOrderScope<T>(fn: () => Promise<T>): Promise<T> {
  if (process.env.NODE_ENV === "production") return fn();
  if (currentTenantTransactionScope() || explicitScope.getStore()) return fn();
  return explicitScope.run({ parent: undefined }, fn);
}

function resolveScope(tx: object): object {
  // Locks belong to the PostgreSQL transaction, not the JS handle: savepoints
  // and nested helpers inside one tenant transaction share its state, and a
  // released savepoint keeps its locks until the outer transaction ends.
  // The innermost boundary wins: an explicit scope opened inside the current
  // tenant transaction, else that tenant transaction (which may itself be an
  // independent unit opened inside an explicit request scope).
  const tenant = currentTenantTransactionScope();
  const explicit = explicitScope.getStore();
  if (explicit && explicit.parent === tenant) return explicit;
  return tenant ?? explicit ?? tx;
}

function stateFor(scope: object): ScopeState {
  let state = scopes.get(scope);
  if (!state) {
    state = { highest: 0, held: new Set(), lastOrder: new Map() };
    scopes.set(scope, state);
  }
  return state;
}

/**
 * Record that `tx` is about to acquire `cls`. Outside production a later
 * class followed by an earlier one throws, so a reordered caller fails its
 * mounted tests instead of deadlocking under load. Re-acquiring a lock this
 * transaction already holds (same `key`) never waits and is not checked.
 * `order` is the sort key within the class: acquiring a smaller `order` after
 * a greater one of the same class is the same-class inversion and also throws.
 */
export function noteLockAcquisition(
  tx: object,
  cls: LockClass,
  key?: string,
  order?: string,
): void {
  if (untracked.getStore()) return;
  const state = stateFor(resolveScope(tx));
  if (key !== undefined && state.held.has(key)) return;
  const enforce = process.env.NODE_ENV !== "production";
  if (cls < state.highest) {
    if (enforce) throw new LockOrderViolation(cls, state.highest as LockClass);
    return;
  }
  if (order !== undefined) {
    const last = state.lastOrder.get(cls);
    if (last !== undefined && order < last) {
      if (enforce) throw new LockOrderViolation(cls, cls, "same-class keys out of order");
      return;
    }
    state.lastOrder.set(cls, order);
  }
  state.highest = cls;
  if (key !== undefined) state.held.add(key);
}

/**
 * Capture the observations of `tx`'s transaction before opening a savepoint.
 * Call the returned function when that savepoint ROLLS BACK: PostgreSQL
 * releases the locks it took, so the checker forgets them too. A released
 * (successful) savepoint keeps its locks and must not be unwound.
 */
export function markLockOrderSavepoint(tx: object): () => void {
  if (untracked.getStore()) return () => {};
  const scope = resolveScope(tx);
  const state = stateFor(scope);
  const snapshot: ScopeState = {
    highest: state.highest,
    held: new Set(state.held),
    lastOrder: new Map(state.lastOrder),
  };
  return () => {
    scopes.set(scope, {
      highest: snapshot.highest,
      held: new Set(snapshot.held),
      lastOrder: new Map(snapshot.lastOrder),
    });
  };
}

/** Highest class the transaction of `tx` currently holds (0 when none). */
export function highestHeldLockClass(tx: object): LockClass | 0 {
  return scopes.get(resolveScope(tx))?.highest ?? 0;
}
