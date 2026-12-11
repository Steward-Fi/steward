import { hasPGLiteOverride, runInLockOrderScope, withOrderedAuditedTransaction } from "@stwd/db";
import { type AppendRequiredAudit, type AuditEventInput, writeAuditEvent } from "./audit";
import { withIndependentAuthenticatedTenantDatabase } from "./context";

export interface CommittedUnitPrincipal {
  authType?: string;
  userId?: string;
}

function embedded(): boolean {
  return (
    hasPGLiteOverride() ||
    process.env.STEWARD_DB_MODE === "pglite" ||
    process.env.STEWARD_PGLITE_MEMORY === "true"
  );
}

/**
 * Run an audited unit that commits before the caller takes any further lock
 * (#966). On PostgreSQL it is an independent tenant transaction, so every
 * lock it takes, the audit chain included, is released at that commit
 * instead of being held by the request transaction.
 *
 * The unit itself is DEFERRED and ordered: the tenant audit chain is taken
 * at the first append, so `fn` acquires its resource locks (including the
 * implicit FK and row locks of its writes) first and appends last. It runs
 * in its own lock-order scope: the checker enforces the order inside the
 * unit and does not carry its locks into the caller's transaction. Embedded
 * PGlite has one connection and no real locks, so the unit runs inline there
 * under the same separate scope.
 */
export function runCommittedAuditedUnit<T>(
  tenantId: string,
  principal: CommittedUnitPrincipal,
  fn: (tx: unknown, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  const unit = () => runInLockOrderScope(() => withOrderedAuditedTransaction(tenantId, fn));
  if (embedded()) return unit();
  return withIndependentAuthenticatedTenantDatabase(
    tenantId,
    principal.authType ?? "session",
    principal.userId ?? tenantId,
    unit,
    principal.userId,
  );
}

/** Commit attempt evidence before the caller's ordered resource locks. The
 * unit holds nothing but the tenant audit chain, so it is trivially ordered. */
export function commitPreflightAudit(
  event: AuditEventInput,
  principal: CommittedUnitPrincipal,
): Promise<void> {
  const unit = () => runInLockOrderScope(() => writeAuditEvent(event));
  if (embedded()) return unit();
  return withIndependentAuthenticatedTenantDatabase(
    event.tenantId,
    principal.authType ?? "session",
    principal.userId ?? event.tenantId,
    unit,
    principal.userId,
  );
}
