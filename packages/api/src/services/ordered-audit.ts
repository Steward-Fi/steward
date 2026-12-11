import { hasPGLiteOverride, runInLockOrderScope, withOrderedAuditedTransaction } from "@stwd/db";
import { type AppendRequiredAudit, type AuditEventInput, writeAuditEvent } from "./audit";
import { withIndependentAuthenticatedTenantDatabase } from "./context";

export interface CommittedUnitPrincipal {
  authType?: string;
  userId?: string;
  /** RLS authority subject when the principal is not a user (platform). */
  subject?: string;
}

/**
 * RLS user binding for an independent unit. Only a real user principal (a
 * UUID user id) is bound as `steward.user_id`; any other subject (API key,
 * agent, platform, or a non-UUID test subject) binds tenant-only, exactly as
 * the request-scoped and the other independent tenant units do. The UUID
 * validation in the RLS context itself is unchanged.
 */
const USER_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export function committedUnitRlsUserId(principal: CommittedUnitPrincipal): string | undefined {
  return principal.userId && USER_ID_PATTERN.test(principal.userId) ? principal.userId : undefined;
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
    principal.subject ?? principal.userId ?? tenantId,
    unit,
    committedUnitRlsUserId(principal),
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
    principal.subject ?? principal.userId ?? event.tenantId,
    unit,
    committedUnitRlsUserId(principal),
  );
}

/**
 * Run `fn` as one committed unit separate from the request transaction, with
 * its own lock-order scope. Use this when another module (the vault) opens
 * the transaction: `fn` calls it once and passes a `withinUnit` hook that
 * does the child writes and appends completion evidence last, so creation
 * and its audit share the vault's rollback boundary on every driver. On
 * PostgreSQL the unit is an independent tenant transaction; embedded PGlite
 * runs it inline, where the vault's own transaction is the boundary.
 */
export function runCommittedUnit<T>(
  tenantId: string,
  principal: CommittedUnitPrincipal,
  fn: () => Promise<T>,
): Promise<T> {
  const unit = () => runInLockOrderScope(fn);
  if (embedded()) return unit();
  return withIndependentAuthenticatedTenantDatabase(
    tenantId,
    principal.authType ?? "session",
    principal.subject ?? principal.userId ?? tenantId,
    unit,
    committedUnitRlsUserId(principal),
  );
}
