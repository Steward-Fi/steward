import { hasPGLiteOverride, withoutLockTracking } from "@stwd/db";
import {
  type AppendRequiredAudit,
  type AuditEventInput,
  withTenantAuditedTransaction,
  writeAuditEvent,
} from "./audit";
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
 * Run an audited unit that commits before the caller takes its canonical
 * resource locks (#966). On PostgreSQL it is an independent tenant
 * transaction, so its audit chain lock is released at that commit instead of
 * being held by the request transaction. Embedded PGlite has one connection
 * and no real locks, so it runs inline and is excluded from order tracking.
 */
export function runCommittedAuditedUnit<T>(
  tenantId: string,
  principal: CommittedUnitPrincipal,
  fn: (tx: unknown, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  if (embedded()) return withoutLockTracking(() => withTenantAuditedTransaction(tenantId, fn));
  return withIndependentAuthenticatedTenantDatabase(
    tenantId,
    principal.authType ?? "session",
    principal.userId ?? tenantId,
    () => withTenantAuditedTransaction(tenantId, fn),
    principal.userId,
  );
}

/** Commit attempt evidence before the caller's ordered resource locks. */
export function commitPreflightAudit(
  event: AuditEventInput,
  principal: CommittedUnitPrincipal,
): Promise<void> {
  if (embedded()) return withoutLockTracking(() => writeAuditEvent(event));
  return withIndependentAuthenticatedTenantDatabase(
    event.tenantId,
    principal.authType ?? "session",
    principal.userId ?? event.tenantId,
    () => writeAuditEvent(event),
    principal.userId,
  );
}
