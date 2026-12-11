import { hasPGLiteOverride, runInLockOrderScope, withOrderedAuditedTransaction } from "@stwd/db";
import { type AppendRequiredAudit, type AuditEventInput, writeAuditEvent } from "./audit";
import { withIndependentAuthenticatedTenantDatabase } from "./context";

export interface CommittedUnitPrincipal {
  authType?: string;
  userId?: string;
  /** RLS authority subject when the principal is not a user (platform). */
  subject?: string;
}

/** Principal types that authenticate a human user. Matches the request path:
 * `getAuthenticatedPrincipal` (`context.ts`) treats session and dashboard JWTs
 * as user principals, and a user wallet signer acts for the user its row
 * names. Every other type (agent token, API key, app secret, application
 * principal, platform) is not a user, even when the context carries a
 * `userId` copied from its token. */
const USER_PRINCIPAL_AUTH_TYPES: ReadonlySet<string> = new Set([
  "session-jwt",
  "dashboard-jwt",
  "user-wallet-signer",
]);

/**
 * RLS user binding for an independent unit, keyed on principal TYPE as the
 * request path does (`context.ts:1137-1143`). A user principal's id is passed
 * through unchanged, so `tenantContextFromAuthenticatedPrincipal` still
 * rejects a malformed id before any work runs. A non-user principal binds
 * tenant-only, even when a `userId` is present.
 */
export function committedUnitRlsUserId(principal: CommittedUnitPrincipal): string | undefined {
  return principal.authType !== undefined && USER_PRINCIPAL_AUTH_TYPES.has(principal.authType)
    ? principal.userId
    : undefined;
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
