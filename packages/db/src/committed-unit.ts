import {
  getDatabaseDriver,
  hasPGLiteOverride,
  withIndependentDatabase,
  withTenantTransactionDatabase,
} from "./client";
import { runInLockOrderScope } from "./lock-order-tracker";
import {
  tenantContextFromAuthenticatedPrincipal,
  withTenantRlsTransaction,
} from "./tenant-rls-context";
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

export async function withIndependentAuthenticatedTenantDatabase<T>(
  tenantId: string,
  method: string,
  subject: string,
  callback: () => Promise<T>,
  userId?: string,
): Promise<T> {
  const context = tenantContextFromAuthenticatedPrincipal({ tenantId, method, subject, userId });
  const driver = embedded() ? "pglite" : getDatabaseDriver();
  return withIndependentDatabase((db) =>
    withTenantRlsTransaction(db as never, driver, context, async (tx) =>
      withTenantTransactionDatabase(tx as never, { tenantId, userId }, callback),
    ),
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
