/**
 * tenant-cors.ts — Per-tenant dynamic CORS middleware
 *
 * Replaces the global `cors({ origin: "*" })` setup with a middleware that:
 *  - Reads the tenant from the X-Steward-Tenant header
 *  - Looks up that tenant's allowed_origins from tenant_configs
 *  - Validates the request Origin against the list
 *  - Falls back to wildcard (*) for tenants with no configured origins (dev mode)
 *  - Fails closed when tenant origin configuration cannot be loaded
 *  - Caches origin lists in memory with a 60 s TTL to avoid per-request DB hits
 *  - Reads each allowlist inside a transaction-local internal-job tenant
 *    capability, because CORS runs before authentication and FORCE RLS hides
 *    every tenant row from the shared app connection without tenant context
 *
 * Usage in index.ts:
 *   import { tenantCors } from "./middleware/tenant-cors";
 *   app.use("*", tenantCors);
 */

import {
  getDatabaseIdentity,
  getDb,
  tenantAppClients as tenantAppClientsTable,
  tenantConfigs as tenantConfigsTable,
} from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { runtimeEnvironmentValue } from "@stwd/shared/runtime-env";
import { and, eq } from "drizzle-orm";
import type { Context, Next } from "hono";
import { internalJobTenantIds, runInternalJobForTenant } from "../services/tenant-job";

// ─── Cache ────────────────────────────────────────────────────────────────────

const CACHE_TTL_MS = 60_000;
const TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const CORS_JOB = "tenant-cors";

/**
 * Read one tenant's configured origins under its own transaction-local RLS
 * capability. The tenant GUC is SET LOCAL inside that transaction only, so it
 * can never outlive the lookup or leak to another request on the same pooled
 * connection. Returns null when the tenant has no CORS configuration rows.
 */
async function readTenantOriginsUnderRls(tenantId: string): Promise<Set<string> | null> {
  return runInternalJobForTenant(tenantId, CORS_JOB, async () => {
    const db = getDb();
    const [row] = await db
      .select({ allowedOrigins: tenantConfigsTable.allowedOrigins })
      .from(tenantConfigsTable)
      .where(eq(tenantConfigsTable.tenantId, tenantId));
    const clientRows = await db
      .select({ allowedOrigins: tenantAppClientsTable.allowedOrigins })
      .from(tenantAppClientsTable)
      .where(
        and(eq(tenantAppClientsTable.tenantId, tenantId), eq(tenantAppClientsTable.enabled, true)),
      );
    if (!row && clientRows.length === 0) return null;
    const origins = new Set<string>(row?.allowedOrigins ?? []);
    for (const client of clientRows) {
      for (const origin of client.allowedOrigins ?? []) origins.add(origin);
    }
    return origins;
  });
}

// Browsers omit custom headers on preflight. Headerless requests need the
// union, but a tenant hint must only match that tenant's own allowlist. Never
// use a request header as authority to mint an internal job capability.
interface OriginSnapshot {
  all: Set<string>;
  byTenant: Map<string, Set<string>>;
}

// Only share a rebuild within the same root database. A request-owned Worker
// handle must not lend its connection or results to another database.
let snapshots = new WeakMap<object, { expiresAt: number; pending: Promise<OriginSnapshot> }>();

export function invalidateTenantCorsCache(_tenantId: string): void {
  // Drop both views together, including any pending rebuild. An older load
  // cannot publish into the replacement map after a configuration change.
  snapshots = new WeakMap();
}

async function loadOrigins(): Promise<OriginSnapshot> {
  const all = new Set<string>();
  const byTenant = new Map<string, Set<string>>();
  for (const tenantId of await internalJobTenantIds()) {
    if (!TENANT_ID_RE.test(tenantId) || tenantId === "system" || tenantId === "platform") continue;
    const origins = await readTenantOriginsUnderRls(tenantId);
    if (!origins?.size) continue;
    byTenant.set(tenantId, origins);
    for (const origin of origins) all.add(origin);
  }
  return { all, byTenant };
}

async function allowsOrigin(origin: string, tenantId?: string): Promise<boolean> {
  if (tenantId && !TENANT_ID_RE.test(tenantId)) return false;
  const key = getDatabaseIdentity();
  const cache = snapshots;
  let entry = cache.get(key);
  if (!entry || entry.expiresAt <= Date.now()) {
    entry = { expiresAt: Date.now() + CACHE_TTL_MS, pending: loadOrigins() };
    cache.set(key, entry);
  }
  try {
    const snapshot = await entry.pending;
    if (cache !== snapshots || cache.get(key) !== entry) return false;
    return tenantId
      ? snapshot.byTenant.get(tenantId)?.has(origin) === true
      : snapshot.all.has(origin);
  } catch (error) {
    if (cache.get(key) === entry) cache.delete(key);
    throw error;
  }
}

// ─── Constants ────────────────────────────────────────────────────────────────

const ALLOW_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS";
const ALLOW_HEADERS =
  "Content-Type, X-Steward-Tenant, X-Steward-Key, X-Steward-Platform-Key, X-Steward-Signature, X-Steward-Signer-Id, X-Steward-Signer-Secret, X-Steward-Key-Quorum-Id, X-Steward-Key-Quorum-Credentials, X-Steward-Timestamp, X-Steward-Expires, X-Steward-Request-Timestamp, X-Steward-Request-Expires-At, Idempotency-Key, Authorization";
const EXPOSE_HEADERS = "Content-Length, X-Request-Id";
const MAX_AGE = "86400";

// ─── Middleware ───────────────────────────────────────────────────────────────

/**
 * The wildcard CORS fallback is a development-only convenience and requires an
 * explicit "development" or "test" environment. Unset, unknown, and production
 * environments all fail closed.
 */
function devWildcardAllowed(): boolean {
  const env = runtimeEnvironmentValue("NODE_ENV");
  return env === "development" || env === "test";
}

export async function tenantCors(c: Context, next: Next): Promise<Response | undefined> {
  const origin = c.req.header("origin") ?? "";
  const tenantId = c.req.header("X-Steward-Tenant");
  const allowDevelopmentWildcard = devWildcardAllowed();

  // Set this before any lookup or early deny. A shared cache must never reuse
  // a 403/error produced for one origin or tenant hint for another request.
  // This is harmless for the explicit development wildcard and keeps every
  // exit path (including DB failures) on the same cache contract.
  c.header("Vary", "Origin, X-Steward-Tenant");

  let allowOrigin = allowDevelopmentWildcard ? "*" : "";

  if (!allowDevelopmentWildcard && origin) {
    try {
      if (await allowsOrigin(origin, tenantId)) allowOrigin = origin;
    } catch (err) {
      console.warn(
        "[tenant-cors] Failed to load origins, denying CORS",
        redactedThrownDiagnostics(err),
      );
    }
    if (!allowOrigin) {
      if (c.req.method === "OPTIONS") return c.newResponse(null, 403);
      await next();
      return;
    }
  }

  // Set CORS headers on the response context
  if (allowOrigin) {
    c.header("Access-Control-Allow-Origin", allowOrigin);
    c.header("Access-Control-Allow-Methods", ALLOW_METHODS);
    c.header("Access-Control-Allow-Headers", ALLOW_HEADERS);
    c.header("Access-Control-Expose-Headers", EXPOSE_HEADERS);
    c.header("Access-Control-Max-Age", MAX_AGE);
  }

  if (c.req.method === "OPTIONS") {
    return c.newResponse(null, 204);
  }

  await next();
}
