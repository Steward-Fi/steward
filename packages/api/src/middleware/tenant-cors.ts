/**
 * Pre-auth CORS reads tenant config and enabled client origins under separate
 * RLS transactions for platform-enumerated tenants. A tenant hint restricts
 * exact matches to that tenant. Headerless preflights use the union.
 * Only explicit development and test environments bypass storage with `*`.
 * Lookup failures deny preflight and omit CORS headers on other responses.
 */

import { createHash } from "node:crypto";
import {
  getDatabaseIdentity,
  getDb,
  hasPGLiteOverride,
  tenantAppClients as tenantAppClientsTable,
  tenantConfigs as tenantConfigsTable,
} from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { runtimeEnvironmentIdentity, runtimeEnvironmentValue } from "@stwd/shared/runtime-env";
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
  readonly all: ReadonlySet<string>;
  readonly byTenant: ReadonlyMap<string, ReadonlySet<string>>;
}

const MAX_LOOKUP_ATTEMPTS = 2;
const MAX_WORKER_AUTHORITIES = 8;
interface SnapshotEntry {
  expiresAt: number;
  pending: Promise<OriginSnapshot>;
}
interface PublishedSnapshot {
  expiresAt: number;
  snapshot: OriginSnapshot;
}

// A pending promise belongs to one root handle. Only completed data can
// cross Worker requests, never a connection or a request-bound promise.
let snapshots = new WeakMap<object, SnapshotEntry>();
const workerSnapshots = new Map<string, PublishedSnapshot>();

function workerAuthority(): string | undefined {
  if (
    runtimeEnvironmentValue("STEWARD_RUNTIME") !== "workers" ||
    !runtimeEnvironmentIdentity() ||
    runtimeEnvironmentValue("DATABASE_DRIVER") !== "neon-websocket" ||
    runtimeEnvironmentValue("STEWARD_DB_MODE") === "pglite" ||
    runtimeEnvironmentValue("STEWARD_PGLITE_MEMORY") === "true" ||
    hasPGLiteOverride()
  )
    return;
  const bindings = [
    "DATABASE_URL",
    "STEWARD_APP_DATABASE_ROLE",
    "STEWARD_PLATFORM_DATABASE_URL",
    "STEWARD_PLATFORM_DATABASE_ROLE",
  ].map(runtimeEnvironmentValue);
  if (!bindings.every(Boolean)) return;
  return createHash("sha256").update(JSON.stringify(bindings)).digest("hex");
}

export function invalidateTenantCorsCache(_tenantId: string): void {
  snapshots = new WeakMap();
  workerSnapshots.clear();
}

// Personal tenant owners can configure origins too. Do not truncate inventory
// or publish partial results on error. Use one transaction at a time and stop
// scheduling work as soon as this build is superseded.
async function loadOrigins(current: () => boolean): Promise<OriginSnapshot> {
  const all = new Set<string>();
  const byTenant = new Map<string, Set<string>>();
  for (const tenantId of await internalJobTenantIds()) {
    if (!current()) break;
    if (!TENANT_ID_RE.test(tenantId) || tenantId === "system" || tenantId === "platform") continue;
    const origins = await readTenantOriginsUnderRls(tenantId);
    if (!origins?.size) continue;
    byTenant.set(tenantId, origins);
    for (const origin of origins) all.add(origin);
  }
  return { all, byTenant };
}

async function allowsOrigin(origin: string, tenantId?: string): Promise<boolean> {
  if (origin === "*" || (tenantId && !TENANT_ID_RE.test(tenantId))) return false;
  const key = getDatabaseIdentity();
  const authority = workerAuthority();
  for (let attempt = 0; attempt < MAX_LOOKUP_ATTEMPTS; attempt++) {
    const cache = snapshots;
    const shared = authority ? workerSnapshots.get(authority) : undefined;
    if (shared && shared.expiresAt > Date.now()) return matches(shared.snapshot, origin, tenantId);
    let entry = cache.get(key);
    if (!entry || entry.expiresAt <= Date.now()) {
      entry = {
        expiresAt: Date.now() + CACHE_TTL_MS,
        pending: loadOrigins(() => cache === snapshots && cache.get(key) === entry),
      };
      cache.set(key, entry);
    }
    try {
      const snapshot = await entry.pending;
      if (cache !== snapshots || cache.get(key) !== entry) continue;
      if (authority) {
        // Another handle may have finished while this request was reading.
        if (workerSnapshots.get(authority) !== shared) continue;
        if (!shared && workerSnapshots.size >= MAX_WORKER_AUTHORITIES) {
          const oldest = workerSnapshots.keys().next().value;
          if (oldest !== undefined) workerSnapshots.delete(oldest);
        }
        workerSnapshots.set(authority, { expiresAt: entry.expiresAt, snapshot });
      }
      return matches(snapshot, origin, tenantId);
    } catch (error) {
      if (cache.get(key) === entry) cache.delete(key);
      throw error;
    }
  }
  return false;
}

function matches(snapshot: OriginSnapshot, origin: string, tenantId?: string): boolean {
  return tenantId
    ? snapshot.byTenant.get(tenantId)?.has(origin) === true
    : snapshot.all.has(origin);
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
