/**
 * Webhook configuration and delivery tracking routes.
 *
 * Mount: app.route("/webhooks", webhookRoutes)
 */

import { randomBytes } from "node:crypto";
import {
  LockClass,
  noteRowLock,
  rowLockKey,
  tenantConfigs as tenantConfigsTable,
  tenants,
  withOrderedAuditedTransaction,
} from "@stwd/db";
import { redactedThrownDiagnostics, type TenantAuthAbuseConfig } from "@stwd/shared";
import { currentWebhookRuntimeAuthority, encryptWebhookSecret } from "@stwd/webhooks";
import { and, count, desc, eq, or, type SQL, sql } from "drizzle-orm";
import { Hono } from "hono";
import { writeAuditEvent } from "../services/audit";
import {
  type ApiResponse,
  type AppVariables,
  db,
  isNonEmptyString,
  requireTenantLevel,
  safeJsonParse,
  setNoStoreHeaders,
  webhookConfigs,
  webhookDeliveries,
} from "../services/context";
import { isRecentMfaTimestamp } from "../services/recent-mfa";
import { dispatchReplayWebhook, dispatchTestWebhook } from "../services/webhook-dispatch";
import {
  acceptsConfiguredWebhookEvent,
  CONFIGURED_WEBHOOK_EVENT_TYPES,
  type ConfiguredWebhookEventType,
  isValidConfigurableWebhookEvent,
  listValidConfigurableWebhookEvents,
} from "../services/webhook-events";
import { validateWebhookUrlResolved } from "../services/webhook-url";

export const webhookRoutes = new Hono<{ Variables: AppVariables }>();

let retryLockedHookForTests: (() => Promise<void>) | null = null;
export function __setRetryLockedHookForTests(hook: typeof retryLockedHookForTests): void {
  if (hook && process.env.NODE_ENV !== "test") throw new Error("Test hook unavailable");
  retryLockedHookForTests = hook;
}

webhookRoutes.use("*", async (c, next) => {
  setNoStoreHeaders(c);
  await next();
});

// Valid CORE webhook event types. Used as the default subscription set (a
// webhook with no explicit `events` subscribes to all CORE events; plugin-
// declared events are opt-in by name). Validation of a SUPPLIED `events` array
// goes through the runtime-extensible registry (core ∪ plugin-declared) via
// isValidConfigurableWebhookEvent, so a plugin's event name is accepted once the
// plugin host has registered it at the composition root.
const VALID_EVENTS = CONFIGURED_WEBHOOK_EVENT_TYPES;
const MAX_WEBHOOKS_PER_TENANT = 50;
const WEBHOOK_DELIVERY_STATUSES = ["pending", "processing", "delivered", "failed", "dead"] as const;
type WebhookDeliveryStatusFilter = (typeof WEBHOOK_DELIVERY_STATUSES)[number];
const WEBHOOK_DELIVERY_STATUS_SET = new Set<string>(WEBHOOK_DELIVERY_STATUSES);
const WEBHOOK_DELIVERY_EXPORT_LIMIT = 10_000;

class WebhookConfigError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 404 | 409,
  ) {
    super(message);
  }
}

function generateSecret(): string {
  return `whsec_${randomBytes(32).toString("hex")}`;
}

// ─── Persistent webhook management requires a recent tenant-admin MFA step-up ──
//
// Webhook configuration is a sensitive control-plane action: a webhook URL can
// exfiltrate event payloads. Tenant API keys (machine credentials) and stale
// admin sessions must NOT be able to create, modify, delete, test, replay, or
// export webhook deliveries. We require an owner/admin *session* with a recent
// MFA verification, honoring the per-tenant MFA policy.

function requireTenantAdminSession(c: Parameters<typeof requireTenantLevel>[0]): boolean {
  const authType = c.get("authType");
  const tenantRole = c.get("tenantRole");
  return authType === "session-jwt" && (tenantRole === "owner" || tenantRole === "admin");
}

function hasRecentSessionMfa(c: Parameters<typeof requireTenantLevel>[0], maxAgeMs = 5 * 60_000) {
  return isRecentMfaTimestamp(c.get("sessionMfaVerifiedAt"), maxAgeMs);
}

type TenantMfaPolicyConfig = {
  maxAgeSeconds?: number;
  requireFor?: {
    tenantAdmin?: boolean;
  };
};

type TenantAuthAbuseConfigWithMfa = TenantAuthAbuseConfig & {
  mfa?: TenantMfaPolicyConfig;
};

async function readTenantMfaPolicy(tenantId: string): Promise<TenantMfaPolicyConfig> {
  const [row] = await db
    .select({ authAbuseConfig: tenantConfigsTable.authAbuseConfig })
    .from(tenantConfigsTable)
    .where(eq(tenantConfigsTable.tenantId, tenantId));
  return (row?.authAbuseConfig as TenantAuthAbuseConfigWithMfa | undefined)?.mfa ?? {};
}

function tenantMfaMaxAgeMs(policy: TenantMfaPolicyConfig): number {
  const seconds = policy.maxAgeSeconds;
  return typeof seconds === "number" && Number.isFinite(seconds)
    ? Math.max(30, Math.min(3600, Math.floor(seconds))) * 1000
    : 5 * 60_000;
}

async function requireRecentTenantAdminMfa(
  c: Parameters<typeof requireTenantLevel>[0],
  reason: string,
): Promise<Response | null> {
  if (!requireTenantAdminSession(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: `${reason} requires owner or admin session` },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const policy = tenantId ? await readTenantMfaPolicy(tenantId) : {};
  if (policy.requireFor?.tenantAdmin === false) return null;
  if (hasRecentSessionMfa(c, tenantMfaMaxAgeMs(policy))) return null;
  return c.json<ApiResponse>(
    { ok: false, error: `${reason} requires recent MFA verification` },
    403,
  );
}

function currentWebhookAcceptsDelivery(
  events: string[],
  eventType: string,
): eventType is ConfiguredWebhookEventType {
  return acceptsConfiguredWebhookEvent(events, eventType as ConfiguredWebhookEventType);
}

function redactWebhookSecret<T extends { secret?: unknown }>(webhook: T): Omit<T, "secret"> {
  const { secret: _secret, ...safe } = webhook;
  return safe;
}

function redactDelivery(row: {
  id: string;
  eventType: string;
  replayedFromDeliveryId?: string | null;
  status: string;
  attempts: number;
  maxAttempts: number;
  nextRetryAt: Date | string | null;
  lastError: string | null;
  createdAt: Date | string;
  deliveredAt: Date | string | null;
}) {
  return {
    id: row.id,
    eventType: row.eventType,
    replayedFromDeliveryId: row.replayedFromDeliveryId ?? null,
    status: row.status,
    attempts: row.attempts,
    maxAttempts: row.maxAttempts,
    nextRetryAt: row.nextRetryAt,
    hasError: Boolean(row.lastError),
    createdAt: row.createdAt,
    deliveredAt: row.deliveredAt,
  };
}

function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  const raw = value instanceof Date ? value.toISOString() : String(value);
  const safe = /^[=+\-@\t\r\n]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function deliveryCsv(rows: ReturnType<typeof redactDelivery>[]): string {
  const header = [
    "id",
    "eventType",
    "replayedFromDeliveryId",
    "status",
    "attempts",
    "maxAttempts",
    "nextRetryAt",
    "hasError",
    "createdAt",
    "deliveredAt",
  ];
  const lines = rows.map((row) =>
    [
      row.id,
      row.eventType,
      row.replayedFromDeliveryId ?? "",
      row.status,
      row.attempts,
      row.maxAttempts,
      row.nextRetryAt ?? "",
      row.hasError,
      row.createdAt,
      row.deliveredAt ?? "",
    ]
      .map(csvCell)
      .join(","),
  );
  return [header.join(","), ...lines].join("\n");
}

type WebhookAuditEvent = {
  action: string;
  resourceType: "webhook" | "webhook_delivery";
  resourceId: string | null;
  metadata: Record<string, unknown>;
};

function webhookAuditEvent(c: Parameters<typeof requireTenantLevel>[0], event: WebhookAuditEvent) {
  return {
    tenantId: c.get("tenantId"),
    actorType: "user" as const,
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: event.action,
    resourceType: event.resourceType,
    resourceId: event.resourceId,
    metadata: event.metadata,
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  };
}

function validateWebhookRetryConfig(body: {
  maxRetries?: unknown;
  retryBackoffMs?: unknown;
}): string | null {
  const { maxRetries, retryBackoffMs } = body;
  if (
    maxRetries !== undefined &&
    (typeof maxRetries !== "number" ||
      !Number.isInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > 10)
  ) {
    return "maxRetries must be an integer from 0-10";
  }

  if (
    retryBackoffMs !== undefined &&
    (typeof retryBackoffMs !== "number" ||
      !Number.isInteger(retryBackoffMs) ||
      retryBackoffMs < 1000 ||
      retryBackoffMs > 3600000)
  ) {
    return "retryBackoffMs must be an integer from 1000-3600000";
  }

  return null;
}

function parsePaginationParam(
  value: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number | null {
  if (value === undefined) return defaultValue;
  if (!/^\d+$/.test(value)) return null;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

async function buildDeliveryHistoryQuery(c: Parameters<typeof requireTenantLevel>[0]) {
  const tenantId = c.get("tenantId");
  const webhookId = c.req.param("id") ?? "";

  const [webhook] = await db
    .select()
    .from(webhookConfigs)
    .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)));

  const statusFilter = c.req.query("status");
  const eventTypeFilter = c.req.query("eventType")?.trim();
  const hasErrorFilter = c.req.query("hasError");
  if (statusFilter !== undefined && !WEBHOOK_DELIVERY_STATUS_SET.has(statusFilter)) {
    return { ok: false as const, status: 400 as const, error: "Invalid delivery status filter" };
  }
  if (
    eventTypeFilter !== undefined &&
    (eventTypeFilter.length === 0 || eventTypeFilter.length > 100)
  ) {
    return { ok: false as const, status: 400 as const, error: "Invalid eventType filter" };
  }
  if (hasErrorFilter !== undefined && hasErrorFilter !== "true" && hasErrorFilter !== "false") {
    return { ok: false as const, status: 400 as const, error: "Invalid hasError filter" };
  }

  const webhookDeliveryFilter = webhook
    ? (or(
        eq(webhookDeliveries.webhookConfigId, webhook.id),
        sql`${webhookDeliveries.payload}->>'webhookConfigId' = ${webhookId}`,
      ) ?? sql`false`)
    : sql`${webhookDeliveries.payload}->>'webhookConfigId' = ${webhookId}`;

  const deliveryWhere: SQL[] = [eq(webhookDeliveries.tenantId, tenantId), webhookDeliveryFilter];
  if (statusFilter !== undefined) {
    deliveryWhere.push(eq(webhookDeliveries.status, statusFilter as WebhookDeliveryStatusFilter));
  }
  if (eventTypeFilter !== undefined) {
    deliveryWhere.push(eq(webhookDeliveries.eventType, eventTypeFilter));
  }
  if (hasErrorFilter === "true") {
    deliveryWhere.push(sql`${webhookDeliveries.lastError} is not null`);
  } else if (hasErrorFilter === "false") {
    deliveryWhere.push(sql`${webhookDeliveries.lastError} is null`);
  }

  if (!webhook) {
    const [deliveryCount] = await db
      .select({ count: count() })
      .from(webhookDeliveries)
      .where(and(eq(webhookDeliveries.tenantId, tenantId), webhookDeliveryFilter));

    if (!deliveryCount || deliveryCount.count === 0) {
      return { ok: false as const, status: 404 as const, error: "Webhook not found" };
    }
  }

  return { ok: true as const, webhookId, deliveryWhere };
}

// ─── Register webhook ─────────────────────────────────────────────────────────

webhookRoutes.post("/", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook creation");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const body = await safeJsonParse<{
    url: string;
    events?: string[];
    description?: string;
    maxRetries?: number;
    retryBackoffMs?: number;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  // SEC-017: resolve DNS and reject non-public answers (string checks alone
  // miss public-hostname-to-private-IP and rebinding).
  const webhookAuthority = currentWebhookRuntimeAuthority();
  const urlError = isNonEmptyString(body.url)
    ? await validateWebhookUrlResolved(body.url, undefined, webhookAuthority)
    : "url is required";
  if (urlError) {
    return c.json<ApiResponse>({ ok: false, error: urlError }, 400);
  }

  // Validate events if provided
  if (body.events !== undefined) {
    if (!Array.isArray(body.events)) {
      return c.json<ApiResponse>({ ok: false, error: "events must be an array" }, 400);
    }
    const invalidEvents = body.events.filter((e) => !isValidConfigurableWebhookEvent(e));
    if (invalidEvents.length > 0) {
      return c.json<ApiResponse>(
        {
          ok: false,
          error: `Invalid events: ${invalidEvents.join(", ")}. Valid: ${listValidConfigurableWebhookEvents().join(", ")}`,
        },
        400,
      );
    }
  }

  const retryConfigError = validateWebhookRetryConfig(body);
  if (retryConfigError) {
    return c.json<ApiResponse>({ ok: false, error: retryConfigError }, 400);
  }
  const rawSecret = generateSecret();
  let webhook: typeof webhookConfigs.$inferSelect;
  try {
    // Canonical order (docs/design/966-s2-lock-inventory.md, webhook section):
    // the tenant parent key share the config INSERT needs (class 3) is taken
    // first, then the audit chain (class 10) at the authorization append. The
    // chain serializes every writer of this tenant's (tenant, url) index
    // entries, so the count and URL checks below run under it and the INSERT
    // waits on nothing. A refused check throws and the unit, including the
    // authorization event, rolls back.
    webhook = await withOrderedAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as typeof db;
      noteRowLock(tx, LockClass.tenantParent, rowLockKey.tenantParent(tenantId), tenantId);
      const [parent] = await tx
        .select({ id: tenants.id })
        .from(tenants)
        .where(eq(tenants.id, tenantId))
        .for("key share");
      if (!parent) throw new WebhookConfigError("Tenant not found", 404);

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.create.authorized",
          resourceType: "webhook",
          resourceId: null,
          metadata: {
            url: body.url,
            events: body.events || [...VALID_EVENTS],
            enabled: true,
            maxRetries: body.maxRetries ?? 5,
            retryBackoffMs: body.retryBackoffMs ?? 60000,
          },
        }),
      );

      const [{ count: existingCount } = { count: 0 }] = await tx
        .select({ count: count() })
        .from(webhookConfigs)
        .where(eq(webhookConfigs.tenantId, tenantId));
      if (Number(existingCount) >= MAX_WEBHOOKS_PER_TENANT) {
        throw new WebhookConfigError(
          `A tenant can register at most ${MAX_WEBHOOKS_PER_TENANT} webhooks`,
          400,
        );
      }

      const [existingUrl] = await tx
        .select({ id: webhookConfigs.id })
        .from(webhookConfigs)
        .where(and(eq(webhookConfigs.tenantId, tenantId), eq(webhookConfigs.url, body.url)));
      if (existingUrl) {
        throw new WebhookConfigError("Webhook URL already registered", 409);
      }

      const [created] = await tx
        .insert(webhookConfigs)
        .values({
          tenantId,
          url: body.url,
          secret: encryptWebhookSecret(rawSecret),
          events: body.events || [...VALID_EVENTS],
          description: body.description,
          enabled: true,
          maxRetries: body.maxRetries ?? 5,
          retryBackoffMs: body.retryBackoffMs ?? 60000,
        })
        .returning();

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.create",
          resourceType: "webhook",
          resourceId: created.id,
          metadata: {
            url: created.url,
            events: created.events,
            enabled: created.enabled,
            maxRetries: created.maxRetries,
            retryBackoffMs: created.retryBackoffMs,
          },
        }),
      );
      return created;
    });
  } catch (err) {
    if (err instanceof WebhookConfigError) {
      return c.json<ApiResponse>({ ok: false, error: err.message }, err.status);
    }
    throw err;
  }
  return c.json<ApiResponse>(
    {
      ok: true,
      data: { ...redactWebhookSecret(webhook), secret: rawSecret },
    },
    201,
  );
});

// ─── List webhooks ────────────────────────────────────────────────────────────

webhookRoutes.get("/", async (c) => {
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");

  const webhooks = await db
    .select({
      id: webhookConfigs.id,
      tenantId: webhookConfigs.tenantId,
      url: webhookConfigs.url,
      events: webhookConfigs.events,
      enabled: webhookConfigs.enabled,
      maxRetries: webhookConfigs.maxRetries,
      retryBackoffMs: webhookConfigs.retryBackoffMs,
      description: webhookConfigs.description,
      createdAt: webhookConfigs.createdAt,
      updatedAt: webhookConfigs.updatedAt,
      // Omit secret from list view
    })
    .from(webhookConfigs)
    .where(eq(webhookConfigs.tenantId, tenantId))
    .orderBy(desc(webhookConfigs.createdAt));

  return c.json<ApiResponse>({ ok: true, data: webhooks });
});

// ─── Update webhook ───────────────────────────────────────────────────────────

webhookRoutes.put("/:id", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook updates");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const webhookId = c.req.param("id");

  const body = await safeJsonParse<{
    url?: string;
    events?: string[];
    enabled?: boolean;
    description?: string;
    maxRetries?: number;
    retryBackoffMs?: number;
  }>(c);

  if (!body) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON in request body" }, 400);
  }

  if (body.url !== undefined) {
    const webhookAuthority = currentWebhookRuntimeAuthority();
    const urlError = isNonEmptyString(body.url)
      ? await validateWebhookUrlResolved(body.url, undefined, webhookAuthority)
      : "url is required";
    if (urlError) {
      return c.json<ApiResponse>({ ok: false, error: urlError }, 400);
    }
  }

  if (body.events !== undefined) {
    if (!Array.isArray(body.events)) {
      return c.json<ApiResponse>({ ok: false, error: "events must be an array" }, 400);
    }
    const invalidEvents = body.events.filter((e) => !isValidConfigurableWebhookEvent(e));
    if (invalidEvents.length > 0) {
      return c.json<ApiResponse>(
        { ok: false, error: `Invalid events: ${invalidEvents.join(", ")}` },
        400,
      );
    }
  }

  const retryConfigError = validateWebhookRetryConfig(body);
  if (retryConfigError) {
    return c.json<ApiResponse>({ ok: false, error: retryConfigError }, 400);
  }

  const updates: Record<string, unknown> = {};
  if (body.url !== undefined) updates.url = body.url;
  if (body.events !== undefined) updates.events = body.events;
  if (body.enabled !== undefined) updates.enabled = body.enabled;
  if (body.description !== undefined) updates.description = body.description;
  if (body.maxRetries !== undefined) updates.maxRetries = body.maxRetries;
  if (body.retryBackoffMs !== undefined) updates.retryBackoffMs = body.retryBackoffMs;
  let updated: typeof webhookConfigs.$inferSelect;
  try {
    // Config row (class 9) before the audit chain (class 10). The row lock is
    // taken here at the full strength the UPDATE below needs, so the UPDATE
    // never upgrades it after the chain is held:
    // - `url` belongs to the unique (tenant_id, url) index. PostgreSQL treats
    //   every column of a unique index as a key column, so changing it needs
    //   the FOR UPDATE row lock, which conflicts with the foreign key share
    //   of a delivery INSERT.
    // - every other column needs only FOR NO KEY UPDATE, which is compatible
    //   with that key share: such an update never waits for, or blocks, a
    //   transaction that is recording a delivery for this webhook.
    updated = await withOrderedAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as typeof db;
      noteRowLock(tx, LockClass.childRows);
      const [current] = await tx
        .select()
        .from(webhookConfigs)
        .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)))
        .for(body.url !== undefined ? "update" : "no key update");

      if (!current) {
        throw new WebhookConfigError("Webhook not found", 404);
      }

      if (body.url !== undefined) {
        const [existingUrl] = await tx
          .select({ id: webhookConfigs.id })
          .from(webhookConfigs)
          .where(and(eq(webhookConfigs.tenantId, tenantId), eq(webhookConfigs.url, body.url)));
        if (existingUrl && existingUrl.id !== webhookId) {
          throw new WebhookConfigError("Webhook URL already registered", 409);
        }
      }

      const committedUpdates = { ...updates, updatedAt: new Date() };
      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.update.authorized",
          resourceType: "webhook",
          resourceId: webhookId,
          metadata: { before: redactWebhookSecret(current), updates: committedUpdates },
        }),
      );

      if (body.url !== undefined) {
        // Decide URL uniqueness again under the chain. Every writer of this
        // tenant's (tenant, url) index entries holds the chain while it
        // writes them, so this read is final and the UPDATE below cannot
        // raise the unique violation. A conflict rolls the unit back.
        const [takenUrl] = await tx
          .select({ id: webhookConfigs.id })
          .from(webhookConfigs)
          .where(and(eq(webhookConfigs.tenantId, tenantId), eq(webhookConfigs.url, body.url)));
        if (takenUrl && takenUrl.id !== webhookId) {
          throw new WebhookConfigError("Webhook URL already registered", 409);
        }
      }

      const [next] = await tx
        .update(webhookConfigs)
        .set(committedUpdates)
        .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)))
        .returning();

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.update",
          resourceType: "webhook",
          resourceId: webhookId,
          metadata: {
            before: redactWebhookSecret(current),
            after: redactWebhookSecret(next),
          },
        }),
      );
      return next;
    });
  } catch (err) {
    if (err instanceof WebhookConfigError) {
      return c.json<ApiResponse>({ ok: false, error: err.message }, err.status);
    }
    throw err;
  }

  return c.json<ApiResponse>({ ok: true, data: redactWebhookSecret(updated) });
});

// ─── Delete webhook ───────────────────────────────────────────────────────────

webhookRoutes.delete("/:id", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook deletion");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const webhookId = c.req.param("id");

  try {
    // Config row (class 9) before the audit chain (class 10); see update.
    await withOrderedAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as typeof db;
      noteRowLock(tx, LockClass.childRows);
      const [existing] = await tx
        .select()
        .from(webhookConfigs)
        .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)))
        .for("update");
      if (!existing) throw new WebhookConfigError("Webhook not found", 404);

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.delete.authorized",
          resourceType: "webhook",
          resourceId: webhookId,
          metadata: { deleted: redactWebhookSecret(existing) },
        }),
      );
      const [deleted] = await tx
        .delete(webhookConfigs)
        .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)))
        .returning();
      if (!deleted) throw new WebhookConfigError("Webhook not found", 404);

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook.delete",
          resourceType: "webhook",
          resourceId: webhookId,
          metadata: { deleted: redactWebhookSecret(deleted) },
        }),
      );
    });
  } catch (err) {
    if (err instanceof WebhookConfigError) {
      return c.json<ApiResponse>({ ok: false, error: err.message }, err.status);
    }
    throw err;
  }

  return c.json<ApiResponse>({ ok: true, data: { deleted: true } });
});

// ─── Delivery history ─────────────────────────────────────────────────────────

webhookRoutes.post("/:id/test", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook test dispatch");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const webhookId = c.req.param("id");

  // Config row key share (class 9) before the authorization audit (class 10).
  // This is the same lock the delivery INSERT's foreign key takes, so after
  // the audit this request waits on no config lock, and the config cannot be
  // deleted or re-keyed between the authorization and the delivery.
  noteRowLock(db, LockClass.childRows);
  const [webhook] = await db
    .select()
    .from(webhookConfigs)
    .where(and(eq(webhookConfigs.id, webhookId), eq(webhookConfigs.tenantId, tenantId)))
    .for("key share");
  if (!webhook) {
    return c.json<ApiResponse>({ ok: false, error: "Webhook not found" }, 404);
  }
  if (!webhook.enabled) {
    return c.json<ApiResponse>({ ok: false, error: "Webhook is disabled" }, 409);
  }

  await writeAuditEvent({
    tenantId,
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "webhook.test_send.authorized",
    resourceType: "webhook",
    resourceId: webhookId,
    metadata: { url: webhook.url, eventType: "webhook.test" },
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  });

  const delivery = await dispatchTestWebhook({
    id: webhook.id,
    tenantId: webhook.tenantId,
    url: webhook.url,
    secret: webhook.secret,
    events: webhook.events,
    actorId: c.get("userId") ?? null,
  });

  try {
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "webhook.test_send",
      resourceType: "webhook_delivery",
      resourceId: delivery.id,
      metadata: { webhookId, url: webhook.url, status: delivery.status },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    });
  } catch (error) {
    console.error(
      `[webhooks] Test webhook ${delivery.id} was dispatched but final audit failed`,
      redactedThrownDiagnostics(error),
    );
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Webhook test was dispatched but audit record failed to persist",
      },
      500,
    );
  }

  return c.json<ApiResponse>({ ok: true, data: redactDelivery(delivery) }, 202);
});

webhookRoutes.get("/:id/deliveries", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook delivery history access");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const limit = parsePaginationParam(c.req.query("limit"), 50, 1, 200);
  const offset = parsePaginationParam(c.req.query("offset"), 0, 0, 100000);
  if (limit === null || offset === null) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid pagination parameters" }, 400);
  }
  const deliveryQuery = await buildDeliveryHistoryQuery(c);
  if (!deliveryQuery.ok) {
    return c.json<ApiResponse>({ ok: false, error: deliveryQuery.error }, deliveryQuery.status);
  }

  // Filter deliveries by tenant and webhook URL
  const deliveries = await db
    .select({
      id: webhookDeliveries.id,
      eventType: webhookDeliveries.eventType,
      replayedFromDeliveryId: webhookDeliveries.replayedFromDeliveryId,
      status: webhookDeliveries.status,
      attempts: webhookDeliveries.attempts,
      maxAttempts: webhookDeliveries.maxAttempts,
      nextRetryAt: webhookDeliveries.nextRetryAt,
      lastError: webhookDeliveries.lastError,
      createdAt: webhookDeliveries.createdAt,
      deliveredAt: webhookDeliveries.deliveredAt,
    })
    .from(webhookDeliveries)
    .where(and(...deliveryQuery.deliveryWhere))
    .orderBy(desc(webhookDeliveries.createdAt))
    .limit(limit)
    .offset(offset);

  return c.json<ApiResponse>({ ok: true, data: deliveries.map(redactDelivery) });
});

webhookRoutes.get("/:id/deliveries/export", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook delivery export");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const limit = parsePaginationParam(c.req.query("limit"), 1000, 1, WEBHOOK_DELIVERY_EXPORT_LIMIT);
  if (limit === null) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid export limit" }, 400);
  }
  const deliveryQuery = await buildDeliveryHistoryQuery(c);
  if (!deliveryQuery.ok) {
    return c.json<ApiResponse>({ ok: false, error: deliveryQuery.error }, deliveryQuery.status);
  }

  const deliveries = await db
    .select({
      id: webhookDeliveries.id,
      eventType: webhookDeliveries.eventType,
      replayedFromDeliveryId: webhookDeliveries.replayedFromDeliveryId,
      status: webhookDeliveries.status,
      attempts: webhookDeliveries.attempts,
      maxAttempts: webhookDeliveries.maxAttempts,
      nextRetryAt: webhookDeliveries.nextRetryAt,
      hasError: sql<boolean>`${webhookDeliveries.lastError} is not null`,
      createdAt: webhookDeliveries.createdAt,
      deliveredAt: webhookDeliveries.deliveredAt,
    })
    .from(webhookDeliveries)
    .where(and(...deliveryQuery.deliveryWhere))
    .orderBy(desc(webhookDeliveries.createdAt))
    .limit(limit);

  await writeAuditEvent({
    tenantId: c.get("tenantId"),
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "webhook_delivery.export",
    resourceType: "webhook",
    resourceId: deliveryQuery.webhookId,
    metadata: { count: deliveries.length, limitedTo: limit },
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  });

  const filename = `webhook-deliveries-${deliveryQuery.webhookId}-${new Date()
    .toISOString()
    .slice(0, 10)}.csv`;
  return new Response(deliveryCsv(deliveries), {
    status: 200,
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename.replace(/"/g, "")}"`,
      "Cache-Control": "no-store, max-age=0",
      Pragma: "no-cache",
      Expires: "0",
    },
  });
});

webhookRoutes.post("/deliveries/:id/replay", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook delivery replay");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const deliveryId = c.req.param("id");

  const [delivery] = await db
    .select()
    .from(webhookDeliveries)
    .where(and(eq(webhookDeliveries.id, deliveryId), eq(webhookDeliveries.tenantId, tenantId)));
  if (!delivery) {
    return c.json<ApiResponse>({ ok: false, error: "Delivery not found" }, 404);
  }
  if (delivery.status === "pending" || delivery.status === "processing") {
    return c.json<ApiResponse>({ ok: false, error: "Delivery is currently in flight" }, 409);
  }
  if (!delivery.webhookConfigId) {
    return c.json<ApiResponse>(
      { ok: false, error: "Delivery cannot be replayed because its original webhook is unknown" },
      409,
    );
  }

  // Config row key share (class 9) before the authorization audit (class
  // 10); see the test endpoint. The delivery above is a plain read: only the
  // config is locked, and a config deleted since that read is not found here.
  noteRowLock(db, LockClass.childRows);
  const [activeWebhook] = await db
    .select({
      id: webhookConfigs.id,
      tenantId: webhookConfigs.tenantId,
      url: webhookConfigs.url,
      secret: webhookConfigs.secret,
      events: webhookConfigs.events,
      maxRetries: webhookConfigs.maxRetries,
      retryBackoffMs: webhookConfigs.retryBackoffMs,
    })
    .from(webhookConfigs)
    .where(
      and(
        eq(webhookConfigs.tenantId, tenantId),
        eq(webhookConfigs.id, delivery.webhookConfigId),
        eq(webhookConfigs.enabled, true),
      ),
    )
    .for("key share");
  if (!activeWebhook) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Delivery cannot be replayed because the webhook is disabled or deleted",
      },
      409,
    );
  }
  if (activeWebhook.url !== delivery.url) {
    return c.json<ApiResponse>(
      { ok: false, error: "Delivery cannot be replayed because the webhook URL has changed" },
      409,
    );
  }
  if (!currentWebhookAcceptsDelivery(activeWebhook.events, delivery.eventType)) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Delivery cannot be replayed because the webhook no longer subscribes to this event",
      },
      409,
    );
  }

  await writeAuditEvent({
    tenantId,
    actorType: "user",
    actorId: c.get("userId") ?? c.get("authType") ?? null,
    action: "webhook_delivery.replay.authorized",
    resourceType: "webhook_delivery",
    resourceId: deliveryId,
    metadata: { webhookUrl: delivery.url, previousStatus: delivery.status },
    ipAddress: c.req.header("x-forwarded-for") ?? null,
    userAgent: c.req.header("user-agent") ?? null,
    requestId: c.get("requestId") ?? null,
  });

  const replayed = await dispatchReplayWebhook({
    id: activeWebhook.id,
    tenantId: activeWebhook.tenantId,
    url: activeWebhook.url,
    secret: activeWebhook.secret,
    events: activeWebhook.events,
    maxRetries: activeWebhook.maxRetries,
    retryBackoffMs: activeWebhook.retryBackoffMs,
    replayedFromDeliveryId: delivery.id,
    originalPayload: delivery.payload,
    originalEventType: delivery.eventType,
    originalAgentId: delivery.agentId,
    originalCreatedAt: delivery.createdAt,
  });

  try {
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId: c.get("userId") ?? c.get("authType") ?? null,
      action: "webhook_delivery.replay",
      resourceType: "webhook_delivery",
      resourceId: replayed.id,
      metadata: {
        originalDeliveryId: deliveryId,
        webhookUrl: delivery.url,
        previousStatus: delivery.status,
        replayStatus: replayed.status,
      },
      ipAddress: c.req.header("x-forwarded-for") ?? null,
      userAgent: c.req.header("user-agent") ?? null,
      requestId: c.get("requestId") ?? null,
    });
  } catch (error) {
    console.error(
      `[webhooks] Replay webhook ${replayed.id} was dispatched but final audit failed`,
      redactedThrownDiagnostics(error),
    );
    return c.json<ApiResponse>(
      {
        ok: false,
        error: "Webhook replay was dispatched but audit record failed to persist",
      },
      500,
    );
  }

  return c.json<ApiResponse>({ ok: true, data: redactDelivery(replayed) }, 202);
});

// ─── Retry delivery ───────────────────────────────────────────────────────────

webhookRoutes.post("/deliveries/:id/retry", async (c) => {
  const mfaResponse = await requireRecentTenantAdminMfa(c, "Webhook delivery retry");
  if (mfaResponse) return mfaResponse;
  if (!requireTenantLevel(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant-level auth required" }, 403);
  }

  const tenantId = c.get("tenantId");
  const deliveryId = c.req.param("id");

  let updated: typeof webhookDeliveries.$inferSelect;
  try {
    // Class 9 rows, config before delivery, then the audit chain (class 10).
    // Config deletion locks the config and then (ON DELETE SET NULL) its
    // deliveries, so locking the delivery first could close a cycle with it.
    updated = await withOrderedAuditedTransaction(tenantId, async (txRaw, appendRequiredAudit) => {
      const tx = txRaw as typeof db;
      noteRowLock(tx, LockClass.childRows);
      const [observed] = await tx
        .select({ webhookConfigId: webhookDeliveries.webhookConfigId })
        .from(webhookDeliveries)
        .where(and(eq(webhookDeliveries.id, deliveryId), eq(webhookDeliveries.tenantId, tenantId)));
      if (!observed) throw new WebhookConfigError("Delivery not found", 404);
      if (!observed.webhookConfigId) {
        throw new WebhookConfigError(
          "Delivery cannot be retried because its original webhook is unknown",
          409,
        );
      }

      const [activeWebhook] = await tx
        .select({ id: webhookConfigs.id, url: webhookConfigs.url, events: webhookConfigs.events })
        .from(webhookConfigs)
        .where(
          and(
            eq(webhookConfigs.tenantId, tenantId),
            eq(webhookConfigs.id, observed.webhookConfigId),
            eq(webhookConfigs.enabled, true),
          ),
        )
        .for("share");

      const [delivery] = await tx
        .select()
        .from(webhookDeliveries)
        .where(and(eq(webhookDeliveries.id, deliveryId), eq(webhookDeliveries.tenantId, tenantId)))
        .for("update");
      if (!delivery) throw new WebhookConfigError("Delivery not found", 404);
      if (delivery.status === "delivered") {
        throw new WebhookConfigError("Delivery already succeeded", 400);
      }

      const manualRetryAt = new Date();
      const manualRetryAtIso = manualRetryAt.toISOString();
      if (
        delivery.status === "processing" &&
        delivery.nextRetryAt &&
        delivery.nextRetryAt > manualRetryAt
      ) {
        throw new WebhookConfigError("Delivery is currently in flight", 409);
      }
      if (delivery.attempts >= delivery.maxAttempts) {
        throw new WebhookConfigError("Delivery retry budget has been exhausted", 409);
      }
      if (!delivery.webhookConfigId) {
        throw new WebhookConfigError(
          "Delivery cannot be retried because its original webhook is unknown",
          409,
        );
      }
      if (!activeWebhook || delivery.webhookConfigId !== activeWebhook.id) {
        throw new WebhookConfigError(
          "Delivery cannot be retried because the webhook is disabled or deleted",
          409,
        );
      }
      if (activeWebhook.url !== delivery.url) {
        throw new WebhookConfigError(
          "Delivery cannot be retried because the webhook URL has changed",
          409,
        );
      }
      if (!currentWebhookAcceptsDelivery(activeWebhook.events, delivery.eventType)) {
        throw new WebhookConfigError(
          "Delivery cannot be retried because the webhook no longer subscribes to this event",
          409,
        );
      }

      await retryLockedHookForTests?.();
      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook_delivery.retry.authorized",
          resourceType: "webhook_delivery",
          resourceId: deliveryId,
          metadata: { webhookUrl: delivery.url, previousStatus: delivery.status },
        }),
      );

      // The row lock fences the retry worker until the pending state and both
      // required audits commit. Attempts are deliberately preserved.
      const [next] = await tx
        .update(webhookDeliveries)
        .set({ status: "pending", nextRetryAt: manualRetryAt, lastError: null })
        .where(
          and(
            eq(webhookDeliveries.id, deliveryId),
            eq(webhookDeliveries.tenantId, tenantId),
            sql`${webhookDeliveries.status} <> 'delivered'`,
            sql`${webhookDeliveries.attempts} < ${webhookDeliveries.maxAttempts}`,
            sql`not (${webhookDeliveries.status} = 'processing' and ${webhookDeliveries.nextRetryAt} > ${manualRetryAtIso})`,
          ),
        )
        .returning();
      if (!next) throw new WebhookConfigError("Delivery is no longer retryable", 409);

      await appendRequiredAudit(
        webhookAuditEvent(c, {
          action: "webhook_delivery.retry",
          resourceType: "webhook_delivery",
          resourceId: deliveryId,
          metadata: {
            webhookUrl: delivery.url,
            previousStatus: delivery.status,
            status: next.status,
          },
        }),
      );
      return next;
    });
  } catch (err) {
    if (err instanceof WebhookConfigError) {
      return c.json<ApiResponse>({ ok: false, error: err.message }, err.status);
    }
    throw err;
  }

  return c.json<ApiResponse>({ ok: true, data: redactDelivery(updated) });
});
