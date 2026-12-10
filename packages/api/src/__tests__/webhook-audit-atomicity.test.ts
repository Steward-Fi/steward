/**
 * Mounted PGLite proof that webhook control-plane mutations commit or roll back
 * as one unit with their required audits (#719).
 *
 * Every case drives the real `/webhooks` routes against an in-memory PGLite
 * database and compares complete row snapshots. Audits are failed by a database
 * trigger, so the rollback observed here is the transaction's own and not a
 * compensating write. Nothing here inspects route source text.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, setDefaultTimeout } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  webhookConfigs,
  webhookDeliveries,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { asc, eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(30_000);

const suffix = crypto.randomUUID().replaceAll("-", "");
const TENANT_ID = `webhook-atomic-${suffix}`;
const OTHER_TENANT_ID = `webhook-atomic-other-${suffix}`;
const USER_ID = crypto.randomUUID();
const FAIL_FN = `fail_webhook_audit_${suffix}`;
const MUTATED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_ALLOW_INSECURE_WEBHOOK_URLS",
  "STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

let app: Hono<{ Variables: AppVariables }>;
let otherTenantApp: Hono<{ Variables: AppVariables }>;

/** Make the audit_events insert trigger reject exactly these actions. */
async function rejectAuditActions(actions: string[]): Promise<void> {
  const list = (actions.length > 0 ? actions : ["__reject_nothing__"])
    .map((action) => `'${action}'`)
    .join(",");
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${FAIL_FN}() RETURNS trigger AS $$ BEGIN IF NEW.tenant_id = '${TENANT_ID}' AND NEW.action IN (${list}) THEN RAISE EXCEPTION 'forced webhook audit failure'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    ),
  );
}

async function mount(tenantId: string) {
  const { webhookRoutes } = await import("../routes/webhooks");
  const mounted = new Hono<{ Variables: AppVariables }>();
  mounted.use("*", async (c, next) => {
    c.set("tenantId", tenantId);
    c.set("authType", "session-jwt");
    c.set("tenantRole", "owner");
    c.set("userId", USER_ID);
    c.set("sessionMfaVerifiedAt", Date.now());
    c.set("requestId", crypto.randomUUID());
    await next();
  });
  mounted.onError(() =>
    Response.json({ ok: false, error: "Internal server error" }, { status: 500 }),
  );
  mounted.route("/webhooks", webhookRoutes);
  return mounted;
}

async function call(
  target: Hono<{ Variables: AppVariables }>,
  method: string,
  path: string,
  body?: unknown,
) {
  const response = await target.request(path, {
    method,
    headers: { "content-type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return {
    status: response.status,
    json: (await response.json()) as { ok: boolean; error?: string; data?: Record<string, any> },
  };
}

async function snapshot() {
  const db = getDb();
  const audits = await db
    .select({ action: auditEvents.action })
    .from(auditEvents)
    .where(eq(auditEvents.tenantId, TENANT_ID))
    .orderBy(asc(auditEvents.id));
  return {
    webhooks: await db
      .select()
      .from(webhookConfigs)
      .where(eq(webhookConfigs.tenantId, TENANT_ID))
      .orderBy(asc(webhookConfigs.createdAt), asc(webhookConfigs.id)),
    deliveries: await db
      .select()
      .from(webhookDeliveries)
      .where(eq(webhookDeliveries.tenantId, TENANT_ID))
      .orderBy(asc(webhookDeliveries.createdAt), asc(webhookDeliveries.id)),
    audits: audits.map((row) => row.action),
  };
}

function uniqueUrl(): string {
  return `http://127.0.0.1:38080/hook-${crypto.randomUUID()}`;
}

async function createWebhook(): Promise<string> {
  const created = await call(app, "POST", "/webhooks", {
    url: uniqueUrl(),
    events: ["tx.signed"],
  });
  expect(created.status).toBe(201);
  return String(created.json.data?.id);
}

async function insertDelivery(
  webhookId: string,
  overrides: Partial<typeof webhookDeliveries.$inferInsert> = {},
): Promise<string> {
  const [webhook] = await getDb()
    .select()
    .from(webhookConfigs)
    .where(eq(webhookConfigs.id, webhookId));
  const [delivery] = await getDb()
    .insert(webhookDeliveries)
    .values({
      tenantId: TENANT_ID,
      webhookConfigId: webhookId,
      eventType: "tx.signed",
      payload: { type: "tx.signed", webhookConfigId: webhookId },
      url: webhook.url,
      status: "failed",
      attempts: 2,
      maxAttempts: 5,
      nextRetryAt: new Date(Date.now() + 3_600_000),
      lastError: "upstream 503",
      ...overrides,
    })
    .returning({ id: webhookDeliveries.id });
  return delivery.id;
}

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = "webhook-atomicity-master-password";
  process.env.STEWARD_AUDIT_HMAC_KEY = "webhook-atomicity-audit-hmac-key-with-enough-entropy";
  process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS = "true";
  process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS = "true";
  __resetAuditHmacKeyCacheForTests();
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_ID, name: "Webhook atomicity", apiKeyHash: `hash-${TENANT_ID}` },
      { id: OTHER_TENANT_ID, name: "Webhook other", apiKeyHash: `hash-${OTHER_TENANT_ID}` },
    ]);
  await rejectAuditActions([]);
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${FAIL_FN}_trigger BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION ${FAIL_FN}()`,
    ),
  );
  app = await mount(TENANT_ID);
  otherTenantApp = await mount(OTHER_TENANT_ID);
});

beforeEach(async () => {
  await rejectAuditActions([]);
});

afterAll(async () => {
  try {
    await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${FAIL_FN}_trigger ON audit_events`));
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${FAIL_FN}()`));
    await closeDb();
  } finally {
    for (const [name, value] of originalEnv) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    __resetAuditHmacKeyCacheForTests();
  }
});

describe("webhook create is atomic with its required audits", () => {
  for (const failing of ["webhook.create.authorized", "webhook.create"]) {
    it(`leaves no webhook and no audit when ${failing} cannot be written`, async () => {
      const before = await snapshot();
      await rejectAuditActions([failing]);
      const failed = await call(app, "POST", "/webhooks", {
        url: uniqueUrl(),
        events: ["tx.signed"],
      });
      expect(failed.status).toBe(500);
      expect(failed.json.data).toBeUndefined();
      expect(await snapshot()).toEqual(before);
    });
  }

  it("commits the webhook with exactly one authorization and one completion audit", async () => {
    const before = await snapshot();
    const url = uniqueUrl();
    const created = await call(app, "POST", "/webhooks", { url, events: ["tx.signed"] });
    expect(created.status).toBe(201);
    expect(created.json.data?.secret).toMatch(/^whsec_[0-9a-f]{64}$/);
    const after = await snapshot();
    expect(after.webhooks).toHaveLength(before.webhooks.length + 1);
    const stored = after.webhooks.find((row) => row.id === created.json.data?.id);
    expect(stored).toMatchObject({ url, events: ["tx.signed"], enabled: true });
    // The signing secret is stored encrypted, never as returned to the caller.
    expect(stored?.secret).not.toBe(created.json.data?.secret);
    expect(after.audits.slice(before.audits.length)).toEqual([
      "webhook.create.authorized",
      "webhook.create",
    ]);
  });

  it("rejects a duplicate URL without writing any audit", async () => {
    const url = uniqueUrl();
    expect((await call(app, "POST", "/webhooks", { url })).status).toBe(201);
    const before = await snapshot();
    const duplicate = await call(app, "POST", "/webhooks", { url });
    expect(duplicate.status).toBe(409);
    expect(await snapshot()).toEqual(before);
  });
});

describe("webhook update is atomic with its required audits", () => {
  for (const failing of ["webhook.update.authorized", "webhook.update"]) {
    it(`leaves the stored row untouched when ${failing} cannot be written`, async () => {
      const id = await createWebhook();
      const before = await snapshot();
      await rejectAuditActions([failing]);
      const failed = await call(app, "PUT", `/webhooks/${id}`, {
        url: uniqueUrl(),
        enabled: false,
        events: ["tx.denied"],
        maxRetries: 9,
      });
      expect(failed.status).toBe(500);
      expect(await snapshot()).toEqual(before);
    });
  }

  it("commits the change with both audits and never exposes the secret", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    const updated = await call(app, "PUT", `/webhooks/${id}`, { enabled: false, maxRetries: 3 });
    expect(updated.status).toBe(200);
    expect(updated.json.data).toMatchObject({ id, enabled: false, maxRetries: 3 });
    expect(updated.json.data).not.toHaveProperty("secret");
    const after = await snapshot();
    const priorRow = before.webhooks.find((row) => row.id === id);
    const nextRow = after.webhooks.find((row) => row.id === id);
    expect(nextRow).toMatchObject({ enabled: false, maxRetries: 3, secret: priorRow?.secret });
    expect(after.audits.slice(before.audits.length)).toEqual([
      "webhook.update.authorized",
      "webhook.update",
    ]);
  });

  it("returns 404 without mutation or audit for another tenant's webhook", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    const foreign = await call(otherTenantApp, "PUT", `/webhooks/${id}`, { enabled: false });
    expect(foreign.status).toBe(404);
    expect(await snapshot()).toEqual(before);
    expect(
      await getDb().select().from(auditEvents).where(eq(auditEvents.tenantId, OTHER_TENANT_ID)),
    ).toHaveLength(0);
  });
});

describe("webhook delete is atomic with its required audits", () => {
  for (const failing of ["webhook.delete.authorized", "webhook.delete"]) {
    it(`keeps the webhook and its delivery link when ${failing} cannot be written`, async () => {
      const id = await createWebhook();
      await insertDelivery(id);
      const before = await snapshot();
      await rejectAuditActions([failing]);
      const failed = await call(app, "DELETE", `/webhooks/${id}`);
      expect(failed.status).toBe(500);
      // No snapshot re-insert: the original row, secret, and timestamps survive.
      expect(await snapshot()).toEqual(before);
    });
  }

  it("deletes once with both audits, then reports 404 without further audit", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    const deleted = await call(app, "DELETE", `/webhooks/${id}`);
    expect(deleted.status).toBe(200);
    const after = await snapshot();
    expect(after.webhooks.some((row) => row.id === id)).toBe(false);
    expect(after.audits.slice(before.audits.length)).toEqual([
      "webhook.delete.authorized",
      "webhook.delete",
    ]);

    const again = await call(app, "DELETE", `/webhooks/${id}`);
    expect(again.status).toBe(404);
    expect(await snapshot()).toEqual(after);
  });

  it("returns 404 without mutation for another tenant's webhook", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    expect((await call(otherTenantApp, "DELETE", `/webhooks/${id}`)).status).toBe(404);
    expect(await snapshot()).toEqual(before);
  });
});

describe("manual delivery retry is atomic with its required audits", () => {
  for (const failing of ["webhook_delivery.retry.authorized", "webhook_delivery.retry"]) {
    it(`leaves the delivery unscheduled when ${failing} cannot be written`, async () => {
      const id = await createWebhook();
      const deliveryId = await insertDelivery(id);
      const before = await snapshot();
      await rejectAuditActions([failing]);
      const failed = await call(app, "POST", `/webhooks/deliveries/${deliveryId}/retry`);
      expect(failed.status).toBe(500);
      // Status, next attempt time, and last error are the originals, not a
      // reconstruction from an in-memory snapshot.
      expect(await snapshot()).toEqual(before);
    });
  }

  it("requeues with both audits while preserving the attempt budget", async () => {
    const id = await createWebhook();
    const deliveryId = await insertDelivery(id);
    const before = await snapshot();
    const retried = await call(app, "POST", `/webhooks/deliveries/${deliveryId}/retry`);
    expect(retried.status).toBe(200);
    expect(retried.json.data).toMatchObject({ id: deliveryId, status: "pending", attempts: 2 });
    expect(retried.json.data).not.toHaveProperty("payload");
    expect(retried.json.data).not.toHaveProperty("secret");
    const after = await snapshot();
    expect(after.deliveries.find((row) => row.id === deliveryId)).toMatchObject({
      status: "pending",
      attempts: 2,
      maxAttempts: 5,
      lastError: null,
    });
    expect(after.audits.slice(before.audits.length)).toEqual([
      "webhook_delivery.retry.authorized",
      "webhook_delivery.retry",
    ]);
  });

  it("rejects non-retryable deliveries before any audit or mutation", async () => {
    const id = await createWebhook();
    const delivered = await insertDelivery(id, { status: "delivered", lastError: null });
    const exhausted = await insertDelivery(id, { attempts: 5, maxAttempts: 5 });
    const inFlight = await insertDelivery(id, { status: "processing" });
    const disabledHook = await createWebhook();
    const orphaned = await insertDelivery(disabledHook);
    expect((await call(app, "PUT", `/webhooks/${disabledHook}`, { enabled: false })).status).toBe(
      200,
    );
    const before = await snapshot();

    const cases: Array<[string, number]> = [
      [delivered, 400],
      [exhausted, 409],
      [inFlight, 409],
      [orphaned, 409],
      [crypto.randomUUID(), 404],
    ];
    for (const [deliveryId, status] of cases) {
      const response = await call(app, "POST", `/webhooks/deliveries/${deliveryId}/retry`);
      expect(response.status).toBe(status);
    }
    expect(
      (await call(otherTenantApp, "POST", `/webhooks/deliveries/${exhausted}/retry`)).status,
    ).toBe(404);
    expect(await snapshot()).toEqual(before);
  });
});
