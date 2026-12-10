/**
 * Mounted PGLite proof that webhook control-plane mutations commit or roll back
 * as one unit with their required audits (#719).
 *
 * Every case drives the real `/webhooks` routes against an in-memory PGLite
 * database and compares complete row snapshots. Audits are failed by a database
 * trigger, and three test-only probes separate a real rollback from a
 * compensating write:
 *
 * - a witness table that every guarded mutation writes a request-tagged row to
 *   inside its own transaction. The completion-audit trigger requires that row
 *   to be visible before it raises, and the test then requires zero committed
 *   witness rows. A route that committed first and compensated afterwards would
 *   leave its witness row behind.
 * - nontransactional sequences that count attempted audit inserts and attempted
 *   delivery updates, so "nothing changed" cannot hide a write that was undone.
 * - complete row snapshots before and after.
 *
 * Nothing here inspects route source text.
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
import { decryptWebhookSecret, isEncryptedWebhookSecret } from "@stwd/webhooks";
import { asc, eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(30_000);

const suffix = crypto.randomUUID().replaceAll("-", "");
const TENANT_ID = `webhook-atomic-${suffix}`;
const OTHER_TENANT_ID = `webhook-atomic-other-${suffix}`;
const USER_ID = crypto.randomUUID();
const FAIL_FN = `fail_webhook_audit_${suffix}`;
const AUTH_ORDER_FN = `require_webhook_auth_order_${suffix}`;
const WITNESS_TABLE = `webhook_tx_witness_${suffix}`;
const AUDIT_ATTEMPT_SEQ = `webhook_audit_attempt_${suffix}_seq`;
const DELIVERY_UPDATE_ATTEMPT_SEQ = `webhook_delivery_update_attempt_${suffix}_seq`;
const CONFIG_STMT_FN = `count_webhook_config_stmt_${suffix}`;
const DELIVERY_STMT_FN = `count_webhook_delivery_stmt_${suffix}`;
const REQ_TAG_GUC = "app.webhook_req_tag";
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
let dbOwned = false;

let triggerFiresBaseline = 0;

/** Sequences do not roll back, so this counts attempts across aborted transactions. */
async function readSequence(name: string): Promise<number> {
  const res = await getDb().execute(sql.raw(`SELECT last_value, is_called FROM ${name}`));
  const rows =
    (res as unknown as { rows?: Array<{ last_value?: string | number; is_called?: boolean }> })
      .rows ?? [];
  const row = rows[0];
  return row?.is_called ? Number(row.last_value ?? 0) : 0;
}

async function readTriggerFireCount(): Promise<number> {
  return readSequence(`${FAIL_FN}_seq`);
}

/** Attempted audit inserts (any tenant) and write statements on webhook tables, rolled back or not. */
async function readWriteAttempts(): Promise<{
  auditInserts: number;
  deliveryUpdates: number;
  configStatements: number;
  deliveryStatements: number;
}> {
  return {
    auditInserts: await readSequence(AUDIT_ATTEMPT_SEQ),
    deliveryUpdates: await readSequence(DELIVERY_UPDATE_ATTEMPT_SEQ),
    configStatements: await readSequence(`${CONFIG_STMT_FN}_seq`),
    deliveryStatements: await readSequence(`${DELIVERY_STMT_FN}_seq`),
  };
}

/** Witness rows that survived to a committed state for one request. */
async function committedWitnessCount(reqTag: string): Promise<number> {
  const res = await getDb().execute(
    sql.raw(`SELECT count(*)::int AS n FROM ${WITNESS_TABLE} WHERE req_tag = '${reqTag}'`),
  );
  const rows = (res as unknown as { rows?: Array<{ n?: string | number }> }).rows ?? [];
  return Number(rows[0]?.n ?? 0);
}

/**
 * Make the audit_events insert trigger reject exactly these actions.
 *
 * When `requireVisibleSql` is provided the rejected action is a completion
 * audit, and the trigger refuses to count itself as fired unless, inside the
 * failing transaction, both hold:
 *   1. the intended mutation is already visible, and
 *   2. the mutation trigger's request-tagged witness row is visible.
 * The caller then asserts that no witness row for that request is committed.
 * Visible-then-absent is only possible if the mutation ran uncommitted and was
 * rolled back by its own transaction; a commit followed by a compensating write
 * would leave the witness row committed.
 *
 * Nontransactional sequences record that the trigger fired, and every audit
 * insert attempt, across rollbacks.
 */
async function rejectAuditActions(actions: string[], requireVisibleSql?: string): Promise<void> {
  triggerFiresBaseline = await readTriggerFireCount();
  const list = (actions.length > 0 ? actions : ["__reject_nothing__"])
    .map((action) => `'${action}'`)
    .join(",");
  const visibilityGuard = requireVisibleSql
    ? `IF NOT (${requireVisibleSql}) THEN RAISE EXCEPTION 'mutation not visible before completion audit'; END IF; IF NOT EXISTS (SELECT 1 FROM ${WITNESS_TABLE} WHERE req_tag = NULLIF(current_setting('${REQ_TAG_GUC}', true), '')) THEN RAISE EXCEPTION 'mutation witness not visible before completion audit'; END IF; `
    : "";
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${FAIL_FN}() RETURNS trigger AS $$ BEGIN PERFORM nextval('${AUDIT_ATTEMPT_SEQ}'); IF NEW.tenant_id = '${TENANT_ID}' AND NEW.action IN (${list}) THEN ${visibilityGuard}PERFORM nextval('${FAIL_FN}_seq'); RAISE EXCEPTION 'forced webhook audit failure'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    ),
  );
}

async function didRejectTriggerFire(): Promise<boolean> {
  return (await readTriggerFireCount()) > triggerFiresBaseline;
}

/**
 * Snapshot current per-action authorization audit counts into session GUCs so
 * the mutation trigger proves each route writes its *.authorized audit BEFORE
 * inserting/updating/deleting webhook_configs or webhook_deliveries.
 */
async function armAuthPrecedesMutationGuard(): Promise<void> {
  const db = getDb();
  const actions = [
    "webhook.create.authorized",
    "webhook.update.authorized",
    "webhook.delete.authorized",
    "webhook_delivery.retry.authorized",
  ];
  for (const action of actions) {
    const rows = await db
      .select({ id: auditEvents.id })
      .from(auditEvents)
      .where(sql`${auditEvents.tenantId} = ${TENANT_ID} AND ${auditEvents.action} = ${action}`);
    const guc = `app.prior_${action.replaceAll(".", "_")}`;
    await db.execute(sql`SELECT set_config(${guc}, ${String(rows.length)}, false)`);
  }
  await db.execute(sql`SELECT set_config('app.enforce_webhook_auth_order', '1', false)`);
}

async function disarmAuthPrecedesMutationGuard(): Promise<void> {
  await getDb().execute(sql`SELECT set_config('app.enforce_webhook_auth_order', '0', false)`);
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
  await armAuthPrecedesMutationGuard();
  // Tag this request so the mutation trigger's witness rows are attributable.
  const reqTag = crypto.randomUUID();
  await getDb().execute(sql`SELECT set_config(${REQ_TAG_GUC}, ${reqTag}, false)`);
  try {
    const response = await target.request(path, {
      method,
      headers: { "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return {
      status: response.status,
      json: (await response.json()) as { ok: boolean; error?: string; data?: Record<string, any> },
      reqTag,
    };
  } finally {
    await getDb().execute(sql`SELECT set_config(${REQ_TAG_GUC}, '', false)`);
    await disarmAuthPrecedesMutationGuard();
  }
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

async function otherTenantAuditCount(): Promise<number> {
  const rows = await getDb()
    .select({ id: auditEvents.id })
    .from(auditEvents)
    .where(eq(auditEvents.tenantId, OTHER_TENANT_ID));
  return rows.length;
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
  dbOwned = true;
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_ID, name: "Webhook atomicity", apiKeyHash: `hash-${TENANT_ID}` },
      { id: OTHER_TENANT_ID, name: "Webhook other", apiKeyHash: `hash-${OTHER_TENANT_ID}` },
    ]);
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${FAIL_FN}_seq`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${AUDIT_ATTEMPT_SEQ}`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${DELIVERY_UPDATE_ATTEMPT_SEQ}`));
  await getDb().execute(sql.raw(`CREATE TABLE ${WITNESS_TABLE} (req_tag text)`));
  await rejectAuditActions([]);
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${FAIL_FN}_trigger BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION ${FAIL_FN}()`,
    ),
  );
  await getDb().execute(
    sql.raw(`
      CREATE OR REPLACE FUNCTION ${AUTH_ORDER_FN}() RETURNS trigger AS $$
      DECLARE
        req_action text;
        prior_count int;
        curr_count int;
        row_tenant text;
        witness_tag text;
      BEGIN
        -- Count every delivery update attempt, whether or not it later rolls back.
        IF TG_TABLE_NAME = 'webhook_deliveries' AND TG_OP = 'UPDATE' THEN
          PERFORM nextval('${DELIVERY_UPDATE_ATTEMPT_SEQ}');
        END IF;
        IF current_setting('app.enforce_webhook_auth_order', true) IS DISTINCT FROM '1' THEN
          RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
        END IF;
        row_tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
        IF row_tenant IS DISTINCT FROM '${TENANT_ID}' THEN
          RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
        END IF;
        IF TG_TABLE_NAME = 'webhook_configs' THEN
          IF TG_OP = 'INSERT' THEN req_action := 'webhook.create.authorized';
          ELSIF TG_OP = 'UPDATE' THEN req_action := 'webhook.update.authorized';
          ELSIF TG_OP = 'DELETE' THEN req_action := 'webhook.delete.authorized';
          END IF;
        ELSIF TG_TABLE_NAME = 'webhook_deliveries' AND TG_OP = 'UPDATE' AND NEW.webhook_config_id IS NOT NULL THEN
          req_action := 'webhook_delivery.retry.authorized';
        END IF;
        IF req_action IS NOT NULL THEN
          prior_count := COALESCE(NULLIF(current_setting('app.prior_' || replace(req_action, '.', '_'), true), ''), '0')::int;
          SELECT count(*) INTO curr_count FROM audit_events WHERE tenant_id = '${TENANT_ID}' AND action = req_action;
          IF curr_count <= prior_count THEN
            RAISE EXCEPTION 'authorization audit % missing before % on %', req_action, TG_OP, TG_TABLE_NAME;
          END IF;
        END IF;
        -- Record a request-tagged witness row in the mutation's own transaction.
        witness_tag := NULLIF(current_setting('${REQ_TAG_GUC}', true), '');
        IF witness_tag IS NOT NULL THEN
          INSERT INTO ${WITNESS_TABLE} (req_tag) VALUES (witness_tag);
        END IF;
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
      END;
      $$ LANGUAGE plpgsql
    `),
  );
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${AUTH_ORDER_FN}_configs_trigger BEFORE INSERT OR UPDATE OR DELETE ON webhook_configs FOR EACH ROW EXECUTE FUNCTION ${AUTH_ORDER_FN}()`,
    ),
  );
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${AUTH_ORDER_FN}_deliveries_trigger BEFORE UPDATE ON webhook_deliveries FOR EACH ROW EXECUTE FUNCTION ${AUTH_ORDER_FN}()`,
    ),
  );
  // Statement-level counters fire even when a WHERE predicate matches 0 rows,
  // proving rejected requests fail BEFORE issuing any write statement.
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${CONFIG_STMT_FN}_seq`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${DELIVERY_STMT_FN}_seq`));
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${CONFIG_STMT_FN}() RETURNS trigger AS $$ BEGIN PERFORM nextval('${CONFIG_STMT_FN}_seq'); RETURN NULL; END; $$ LANGUAGE plpgsql`,
    ),
  );
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${DELIVERY_STMT_FN}() RETURNS trigger AS $$ BEGIN PERFORM nextval('${DELIVERY_STMT_FN}_seq'); RETURN NULL; END; $$ LANGUAGE plpgsql`,
    ),
  );
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${CONFIG_STMT_FN}_trigger BEFORE INSERT OR UPDATE OR DELETE ON webhook_configs FOR EACH STATEMENT EXECUTE FUNCTION ${CONFIG_STMT_FN}()`,
    ),
  );
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${DELIVERY_STMT_FN}_trigger BEFORE UPDATE ON webhook_deliveries FOR EACH STATEMENT EXECUTE FUNCTION ${DELIVERY_STMT_FN}()`,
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
    if (!dbOwned) return;
    await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${FAIL_FN}_trigger ON audit_events`));
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${FAIL_FN}()`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${FAIL_FN}_seq`));
    await getDb().execute(
      sql.raw(`DROP TRIGGER IF EXISTS ${AUTH_ORDER_FN}_configs_trigger ON webhook_configs`),
    );
    await getDb().execute(
      sql.raw(`DROP TRIGGER IF EXISTS ${AUTH_ORDER_FN}_deliveries_trigger ON webhook_deliveries`),
    );
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${AUTH_ORDER_FN}()`));
    await getDb().execute(
      sql.raw(`DROP TRIGGER IF EXISTS ${CONFIG_STMT_FN}_trigger ON webhook_configs`),
    );
    await getDb().execute(
      sql.raw(`DROP TRIGGER IF EXISTS ${DELIVERY_STMT_FN}_trigger ON webhook_deliveries`),
    );
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${CONFIG_STMT_FN}()`));
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${DELIVERY_STMT_FN}()`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${CONFIG_STMT_FN}_seq`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${DELIVERY_STMT_FN}_seq`));
    await getDb().execute(sql.raw(`DROP TABLE IF EXISTS ${WITNESS_TABLE}`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${AUDIT_ATTEMPT_SEQ}`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${DELIVERY_UPDATE_ATTEMPT_SEQ}`));
  } finally {
    // This suite owns the in-memory database, so it is closed even when a
    // DROP above fails; a failed cleanup must not leak the override.
    try {
      if (dbOwned) await closeDb();
    } finally {
      for (const [name, value] of originalEnv) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
      __resetAuditHmacKeyCacheForTests();
    }
  }
});

describe("webhook create is atomic with its required audits", () => {
  for (const failing of ["webhook.create.authorized", "webhook.create"]) {
    it(`leaves no webhook and no audit when ${failing} cannot be written`, async () => {
      const before = await snapshot();
      const url = uniqueUrl();
      await rejectAuditActions(
        [failing],
        failing === "webhook.create"
          ? `EXISTS (SELECT 1 FROM webhook_configs WHERE tenant_id = '${TENANT_ID}' AND url = '${url}')`
          : undefined,
      );
      const failed = await call(app, "POST", "/webhooks", {
        url,
        events: ["tx.signed"],
      });
      expect(failed.status).toBe(500);
      expect(failed.json.data).toBeUndefined();
      expect(await didRejectTriggerFire()).toBe(true);
      // The witness was visible in-transaction (for the completion audit) and
      // is not committed: a true rollback, not post-commit compensation.
      expect(await committedWitnessCount(failed.reqTag)).toBe(0);
      expect(await snapshot()).toEqual(before);
    });
  }

  it("commits the webhook with exactly one authorization and one completion audit", async () => {
    const before = await snapshot();
    const url = uniqueUrl();
    const created = await call(app, "POST", "/webhooks", { url, events: ["tx.signed"] });
    expect(created.status).toBe(201);
    expect(created.json.data?.secret).toMatch(/^whsec_[0-9a-f]{64}$/);
    // Positive control: a committed mutation keeps its witness row.
    expect(await committedWitnessCount(created.reqTag)).toBe(1);
    const after = await snapshot();
    expect(after.webhooks).toHaveLength(before.webhooks.length + 1);
    const stored = after.webhooks.find((row) => row.id === created.json.data?.id);
    expect(stored).toMatchObject({ url, events: ["tx.signed"], enabled: true });
    // The signing secret is stored encrypted, never as returned to the caller,
    // and decrypts with the route's own codec to exactly the returned plaintext.
    const storedSecret = String(stored?.secret);
    expect(storedSecret).not.toBe(created.json.data?.secret);
    expect(isEncryptedWebhookSecret(storedSecret)).toBe(true);
    expect(decryptWebhookSecret(storedSecret)).toBe(created.json.data?.secret);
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
      const nextUrl = uniqueUrl();
      await rejectAuditActions(
        [failing],
        failing === "webhook.update"
          ? `EXISTS (SELECT 1 FROM webhook_configs WHERE id = '${id}' AND url = '${nextUrl}' AND enabled = false AND max_retries = 9)`
          : undefined,
      );
      const failed = await call(app, "PUT", `/webhooks/${id}`, {
        url: nextUrl,
        enabled: false,
        events: ["tx.denied"],
        maxRetries: 9,
      });
      expect(failed.status).toBe(500);
      expect(await didRejectTriggerFire()).toBe(true);
      // The witness was visible in-transaction (for the completion audit) and
      // is not committed: a true rollback, not post-commit compensation.
      expect(await committedWitnessCount(failed.reqTag)).toBe(0);
      expect(await snapshot()).toEqual(before);
    });
  }

  it("commits the change with both audits and never exposes the secret", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    const updated = await call(app, "PUT", `/webhooks/${id}`, { enabled: false, maxRetries: 3 });
    expect(updated.status).toBe(200);
    expect(await committedWitnessCount(updated.reqTag)).toBe(1);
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
    const attemptsBefore = await readWriteAttempts();
    const foreign = await call(otherTenantApp, "PUT", `/webhooks/${id}`, { enabled: false });
    expect(foreign.status).toBe(404);
    expect(await readWriteAttempts()).toEqual(attemptsBefore);
    expect(await snapshot()).toEqual(before);
    expect(await otherTenantAuditCount()).toBe(0);
  });
});

describe("webhook delete is atomic with its required audits", () => {
  for (const failing of ["webhook.delete.authorized", "webhook.delete"]) {
    it(`keeps the webhook and its delivery link when ${failing} cannot be written`, async () => {
      const id = await createWebhook();
      await insertDelivery(id);
      const before = await snapshot();
      await rejectAuditActions(
        [failing],
        failing === "webhook.delete"
          ? `NOT EXISTS (SELECT 1 FROM webhook_configs WHERE id = '${id}')`
          : undefined,
      );
      const failed = await call(app, "DELETE", `/webhooks/${id}`);
      expect(failed.status).toBe(500);
      expect(await didRejectTriggerFire()).toBe(true);
      // The witness was visible in-transaction (for the completion audit) and
      // is not committed: a true rollback, not post-commit compensation.
      expect(await committedWitnessCount(failed.reqTag)).toBe(0);
      // No snapshot re-insert: the original row, secret, and timestamps survive.
      expect(await snapshot()).toEqual(before);
    });
  }

  it("deletes once with both audits, then reports 404 without further audit", async () => {
    const id = await createWebhook();
    const before = await snapshot();
    const deleted = await call(app, "DELETE", `/webhooks/${id}`);
    expect(deleted.status).toBe(200);
    expect(await committedWitnessCount(deleted.reqTag)).toBe(1);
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
    const attemptsBefore = await readWriteAttempts();
    expect((await call(otherTenantApp, "DELETE", `/webhooks/${id}`)).status).toBe(404);
    expect(await readWriteAttempts()).toEqual(attemptsBefore);
    expect(await otherTenantAuditCount()).toBe(0);
    expect(await snapshot()).toEqual(before);
  });
});

describe("manual delivery retry is atomic with its required audits", () => {
  for (const failing of ["webhook_delivery.retry.authorized", "webhook_delivery.retry"]) {
    it(`leaves the delivery unscheduled when ${failing} cannot be written`, async () => {
      const id = await createWebhook();
      const deliveryId = await insertDelivery(id);
      const before = await snapshot();
      await rejectAuditActions(
        [failing],
        failing === "webhook_delivery.retry"
          ? `EXISTS (SELECT 1 FROM webhook_deliveries WHERE id = '${deliveryId}' AND status = 'pending' AND last_error IS NULL)`
          : undefined,
      );
      const failed = await call(app, "POST", `/webhooks/deliveries/${deliveryId}/retry`);
      expect(failed.status).toBe(500);
      expect(await didRejectTriggerFire()).toBe(true);
      // The witness was visible in-transaction (for the completion audit) and
      // is not committed: a true rollback, not post-commit compensation.
      expect(await committedWitnessCount(failed.reqTag)).toBe(0);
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
    expect(await committedWitnessCount(retried.reqTag)).toBe(1);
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
    // Snapshot equality alone cannot rule out an audit or update that was
    // attempted and then undone, so each rejection must also leave the
    // nontransactional attempt counters untouched.
    for (const [deliveryId, status] of cases) {
      const attemptsBefore = await readWriteAttempts();
      const response = await call(app, "POST", `/webhooks/deliveries/${deliveryId}/retry`);
      expect(response.status).toBe(status);
      expect(await readWriteAttempts()).toEqual(attemptsBefore);
      expect(await committedWitnessCount(response.reqTag)).toBe(0);
    }

    const foreignAuditsBefore = await otherTenantAuditCount();
    const attemptsBeforeForeign = await readWriteAttempts();
    const foreign = await call(otherTenantApp, "POST", `/webhooks/deliveries/${exhausted}/retry`);
    expect(foreign.status).toBe(404);
    expect(await readWriteAttempts()).toEqual(attemptsBeforeForeign);
    expect(await committedWitnessCount(foreign.reqTag)).toBe(0);
    // The requesting tenant wrote no audit for a delivery it does not own.
    expect(await otherTenantAuditCount()).toBe(foreignAuditsBefore);
    expect(foreignAuditsBefore).toBe(0);
    expect(await snapshot()).toEqual(before);

    // Positive control: a 0-row UPDATE statement still advances deliveryStatements.
    const stmtBefore = (await readWriteAttempts()).deliveryStatements;
    await getDb()
      .update(webhookDeliveries)
      .set({ lastError: "noop" })
      .where(eq(webhookDeliveries.id, crypto.randomUUID()));
    expect((await readWriteAttempts()).deliveryStatements).toBe(stmtBefore + 1);
  });
});
