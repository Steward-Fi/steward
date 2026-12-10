/**
 * Mounted PGLite proof that platform-managed tenant-config mutations commit or
 * roll back as one unit with their required audits (#716).
 *
 * Every case drives the real `/platform/tenants/:tenantId/*` routes, including
 * platform-key authentication, scope checks, and the tenant database binding
 * middleware, against an in-memory PGLite database and compares complete row
 * snapshots. Five database-side guards make the proof behavioral:
 *
 * 1. An `audit_events` trigger rejects a chosen audit action. A Postgres
 *    sequence (non-transactional, so it survives rollback) records that the
 *    trigger really fired.
 * 2. For completion audits the same trigger first asserts that the intended
 *    `tenant_configs` change is already visible inside the transaction, so the
 *    unchanged snapshot afterwards is a real rollback and not a skipped write.
 * 3. A `tenant_configs` trigger asserts that the route's `*.authorized` audit
 *    exists before any insert, update, or delete of the tenant's config row.
 * 4. A nontransactional sequence counts every attempted `audit_events` insert,
 *    so a rejected request is shown to have attempted no audit at all rather
 *    than one that was written and rolled back.
 * 5. A nontransactional sequence counts every row write attempted against the
 *    other tenant's `tenant_configs`, `audit_events`, and `audit_chain_heads`,
 *    so isolation cannot be satisfied by same-value or cancelling writes.
 *
 * Observed contract on these routes: the `*.authorized` audit is appended in
 * the request-level tenant transaction before the audited mutation unit opens.
 * When the completion audit fails, the config change and the completion audit
 * roll back together while the authorization audit remains as durable evidence
 * of the attempt. The tests pin exactly that: one authorization row, an audit
 * chain head advanced by exactly one, and a byte-identical config row.
 *
 * Nothing here inspects route source text.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  auditChainHeads,
  auditEvents,
  closeDb,
  getDb,
  tenantConfigs,
  tenants,
  writeAuditEvent,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { asc, eq, sql } from "drizzle-orm";
import { Hono } from "hono";

const suffix = crypto.randomUUID().replaceAll("-", "");
const TENANT_ID = `platform-config-atomic-${suffix}`;
const OTHER_TENANT_ID = `platform-config-other-${suffix}`;
const MISSING_TENANT_ID = `platform-config-missing-${suffix}`;
const PLATFORM_KEY = `platform-config-atomic-key-${suffix}`;
const FAIL_FN = `fail_platform_config_audit_${suffix}`;
const AUTH_ORDER_FN = `require_platform_config_auth_order_${suffix}`;
const AUDIT_ATTEMPT_SEQ = `platform_config_audit_attempt_${suffix}_seq`;
// The "a0_" prefix sorts this trigger ahead of other BEFORE row triggers, so an
// attempt is counted even if a later trigger would reject the write.
const OTHER_WRITE_FN = `a0_platform_config_other_write_${suffix}`;
const OTHER_WRITE_TABLES = ["tenant_configs", "audit_events", "audit_chain_heads"] as const;
const EMAIL_FROM = "Atomic <login@atomic.example.com>";
const MUTATED_ENV = [
  "NODE_ENV",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_PLATFORM_KEYS",
  "STEWARD_PLATFORM_KEY_SCOPES",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

type Json = { ok: boolean; error?: string; data?: Record<string, unknown> };

let app: Hono;
let dbOwned = false;
let rejectFiresBaseline = 0;
let guardFiresBaseline = 0;

async function readSequence(name: string): Promise<number> {
  const res = await getDb().execute(sql.raw(`SELECT last_value, is_called FROM ${name}`));
  const rows =
    (res as unknown as { rows?: Array<{ last_value?: string | number; is_called?: boolean }> })
      .rows ?? [];
  const row = rows[0];
  return row?.is_called ? Number(row.last_value ?? 0) : 0;
}

/** Attempted audit_events inserts for any tenant, rolled back or not. */
async function readAuditAttempts(): Promise<number> {
  return readSequence(AUDIT_ATTEMPT_SEQ);
}

/** Attempted row writes against the other tenant's guarded tables, rolled back or not. */
async function readOtherTenantWriteAttempts(): Promise<number> {
  return readSequence(`${OTHER_WRITE_FN}_seq`);
}

/**
 * Make the audit_events insert trigger reject exactly these actions for the
 * tenant under test. With `requireVisibleSql`, the trigger first asserts that
 * the intended mutation is already visible inside the transaction.
 */
async function rejectAuditActions(actions: string[], requireVisibleSql?: string): Promise<void> {
  rejectFiresBaseline = await readSequence(`${FAIL_FN}_seq`);
  const list = (actions.length > 0 ? actions : ["__reject_nothing__"])
    .map((action) => `'${action}'`)
    .join(",");
  const visibilityGuard = requireVisibleSql
    ? `IF current_setting('app.last_platform_config_xid', true) IS DISTINCT FROM pg_current_xact_id()::text THEN RAISE EXCEPTION 'completion audit did not share transaction with tenant_configs write'; END IF; IF NOT (${requireVisibleSql}) THEN RAISE EXCEPTION 'mutation not visible before completion audit'; END IF; `
    : "";
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${FAIL_FN}() RETURNS trigger AS $$ BEGIN PERFORM nextval('${AUDIT_ATTEMPT_SEQ}'); IF NEW.tenant_id = '${TENANT_ID}' AND NEW.action IN (${list}) THEN ${visibilityGuard}PERFORM nextval('${FAIL_FN}_seq'); RAISE EXCEPTION 'forced platform tenant config audit failure'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    ),
  );
}

async function didRejectTriggerFire(): Promise<boolean> {
  return (await readSequence(`${FAIL_FN}_seq`)) > rejectFiresBaseline;
}

async function didMutationGuardFire(): Promise<boolean> {
  return (await readSequence(`${AUTH_ORDER_FN}_seq`)) > guardFiresBaseline;
}

async function countAudits(action: string): Promise<number> {
  const rows = await getDb()
    .select({ id: auditEvents.id })
    .from(auditEvents)
    .where(sql`${auditEvents.tenantId} = ${TENANT_ID} AND ${auditEvents.action} = ${action}`);
  return rows.length;
}

/**
 * Drive a mounted platform route. While the request runs, the tenant_configs
 * trigger requires a NEW `authorizedAction` audit (relative to the count taken
 * here) before it lets any config row write through.
 */
async function call(
  method: string,
  path: string,
  authorizedAction: string | null,
  body?: unknown,
  key: string = PLATFORM_KEY,
): Promise<{ status: number; json: Json }> {
  const db = getDb();
  guardFiresBaseline = await readSequence(`${AUTH_ORDER_FN}_seq`);
  if (authorizedAction) {
    const prior = await countAudits(authorizedAction);
    await db.execute(
      sql`SELECT set_config('app.platform_config_required_action', ${authorizedAction}, false)`,
    );
    await db.execute(
      sql`SELECT set_config('app.platform_config_prior_count', ${String(prior)}, false)`,
    );
  } else {
    // No write is expected at all: any config row write must fail the request.
    await db.execute(
      sql`SELECT set_config('app.platform_config_required_action', '__no_write_expected__', false)`,
    );
    await db.execute(sql`SELECT set_config('app.platform_config_prior_count', '0', false)`);
  }
  await db.execute(sql`SELECT set_config('app.enforce_platform_config_auth_order', '1', false)`);
  try {
    const response = await app.request(`/platform${path}`, {
      method,
      headers: { "content-type": "application/json", "x-steward-platform-key": key },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: response.status, json: (await response.json()) as Json };
  } finally {
    await db.execute(sql`SELECT set_config('app.enforce_platform_config_auth_order', '0', false)`);
  }
}

async function snapshot(tenantId: string = TENANT_ID) {
  const db = getDb();
  const audits = await db
    .select({ action: auditEvents.action })
    .from(auditEvents)
    .where(eq(auditEvents.tenantId, tenantId))
    .orderBy(asc(auditEvents.seq));
  return {
    configs: await db.select().from(tenantConfigs).where(eq(tenantConfigs.tenantId, tenantId)),
    chainHeads: await db
      .select()
      .from(auditChainHeads)
      .where(eq(auditChainHeads.tenantId, tenantId)),
    audits: audits.map((row) => row.action),
  };
}

const configVisible = (predicate: string) =>
  `EXISTS (SELECT 1 FROM tenant_configs WHERE tenant_id = '${TENANT_ID}' AND ${predicate})`;

const oidcProvider = (id: string) => ({
  id,
  issuer: "https://idp.atomic.example.com/",
  audience: ["steward-api"],
  jwksUri: "https://idp.atomic.example.com/.well-known/jwks.json",
  allowedAlgs: ["RS256"],
  emailClaim: "email",
  allowJitProvisioning: false,
});

interface MutationCase {
  name: string;
  method: string;
  path: string;
  authorized: string;
  completion: string;
  body?: unknown;
  /** Bring the row into the state the mutation must change. */
  seed: () => Promise<void>;
  /** SQL predicate that is true only once the mutation has been applied. */
  visible: string;
  /** Assert the committed row after a successful call. */
  committed: (row: typeof tenantConfigs.$inferSelect) => void;
}

async function seedConfig(values: Partial<typeof tenantConfigs.$inferInsert>): Promise<void> {
  await getDb()
    .insert(tenantConfigs)
    .values({ tenantId: TENANT_ID, ...values })
    .onConflictDoUpdate({ target: tenantConfigs.tenantId, set: values });
}

const CASES: MutationCase[] = [
  {
    name: "PATCH join-mode",
    method: "PATCH",
    path: `/tenants/${TENANT_ID}/join-mode`,
    authorized: "tenant.join_mode.update.authorized",
    completion: "tenant.join_mode.update",
    body: { joinMode: "closed" },
    seed: () => seedConfig({ joinMode: "invite" }),
    visible: configVisible("join_mode = 'closed'"),
    committed: (row) => expect(row.joinMode).toBe("closed"),
  },
  {
    name: "PUT oidc-providers",
    method: "PUT",
    path: `/tenants/${TENANT_ID}/oidc-providers`,
    authorized: "tenant.oidc_providers.update.authorized",
    completion: "tenant.oidc_providers.update",
    body: { providers: [oidcProvider("atomic-idp")] },
    seed: () => seedConfig({ oidcProviders: [] }),
    visible: configVisible(`oidc_providers @> '[{"id":"atomic-idp"}]'::jsonb`),
    committed: (row) => expect(row.oidcProviders.map((p) => p.id)).toEqual(["atomic-idp"]),
  },
  {
    name: "POST test-account",
    method: "POST",
    path: `/tenants/${TENANT_ID}/test-account`,
    authorized: "tenant.test_account.enable.authorized",
    completion: "tenant.test_account.enable",
    seed: () => seedConfig({ testAccount: { enabled: false } }),
    visible: configVisible("test_account->>'enabled' = 'true'"),
    committed: (row) => expect(row.testAccount.enabled).toBe(true),
  },
  {
    name: "DELETE test-account",
    method: "DELETE",
    path: `/tenants/${TENANT_ID}/test-account`,
    authorized: "tenant.test_account.disable.authorized",
    completion: "tenant.test_account.disable",
    seed: () =>
      seedConfig({
        testAccount: { enabled: true, email: "test-000000@example.com", phone: "+15550000000" },
      }),
    visible: configVisible("test_account->>'enabled' = 'false'"),
    committed: (row) => expect(row.testAccount.enabled).toBe(false),
  },
  {
    name: "PATCH email-config",
    method: "PATCH",
    path: `/tenants/${TENANT_ID}/email-config`,
    authorized: "tenant.email_config.update.authorized",
    completion: "tenant.email_config.update",
    body: { apiKey: "atomic-resend-api-key", from: EMAIL_FROM },
    seed: () => seedConfig({ emailConfig: null }),
    visible: configVisible(`email_config->>'from' = '${EMAIL_FROM}'`),
    committed: (row) => {
      expect(row.emailConfig?.from).toBe(EMAIL_FROM);
      // The provider key is stored as an encrypted envelope, never in plaintext.
      expect(JSON.stringify(row.emailConfig)).not.toContain("atomic-resend-api-key");
    },
  },
  {
    name: "DELETE email-config",
    method: "DELETE",
    path: `/tenants/${TENANT_ID}/email-config`,
    authorized: "tenant.email_config.delete.authorized",
    completion: "tenant.email_config.delete",
    seed: () =>
      seedConfig({
        emailConfig: { provider: "resend", apiKeyEncrypted: "{}", from: "Seed <seed@example.com>" },
      }),
    visible: configVisible("email_config IS NULL"),
    committed: (row) => expect(row.emailConfig).toBeNull(),
  },
];

beforeAll(async () => {
  // Pin the runtime posture so the email-config KeyStore resolves the same way
  // regardless of the invoking shell's NODE_ENV.
  process.env.NODE_ENV = "test";
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = "platform-config-atomicity-master-password";
  process.env.STEWARD_AUDIT_HMAC_KEY = "platform-config-atomicity-audit-key-with-enough-entropy";
  process.env.STEWARD_PLATFORM_KEYS = PLATFORM_KEY;
  process.env.STEWARD_PLATFORM_KEY_SCOPES = JSON.stringify({
    [PLATFORM_KEY]: [
      "platform:read",
      "platform:write",
      "platform:tenant-join-mode:write",
      "platform:tenant-oidc:write",
      "platform:tenant-test-account:write",
      "platform:tenant-email-config:write",
    ],
  });
  __resetAuditHmacKeyCacheForTests();
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  dbOwned = true;
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_ID, name: "Platform config atomicity", apiKeyHash: `hash-${TENANT_ID}` },
      { id: OTHER_TENANT_ID, name: "Platform config other", apiKeyHash: `hash-${OTHER_TENANT_ID}` },
    ]);
  await getDb().insert(tenantConfigs).values({ tenantId: OTHER_TENANT_ID, joinMode: "invite" });
  // Seed a real audit event and chain head for OTHER_TENANT_ID so an unscoped
  // UPDATE/DELETE against audit_events or audit_chain_heads has live rows to hit.
  await writeAuditEvent({
    tenantId: OTHER_TENANT_ID,
    actorType: "platform",
    actorId: "seed",
    action: "tenant.seed",
    resourceType: "tenant",
    resourceId: OTHER_TENANT_ID,
    metadata: {},
  });

  await getDb().execute(sql.raw(`CREATE SEQUENCE ${FAIL_FN}_seq`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${AUTH_ORDER_FN}_seq`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${AUDIT_ATTEMPT_SEQ}`));
  await getDb().execute(sql.raw(`CREATE SEQUENCE ${OTHER_WRITE_FN}_seq`));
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
      BEGIN
        IF current_setting('app.enforce_platform_config_auth_order', true) IS DISTINCT FROM '1' THEN
          RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
        END IF;
        row_tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
        IF row_tenant IS DISTINCT FROM '${TENANT_ID}' AND row_tenant IS DISTINCT FROM '${MISSING_TENANT_ID}' THEN
          RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
        END IF;
        PERFORM nextval('${AUTH_ORDER_FN}_seq');
        req_action := current_setting('app.platform_config_required_action', true);
        prior_count := COALESCE(NULLIF(current_setting('app.platform_config_prior_count', true), ''), '0')::int;
        SELECT count(*) INTO curr_count FROM audit_events
          WHERE tenant_id = '${TENANT_ID}' AND action = req_action;
        IF curr_count <= prior_count THEN
          RAISE EXCEPTION 'authorization audit % missing before % on tenant_configs', req_action, TG_OP;
        END IF;
        PERFORM set_config('app.last_platform_config_xid', pg_current_xact_id()::text, true);
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
      END;
      $$ LANGUAGE plpgsql
    `),
  );
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${AUTH_ORDER_FN}_trigger BEFORE INSERT OR UPDATE OR DELETE ON tenant_configs FOR EACH ROW EXECUTE FUNCTION ${AUTH_ORDER_FN}()`,
    ),
  );
  // Row triggers fire for same-value updates too, so this counts writes that a
  // before/after snapshot comparison cannot see.
  await getDb().execute(
    sql.raw(`
      CREATE OR REPLACE FUNCTION ${OTHER_WRITE_FN}() RETURNS trigger AS $$
      BEGIN
        IF TG_OP <> 'INSERT' AND OLD.tenant_id = '${OTHER_TENANT_ID}' THEN
          PERFORM nextval('${OTHER_WRITE_FN}_seq');
        ELSIF TG_OP <> 'DELETE' AND NEW.tenant_id = '${OTHER_TENANT_ID}' THEN
          PERFORM nextval('${OTHER_WRITE_FN}_seq');
        END IF;
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
      END;
      $$ LANGUAGE plpgsql
    `),
  );
  for (const table of OTHER_WRITE_TABLES) {
    await getDb().execute(
      sql.raw(
        `CREATE TRIGGER ${OTHER_WRITE_FN}_trigger BEFORE INSERT OR UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${OTHER_WRITE_FN}()`,
      ),
    );
  }

  const { platformRoutes } = await import("../routes/platform");
  app = new Hono();
  app.onError(() => Response.json({ ok: false, error: "Internal server error" }, { status: 500 }));
  app.route("/platform", platformRoutes);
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
      sql.raw(`DROP TRIGGER IF EXISTS ${AUTH_ORDER_FN}_trigger ON tenant_configs`),
    );
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${AUTH_ORDER_FN}()`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${AUTH_ORDER_FN}_seq`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${AUDIT_ATTEMPT_SEQ}`));
    for (const table of OTHER_WRITE_TABLES) {
      await getDb().execute(
        sql.raw(`DROP TRIGGER IF EXISTS ${OTHER_WRITE_FN}_trigger ON ${table}`),
      );
    }
    await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${OTHER_WRITE_FN}()`));
    await getDb().execute(sql.raw(`DROP SEQUENCE IF EXISTS ${OTHER_WRITE_FN}_seq`));
  } finally {
    // Close only the in-memory database owned by this suite, and always
    // restore env even if closeDb throws.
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

for (const testCase of CASES) {
  describe(`platform ${testCase.name} is atomic with its required audits`, () => {
    it(`writes nothing when ${testCase.authorized} cannot be written`, async () => {
      await testCase.seed();
      const before = await snapshot();
      await rejectAuditActions([testCase.authorized]);
      const failed = await call(testCase.method, testCase.path, testCase.authorized, testCase.body);
      expect(failed.status).toBe(500);
      expect(failed.json.data).toBeUndefined();
      expect(await didRejectTriggerFire()).toBe(true);
      // Authorization failed first, so the config row was never even attempted.
      expect(await didMutationGuardFire()).toBe(false);
      expect(await snapshot()).toEqual(before);
    });

    it(`rolls back the visible config change when ${testCase.completion} cannot be written`, async () => {
      await testCase.seed();
      const before = await snapshot();
      const completionsBefore = await countAudits(testCase.completion);
      await rejectAuditActions([testCase.completion], testCase.visible);
      const failed = await call(testCase.method, testCase.path, testCase.authorized, testCase.body);
      expect(failed.status).toBe(500);
      expect(failed.json.data).toBeUndefined();
      // The completion trigger only counts a fire after it saw the mutation
      // inside the transaction, and the write passed the authorization guard.
      expect(await didRejectTriggerFire()).toBe(true);
      expect(await didMutationGuardFire()).toBe(true);
      const after = await snapshot();
      // The config row is byte-identical: the visible change was rolled back.
      expect(after.configs).toEqual(before.configs);
      // No completion audit exists; only the authorization attempt is retained.
      expect(after.audits).toEqual([...before.audits, testCase.authorized]);
      expect(await countAudits(testCase.completion)).toBe(completionsBefore);
      // The HMAC chain head advanced by exactly the one retained row.
      expect(after.chainHeads).toHaveLength(1);
      expect(after.chainHeads[0].expectedSeq).toBe((before.chainHeads[0]?.expectedSeq ?? 0) + 1);
      expect(after.chainHeads[0].expectedCount).toBe(
        (before.chainHeads[0]?.expectedCount ?? 0) + 1,
      );
    });

    it("commits the change with exactly one authorization and one completion audit", async () => {
      await testCase.seed();
      const before = await snapshot();
      const ok = await call(testCase.method, testCase.path, testCase.authorized, testCase.body);
      expect(ok.status).toBe(200);
      expect(ok.json.ok).toBe(true);
      expect(await didMutationGuardFire()).toBe(true);
      const after = await snapshot();
      expect(after.configs).toHaveLength(1);
      testCase.committed(after.configs[0]);
      expect(after.audits.slice(before.audits.length)).toEqual([
        testCase.authorized,
        testCase.completion,
      ]);
    });
  });
}

describe("platform tenant-config rejections write neither config nor audit", () => {
  it("returns 404 for an unknown tenant on every mutation route", async () => {
    const before = await snapshot();
    for (const testCase of CASES) {
      const path = testCase.path.replace(TENANT_ID, MISSING_TENANT_ID);
      const auditAttemptsBefore = await readAuditAttempts();
      const otherWritesBefore = await readOtherTenantWriteAttempts();
      const missing = await call(testCase.method, path, null, testCase.body);
      expect(missing.status, testCase.name).toBe(404);
      expect(await didMutationGuardFire(), testCase.name).toBe(false);
      expect(await readAuditAttempts(), testCase.name).toBe(auditAttemptsBefore);
      expect(await readOtherTenantWriteAttempts(), testCase.name).toBe(otherWritesBefore);
      expect(await snapshot(MISSING_TENANT_ID), testCase.name).toEqual({
        configs: [],
        chainHeads: [],
        audits: [],
      });
    }
    expect(await snapshot()).toEqual(before);
  });

  it("rejects an invalid join mode and unsafe OIDC providers before any audit", async () => {
    await seedConfig({ joinMode: "invite", oidcProviders: [] });
    const before = await snapshot();
    // Snapshot equality cannot rule out an audit that was attempted and then
    // rolled back, so each rejection must also attempt zero audit inserts.
    let auditAttemptsBefore = await readAuditAttempts();
    let otherWritesBefore = await readOtherTenantWriteAttempts();
    const badJoinMode = await call("PATCH", `/tenants/${TENANT_ID}/join-mode`, null, {
      joinMode: "everyone",
    });
    expect(badJoinMode.status).toBe(400);
    expect(await readAuditAttempts()).toBe(auditAttemptsBefore);
    expect(await didMutationGuardFire()).toBe(false);
    expect(await readOtherTenantWriteAttempts()).toBe(otherWritesBefore);
    auditAttemptsBefore = await readAuditAttempts();
    otherWritesBefore = await readOtherTenantWriteAttempts();
    const badProviders = await call("PUT", `/tenants/${TENANT_ID}/oidc-providers`, null, {
      providers: [{ ...oidcProvider("unsafe-idp"), jwksUri: "http://127.0.0.1/jwks.json" }],
    });
    expect(badProviders.status).toBe(400);
    expect(await readAuditAttempts()).toBe(auditAttemptsBefore);
    expect(await didMutationGuardFire()).toBe(false);
    expect(await readOtherTenantWriteAttempts()).toBe(otherWritesBefore);
    expect(await snapshot()).toEqual(before);
  });

  it("rejects a platform key without the fine-grained route scope before any audit", async () => {
    await seedConfig({ joinMode: "invite" });
    const before = await snapshot();
    const previousScopes = process.env.STEWARD_PLATFORM_KEY_SCOPES;
    process.env.STEWARD_PLATFORM_KEY_SCOPES = JSON.stringify({
      [PLATFORM_KEY]: ["platform:read", "platform:write"],
    });
    try {
      for (const testCase of CASES) {
        const auditAttemptsBefore = await readAuditAttempts();
        const otherWritesBefore = await readOtherTenantWriteAttempts();
        const denied = await call(testCase.method, testCase.path, null, testCase.body);
        expect(denied.status, testCase.name).toBe(403);
        expect(await readAuditAttempts(), testCase.name).toBe(auditAttemptsBefore);
        expect(await didMutationGuardFire(), testCase.name).toBe(false);
        expect(await readOtherTenantWriteAttempts(), testCase.name).toBe(otherWritesBefore);
      }
    } finally {
      process.env.STEWARD_PLATFORM_KEY_SCOPES = previousScopes;
    }
    expect(await snapshot()).toEqual(before);
  });

  it("never touches another tenant's config or audit chain", async () => {
    const otherBefore = await snapshot(OTHER_TENANT_ID);
    expect(otherBefore.audits).toEqual(["tenant.seed"]);
    expect(otherBefore.chainHeads).toHaveLength(1);
    for (const testCase of CASES) {
      await testCase.seed();
      const otherWritesBefore = await readOtherTenantWriteAttempts();
      const auditAttemptsBefore = await readAuditAttempts();
      const ok = await call(testCase.method, testCase.path, testCase.authorized, testCase.body);
      expect(ok.status, testCase.name).toBe(200);
      // Zero attempted row writes per request, so no same-value or cancelling
      // write reached the other tenant's config, audits, or chain head.
      expect(await readOtherTenantWriteAttempts(), testCase.name).toBe(otherWritesBefore);
      // Positive control: the same request did write its own two audits.
      expect(await readAuditAttempts(), testCase.name).toBe(auditAttemptsBefore + 2);
    }
    expect(await snapshot(OTHER_TENANT_ID)).toEqual(otherBefore);

    // Positive control: the counter does see a same-value write that leaves
    // the snapshot unchanged, so the zero deltas above are not vacuous.
    const controlBefore = await readOtherTenantWriteAttempts();
    await getDb()
      .update(tenantConfigs)
      .set({ joinMode: sql`${tenantConfigs.joinMode}` })
      .where(eq(tenantConfigs.tenantId, OTHER_TENANT_ID));
    expect(await readOtherTenantWriteAttempts()).toBe(controlBefore + 1);
  });
});
