/**
 * Mounted PGLite proof that every /secrets mutation commits or rolls back as
 * one unit with its required completion audit.
 *
 * Each case drives the real Hono routes against an in-memory PGLite database
 * and forces the audit append to fail with a database trigger, then compares
 * full row snapshots. Nothing here inspects route source text.
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it, setDefaultTimeout } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  agents,
  auditEvents,
  closeDb,
  getDb,
  secretRoutes,
  secrets,
  tenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { SecretVault } from "@stwd/vault";
import { asc, eq, inArray, sql } from "drizzle-orm";
import { Hono } from "hono";
import { correlationId } from "../middleware/correlation";
import type { AppVariables } from "../services/context";

setDefaultTimeout(30_000);

const suffix = crypto.randomUUID().replaceAll("-", "");
const TENANT_ID = `secrets-audit-order-${suffix.slice(0, 12)}`;
const OTHER_TENANT_ID = `secrets-audit-other-${suffix.slice(0, 12)}`;
const AGENT_ID = `secrets-audit-agent-${suffix.slice(0, 12)}`;
const OTHER_AGENT_ID = `secrets-audit-agent-b-${suffix.slice(0, 12)}`;
const MASTER_PASSWORD = "secrets-audit-order-master-password";
const FAIL_FN = `fail_secrets_audit_order_${suffix}`;
const MUTATED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

const routeConfig = {
  agentId: AGENT_ID,
  hostPattern: "api.openai.com",
  pathPattern: "/v1/responses",
  method: "POST",
  injectAs: "header",
  injectKey: "Authorization",
  injectFormat: "Bearer {value}",
};

let app: Hono<{ Variables: AppVariables }>;
let vault: SecretVault;

/** Make the audit_events insert trigger reject exactly these actions. */
async function rejectAuditActions(actions: string[]): Promise<void> {
  const list = (actions.length > 0 ? actions : ["__reject_nothing__"])
    .map((action) => `'${action}'`)
    .join(",");
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${FAIL_FN}() RETURNS trigger AS $$ BEGIN IF NEW.tenant_id IN ('${TENANT_ID}','${OTHER_TENANT_ID}') AND NEW.action IN (${list}) THEN RAISE EXCEPTION 'forced secrets audit failure'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    ),
  );
}

type Snapshot = {
  secrets: (typeof secrets.$inferSelect)[];
  routes: (typeof secretRoutes.$inferSelect)[];
  audits: string[];
};

/** Complete persisted state for both tenants, including ciphertext bytes. */
async function snapshot(): Promise<Snapshot> {
  const db = getDb();
  const tenantIds = [TENANT_ID, OTHER_TENANT_ID];
  const audits = await db
    .select({ tenantId: auditEvents.tenantId, action: auditEvents.action })
    .from(auditEvents)
    .where(inArray(auditEvents.tenantId, tenantIds))
    .orderBy(asc(auditEvents.id));
  return {
    secrets: await db
      .select()
      .from(secrets)
      .where(inArray(secrets.tenantId, tenantIds))
      .orderBy(asc(secrets.id)),
    routes: await db
      .select()
      .from(secretRoutes)
      .where(inArray(secretRoutes.tenantId, tenantIds))
      .orderBy(asc(secretRoutes.id)),
    audits: audits.map((row) => `${row.tenantId === TENANT_ID ? "a" : "b"}:${row.action}`),
  };
}

function newAudits(before: Snapshot, after: Snapshot): string[] {
  expect(after.audits.slice(0, before.audits.length)).toEqual(before.audits);
  return after.audits.slice(before.audits.length);
}

async function request(method: string, path: string, body?: unknown) {
  const response = await app.request(path, {
    method,
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = (await response.json()) as {
    ok: boolean;
    error?: string;
    data?: Record<string, unknown>;
  };
  return { status: response.status, json };
}

/**
 * Run `interleave` once, immediately after the handler's unlocked pre-read of
 * the secret returns and before its audited transaction takes the lineage
 * lock. This is the exact stale-read window the under-lock re-read must close.
 */
function afterNextSecretPreRead(interleave: () => Promise<void>): () => void {
  const original = SecretVault.prototype.getSecretById;
  let fired = false;
  SecretVault.prototype.getSecretById = async function (
    this: SecretVault,
    tenantId: string,
    secretId: string,
  ) {
    const result = await original.call(this, tenantId, secretId);
    if (!fired) {
      fired = true;
      await interleave();
    }
    return result;
  };
  return () => {
    SecretVault.prototype.getSecretById = original;
  };
}

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = MASTER_PASSWORD;
  process.env.STEWARD_AUDIT_HMAC_KEY = "secrets-audit-order-audit-hmac-key-with-entropy";
  __resetAuditHmacKeyCacheForTests();

  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_ID, name: TENANT_ID, apiKeyHash: `hash-${TENANT_ID}` },
      { id: OTHER_TENANT_ID, name: OTHER_TENANT_ID, apiKeyHash: `hash-${OTHER_TENANT_ID}` },
    ]);
  await getDb()
    .insert(agents)
    .values([
      {
        id: AGENT_ID,
        tenantId: TENANT_ID,
        name: AGENT_ID,
        walletAddress: "0x0000000000000000000000000000000000000736",
      },
      {
        id: OTHER_AGENT_ID,
        tenantId: TENANT_ID,
        name: OTHER_AGENT_ID,
        walletAddress: "0x0000000000000000000000000000000000000737",
      },
    ]);
  await rejectAuditActions([]);
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${FAIL_FN} BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION ${FAIL_FN}()`,
    ),
  );

  vault = new SecretVault(MASTER_PASSWORD);
  const { secretsRoutes } = await import("../routes/secrets");
  app = new Hono<{ Variables: AppVariables }>();
  app.use("*", correlationId);
  app.use("*", async (c, next) => {
    c.set("tenantId", TENANT_ID);
    c.set("authType", "session-jwt");
    c.set("tenantRole", "owner");
    c.set("userId", "secrets-audit-order-owner");
    c.set("sessionMfaVerifiedAt", Date.now());
    await next();
  });
  app.route("/secrets", secretsRoutes);
  app.onError((_error, c) => c.json({ ok: false, error: "Internal server error" }, 500));
});

beforeEach(async () => {
  await rejectAuditActions([]);
});

afterAll(async () => {
  await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${FAIL_FN} ON audit_events`));
  await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${FAIL_FN}()`));
  await closeDb();
  for (const name of MUTATED_ENV) {
    const original = originalEnv.get(name);
    if (original === undefined) delete process.env[name];
    else process.env[name] = original;
  }
  __resetAuditHmacKeyCacheForTests();
});

describe("secret mutation audit atomicity (mounted PGLite)", () => {
  it("rolls back secret create completely when the completion audit fails", async () => {
    const name = `create-rollback-${crypto.randomUUID()}`;
    await rejectAuditActions(["secret.create"]);
    const before = await snapshot();

    const failed = await request("POST", "/secrets", { name, value: "never-persisted" });
    expect(failed.status).toBe(500);
    expect(failed.json.ok).toBe(false);

    const after = await snapshot();
    expect(after.secrets).toEqual(before.secrets);
    expect(after.routes).toEqual(before.routes);
    expect(newAudits(before, after)).toEqual(["a:secret.create.authorized"]);

    // The failed attempt reserved nothing: the same name is creatable once the
    // audit sink recovers, as version 1.
    await rejectAuditActions([]);
    const retried = await request("POST", "/secrets", { name, value: "persisted" });
    expect(retried.status).toBe(201);
    expect(retried.json.data).toMatchObject({ name, version: 1, tenantId: TENANT_ID });
    expect(retried.json.data).not.toHaveProperty("ciphertext");
    const afterRetry = await snapshot();
    expect(afterRetry.secrets).toHaveLength(after.secrets.length + 1);
    expect(newAudits(after, afterRetry)).toEqual(["a:secret.create.authorized", "a:secret.create"]);
  });

  it("rolls back rotate, including route repointing, when the completion audit fails", async () => {
    const name = `rotate-rollback-${crypto.randomUUID()}`;
    const original = await vault.createSecret(TENANT_ID, name, "old-value");
    const route = await vault.createRoute(TENANT_ID, original.id, routeConfig);

    for (const [method, path] of [
      ["PUT", `/secrets/${original.id}`],
      ["POST", `/secrets/${original.id}/rotate`],
    ] as const) {
      await rejectAuditActions(["secret.rotate"]);
      const before = await snapshot();
      const failed = await request(method, path, { value: "new-value" });
      expect(failed.status, `${method} ${path}`).toBe(500);

      const after = await snapshot();
      expect(after.secrets).toEqual(before.secrets);
      expect(after.routes).toEqual(before.routes);
      expect(newAudits(before, after)).toEqual(["a:secret.rotate.authorized"]);
      expect(after.routes.find((row) => row.id === route.id)?.secretId).toBe(original.id);
      // The surviving ciphertext still decrypts to the pre-rotation value.
      expect(await vault.exerciseSecret(TENANT_ID, original.id, (value) => value)).toBe(
        "old-value",
      );
    }

    await rejectAuditActions([]);
    const before = await snapshot();
    const rotated = await request("PUT", `/secrets/${original.id}`, { value: "new-value" });
    expect(rotated.status).toBe(200);
    expect(rotated.json.data).toMatchObject({ name, version: 2 });
    const rotatedId = rotated.json.data?.id as string;
    const after = await snapshot();
    expect(newAudits(before, after)).toEqual(["a:secret.rotate.authorized", "a:secret.rotate"]);
    expect(after.routes.find((row) => row.id === route.id)?.secretId).toBe(rotatedId);
    expect(after.secrets.find((row) => row.id === original.id)?.deletedAt).not.toBeNull();
    expect(await vault.exerciseSecret(TENANT_ID, rotatedId, (value) => value)).toBe("new-value");
  });

  it("rolls back delete, including cascaded route removal, when the completion audit fails", async () => {
    const name = `delete-rollback-${crypto.randomUUID()}`;
    const original = await vault.createSecret(TENANT_ID, name, "kept-value");
    const route = await vault.createRoute(TENANT_ID, original.id, {
      ...routeConfig,
      pathPattern: "/v1/embeddings",
    });
    await rejectAuditActions(["secret.delete"]);
    const before = await snapshot();

    const failed = await request("DELETE", `/secrets/${original.id}`);
    expect(failed.status).toBe(500);

    const after = await snapshot();
    expect(after.secrets).toEqual(before.secrets);
    expect(after.routes).toEqual(before.routes);
    expect(after.routes.some((row) => row.id === route.id)).toBe(true);
    expect(newAudits(before, after)).toEqual(["a:secret.delete.authorized"]);
    expect(await vault.exerciseSecret(TENANT_ID, original.id, (value) => value)).toBe("kept-value");

    await rejectAuditActions([]);
    const removed = await request("DELETE", `/secrets/${original.id}`);
    expect(removed.status).toBe(200);
    expect(removed.json.data).toEqual({ deleted: original.id });
    const afterDelete = await snapshot();
    expect(newAudits(after, afterDelete)).toEqual([
      "a:secret.delete.authorized",
      "a:secret.delete",
    ]);
    expect(afterDelete.routes.some((row) => row.id === route.id)).toBe(false);
    expect(afterDelete.secrets.find((row) => row.id === original.id)?.deletedAt).not.toBeNull();
  });

  it("mutates nothing when the authorization audit itself fails", async () => {
    const name = `authorization-${crypto.randomUUID()}`;
    const original = await vault.createSecret(TENANT_ID, name, "authorized-value");
    const route = await vault.createRoute(TENANT_ID, original.id, {
      ...routeConfig,
      pathPattern: "/v1/moderations",
    });
    await rejectAuditActions([
      "secret.create.authorized",
      "secret.rotate.authorized",
      "secret.delete.authorized",
      "secret_route.create.authorized",
      "secret_route.update.authorized",
      "secret_route.delete.authorized",
    ]);
    const before = await snapshot();

    const attempts = [
      await request("POST", "/secrets", { name: `${name}-new`, value: "never-persisted" }),
      await request("PUT", `/secrets/${original.id}`, { value: "never-rotated" }),
      await request("POST", `/secrets/${original.id}/rotate`, { value: "never-rotated" }),
      await request("DELETE", `/secrets/${original.id}`),
      await request("POST", "/secrets/routes", {
        ...routeConfig,
        secretId: original.id,
        pathPattern: "/v1/images",
      }),
      await request("PUT", `/secrets/routes/${route.id}`, { priority: 9 }),
      await request("DELETE", `/secrets/routes/${route.id}`),
    ];
    expect(attempts.map((attempt) => attempt.status)).toEqual([500, 500, 500, 500, 500, 500, 500]);
    expect(await snapshot()).toEqual(before);
  });
});

describe("secret mutations re-read ownership and status under the lineage lock", () => {
  it("returns 409 and writes nothing when the secret is rotated after the pre-read", async () => {
    for (const [method, pathFor, body] of [
      ["PUT", (id: string) => `/secrets/${id}`, { value: "stale-writer" }],
      ["POST", (id: string) => `/secrets/${id}/rotate`, { value: "stale-writer" }],
      ["DELETE", (id: string) => `/secrets/${id}`, undefined],
    ] as const) {
      const name = `stale-rotated-${crypto.randomUUID()}`;
      const original = await vault.createSecret(TENANT_ID, name, "v1");
      const restore = afterNextSecretPreRead(async () => {
        await vault.rotateSecret(TENANT_ID, name, "winner");
      });
      let result: Awaited<ReturnType<typeof request>>;
      let afterInterleave: Snapshot;
      try {
        const before = await snapshot();
        result = await request(method, pathFor(original.id), body);
        afterInterleave = await snapshot();
        // Only the concurrent winner's version exists beyond `before`.
        expect(afterInterleave.secrets).toHaveLength(before.secrets.length + 1);
        expect(newAudits(before, afterInterleave)).toEqual([
          method === "DELETE" ? "a:secret.delete.authorized" : "a:secret.rotate.authorized",
        ]);
      } finally {
        restore();
      }
      expect(result.status, `${method} after concurrent rotate`).toBe(409);
      expect(result.json).toEqual({ ok: false, error: "Secret changed concurrently" });
      const active = afterInterleave.secrets.filter(
        (row) => row.name === name && row.deletedAt === null,
      );
      expect(active).toHaveLength(1);
      expect(active[0].version).toBe(2);
      expect(await vault.exerciseSecret(TENANT_ID, active[0].id, (value) => value)).toBe("winner");
    }
  });

  it("never resurrects or re-deletes a lineage that is deleted after the pre-read", async () => {
    for (const [method, pathFor, body] of [
      ["PUT", (id: string) => `/secrets/${id}`, { value: "stale-writer" }],
      ["POST", (id: string) => `/secrets/${id}/rotate`, { value: "stale-writer" }],
      ["DELETE", (id: string) => `/secrets/${id}`, undefined],
    ] as const) {
      const name = `stale-deleted-${crypto.randomUUID()}`;
      const original = await vault.createSecret(TENANT_ID, name, "v1");
      let afterWinner: Snapshot | undefined;
      const restore = afterNextSecretPreRead(async () => {
        expect(await vault.deleteSecret(TENANT_ID, original.id)).toBe(true);
        afterWinner = await snapshot();
      });
      let result: Awaited<ReturnType<typeof request>>;
      try {
        result = await request(method, pathFor(original.id), body);
      } finally {
        restore();
      }
      // Delete is already satisfied (404); a rotate lost the race (409).
      expect(result.status, `${method} after concurrent delete`).toBe(
        method === "DELETE" ? 404 : 409,
      );
      expect(result.json).toEqual({
        ok: false,
        error: method === "DELETE" ? "Secret not found" : "Secret changed concurrently",
      });
      const after = await snapshot();
      expect(afterWinner).toBeDefined();
      expect(after.secrets).toEqual(afterWinner?.secrets ?? []);
      expect(after.routes).toEqual(afterWinner?.routes ?? []);
      // A deleted lineage is never resurrected by a stale rotate.
      expect(after.secrets.filter((row) => row.name === name && row.deletedAt === null)).toEqual(
        [],
      );
      expect(newAudits(afterWinner as Snapshot, after)).toEqual([
        method === "DELETE" ? "a:secret.delete.authorized" : "a:secret.rotate.authorized",
      ]);
    }
  });

  it("returns 404 for another tenant's secret id without touching either tenant", async () => {
    const foreign = await vault.createSecret(
      OTHER_TENANT_ID,
      `foreign-${crypto.randomUUID()}`,
      "other-tenant-value",
    );
    const before = await snapshot();
    const attempts = [
      await request("PUT", `/secrets/${foreign.id}`, { value: "cross-tenant" }),
      await request("POST", `/secrets/${foreign.id}/rotate`, { value: "cross-tenant" }),
      await request("DELETE", `/secrets/${foreign.id}`),
    ];
    for (const attempt of attempts) {
      expect(attempt.status).toBe(404);
      expect(attempt.json).toEqual({ ok: false, error: "Secret not found" });
    }
    expect(await snapshot()).toEqual(before);
  });

  it("returns 409 for a name whose lineage already exists, active or soft-deleted", async () => {
    const name = `duplicate-${crypto.randomUUID()}`;
    const original = await vault.createSecret(TENANT_ID, name, "first");

    let before = await snapshot();
    const duplicate = await request("POST", "/secrets", { name, value: "second" });
    expect(duplicate.status).toBe(409);
    expect(duplicate.json).toEqual({ ok: false, error: `Secret "${name}" already exists` });
    let after = await snapshot();
    expect(after.secrets).toEqual(before.secrets);
    expect(newAudits(before, after)).toEqual(["a:secret.create.authorized"]);

    expect(await vault.deleteSecret(TENANT_ID, original.id)).toBe(true);
    before = await snapshot();
    const afterDelete = await request("POST", "/secrets", { name, value: "third" });
    expect(afterDelete.status).toBe(409);
    after = await snapshot();
    expect(after.secrets).toEqual(before.secrets);
    expect(newAudits(before, after)).toEqual(["a:secret.create.authorized"]);
  });
});

describe("secret route mutation audit atomicity (mounted PGLite)", () => {
  it("rolls back route create, update, and delete when their completion audits fail", async () => {
    const secret = await vault.createSecret(
      TENANT_ID,
      `route-rollback-${crypto.randomUUID()}`,
      "route-value",
    );
    const existing = await vault.createRoute(TENANT_ID, secret.id, {
      ...routeConfig,
      pathPattern: "/v1/audio",
    });
    await rejectAuditActions(["secret_route.create", "secret_route.update", "secret_route.delete"]);

    let before = await snapshot();
    const create = await request("POST", "/secrets/routes", {
      ...routeConfig,
      secretId: secret.id,
      pathPattern: "/v1/files",
    });
    expect(create.status).toBe(500);
    let after = await snapshot();
    expect(after.routes).toEqual(before.routes);
    expect(after.secrets).toEqual(before.secrets);
    expect(newAudits(before, after)).toEqual(["a:secret_route.create.authorized"]);

    before = after;
    const update = await request("PUT", `/secrets/routes/${existing.id}`, {
      agentId: OTHER_AGENT_ID,
      pathPattern: "/v1/batches",
      priority: 42,
      enabled: false,
    });
    expect(update.status).toBe(500);
    after = await snapshot();
    expect(after.routes).toEqual(before.routes);
    expect(newAudits(before, after)).toEqual(["a:secret_route.update.authorized"]);

    before = after;
    const remove = await request("DELETE", `/secrets/routes/${existing.id}`);
    expect(remove.status).toBe(500);
    after = await snapshot();
    expect(after.routes).toEqual(before.routes);
    expect(newAudits(before, after)).toEqual(["a:secret_route.delete.authorized"]);
  });

  it("commits each route mutation together with exactly one completion audit", async () => {
    const secret = await vault.createSecret(
      TENANT_ID,
      `route-commit-${crypto.randomUUID()}`,
      "route-value",
    );
    let before = await snapshot();
    const create = await request("POST", "/secrets/routes", {
      ...routeConfig,
      secretId: secret.id,
      pathPattern: "/v1/threads",
    });
    expect(create.status).toBe(201);
    const routeId = create.json.data?.id as string;
    let after = await snapshot();
    expect(after.routes).toHaveLength(before.routes.length + 1);
    expect(newAudits(before, after)).toEqual([
      "a:secret_route.create.authorized",
      "a:secret_route.create",
    ]);

    before = after;
    const update = await request("PUT", `/secrets/routes/${routeId}`, { priority: 11 });
    expect(update.status).toBe(200);
    after = await snapshot();
    expect(after.routes.find((row) => row.id === routeId)?.priority).toBe(11);
    expect(newAudits(before, after)).toEqual([
      "a:secret_route.update.authorized",
      "a:secret_route.update",
    ]);

    before = after;
    const remove = await request("DELETE", `/secrets/routes/${routeId}`);
    expect(remove.status).toBe(200);
    after = await snapshot();
    expect(after.routes.some((row) => row.id === routeId)).toBe(false);
    expect(newAudits(before, after)).toEqual([
      "a:secret_route.delete.authorized",
      "a:secret_route.delete",
    ]);
  });

  it("rejects non-allowlisted route update fields before any audit or persistence", async () => {
    const secret = await vault.createSecret(
      TENANT_ID,
      `route-allowlist-${crypto.randomUUID()}`,
      "route-value",
    );
    const other = await vault.createSecret(
      TENANT_ID,
      `route-allowlist-other-${crypto.randomUUID()}`,
      "other-value",
    );
    const route = await vault.createRoute(TENANT_ID, secret.id, {
      ...routeConfig,
      pathPattern: "/v1/assistants",
    });
    const before = await snapshot();
    for (const [field, value] of [
      ["secretId", other.id],
      ["tenantId", OTHER_TENANT_ID],
      ["authorityMode", "governed_v2"],
      ["providerOperationId", crypto.randomUUID()],
      ["id", crypto.randomUUID()],
    ] as const) {
      const result = await request("PUT", `/secrets/routes/${route.id}`, {
        priority: 3,
        [field]: value,
      });
      expect(result.status, field).toBe(400);
      expect(result.json).toEqual({ ok: false, error: `Unknown secret route field '${field}'` });
    }
    expect(await snapshot()).toEqual(before);
    expect(
      await getDb().select().from(secretRoutes).where(eq(secretRoutes.id, route.id)),
    ).toHaveLength(1);
  });
});
