/**
 * Migration 0141 and kid-aware verification on real Postgres: the column shape,
 * an idempotent re-run that never rewrites existing rows, rows written by code
 * that predates kids (NULL kid) interleaved with keyring rows during a rolling
 * deploy, and an unknown kid failing closed.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { closeDb, computeAuditRowHmac, getDb, tenants } from "@stwd/db";
import { eq, sql } from "drizzle-orm";
import { verifyAuditChain, writeAuditEvent } from "../services/audit";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
const K_LEGACY = "d4".repeat(32);
const K2 = "e5".repeat(32);
const VARS = ["STEWARD_AUDIT_HMAC_KEY", "STEWARD_AUDIT_HMAC_KEYS", "STEWARD_AUDIT_HMAC_ACTIVE_KID"];
const saved = Object.fromEntries(VARS.map((v) => [v, process.env[v]]));
const migration = readFileSync(
  new URL("../../../db/drizzle/0141_audit_hmac_kid.sql", import.meta.url),
  "utf8",
);

function rowsOf<T>(r: unknown): T[] {
  return (Array.isArray(r) ? r : (r as { rows: T[] }).rows) as T[];
}

/** The pre-kid writer: no hmac_kid column in the INSERT, original preimage. */
async function oldCodeWrite(tenantId: string, action: string) {
  const db = getDb();
  await db.transaction(async (tx) => {
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtextextended('steward_audit_' || ${tenantId}, 0))`,
    );
    const [head] = rowsOf<{ seq: string; hmac: Uint8Array }>(
      await tx.execute(
        sql`SELECT seq, hmac FROM audit_events WHERE tenant_id = ${tenantId} ORDER BY seq DESC LIMIT 1`,
      ),
    );
    const seq = head ? Number(head.seq) + 1 : 1;
    const prev = head ? new Uint8Array(head.hmac) : new Uint8Array(32);
    const createdAt = new Date().toISOString();
    const mac = computeAuditRowHmac(
      new Uint8Array(Buffer.from(K_LEGACY, "hex")),
      prev,
      {
        tenant_id: tenantId,
        seq,
        actor_type: "system",
        actor_id: null,
        action,
        resource_type: null,
        resource_id: null,
        metadata: {},
        ip_address: null,
        user_agent: null,
        request_id: null,
        created_at: createdAt,
      },
      null,
    );
    await tx.execute(sql`INSERT INTO audit_events
      (tenant_id, seq, prev_hash, hmac, actor_type, action, created_at)
      VALUES (${tenantId}, ${seq}, ${prev}, ${mac}, 'system', ${action}, ${createdAt}::timestamptz)`);
    await tx.execute(sql`INSERT INTO audit_chain_heads (tenant_id, expected_seq, expected_count, head_hmac)
      VALUES (${tenantId}, ${seq}, 1, ${mac})
      ON CONFLICT (tenant_id) DO UPDATE SET expected_seq = ${seq},
        expected_count = audit_chain_heads.expected_count + 1, head_hmac = ${mac}`);
  });
}

suite("audit hmac_kid on Postgres", () => {
  const tenantId = `audit-kid-pg-${crypto.randomUUID()}`;
  beforeAll(async () => {
    await getDb().insert(tenants).values({ id: tenantId, name: "audit kid", apiKeyHash: tenantId });
  });
  afterAll(async () => {
    await getDb().execute(sql`DELETE FROM audit_chain_heads WHERE tenant_id = ${tenantId}`);
    await getDb().execute(sql`DELETE FROM audit_events WHERE tenant_id = ${tenantId}`);
    await getDb().delete(tenants).where(eq(tenants.id, tenantId));
    await closeDb();
    for (const v of VARS) {
      if (saved[v] === undefined) delete process.env[v];
      else process.env[v] = saved[v];
    }
  });

  test("0141 adds a nullable varchar(64) without a default", async () => {
    const [col] = rowsOf<Record<string, unknown>>(
      await getDb().execute(sql`SELECT is_nullable, character_maximum_length, column_default
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'audit_events' AND column_name = 'hmac_kid'`),
    );
    expect(col).toEqual({ is_nullable: "YES", character_maximum_length: 64, column_default: null });
  });

  test("old-code NULL-kid rows and keyring rows interleave and verify across a rotation", async () => {
    process.env.STEWARD_AUDIT_HMAC_KEY = K_LEGACY;
    delete process.env.STEWARD_AUDIT_HMAC_KEYS;
    delete process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID;
    await oldCodeWrite(tenantId, "old.1");
    await writeAuditEvent({ tenantId, actorType: "system", action: "new.legacy" });
    process.env.STEWARD_AUDIT_HMAC_KEYS = JSON.stringify([{ kid: "k2", key: K2, state: "active" }]);
    process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID = "k2";
    await writeAuditEvent({ tenantId, actorType: "system", action: "new.k2" });
    // A replica still on old code during the rollout.
    await oldCodeWrite(tenantId, "old.2");
    const kids = rowsOf<{ hmac_kid: string | null }>(
      await getDb().execute(
        sql`SELECT hmac_kid FROM audit_events WHERE tenant_id = ${tenantId} ORDER BY seq`,
      ),
    ).map((r) => r.hmac_kid);
    expect(kids).toEqual([null, "legacy", "k2", null]);
    expect(await verifyAuditChain(tenantId, { requireHead: true })).toEqual({
      valid: true,
      count: 4,
    });
  });

  test("re-running 0141 is a no-op that keeps every stored kid", async () => {
    await getDb().execute(sql.raw(migration));
    expect(await verifyAuditChain(tenantId, { requireHead: true })).toEqual({
      valid: true,
      count: 4,
    });
  });

  test("dropping a kid that signed history fails closed at its first row", async () => {
    process.env.STEWARD_AUDIT_HMAC_KEYS = JSON.stringify([
      { kid: "k3", key: "f6".repeat(32), state: "active" },
    ]);
    process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID = "k3";
    expect(await verifyAuditChain(tenantId)).toEqual({ valid: false, brokenAt: 3 });
  });
});
