/**
 * Audit HMAC key rotation on the real writer and verifier (in-memory PGLite,
 * or real Postgres when DATABASE_URL is set): sign new, verify old, legacy
 * NULL-kid rows, unknown kids, and tampering at the rotation boundary.
 */
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { closeDb, computeAuditRowHmac, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { inArray, sql } from "drizzle-orm";
import { verifyAuditChain, writeAuditEvent } from "../services/audit";

const VARS = [
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_HMAC_KEYS",
  "STEWARD_AUDIT_HMAC_ACTIVE_KID",
  "STEWARD_PGLITE_MEMORY",
] as const;
const saved = Object.fromEntries(VARS.map((v) => [v, process.env[v]]));
const K_LEGACY = "a1".repeat(32);
const K2 = "b2".repeat(32);
const K3 = "c3".repeat(32);
const RUN = Date.now();
const created: string[] = [];
const usePglite = !process.env.DATABASE_URL;

function ring(active: string, ...entries: { kid: string; key: string }[]) {
  process.env.STEWARD_AUDIT_HMAC_KEY = K_LEGACY;
  if (entries.length === 0) {
    delete process.env.STEWARD_AUDIT_HMAC_KEYS;
    delete process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID;
    return;
  }
  process.env.STEWARD_AUDIT_HMAC_KEYS = JSON.stringify(
    entries.map((e) => ({ ...e, state: e.kid === active ? "active" : "verify" })),
  );
  process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID = active;
}

async function tenant(name: string): Promise<string> {
  const id = `audit-rot-${name}-${RUN}`;
  await getDb()
    .insert(tenants)
    .values({ id, name: id, apiKeyHash: `hash-${id}` });
  created.push(id);
  return id;
}

const write = (tenantId: string, action: string) =>
  writeAuditEvent({ tenantId, actorType: "system", action });

async function stored(tenantId: string) {
  const r = (await getDb().execute(
    sql`SELECT seq, prev_hash, hmac, hmac_kid FROM audit_events WHERE tenant_id = ${tenantId} ORDER BY seq`,
  )) as unknown;
  const rows = (Array.isArray(r) ? r : (r as { rows: unknown[] }).rows) as {
    seq: number | string;
    prev_hash: Uint8Array | string;
    hmac: Uint8Array | string;
    hmac_kid: string | null;
  }[];
  const hex = (v: Uint8Array | string) =>
    typeof v === "string" ? v.replace(/^\\x/, "") : Buffer.from(v).toString("hex");
  return rows.map((row) => ({
    seq: Number(row.seq),
    prev: hex(row.prev_hash),
    hmac: hex(row.hmac),
    kid: row.hmac_kid,
  }));
}

/** Writes two legacy-key rows, rotates to k2, writes two more. */
async function rotatedChain(name: string) {
  const id = await tenant(name);
  ring("legacy");
  await write(id, "before.1");
  await write(id, "before.2");
  ring("k2", { kid: "k2", key: K2 });
  await write(id, "after.1");
  await write(id, "after.2");
  return id;
}

beforeAll(async () => {
  if (usePglite) {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
  }
}, 120_000);

afterAll(async () => {
  await getDb().execute(sql`DELETE FROM audit_chain_heads WHERE tenant_id IN ${created}`);
  await getDb().execute(sql`DELETE FROM audit_events WHERE tenant_id IN ${created}`);
  await getDb().delete(tenants).where(inArray(tenants.id, created));
  await closeDb();
  for (const v of VARS) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

describe("audit HMAC key rotation", () => {
  it("signs new rows with the active kid, links across the rotation, verifies old and new", async () => {
    const id = await rotatedChain("ok");
    const rows = await stored(id);
    expect(rows.map((r) => r.kid)).toEqual(["legacy", "legacy", "k2", "k2"]);
    expect(rows[2]?.prev).toBe(rows[1]?.hmac);
    expect(await verifyAuditChain(id, { requireHead: true })).toEqual({ valid: true, count: 4 });
    // Rotate again: k2 becomes verify-only and k3 signs.
    ring("k3", { kid: "k2", key: K2 }, { kid: "k3", key: K3 });
    await write(id, "after.3");
    expect((await stored(id)).at(-1)?.kid).toBe("k3");
    expect(await verifyAuditChain(id, { requireHead: true })).toEqual({ valid: true, count: 5 });
  });

  it("verifies legacy NULL-kid rows under the legacy key alongside new kids", async () => {
    const id = await tenant("nullkid");
    ring("legacy");
    await write(id, "legacy.1");
    // Recreate a pre-migration row: NULL kid, original preimage.
    const [row] = await stored(id);
    const r = (await getDb().execute(
      sql`SELECT * FROM audit_events WHERE tenant_id = ${id} AND seq = 1`,
    )) as unknown;
    const full = (
      (Array.isArray(r) ? r : (r as { rows: unknown[] }).rows) as Record<string, unknown>[]
    )[0];
    const mac = computeAuditRowHmac(
      new Uint8Array(Buffer.from(K_LEGACY, "hex")),
      new Uint8Array(32),
      {
        tenant_id: id,
        seq: 1,
        actor_type: "system",
        actor_id: null,
        action: "legacy.1",
        resource_type: null,
        resource_id: null,
        metadata: {},
        ip_address: null,
        user_agent: null,
        request_id: null,
        created_at: new Date(full?.created_at as string).toISOString(),
      },
      null,
    );
    expect(row?.kid).toBe("legacy");
    await getDb().execute(
      sql`UPDATE audit_events SET hmac_kid = NULL, hmac = ${mac} WHERE tenant_id = ${id} AND seq = 1`,
    );
    await getDb().execute(
      sql`UPDATE audit_chain_heads SET head_hmac = ${mac} WHERE tenant_id = ${id}`,
    );
    ring("k2", { kid: "k2", key: K2 });
    await write(id, "after.1");
    expect((await stored(id)).map((x) => x.kid)).toEqual([null, "k2"]);
    expect(await verifyAuditChain(id, { requireHead: true })).toEqual({ valid: true, count: 2 });
    // Relabelling the NULL row as legacy changes its preimage.
    await getDb().execute(
      sql`UPDATE audit_events SET hmac_kid = 'legacy' WHERE tenant_id = ${id} AND seq = 1`,
    );
    expect(await verifyAuditChain(id)).toEqual({ valid: false, brokenAt: 1 });
  });

  it("an unknown kid fails verification, never skips", async () => {
    const id = await rotatedChain("unknown");
    // Operator removes k2 while its history must still verify: unsafe.
    ring("legacy");
    expect(await verifyAuditChain(id)).toEqual({ valid: false, brokenAt: 3 });
    // A forged kid that names no key also fails.
    ring("k2", { kid: "k2", key: K2 });
    await getDb().execute(
      sql`UPDATE audit_events SET hmac_kid = 'nope' WHERE tenant_id = ${id} AND seq = 4`,
    );
    expect(await verifyAuditChain(id)).toEqual({ valid: false, brokenAt: 4 });
  });

  it("detects a row re-signed or relabelled under a different kid", async () => {
    const id = await rotatedChain("relabel");
    ring("k2", { kid: "k2", key: K2 }, { kid: "k3", key: K3 });
    // Relabel a k2 row as legacy: the kid is bound, so the MAC no longer matches.
    await getDb().execute(
      sql`UPDATE audit_events SET hmac_kid = 'legacy' WHERE tenant_id = ${id} AND seq = 3`,
    );
    expect(await verifyAuditChain(id)).toEqual({ valid: false, brokenAt: 3 });
  });

  it("detects truncation at the rotation boundary and reordering across it", async () => {
    const tail = await rotatedChain("trunc");
    await getDb().execute(sql`DELETE FROM audit_events WHERE tenant_id = ${tail} AND seq >= 3`);
    expect((await verifyAuditChain(tail)).valid).toBe(false);

    // Drop the first k2 row and renumber the second into its slot.
    const gap = await rotatedChain("splice");
    await getDb().execute(sql`DELETE FROM audit_events WHERE tenant_id = ${gap} AND seq = 3`);
    await getDb().execute(
      sql`UPDATE audit_events SET seq = 3 WHERE tenant_id = ${gap} AND seq = 4`,
    );
    // The head high-water-mark sees the missing row; the walk alone sees the broken link.
    expect(await verifyAuditChain(gap)).toEqual({ valid: false, brokenAt: 4 });
    expect(await verifyAuditChain(gap, { fromSeq: 2 })).toEqual({ valid: false, brokenAt: 3 });

    const swap = await rotatedChain("swap");
    await getDb().execute(
      sql`UPDATE audit_events SET seq = 99 WHERE tenant_id = ${swap} AND seq = 2`,
    );
    await getDb().execute(
      sql`UPDATE audit_events SET seq = 2 WHERE tenant_id = ${swap} AND seq = 3`,
    );
    await getDb().execute(
      sql`UPDATE audit_events SET seq = 3 WHERE tenant_id = ${swap} AND seq = 99`,
    );
    expect(await verifyAuditChain(swap)).toEqual({ valid: false, brokenAt: 2 });
  });

  it("binds an own nested __proto__ key into keyed rows and strips it at write time", async () => {
    const id = await tenant("proto");
    ring("k2", { kid: "k2", key: K2 });
    await writeAuditEvent({
      tenantId: id,
      actorType: "system",
      action: "proto.write",
      metadata: JSON.parse('{"__proto__":{"x":1},"n":{"__proto__":2,"ok":true}}'),
    });
    const r = (await getDb().execute(
      sql`SELECT metadata::text AS m FROM audit_events WHERE tenant_id = ${id}`,
    )) as unknown;
    const rows = (Array.isArray(r) ? r : (r as { rows: unknown[] }).rows) as { m: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0]?.m).not.toContain("__proto__");
    expect(rows[0]?.m).toContain('"ok": true');
    expect(await verifyAuditChain(id, { requireHead: true })).toEqual({ valid: true, count: 1 });
    // A DB-only edit that adds an own __proto__ key must break the keyed row.
    await getDb().execute(
      sql`UPDATE audit_events SET metadata = jsonb_set(metadata, '{n,__proto__}', '{"x":1}'::jsonb)
          WHERE tenant_id = ${id}`,
    );
    expect(await verifyAuditChain(id)).toEqual({ valid: false, brokenAt: 1 });
  });

  it("detects a head row swapped for a validly linked row the head does not commit to", async () => {
    const id = await rotatedChain("head");
    await getDb().execute(
      sql`UPDATE audit_chain_heads SET head_hmac = ${new Uint8Array(32)} WHERE tenant_id = ${id}`,
    );
    expect(await verifyAuditChain(id, { requireHead: true })).toEqual({
      valid: false,
      brokenAt: 4,
    });
  });
});
