/**
 * Migrated PGlite snapshot cache (test-only).
 *
 * Verifies that memory:// databases created under NODE_ENV=test boot from a
 * cached migrated snapshot keyed by the migration set, and that each instance
 * is an independent copy: writes in one database never leak into the next.
 */

import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eq } from "drizzle-orm";

import { createPGLiteDb } from "../pglite";
import { agents, tenants, transactions } from "../schema";

setDefaultTimeout(120000);

const saved = {
  nodeEnv: process.env.NODE_ENV,
  dir: process.env.STEWARD_PGLITE_SNAPSHOT_DIR,
  toggle: process.env.STEWARD_PGLITE_SNAPSHOT,
};

function restore(name: string, value: string | undefined): void {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

describe("PGlite migrated snapshot cache", () => {
  let dir: string;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "steward-pglite-snapshot-"));
    process.env.NODE_ENV = "test";
    process.env.STEWARD_PGLITE_SNAPSHOT_DIR = dir;
    delete process.env.STEWARD_PGLITE_SNAPSHOT;
  });

  afterAll(async () => {
    restore("NODE_ENV", saved.nodeEnv);
    restore("STEWARD_PGLITE_SNAPSHOT_DIR", saved.dir);
    restore("STEWARD_PGLITE_SNAPSHOT", saved.toggle);
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  });

  test("first boot writes one snapshot; later boots reuse it", async () => {
    const first = await createPGLiteDb("memory://");
    await first.client.close();
    const afterFirst = (await readdir(dir)).filter((f) => f.endsWith(".tar"));
    expect(afterFirst).toHaveLength(1);
    expect((await readdir(dir)).some((f) => f.endsWith(".tmp"))).toBe(false);

    const second = await createPGLiteDb("memory://");
    await second.client.close();
    expect((await readdir(dir)).filter((f) => f.endsWith(".tar"))).toEqual(afterFirst);
  });

  test("snapshot-booted databases are isolated from each other", async () => {
    const a = await createPGLiteDb("memory://");
    await a.db.insert(tenants).values({ id: "snap-t", name: "A", apiKeyHash: "snap-hash" });
    await a.db.insert(agents).values({
      id: "snap-agent",
      tenantId: "snap-t",
      name: "agent",
      walletAddress: `0x${"1".repeat(40)}`,
    });
    await a.db.insert(transactions).values({
      id: "snap-tx",
      agentId: "snap-agent",
      status: "pending",
      toAddress: `0x${"2".repeat(40)}`,
      value: "1",
      chainId: 8453,
      executionRef: "snap-ref-1",
    });
    expect(await a.db.select().from(tenants).where(eq(tenants.id, "snap-t"))).toHaveLength(1);

    const b = await createPGLiteDb("memory://");
    try {
      expect(await b.db.select().from(tenants).where(eq(tenants.id, "snap-t"))).toHaveLength(0);
      expect(await b.db.select().from(transactions)).toHaveLength(0);
      // The migrated schema (including 0125) is present in the snapshot copy.
      const cols = await b.client.query<{ column_name: string }>(
        "select column_name from information_schema.columns where table_name = 'transactions' and column_name = 'execution_ref'",
      );
      expect(cols.rows).toHaveLength(1);
    } finally {
      await b.client.close();
      await a.client.close();
    }

    const c = await createPGLiteDb("memory://");
    try {
      expect(await c.db.select().from(tenants).where(eq(tenants.id, "snap-t"))).toHaveLength(0);
    } finally {
      await c.client.close();
    }
  });

  test("execution_ref is unique per agent, not globally", async () => {
    const { db, client } = await createPGLiteDb("memory://");
    try {
      await db.insert(tenants).values({ id: "ref-t", name: "T", apiKeyHash: "ref-hash" });
      for (const id of ["ref-a1", "ref-a2"]) {
        await db.insert(agents).values({
          id,
          tenantId: "ref-t",
          name: id,
          walletAddress: `0x${"3".repeat(40)}`,
        });
      }
      const row = (id: string, agentId: string, executionRef: string | null) => ({
        id,
        agentId,
        status: "pending" as const,
        toAddress: `0x${"4".repeat(40)}`,
        value: "1",
        chainId: 8453,
        executionRef,
      });
      await db.insert(transactions).values(row("tx-1", "ref-a1", "same-ref"));
      await db.insert(transactions).values(row("tx-2", "ref-a2", "same-ref"));
      await db.insert(transactions).values(row("tx-3", "ref-a1", null));
      await db.insert(transactions).values(row("tx-4", "ref-a1", null));
      await expect(
        db
          .insert(transactions)
          .values(row("tx-5", "ref-a1", "same-ref"))
          .execute(),
      ).rejects.toThrow();
      await expect(
        db
          .insert(transactions)
          .values(row("tx-6", "ref-a1", "-bad"))
          .execute(),
      ).rejects.toThrow();
    } finally {
      await client.close();
    }
  });

  test("STEWARD_PGLITE_SNAPSHOT=0 bypasses the cache", async () => {
    const before = await readdir(dir);
    process.env.STEWARD_PGLITE_SNAPSHOT = "0";
    process.env.STEWARD_PGLITE_SNAPSHOT_DIR = join(dir, "unused");
    try {
      const { client } = await createPGLiteDb("memory://");
      await client.close();
    } finally {
      delete process.env.STEWARD_PGLITE_SNAPSHOT;
      process.env.STEWARD_PGLITE_SNAPSHOT_DIR = dir;
    }
    expect(await readdir(dir)).toEqual(before);
  });
});
