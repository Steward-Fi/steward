import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { setTimeout as sleep } from "node:timers/promises";
import {
  type AttemptResult,
  acknowledgeDispatch,
  cancelPrepared,
  commitDispatch,
  createDb,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  prepare,
  reconcileReceipt,
  secrets,
  spendAttempts,
  tenants,
} from "@stwd/db";
import { eq, sql } from "drizzle-orm";
import { cleanupAgentBehaviorTestDatabase } from "./agent-behavior-test-database";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
suite("platform tenant deletion and spend attempts on Postgres", () => {
  if (!url) return;
  const options = { max: 1, statementTimeoutMs: 10_000 };
  const writer = createDb(url, options);
  const observer = createDb(url, options);
  const key = crypto.randomUUID();
  const fixtures: string[] = [];
  let routes: typeof import("../routes/platform").platformRoutes;
  const env = {
    STEWARD_PLATFORM_KEYS: key,
    STEWARD_PLATFORM_KEY_SCOPES: JSON.stringify({ [key]: ["platform:*"] }),
    STEWARD_MASTER_PASSWORD: crypto.randomUUID(),
    STEWARD_JWT_SECRET: crypto.randomUUID(),
    STEWARD_AUDIT_HMAC_KEY: crypto.randomUUID(),
  };
  const original = new Map(Object.keys(env).map((name) => [name, process.env[name]]));
  beforeAll(async () => {
    Object.assign(process.env, env);
    routes = (await import("../routes/platform")).platformRoutes;
  });
  afterAll(async () => {
    try {
      for (const id of fixtures) {
        await writer.db.delete(secrets).where(eq(secrets.tenantId, id));
        await cleanupAgentBehaviorTestDatabase(id);
      }
    } finally {
      for (const [name, value] of original) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
      await Promise.all([writer.client.end(), observer.client.end()]);
    }
  });
  async function fixture() {
    const tenantId = crypto.randomUUID();
    const attemptId = crypto.randomUUID();
    const actor = "holder";
    fixtures.push(tenantId);
    await writer.db.insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    async function insertAttempt(id: string) {
      await writer.db.insert(spendAttempts).values({
        id,
        tenantId,
        reservationRef: id,
        lastActor: actor,
        leaseOwner: actor,
        leaseUntil: new Date(Date.now() + 60000),
      });
    }
    await insertAttempt(attemptId);
    const allocation = {
      walletAddress: `0x${attemptId.replaceAll("-", "")}00000000`,
      chainId: 1,
      nonce: 7,
    };
    await writer.db
      .insert(evmWalletNonceOwners)
      .values({ tenantId, walletAddress: allocation.walletAddress, chainId: 1 });
    await writer.db.insert(evmWalletNonceInflight).values({ tenantId, attemptId, ...allocation });
    const common = { tenantId, attemptId, actor, signedHash: "bound", noHandoff: true };
    return {
      tenantId,
      insert: () => insertAttempt(crypto.randomUUID()),
      admission: {
        ...common,
        expectedPhase: "admitted" as const,
        expectedVersion: 0,
        reservationRef: attemptId,
        ...allocation,
      },
      prepared: { ...common, expectedPhase: "prepared" as const, expectedVersion: 1 },
      remove: async () =>
        routes.request(`/tenants/${tenantId}`, {
          method: "DELETE",
          headers: { "X-Steward-Platform-Key": key },
        }),
      rows: () =>
        writer.db
          .select({ phase: spendAttempts.phase })
          .from(spendAttempts)
          .where(eq(spendAttempts.tenantId, tenantId)),
    };
  }
  // Observe actual lock edges rather than assuming a sleep ordered the race.
  async function waitForBlock(
    tx: Pick<typeof observer.db, "execute">,
    holder: number,
    waiter?: number,
  ) {
    const until = Date.now() + 5000;
    do {
      const [row] = await tx.execute(sql`select pid from pg_locks
        where not granted and ${holder}::int=any(pg_blocking_pids(pid))
        and (${waiter ?? null}::int is null or pid=${waiter ?? null}::int)`);
      if (row) return Number(row.pid);
      await sleep(10);
    } while (Date.now() < until);
    throw new Error("expected Postgres lock wait not observed");
  }
  // Settled rows keep blocking: Q2 obligations may still be owed (conservative).
  for (const phase of [
    "prepared",
    "dispatch_committed",
    "acknowledged",
    "confirmed",
    "reverted",
    "cancelled",
  ] as const) {
    const expectedStatus = phase === "cancelled" ? 200 : 409;
    test(`${phase} wins: DELETE waits and returns ${expectedStatus}`, async () => {
      const f = await fixture();
      if (phase !== "prepared") expect((await prepare(writer.db, f.admission)).status).toBe("won");
      let pending: Promise<Response> | undefined;
      try {
        await writer.db.transaction(async (tx) => {
          const result =
            phase === "prepared"
              ? await prepare(tx, f.admission)
              : await (phase === "cancelled" ? cancelPrepared : commitDispatch)(tx, f.prepared);
          expect(result.status).toBe("won");
          if (phase === "acknowledged")
            expect(
              (
                await acknowledgeDispatch(tx, {
                  ...f.prepared,
                  expectedVersion: 2,
                  lineageHash: "bound",
                  ackKey: crypto.randomUUID(),
                  provider: "rpc",
                })
              ).status,
            ).toBe("won");
          if (phase === "confirmed" || phase === "reverted")
            expect(
              (
                await reconcileReceipt(tx, {
                  ...f.prepared,
                  expectedVersion: 2,
                  lineageHash: "bound",
                  requiredDepth: 1,
                  receipt: {
                    eventKey: crypto.randomUUID(),
                    blockNumber: 1,
                    blockHash: "0xblock",
                    depth: 1,
                    status: phase === "confirmed" ? "success" : "reverted",
                  },
                })
              ).status,
            ).toBe("won");
          const [row] = await tx.execute(sql`select pg_backend_pid() as pid`);
          pending = f.remove();
          pending.catch(() => {});
          await waitForBlock(tx, Number(row?.pid));
        });
        const response = await pending;
        expect(response?.status).toBe(expectedStatus);
        if (phase === "cancelled") {
          // READ COMMITTED rechecks the non-cancelled predicate after waiting.
          expect(await f.rows()).toHaveLength(0);
          return;
        }
        expect(await response?.json<unknown>()).toEqual({
          ok: false,
          error: "Tenant has unresolved spend attempts",
        });
        expect(await f.rows()).toEqual([{ phase }]);
      } finally {
        await pending?.catch(() => {});
      }
    }, 20000);
  }
  for (const action of ["prepare", "insert"] as const) {
    test(`delete wins: ${action} waits after preflight and leaves no orphan`, async () => {
      const f = await fixture();
      const [backend] = await writer.client`select pg_backend_pid() as pid`;
      let deleting: Promise<Response> | undefined;
      let writing: Promise<AttemptResult | void> | undefined;
      try {
        // Pause the real route at its secrets cleanup, after preflight but before
        // the tenant cascade. Only the observer touches this fixture's pause row.
        await observer.db.insert(secrets).values({
          tenantId: f.tenantId,
          name: "pause",
          ciphertext: "fixture",
          iv: "fixture",
          authTag: "fixture",
          salt: "fixture",
        });
        await observer.db.transaction(async (tx) => {
          await tx.select().from(secrets).where(eq(secrets.tenantId, f.tenantId)).for("update");
          const [row] = await tx.execute(sql`select pg_backend_pid() as pid`);
          deleting = f.remove();
          deleting.catch(() => {});
          const routePid = await waitForBlock(tx, Number(row?.pid));
          writing = action === "prepare" ? prepare(writer.db, f.admission) : f.insert();
          writing.catch(() => {});
          await waitForBlock(tx, routePid, Number(backend?.pid));
        });
        expect((await deleting)?.status).toBe(200);
        if (action === "prepare") {
          expect(await writing).toEqual({ status: "missing", row: null });
        } else {
          await expect(writing).rejects.toMatchObject({
            cause: { code: "23503", constraint_name: "spend_attempts_tenant_id_fkey" },
          });
        }
        expect(await f.rows()).toHaveLength(0);
      } finally {
        await Promise.allSettled([deleting, writing]);
      }
    }, 20000);
  }
  test("cancelled attempts can cascade", async () => {
    const f = await fixture();
    expect((await prepare(writer.db, f.admission)).status).toBe("won");
    expect((await cancelPrepared(writer.db, f.prepared)).status).toBe("won");
    expect((await f.remove()).status).toBe(200);
    expect(await f.rows()).toHaveLength(0);
  });
});
