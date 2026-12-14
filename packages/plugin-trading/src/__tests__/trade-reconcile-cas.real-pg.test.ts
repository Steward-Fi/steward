/** #765 D5/D7: real route, pooled READ COMMITTED sessions and signed audits. */
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  mock,
  setSystemTime,
  spyOn,
  test,
} from "bun:test";
import {
  agents,
  auditEvents,
  closeDb,
  createPostgresClient,
  getDb,
  tenants,
  tradeOrderRecoveries,
  tradeSessions,
} from "@stwd/db";
import { HyperliquidAdapter } from "@stwd/venue-hyperliquid";
import { and, eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import { DurableIdempotencyStore, type IdempotencyRecord } from "../routes/idempotency";
import * as recovery from "../routes/trade-recovery";
import type { AppVariables } from "../services/context";

const url = process.env.DATABASE_URL;
const suite =
  url?.startsWith("postgres") && !process.env.STEWARD_PGLITE_MEMORY ? describe : describe.skip;
const tenantId = `cas-${crypto.randomUUID()}`;
const agentId = `agent-${crypto.randomUUID()}`;
const wallet = "0x0000000000000000000000000000000000000001";
const app = new Hono<{ Variables: AppVariables }>();

async function ageLease(id: string) {
  await getDb()
    .update(tradeOrderRecoveries)
    .set({ claimedAt: sql`now() - interval '31 seconds'` })
    .where(eq(tradeOrderRecoveries.id, id));
}

suite("Hyperliquid reconcile CAS on real PostgreSQL", () => {
  beforeAll(async () => {
    process.env.STEWARD_MASTER_PASSWORD ??= "trade-reconcile-cas-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY ??= "8".repeat(64);
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    await getDb().insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    await getDb()
      .insert(agents)
      .values({ id: agentId, tenantId, name: agentId, walletAddress: wallet });
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes({ ...testCtx(), getRedisClient: () => null }));
  });
  afterEach(() => {
    mock.restore();
    setSystemTime();
  });
  afterAll(async () => {
    await getDb().delete(tradeOrderRecoveries).where(eq(tradeOrderRecoveries.tenantId, tenantId));
    await getDb().delete(tenants).where(eq(tenants.id, tenantId));
    await closeDb();
  });

  async function inFlight(
    outcome: "throw" | "accept",
    run: (f: {
      post: () => Promise<Response>;
      row: () => Promise<typeof tradeOrderRecoveries.$inferSelect>;
      finish: () => Promise<Response>;
      checkStore: () => Promise<unknown>;
    }) => Promise<void>,
  ) {
    const sessionId = `ses_${crypto.randomUUID()}`;
    const key = crypto.randomUUID();
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: wallet,
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "5",
        allowedAssets: ["BTC"],
        expiresAt: new Date(Date.now() + 600_000),
      });
    const row = async () =>
      (
        await getDb()
          .select()
          .from(tradeOrderRecoveries)
          .where(eq(tradeOrderRecoveries.sessionId, sessionId))
      )[0];
    const post = async () =>
      app.request("/v1/trade/hyperliquid/order", {
        method: "POST",
        headers: { "content-type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({
          sessionId,
          asset: "BTC",
          side: "buy",
          size: 1,
          limitPx: 10,
          leverage: 1,
        }),
      });
    // Observe the real store directly: an HTTP replay would mask a stale 502
    // because the route reads the recovery journal first.
    let checkStore!: () => Promise<unknown>;
    const check = DurableIdempotencyStore.prototype.check;
    spyOn(DurableIdempotencyStore.prototype, "check").mockImplementation(function (
      this: DurableIdempotencyStore<IdempotencyRecord>,
      ...args
    ) {
      checkStore = () => check.call(this, ...args);
      return check.call(this, ...args);
    });
    const entered = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    spyOn(HyperliquidAdapter.prototype, "signOrder").mockResolvedValue(
      {} as Awaited<ReturnType<HyperliquidAdapter["signOrder"]>>,
    );
    const submit = spyOn(HyperliquidAdapter.prototype, "submitOrder").mockImplementation(
      async () => {
        entered.resolve();
        await resume.promise;
        if (outcome === "throw") throw new Error("venue timeout");
        return {
          kind: "accepted",
          status: "filled",
          orderId: "direct",
          filledQty: 1,
          avgPrice: 10,
        };
      },
    );
    let oid = 100;
    spyOn(HyperliquidAdapter.prototype, "getOrderStatus").mockImplementation(async (cloid) => ({
      status: "order",
      order: { status: "open", order: { cloid, oid: ++oid } },
    }));
    const direct = post();
    const finish = () => {
      resume.resolve();
      return direct;
    };
    try {
      await Promise.race([
        entered.promise,
        direct.then((res) => {
          throw new Error(`dispatch failed: ${res.status}`);
        }),
      ]);
      await run({ post, row, finish, checkStore });
      expect(submit).toHaveBeenCalledTimes(1);
    } finally {
      await finish();
    }
  }

  test("expired lease: two queued accepted lookups checkpoint once and both replay the stored 200", async () => {
    await inFlight("throw", async ({ post, row }) => {
      const { id } = await row();
      await ageLease(id);
      const cas = spyOn(recovery, "checkpointReconciledTradeResult");
      const client = createPostgresClient(url!);
      let requests: Promise<Response>[] = [];
      try {
        // Hold the tuple until BOTH route UPDATEs wait on the lock chain.
        await client.begin(async (tx) => {
          await tx`select id from trade_order_recoveries where id=${id} for update`;
          requests = [post(), post()];
          for (let i = 0; i < 300; i++) {
            const blocked = await client`
              select query from pg_stat_activity
              where datname = current_database() and wait_event_type = 'Lock'
                and query ilike 'update %trade_order_recoveries%'
            `;
            if (blocked.length === 2) {
              // Even if the loser were scheduled late enough to see a second
              // write, the blocked claim itself must publish the response.
              for (const { query } of blocked) {
                expect(query.split(/ where /i)[0]).toContain("response_envelope");
              }
              return;
            }
            await Bun.sleep(10);
          }
          throw new Error("both reconciliation updates did not reach the row lock");
        });
        const responses = await Promise.all(requests);
        expect(responses.map((r) => r.status)).toEqual([200, 200]);
        const stored = await row();
        expect(stored.state).toBe("completed");
        for (const res of responses)
          expect(await res.json()).toEqual(stored.responseEnvelope?.body);
        expect(cas).toHaveBeenCalledTimes(2);
        expect(
          (await Promise.all(cas.mock.results.map((r) => r.value))).filter(Boolean),
        ).toHaveLength(1);
        const audits = await getDb()
          .select()
          .from(auditEvents)
          .where(
            and(
              eq(auditEvents.tenantId, tenantId),
              eq(auditEvents.action, "trade.order.submitted"),
            ),
          );
        const delivered = audits.filter((a) => a.metadata?.tradeRecoveryId === id);
        expect(delivered).toHaveLength(1);
        expect(stored.responseEnvelope?.body).toMatchObject({
          data: { orderId: delivered[0].metadata.orderId },
        });
      } finally {
        await Promise.allSettled(requests);
        await client.end();
      }
    });
  }, 20000);

  test("clock skew: a fast replay cannot steal a fresh T4 lease, a slow replay can claim an aged lease", async () => {
    const wall = Date.now();
    setSystemTime(wall - 60_000);
    await inFlight("accept", async ({ post, row }) => {
      const before = await row();
      expect(before.responseEnvelope).toBeNull();
      setSystemTime(wall + 60_000);
      const replay = await post();
      expect(replay.status).toBe(409);
      expect(replay.headers.get("Retry-After")).toBe("1");
      expect(await row()).toEqual(before);
      expect(before.claimedAt).toEqual(before.submitStartedAt);
      await ageLease(before.id);
      setSystemTime(wall - 60_000);
      expect((await post()).status).toBe(200);
      expect((await row()).claimToken).not.toBe(before.claimToken);
    });
  });

  test("D wins at the refreshed expiry boundary even though the insert lease elapsed", async () => {
    const start = recovery.checkpointTradeSubmissionStart;
    spyOn(recovery, "checkpointTradeSubmissionStart").mockImplementation(async (db, input) => {
      await ageLease(input.id);
      return start(db, input);
    });
    await inFlight("accept", async ({ post, row, finish }) => {
      const before = await row();
      expect(before.claimedAt).toEqual(before.submitStartedAt);
      expect((await post()).status).toBe(409);
      expect(await row()).toEqual(before);
      // Transaction-stable now() lets us check the strict boundary without
      // racing the real time spent on a route replay.
      await getDb().transaction(async (tx) => {
        await tx
          .update(tradeOrderRecoveries)
          .set({ claimedAt: sql`now() - interval '30 seconds'` })
          .where(eq(tradeOrderRecoveries.id, before.id));
        expect(
          await recovery.checkpointReconciledTradeResult(tx, {
            id: before.id,
            venueResult: { orderId: "boundary" },
            envelope: { status: 200, body: { ok: true } },
          }),
        ).toBeNull();
      });
      const direct = await finish();
      expect(direct.status).toBe(200);
      const stored = await row();
      expect(stored.claimToken).toBe(before.claimToken);
      expect(stored.responseEnvelope?.body).toMatchObject({ data: { orderId: "direct" } });
      expect(await direct.json()).toEqual(stored.responseEnvelope?.body);
    });
  });

  for (const outcome of ["throw", "accept"] as const) {
    test(`D (${outcome}) losing to an unresolved token returns 409 without completing idempotency`, async () => {
      await inFlight(outcome, async ({ row, finish, checkStore }) => {
        // Fault injection: a new token exists, but there is no terminal proof.
        // An old ambiguous envelope must not be mistaken for a terminal reply.
        const { id } = await row();
        await getDb()
          .update(tradeOrderRecoveries)
          .set({
            claimToken: crypto.randomUUID(),
            state: "ambiguous",
            responseEnvelope: { status: 502, body: { ok: false } },
          })
          .where(eq(tradeOrderRecoveries.id, id));
        const before = await row();
        const direct = await finish();
        expect(direct.status).toBe(409);
        expect(direct.headers.get("Retry-After")).toBe("1");
        expect(await checkStore()).toEqual({ inProgress: true });
        expect(await row()).toEqual(before);
      });
    });

    test(`late D (${outcome}) returns R's committed envelope without completing idempotency`, async () => {
      await inFlight(outcome, async ({ post, row, finish, checkStore }) => {
        await ageLease((await row()).id);
        const replay = await post();
        expect(replay.status).toBe(200);
        const stored = await row();
        const body = await replay.json();
        expect(body).toMatchObject({ data: { orderId: "101" } });
        expect(stored.responseEnvelope?.body).toEqual(body);
        const direct = await finish();
        expect(direct.status).toBe(200);
        expect(await direct.json()).toEqual(body);
        expect(await checkStore()).toEqual({ inProgress: true });
        expect(await row()).toEqual(stored);
      });
    });
  }
});
