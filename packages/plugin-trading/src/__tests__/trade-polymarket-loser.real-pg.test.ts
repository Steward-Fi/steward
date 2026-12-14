/** #765 D5/D7 on the Polymarket route: real PostgreSQL, real idempotency store. */
import { afterAll, afterEach, beforeAll, describe, expect, mock, spyOn, test } from "bun:test";
import {
  agents,
  auditEvents,
  closeDb,
  getDb,
  proxyAuditLog,
  tenants,
  tradeOrderRecoveries,
  tradeSessions,
} from "@stwd/db";
import { TradeSessionManager } from "@stwd/trade-sessions";
import {
  POLYMARKET_POST_ORDER_TIMEOUT_MS,
  PolymarketExecutionAdapter,
} from "@stwd/venue-polymarket";
import { and, eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import { DurableIdempotencyStore, type IdempotencyRecord } from "../routes/idempotency";
import * as recovery from "../routes/trade-recovery";
import type { AppVariables } from "../services/context";

const url = process.env.DATABASE_URL;
const suite =
  url?.startsWith("postgres") && !process.env.STEWARD_PGLITE_MEMORY ? describe : describe.skip;
const TOKEN_ID = "71321045679252212594626385532706912750332728571942532289631379312455583992563";
const IDENTITY = `0x${"7".repeat(64)}`;
const tenantId = `pmcas-${crypto.randomUUID()}`;
const wallet = "0x1111111111111111111111111111111111111111";
const leaseMs = recovery.EFFECT_LEASE_MS;
const app = new Hono<{ Variables: AppVariables }>();

suite("Polymarket reconcile CAS and venue lease on real PostgreSQL", () => {
  beforeAll(async () => {
    process.env.STEWARD_MASTER_PASSWORD ??= "trade-pm-loser-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY ??= "9".repeat(64);
    process.env.STEWARD_PM_TEST_CREDS = "1";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    await getDb().insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    const ctx = testCtx();
    ctx.vault.getWallet = (async ({ agentId }: { agentId: string }) => ({
      agentId,
      chainFamily: "evm",
      venue: "polymarket",
      purpose: null,
      address: wallet,
      metadata: {},
    })) as unknown as typeof ctx.vault.getWallet;
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      // Each schedule is its own agent, so the per-agent order rate limit
      // never couples schedules regardless of clock moves or request counts.
      c.set("agentScope", c.req.header("x-test-agent") ?? "");
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes({ ...ctx, getRedisClient: () => null }));
  });
  afterEach(() => {
    mock.restore();
  });
  afterAll(async () => {
    delete process.env.STEWARD_PM_TEST_CREDS;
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
      lookup: ReturnType<typeof spyOn>;
      sessionAudit: () => Promise<{ audits: string[]; proxy: string[] }>;
      submit: ReturnType<typeof spyOn>;
    }) => Promise<void>,
  ) {
    const sessionId = `ses_${crypto.randomUUID()}`;
    const key = crypto.randomUUID();
    const agentId = `agent-${crypto.randomUUID()}`;
    await getDb()
      .insert(agents)
      .values({ id: agentId, tenantId, name: agentId, walletAddress: wallet });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "polymarket",
        walletId: wallet,
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "1",
        allowedAssets: [`pm:${TOKEN_ID}`],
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
      app.request("/v1/trade/polymarket/order", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "Idempotency-Key": key,
          "x-test-agent": agentId,
        },
        body: JSON.stringify({ sessionId, tokenId: TOKEN_ID, side: "buy", amount: 10, price: 0.5 }),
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
    // The fence's advisory lock is a trade-sessions concern; keep the route's
    // own SQL on the pool so the venue call is not held inside a transaction.
    spyOn(TradeSessionManager.prototype, "withActiveSubmissionFence").mockImplementation((async (
      input: { tenantId: string; id: string },
      cb: () => Promise<unknown>,
    ) => {
      const active = await new TradeSessionManager().getActive(input.tenantId, input.id);
      return active ? cb() : null;
    }) as never);
    spyOn(PolymarketExecutionAdapter.prototype, "buildSignedOrder").mockResolvedValue({} as never);
    spyOn(PolymarketExecutionAdapter.prototype, "orderIdentity").mockResolvedValue(IDENTITY);
    const entered = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const submit = spyOn(
      PolymarketExecutionAdapter.prototype,
      "submitSignedOrder",
    ).mockImplementation(async () => {
      entered.resolve();
      await resume.promise;
      if (outcome === "throw") throw new Error("socket hang up");
      return {
        venue: "polymarket" as const,
        orderId: "direct",
        status: "matched",
        success: true,
        actualAmount: 20,
        actualPrice: 0.5,
      } as Awaited<ReturnType<PolymarketExecutionAdapter["submitSignedOrder"]>>;
    });
    const lookup = spyOn(PolymarketExecutionAdapter.prototype, "getOrder").mockResolvedValue({
      id: IDENTITY,
      status: "MATCHED",
      size_matched: "20",
      price: "0.5",
    });
    // Every audit and proxy row this session's requests wrote, by action.
    const sessionAudit = async () => ({
      audits: (
        await getDb()
          .select({ action: auditEvents.action })
          .from(auditEvents)
          .where(and(eq(auditEvents.tenantId, tenantId), eq(auditEvents.resourceId, sessionId)))
      )
        .map((r) => r.action)
        .sort(),
      proxy: (
        await getDb()
          .select({ reason: proxyAuditLog.reason, path: proxyAuditLog.targetPath })
          .from(proxyAuditLog)
          .where(eq(proxyAuditLog.tenantId, tenantId))
      )
        .filter((r) => r.path?.includes(sessionId))
        .map((r) => r.reason ?? "")
        .sort(),
    });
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
      await run({ post, row, finish, checkStore, lookup, sessionAudit, submit });
      expect(submit).toHaveBeenCalledTimes(1);
    } finally {
      await finish();
    }
  }

  test("the order POST bound fits inside the refreshed submission lease", () => {
    // No SDK retry exists on postOrder, so one bounded attempt is the total.
    expect(POLYMARKET_POST_ORDER_TIMEOUT_MS).toBeGreaterThan(0);
    expect(POLYMARKET_POST_ORDER_TIMEOUT_MS).toBeLessThan(leaseMs);
  });

  test("lost reconcile returns the stored 200, never the stale pre-lookup response", async () => {
    await inFlight("throw", async ({ post, row, lookup }) => {
      const { id } = await row();
      // The direct request's ambiguous checkpoint is the stale snapshot.
      await getDb()
        .update(tradeOrderRecoveries)
        .set({
          claimedAt: sql`now() - interval '31 seconds'`,
          state: "ambiguous",
          responseEnvelope: { status: 502, body: { ok: false, error: "stale" } },
        })
        .where(eq(tradeOrderRecoveries.id, id));
      // A competing reconciler commits a terminal 200 after this request read
      // the row but before its CAS runs.
      const winner = { status: 200, body: { ok: true, data: { orderId: "winner" } } };
      lookup.mockImplementation(async () => {
        await getDb()
          .update(tradeOrderRecoveries)
          .set({ state: "submitted", responseEnvelope: winner, claimedAt: sql`now()` })
          .where(eq(tradeOrderRecoveries.id, id));
        return { id: IDENTITY, status: "MATCHED", size_matched: "20", price: "0.5" };
      });
      const cas = spyOn(recovery, "checkpointReconciledTradeResult");
      const before = await row();
      const replay = await post();
      expect(replay.status).toBe(200);
      expect(await replay.json()).toEqual(winner.body);
      expect(cas).toHaveBeenCalledTimes(1);
      expect(await cas.mock.results[0].value).toBeNull();
      const after = await row();
      expect(after.responseEnvelope).toEqual(winner);
      expect(after.claimToken).toBe(before.claimToken);
      const audits = await getDb()
        .select()
        .from(auditEvents)
        .where(
          and(eq(auditEvents.tenantId, tenantId), eq(auditEvents.action, "trade.order.submitted")),
        );
      expect(audits.filter((a) => a.metadata?.tradeRecoveryId === id)).toHaveLength(0);
    });
  });

  test("an error-shaped or mismatched lookup after a timeout never publishes a 200", async () => {
    await inFlight("throw", async ({ post, row, finish, lookup, sessionAudit, submit }) => {
      // D times out: the row is ambiguous, its lease released, spend held.
      const direct = await finish();
      expect(direct.status).toBe(502);
      const ambiguous = await row();
      expect(ambiguous.state).toBe("ambiguous");
      const [{ spend }] = await getDb()
        .select({ spend: tradeSessions.dailySpendUsd })
        .from(tradeSessions)
        .where(eq(tradeSessions.id, ambiguous.sessionId));
      expect(Number(spend)).toBe(10);
      const auditBefore = await sessionAudit();
      const unproven: unknown[] = [
        { error: "not found", status: 404 },
        {},
        [{ id: IDENTITY, status: "MATCHED" }],
        { id: `0x${"8".repeat(64)}`, status: "MATCHED" },
        { id: IDENTITY, status: "UNMATCHED" },
        { id: IDENTITY },
      ];
      for (const body of unproven) {
        lookup.mockResolvedValueOnce(body);
        const replay = await post();
        expect(replay.status).toBe(502);
        expect(await replay.json()).toEqual(ambiguous.responseEnvelope?.body);
        expect(await row()).toEqual(ambiguous);
      }
      expect(await sessionAudit()).toEqual(auditBefore);
      // Matching evidence then settles it exactly once, still with one POST.
      const settled = await post();
      expect(settled.status).toBe(200);
      expect(await settled.json()).toMatchObject({ data: { orderId: IDENTITY } });
      expect((await row()).state).toBe("completed");
      expect(submit).toHaveBeenCalledTimes(1);
    });
  });

  for (const outcome of ["throw", "accept"] as const) {
    test(`late D (${outcome}) returns the reconciled 200 without completing idempotency`, async () => {
      await inFlight(outcome, async ({ post, row, finish, checkStore, sessionAudit }) => {
        await getDb()
          .update(tradeOrderRecoveries)
          .set({ claimedAt: sql`now() - interval '31 seconds'` })
          .where(eq(tradeOrderRecoveries.id, (await row()).id));
        const replay = await post();
        expect(replay.status).toBe(200);
        const stored = await row();
        const body = await replay.json();
        expect(body).toMatchObject({ data: { orderId: IDENTITY, status: "matched" } });
        expect(stored.responseEnvelope?.body).toEqual(body);
        const before = await sessionAudit();
        expect(before.audits).toContain("trade.order.submitted");
        const direct = await finish();
        expect(direct.status).toBe(200);
        expect(await direct.json()).toEqual(body);
        expect(await checkStore()).toEqual({ inProgress: true });
        expect(await row()).toEqual(stored);
        // The loser writes nothing: no cancel diagnostic contradicting R's
        // submitted order, and no second submitted audit or proxy row.
        const after = await sessionAudit();
        expect(after).toEqual(before);
        expect(after.audits).not.toContain("trade.order.canceled");
      });
    });

    test(`D (${outcome}) losing to an unresolved token returns 409 without completing idempotency`, async () => {
      await inFlight(outcome, async ({ row, finish, checkStore, sessionAudit }) => {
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
        const auditBefore = await sessionAudit();
        const direct = await finish();
        expect(direct.status).toBe(409);
        expect(direct.headers.get("Retry-After")).toBe("1");
        expect(await checkStore()).toEqual({ inProgress: true });
        expect(await row()).toEqual(before);
        expect(await sessionAudit()).toEqual(auditBefore);
      });
    });
  }
});
