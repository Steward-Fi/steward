/**
 * #765 slice A: transport-boundary classification of Hyperliquid order results
 * (design D1) and identity-proving lookup evidence (design D1b).
 *
 * The real POST /v1/trade/hyperliquid/order route runs against in-memory PGLite
 * and the real TradeSessionManager. The venue is reached through the real
 * HyperliquidAdapter (signOrder, submitOrder, getOrderStatus) over a stubbed
 * `fetch` that returns raw Hyperliquid bodies. There is no submitOrder spy, so
 * the normalizer and the route classification are both exercised.
 *
 * Two infrastructure seams are stubbed, as in trade-venue-submit-fence.test.ts:
 * the vault's typed-data signature (no key material) and the submission fence's
 * transaction shell (single-connection PGLite would deadlock on it).
 */
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  setDefaultTimeout,
  spyOn,
} from "bun:test";
import {
  agents,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  tradeOrderRecoveries,
  tradeSessions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { TradeSessionManager } from "@stwd/trade-sessions";
import { Vault } from "@stwd/vault";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import {
  drainTradeRecoveryAudit,
  EFFECT_LEASE_MS,
  hyperliquidOrderStatusEvidence,
  refreshTradeRecovery,
} from "../routes/trade-recovery";
import type { AppVariables } from "../services/context";

setDefaultTimeout(30000);

const SIZE_USD = 10;
const ORDER_BODY = { asset: "BTC", side: "buy", size: 1, limitPx: 10, leverage: 1 };
const WALLET = "0x0000000000000000000000000000000000000001";

const okOrder = (statuses: unknown[]) => ({
  status: "ok",
  response: { type: "order", data: { statuses } },
});

/** Raw `/exchange` bodies (documented Hyperliquid order response shapes). */
const RAW = {
  bareErr: { status: "err", response: "Order could not be processed" },
  rejected: okOrder([{ error: "Insufficient margin to place order." }]),
  emptyStatus: okOrder([{}]),
  contradictory: okOrder([
    { error: "Order failed", filled: { oid: 9103, totalSz: "1", avgPx: "10" } },
  ]),
  filled: okOrder([{ filled: { oid: 9101, totalSz: "1", avgPx: "10" } }]),
  resting: okOrder([{ resting: { oid: 9102 } }]),
} as const;

/** Raw `orderStatus` info body for a filled order (`order.order` carries cloid). */
function lookupBody(details: Record<string, unknown>, status = "filled") {
  return {
    status: "order",
    order: {
      order: { coin: "BTC", side: "B", limitPx: "10", oid: 9201, origSz: "1", sz: "0", ...details },
      status,
      statusTimestamp: 1_700_000_000_000,
    },
  };
}

let exchangeBody: unknown = RAW.filled;
let exchangeStatus = 200;
let lookup: unknown = null;
const calls: string[] = [];
let fetchSpy: ReturnType<typeof spyOn> | undefined;
let fenceSpy: ReturnType<typeof spyOn> | undefined;
let vaultSpy: ReturnType<typeof spyOn> | undefined;
let tradeRoutes: Hono;

function installFetch() {
  fetchSpy = spyOn(globalThis, "fetch").mockImplementation((async (
    input: string | URL | Request,
    init?: RequestInit,
  ) => {
    const url = String(input instanceof Request ? input.url : input);
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.endsWith("/exchange")) {
      calls.push("exchange");
      return new Response(JSON.stringify(exchangeBody), { status: exchangeStatus });
    }
    if (url.endsWith("/info") && body.type === "orderStatus") {
      calls.push("orderStatus");
      return new Response(JSON.stringify(lookup), { status: 200 });
    }
    calls.push(`info:${String(body.type)}`);
    return new Response(JSON.stringify(null), { status: 500 });
  }) as never);
}

async function seedSession(initialSpendUsd = "0") {
  const suffix = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const tenantId = `hl-class-tenant-${suffix}`;
  const agentId = `hl-class-agent-${suffix}`;
  const sessionId = `ses_${crypto.randomUUID()}`;
  await getDb()
    .insert(tenants)
    .values({ id: tenantId, name: "HL Class Tenant", apiKeyHash: `hash-${tenantId}` });
  await getDb()
    .insert(agents)
    .values({ id: agentId, tenantId, name: "HL Class Agent", walletAddress: WALLET });
  await getDb()
    .insert(tradeSessions)
    .values({
      id: sessionId,
      tenantId,
      agentId,
      venue: "hyperliquid",
      walletId: WALLET,
      status: "active",
      dailySpendUsd: initialSpendUsd,
      dailyCapUsd: "100",
      perOrderCapUsd: "50",
      leverageCap: "5",
      allowedAssets: ["BTC"],
      expiresAt: new Date(Date.now() + 60_000),
    });
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    c.set("tenantId", tenantId);
    c.set("agentScope", agentId);
    c.set("authType", "agent");
    await next();
  });
  app.route("/v1/trade", tradeRoutes);
  return { tenantId, agentId, sessionId, app };
}

function post(app: Hono, sessionId: string, key: string) {
  return app.request("/v1/trade/hyperliquid/order", {
    method: "POST",
    headers: { "content-type": "application/json", "Idempotency-Key": key },
    body: JSON.stringify({ sessionId, ...ORDER_BODY }),
  });
}

async function spendOf(sessionId: string) {
  const [row] = await getDb()
    .select({ spent: tradeSessions.dailySpendUsd })
    .from(tradeSessions)
    .where(eq(tradeSessions.id, sessionId));
  return Number(row.spent);
}

async function audits(tenantId: string, action: string) {
  const rows = await getDb()
    .select({ seq: auditEvents.seq })
    .from(auditEvents)
    .where(and(eq(auditEvents.tenantId, tenantId), eq(auditEvents.action, action)));
  return rows.length;
}

async function recoveryOf(tenantId: string) {
  const rows = await getDb()
    .select()
    .from(tradeOrderRecoveries)
    .where(eq(tradeOrderRecoveries.tenantId, tenantId));
  expect(rows).toHaveLength(1);
  return rows[0]!;
}

/** The audit drain (what the recovery sweeper runs) on the row as it stands. */
async function drainDelivers(tenantId: string): Promise<boolean> {
  const row = await recoveryOf(tenantId);
  return drainTradeRecoveryAudit(getDb(), {
    row,
    writeAuditEvent: async () => {
      throw new Error("the drain must not sign anything for this row");
    },
    details: { venue: "hyperliquid" },
  });
}

describe("Hyperliquid order results classified at the transport boundary", () => {
  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD ??= "hl-class-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY ??= "hl-transport-classification-audit-hmac-key-0123456789";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    fenceSpy = spyOn(TradeSessionManager.prototype, "withActiveSubmissionFence").mockImplementation(
      (async (_input, cb) => cb(undefined)) as never,
    );
    vaultSpy = spyOn(Vault.prototype, "signTypedData").mockResolvedValue(`0x${"1".repeat(128)}1b`);
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    tradeRoutes = createTradeRoutes(testCtx());
  });

  afterAll(async () => {
    fenceSpy?.mockRestore();
    vaultSpy?.mockRestore();
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
  });

  afterEach(() => {
    fetchSpy?.mockRestore();
    fetchSpy = undefined;
    calls.length = 0;
    lookup = null;
    exchangeStatus = 200;
  });

  it("bare HTTP 200 {status:'err'} is ambiguous: 502, spend held, no submitted audit", async () => {
    const { tenantId, sessionId, app } = await seedSession();
    installFetch();
    exchangeBody = RAW.bareErr;
    // D7: the actual /exchange timeout must fit inside the refreshed lease.
    const timeout = spyOn(AbortSignal, "timeout");
    let res: Response;
    try {
      res = await post(app, sessionId, crypto.randomUUID());
      const exchange = fetchSpy?.mock.calls.find(([url]) => String(url).endsWith("/exchange"));
      const signal = exchange?.[1]?.signal;
      expect(signal).toBeInstanceOf(AbortSignal);
      const index = timeout.mock.results.findIndex((result) => result.value === signal);
      expect(index).toBeGreaterThanOrEqual(0);
      const [ms] = timeout.mock.calls[index];
      expect(ms).toBeGreaterThan(0);
      expect(ms).toBeLessThan(EFFECT_LEASE_MS);
    } finally {
      timeout.mockRestore();
    }
    expect(res.status).toBe(502);
    expect(((await res.json()) as { error?: string }).error).toBe(
      "Trade submission status unknown",
    );
    expect(calls.filter((c) => c === "exchange")).toHaveLength(1);
    const row = await recoveryOf(tenantId);
    expect(row.state).toBe("ambiguous");
    expect(await spendOf(sessionId)).toBe(SIZE_USD);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
    expect(await audits(tenantId, "trade.order.canceled")).toBe(0);
    expect(await drainDelivers(tenantId)).toBe(false);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
    expect((await recoveryOf(tenantId)).state).toBe("ambiguous");
  });

  it("documented per-order error is a definitive rejection: 400, spend released once, canceled", async () => {
    // Unrelated prior spend: releaseSpend clamps at zero, so only a nonzero
    // starting ledger distinguishes one release from two.
    const PRIOR_SPEND = 30;
    const { tenantId, sessionId, app } = await seedSession(String(PRIOR_SPEND));
    installFetch();
    exchangeBody = RAW.rejected;
    const key = crypto.randomUUID();
    const res = await post(app, sessionId, key);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error?: string }).error).toBe(
      "Insufficient margin to place order.",
    );
    expect((await recoveryOf(tenantId)).state).toBe("rejected");
    expect(await spendOf(sessionId)).toBe(PRIOR_SPEND);
    expect(await audits(tenantId, "trade.order.canceled")).toBe(1);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
    // Replay returns the stored rejection without a second venue call or release.
    const replay = await post(app, sessionId, key);
    expect(replay.status).toBe(400);
    expect(calls.filter((c) => c === "exchange")).toHaveLength(1);
    expect(await spendOf(sessionId)).toBe(PRIOR_SPEND);
    expect(await audits(tenantId, "trade.order.canceled")).toBe(1);
  });

  it("contradictory status (error plus filled) is ambiguous: 502, spend held, no audits", async () => {
    const { tenantId, sessionId, app } = await seedSession();
    installFetch();
    exchangeBody = RAW.contradictory;
    const res = await post(app, sessionId, crypto.randomUUID());
    expect(res.status).toBe(502);
    expect((await recoveryOf(tenantId)).state).toBe("ambiguous");
    expect(await spendOf(sessionId)).toBe(SIZE_USD);
    expect(await audits(tenantId, "trade.order.canceled")).toBe(0);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
    expect(await drainDelivers(tenantId)).toBe(false);
  });

  it("ok with an empty status object is ambiguous: 502, spend held", async () => {
    const { tenantId, sessionId, app } = await seedSession();
    installFetch();
    exchangeBody = RAW.emptyStatus;
    const res = await post(app, sessionId, crypto.randomUUID());
    expect(res.status).toBe(502);
    expect((await recoveryOf(tenantId)).state).toBe("ambiguous");
    expect(await spendOf(sessionId)).toBe(SIZE_USD);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
    expect(await drainDelivers(tenantId)).toBe(false);
  });

  it("filled is accepted: 200, spend kept, one submitted audit", async () => {
    const { tenantId, sessionId, app } = await seedSession();
    installFetch();
    exchangeBody = RAW.filled;
    const res = await post(app, sessionId, crypto.randomUUID());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { status: string; orderId: string } };
    expect(body.data).toMatchObject({ status: "filled", orderId: "9101" });
    expect((await recoveryOf(tenantId)).state).toBe("completed");
    expect(await spendOf(sessionId)).toBe(SIZE_USD);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(1);
  });

  it("resting is accepted: 200, spend kept, one submitted audit", async () => {
    const { tenantId, sessionId, app } = await seedSession();
    installFetch();
    exchangeBody = RAW.resting;
    const res = await post(app, sessionId, crypto.randomUUID());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { status: string; orderId: string } };
    expect(body.data).toMatchObject({ status: "resting", orderId: "9102" });
    expect((await recoveryOf(tenantId)).state).toBe("completed");
    expect(await spendOf(sessionId)).toBe(SIZE_USD);
    expect(await audits(tenantId, "trade.order.submitted")).toBe(1);
  });

  describe("replay lookup must prove the order's cloid", () => {
    async function ambiguousOrder() {
      const seeded = await seedSession();
      installFetch();
      // A transport failure (non-2xx) leaves the row ambiguous independently
      // of the D1 classification, so these cases isolate the D1b lookup check.
      exchangeStatus = 502;
      exchangeBody = { error: "bad gateway" };
      const key = crypto.randomUUID();
      expect((await post(seeded.app, seeded.sessionId, key)).status).toBe(502);
      const row = await recoveryOf(seeded.tenantId);
      expect(row.state).toBe("ambiguous");
      expect(row.venueIdentity).toMatch(/^0x[0-9a-f]{32}$/);
      return { ...seeded, key, cloid: row.venueIdentity! };
    }

    for (const [name, details] of [
      ["missing", {}],
      ["null", { cloid: null }],
      ["mismatched", { cloid: `0x${"f".repeat(32)}` }],
    ] as const) {
      it(`cloid ${name}: no checkpoint, no audit, row stays ambiguous`, async () => {
        const { tenantId, sessionId, app, key } = await ambiguousOrder();
        lookup = lookupBody(details);
        exchangeStatus = 200;
        const replay = await post(app, sessionId, key);
        expect(calls).toContain("orderStatus");
        expect(replay.status).toBe(502);
        const row = await recoveryOf(tenantId);
        expect(row.state).toBe("ambiguous");
        expect(row.venueResult).toBeNull();
        expect(await spendOf(sessionId)).toBe(SIZE_USD);
        expect(await audits(tenantId, "trade.order.submitted")).toBe(0);
      });
    }

    it("case-normalized matching cloid is accepted and checkpointed once", async () => {
      const { tenantId, sessionId, app, key, cloid } = await ambiguousOrder();
      lookup = lookupBody({ cloid: cloid.toUpperCase().replace("0X", "0x") });
      exchangeStatus = 200;
      const replay = await post(app, sessionId, key);
      expect(replay.status).toBe(200);
      const body = (await replay.json()) as { data: { status: string; orderId: string } };
      expect(body.data).toMatchObject({ status: "filled", orderId: "9201" });
      const row = await refreshTradeRecovery(getDb(), (await recoveryOf(tenantId)).id);
      // Only the checkpoint winner holds the token for the inline drain.
      expect(row.state).toBe("completed");
      expect(row.auditDeliveredAt).not.toBeNull();
      expect(await audits(tenantId, "trade.order.submitted")).toBe(1);
      expect(row.venueResult).toMatchObject({ status: "order" });
      expect(await spendOf(sessionId)).toBe(SIZE_USD);
      // A second replay serves the stored 200 without another lookup checkpoint.
      const again = await post(app, sessionId, key);
      expect(again.status).toBe(200);
      expect(await audits(tenantId, "trade.order.submitted")).toBe(1);
      expect(await spendOf(sessionId)).toBe(SIZE_USD);
    });
  });
});

describe("hyperliquidOrderStatusEvidence identity", () => {
  const cloid = `0x${"a1".repeat(16)}`;
  const evidence = (details: Record<string, unknown>, status = "filled") =>
    hyperliquidOrderStatusEvidence(lookupBody(details, status), cloid);

  it("returns null when the cloid is missing, null, mismatched or not a string", () => {
    expect(evidence({})).toBeNull();
    expect(evidence({ cloid: null })).toBeNull();
    expect(evidence({ cloid: `0x${"f".repeat(32)}` })).toBeNull();
    expect(evidence({ cloid: "" })).toBeNull();
    expect(evidence({ cloid: 42 })).toBeNull();
    expect(evidence({}, "rejected")).toBeNull();
    expect(evidence({ cloid: null }, "open")).toBeNull();
  });

  it("accepts a case-normalized matching cloid", () => {
    expect(evidence({ cloid: cloid.toUpperCase().replace("0X", "0x") })).toEqual({
      kind: "accepted",
      orderId: "9201",
      status: "filled",
      filledQty: 1,
      avgPrice: 0,
    });
    expect(evidence({ cloid }, "perpMarginRejected")).toEqual({
      kind: "rejected",
      orderId: "9201",
      status: "perpMarginRejected",
    });
  });

  it("uses the client identity as the order id only for display when no oid is reported", () => {
    expect(evidence({ cloid, oid: undefined }, "open")).toMatchObject({
      kind: "accepted",
      orderId: cloid,
    });
  });

  it("returns null for malformed shapes and unclassified states", () => {
    expect(hyperliquidOrderStatusEvidence({ status: "unknownOid" }, cloid)).toBeNull();
    expect(
      hyperliquidOrderStatusEvidence({ status: "order", order: { status: "open" } }, cloid),
    ).toBeNull();
    expect(evidence({ cloid }, "somethingNew")).toBeNull();
  });
});
