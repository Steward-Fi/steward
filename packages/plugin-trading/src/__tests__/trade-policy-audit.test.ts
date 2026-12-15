import { afterAll, beforeAll, describe, expect, it, mock, setDefaultTimeout } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  agents,
  agentWallets,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  tradeSessions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";

setDefaultTimeout(30000);

const auditHmacKey = "trade-policy-audit-test-audit-hmac-key-0123456789abcdef";

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_AUDIT_HMAC_KEY ??= auditHmacKey;
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
});

const originalFetch = globalThis.fetch;

afterAll(async () => {
  mock.restore();
  globalThis.fetch = originalFetch;
  await closeDb();
  delete process.env.STEWARD_AUDIT_HMAC_KEY;
  // The audit HMAC key is memoized process-wide. Drop it with the env var so a
  // later test file in the same bun process does not sign or verify its audit
  // chain with this file's key.
  __resetAuditHmacKeyCacheForTests();
});

describe("trade policy audit", () => {
  it("binds Hyperliquid sessions to the agent venue wallet instead of caller-supplied metadata", async () => {
    const tenantId = `tenant-trade-wallet-${Date.now()}`;
    const agentId = `agent-trade-wallet-${Date.now()}`;
    const realWallet = "0x00000000000000000000000000000000000000aa";
    const spoofedWallet = "0x00000000000000000000000000000000000000bb";

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Wallet Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Wallet Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb().insert(agentWallets).values({
      agentId,
      chainFamily: "evm",
      venue: "hyperliquid",
      address: realWallet,
    });

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: null;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", null);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "admin");
      c.set("sessionMfaVerifiedAt", Date.now());
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentId,
        venue: "hyperliquid",
        walletAddress: spoofedWallet,
        dailyCap: 100,
        perOrderCap: 50,
        leverageCap: 2,
        allowedAssets: ["BTC"],
      }),
    });

    expect(res.status).toBe(201);
    const created = (await res.json()) as { data: { sessionId: string } };
    const [session] = await getDb()
      .select()
      .from(tradeSessions)
      .where(eq(tradeSessions.id, created.data.sessionId));
    expect(session?.walletId).toBe(realWallet);
    expect(session?.walletId).not.toBe(spoofedWallet);
  });

  it("rejects out-of-policy Hyperliquid orders before submission and writes audit", async () => {
    const tenantId = `tenant-trade-policy-${Date.now()}`;
    const agentId = `agent-trade-policy-${Date.now()}`;
    const sessionId = `ses_${crypto.randomUUID()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Policy Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Policy Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: "0x0000000000000000000000000000000000000001",
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "2",
        allowedAssets: ["BTC", "ETH"],
        expiresAt: new Date(Date.now() + 60_000),
      });

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        sessionId,
        asset: "ETH",
        side: "buy",
        size: 1,
        limitPx: 200,
        leverage: 3,
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      code: "policy-violation",
      reason: "leverage-cap: leverage 3 exceeds cap 2",
    });

    const rows = await getDb()
      .select()
      .from(auditEvents)
      .where(eq(auditEvents.action, "trade.order.policy-rejected"));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ tenantId, actorId: agentId, requestId: sessionId });
    expect(rows[0]?.metadata).toMatchObject({
      sessionId,
      reason: "leverage-cap: leverage 3 exceeds cap 2",
      correlationId: sessionId,
    });
  });

  it("uses live mids for sell-order notional so low limits cannot bypass caps", async () => {
    const tenantId = `tenant-trade-notional-${Date.now()}`;
    const agentId = `agent-trade-notional-${Date.now()}`;
    const sessionId = `ses_${crypto.randomUUID()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Notional Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Notional Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: "0x0000000000000000000000000000000000000001",
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "2",
        allowedAssets: ["BTC", "ETH"],
        expiresAt: new Date(Date.now() + 60_000),
      });

    globalThis.fetch = mock(async () => {
      return new Response(JSON.stringify({ BTC: "60000", ETH: "3000" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        sessionId,
        asset: "BTC",
        side: "sell",
        size: 1,
        limitPx: 1,
        leverage: 1,
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      code: "policy-violation",
      reason: "per-order-cap: order $60000 exceeds cap $50",
    });
  });

  it("SEC-114: sizes market orders (no limitPx) against caps instead of rejecting a zero estimate", async () => {
    const tenantId = `tenant-trade-mkt-${Date.now()}`;
    const agentId = `agent-trade-mkt-${Date.now()}`;
    const sessionId = `ses_${crypto.randomUUID()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Market Order Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Market Order Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: "0x0000000000000000000000000000000000000001",
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100000",
        perOrderCapUsd: "50",
        leverageCap: "2",
        allowedAssets: ["BTC", "ETH"],
        expiresAt: new Date(Date.now() + 60_000),
      });

    globalThis.fetch = mock(async (_input: unknown, init?: RequestInit) => {
      const venueCall = JSON.parse(String(init?.body ?? "{}")) as { type?: string };
      if (venueCall.type === "l2Book") {
        return new Response(
          JSON.stringify({ levels: [[{ px: "59000", sz: "1" }], [{ px: "60000", sz: "1" }]] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ BTC: "60000", ETH: "3000" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    // No limitPx: the preliminary check must not reject on a zero USD estimate
    // ("estimated order USD is required"); the order is sized from the live book
    // (60000 ask * 1.005 marketable markup = 60300) and the real cap verdict
    // applies.
    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        sessionId,
        asset: "BTC",
        side: "buy",
        size: 1,
        leverage: 1,
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      code: "policy-violation",
      reason: "per-order-cap: order $60300 exceeds cap $50",
    });
  });

  it("SEC-114: market orders (no limitPx) are still pre-checked for venue/asset/leverage", async () => {
    const tenantId = `tenant-trade-mktlev-${Date.now()}`;
    const agentId = `agent-trade-mktlev-${Date.now()}`;
    const sessionId = `ses_${crypto.randomUUID()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Market Leverage Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Market Leverage Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: "0x0000000000000000000000000000000000000001",
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "2",
        allowedAssets: ["BTC", "ETH"],
        expiresAt: new Date(Date.now() + 60_000),
      });

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        sessionId,
        asset: "ETH",
        side: "buy",
        size: 1,
        leverage: 3,
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      code: "policy-violation",
      reason: "leverage-cap: leverage 3 exceeds cap 2",
    });
  });

  it("rejects non-decimal Hyperliquid prices before policy reservation", async () => {
    const tenantId = `tenant-trade-price-${Date.now()}`;
    const agentId = `agent-trade-price-${Date.now()}`;
    const sessionId = `ses_${crypto.randomUUID()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Price Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Price Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb()
      .insert(tradeSessions)
      .values({
        id: sessionId,
        tenantId,
        agentId,
        venue: "hyperliquid",
        walletId: "0x0000000000000000000000000000000000000001",
        status: "active",
        dailySpendUsd: "0",
        dailyCapUsd: "100",
        perOrderCapUsd: "50",
        leverageCap: "2",
        allowedAssets: ["BTC"],
        expiresAt: new Date(Date.now() + 60_000),
      });

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent-token");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        sessionId,
        asset: "BTC",
        side: "buy",
        size: 1,
        limitPx: "0x1",
        leverage: 1,
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      ok: false,
      error: "limitPx must be a positive finite price",
    });

    const [session] = await getDb()
      .select()
      .from(tradeSessions)
      .where(eq(tradeSessions.id, sessionId));
    expect(Number(session?.dailySpendUsd)).toBe(0);
  });

  it("requires tenant-level auth for unscoped trade session management", async () => {
    const tenantId = `tenant-trade-member-${Date.now()}`;
    const agentId = `agent-trade-member-${Date.now()}`;

    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Trade Member Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${crypto.randomUUID().replace(/-/g, "").slice(0, 40).padEnd(40, "0")}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Trade Member Test Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: null;
        authType: string;
        tenantRole: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", null);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "member");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentId,
        venue: "hyperliquid",
        dailyCap: 100,
        perOrderCap: 50,
        leverageCap: 2,
        allowedAssets: ["BTC"],
      }),
    });

    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toContain("insufficient access");
  });

  it("rolls back the session row when the required completion audit fails", async () => {
    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const tenantId = `tenant-session-audit-rollback-${Date.now()}`;
    const agentId = `agent-session-audit-rollback-${Date.now()}`;
    const walletAddress = "0x0000000000000000000000000000000000000a11";
    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Session audit rollback",
        apiKeyHash: `hash-${tenantId}`,
      });
    await getDb().insert(agents).values({
      id: agentId,
      tenantId,
      name: "Session audit rollback agent",
      walletAddress,
    });
    await getDb().insert(agentWallets).values({
      agentId,
      chainFamily: "evm",
      venue: "hyperliquid",
      address: walletAddress,
    });

    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const ctx = testCtx();
    const realAuditedTransaction = ctx.withTenantAuditedTransaction;
    ctx.withTenantAuditedTransaction = (targetTenantId, fn) =>
      realAuditedTransaction(targetTenantId, (tx, append) =>
        fn(tx, async (event) => {
          if (event.action === "trade.session.created") {
            throw new Error("forced required completion audit failure");
          }
          return append(event);
        }),
      );
    const app = new Hono();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", null);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "admin");
      c.set("sessionMfaVerifiedAt", Date.now());
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(ctx));
    const response = await app.request("/v1/trade/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentId,
        venue: "hyperliquid",
        dailyCap: 100,
        perOrderCap: 50,
        leverageCap: 2,
        allowedAssets: ["BTC"],
      }),
    });
    expect(response.status).toBe(500);
    expect(
      await getDb().select().from(tradeSessions).where(eq(tradeSessions.agentId, agentId)),
    ).toHaveLength(0);
    expect(
      await getDb()
        .select()
        .from(auditEvents)
        .where(
          and(eq(auditEvents.tenantId, tenantId), eq(auditEvents.action, "trade.session.created")),
        ),
    ).toHaveLength(0);
  });

  it("requires idempotency keys for trade order submission", async () => {
    const tenantId = `tenant-trade-idempotency-${Date.now()}`;
    const agentId = `agent-trade-idempotency-${Date.now()}`;

    process.env.STEWARD_MASTER_PASSWORD ??= "test-master-password";
    const { createTradeRoutes } = await import("../routes/trade");
    const { testCtx } = await import("./_ctx");
    const app = new Hono<{
      Variables: {
        tenantId: string;
        agentScope: string;
        authType: string;
      };
    }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent-token");
      await next();
    });
    app.route("/v1/trade", createTradeRoutes(testCtx()));

    const res = await app.request("/v1/trade/hyperliquid/order", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sessionId: "session-without-idempotency",
        asset: "BTC",
        side: "buy",
        size: 1,
        limitPx: 100,
        leverage: 1,
      }),
    });

    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toContain("Idempotency-Key");
  });
});
