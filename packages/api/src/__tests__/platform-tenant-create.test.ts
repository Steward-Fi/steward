import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import {
  agents,
  auditEvents,
  closeDb,
  encryptedChainKeys,
  encryptedKeys,
  getDb,
  refreshTokens,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq, or, sql } from "drizzle-orm";
import { Hono } from "hono";

const PLATFORM_KEY = "platform-tenant-create-key";
const TENANT_ID = "platform-tenant-create-tenant";
setDefaultTimeout(30_000);

describe("platform tenant creation", () => {
  let platformRoutes: Awaited<typeof import("../routes/platform")>["platformRoutes"];
  let mountedPlatformApp: Hono;

  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "platform-tenant-create-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY = "platform-tenant-create-audit-key-with-enough-bytes";
    process.env.STEWARD_PLATFORM_KEYS = PLATFORM_KEY;
    process.env.STEWARD_PLATFORM_KEY_SCOPES = JSON.stringify({
      [PLATFORM_KEY]: [
        "platform:read",
        "platform:write",
        "platform:tenant:create",
        "platform:agent:create",
        "platform:tenant:delete",
        "platform:tenant-policy:write",
      ],
    });

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });

    ({ platformRoutes } = await import("../routes/platform"));
    mountedPlatformApp = new Hono();
    mountedPlatformApp.route("/platform", platformRoutes);
  });

  afterAll(async () => {
    await getDb()
      .delete(tenants)
      .where(eq(tenants.id, TENANT_ID))
      .catch(() => {});
    await getDb()
      .delete(tenants)
      .where(eq(tenants.id, `${TENANT_ID}-policies`))
      .catch(() => {});
    await getDb()
      .delete(tenants)
      .where(eq(tenants.id, `${TENANT_ID}-batch`))
      .catch(() => {});
    await closeDb();
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_AUDIT_HMAC_KEY;
    delete process.env.STEWARD_PLATFORM_KEYS;
    delete process.env.STEWARD_PLATFORM_KEY_SCOPES;
  });

  it("returns the one-time API key but not its verifier hash", async () => {
    const response = await platformRoutes.request("/tenants", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Steward-Platform-Key": PLATFORM_KEY,
      },
      body: JSON.stringify({ id: TENANT_ID, name: "Platform Tenant Create" }),
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as {
      ok: boolean;
      data: { apiKey: string; apiKeyHash?: string };
    };
    expect(body.ok).toBe(true);
    expect(body.data.apiKey).toStartWith("stw_");
    expect(body.data.apiKeyHash).toBeUndefined();
  });

  it("rejects reserved identity tenant ids", async () => {
    const response = await platformRoutes.request("/tenants", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Steward-Platform-Key": PLATFORM_KEY,
      },
      body: JSON.stringify({
        id: "eth:0x0000000000000000000000000000000000000001",
        name: "Reserved Identity Tenant",
      }),
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      ok: false,
      error: expect.stringContaining("reserved"),
    });
  });

  it("rejects tenant default policies instead of acknowledging unenforced policy state", async () => {
    const auditRowsBefore = await getDb()
      .select({ id: auditEvents.id, action: auditEvents.action })
      .from(auditEvents)
      .where(eq(auditEvents.tenantId, `${TENANT_ID}-policies`));

    const createResponse = await mountedPlatformApp.request("/platform/tenants", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Steward-Platform-Key": PLATFORM_KEY,
      },
      body: JSON.stringify({
        id: `${TENANT_ID}-policies`,
        name: "Platform Tenant Policies",
        defaultPolicies: [
          { id: "limit", type: "spending-limit", enabled: true, config: { dailyLimit: "1" } },
        ],
      }),
    });

    expect(createResponse.status).toBe(410);
    await expect(createResponse.json()).resolves.toEqual({
      ok: false,
      error:
        "defaultPolicies are retired because process-local tenant policy state is not durable; use /policies and durable per-agent policy assignments instead",
    });
    expect(
      await getDb()
        .select()
        .from(tenants)
        .where(eq(tenants.id, `${TENANT_ID}-policies`)),
    ).toHaveLength(0);
    expect(
      await getDb()
        .select({ id: auditEvents.id, action: auditEvents.action })
        .from(auditEvents)
        .where(eq(auditEvents.tenantId, `${TENANT_ID}-policies`)),
    ).toEqual(auditRowsBefore);

    await getDb()
      .insert(tenants)
      .values({
        id: `${TENANT_ID}-policies`,
        name: "Platform Tenant Policies",
        apiKeyHash: `${TENANT_ID}-policies-hash`,
      });

    const putResponse = await platformRoutes.request(`/tenants/${TENANT_ID}-policies/policies`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "X-Steward-Platform-Key": PLATFORM_KEY,
      },
      body: JSON.stringify([
        { id: "limit", type: "spending-limit", enabled: true, config: { dailyLimit: "1" } },
      ]),
    });

    expect(putResponse.status).toBe(410);
    await expect(putResponse.json()).resolves.toEqual({
      ok: false,
      error:
        "defaultPolicies are retired because process-local tenant policy state is not durable; use /policies and durable per-agent policy assignments instead",
    });
  });

  it("deletes tenant-scoped refresh tokens when deleting a tenant", async () => {
    const tenantId = `${TENANT_ID}-delete`;
    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Platform Tenant Delete",
        apiKeyHash: `${tenantId}-hash`,
      });
    await getDb()
      .insert(agents)
      .values({
        id: `${tenantId}-agent`,
        tenantId,
        name: "Delete Agent",
        walletAddress: "0x0000000000000000000000000000000000000001",
      });
    await getDb()
      .insert(users)
      .values({
        id: "00000000-0000-0000-0000-000000000001",
        email: "tenant-delete-refresh@example.test",
      })
      .onConflictDoNothing();
    await getDb()
      .insert(refreshTokens)
      .values({
        id: `${tenantId}-refresh`,
        userId: "00000000-0000-0000-0000-000000000001",
        tenantId,
        tokenHash: "stale-refresh-hash",
        expiresAt: new Date(Date.now() + 60_000),
      });

    const response = await platformRoutes.request(`/tenants/${tenantId}`, {
      method: "DELETE",
      headers: { "X-Steward-Platform-Key": PLATFORM_KEY },
    });

    expect(response.status).toBe(200);
    const remaining = await getDb()
      .select({ id: refreshTokens.id })
      .from(refreshTokens)
      .where(eq(refreshTokens.tenantId, tenantId));
    expect(remaining).toEqual([]);
  });

  for (const [kind, protectedAgent] of [
    ["personal", false],
    ["personal", true],
    ["ordinary", false],
    ["ordinary", true],
  ] as const) {
    it(`${kind} deletion ${protectedAgent ? "refuses a protected" : "deletes an eligible"} agent and tenant`, async () => {
      const userId = crypto.randomUUID();
      const tenantId = `${kind}-${userId}`;
      const db = getDb();
      await db.transaction(async (tx) => {
        await tx.insert(users).values({ id: userId, email: `${userId}@example.test` });
        await tx.insert(tenants).values({ id: tenantId, name: kind, apiKeyHash: tenantId });
        await tx.insert(userTenants).values({ tenantId, userId, role: "owner" });
        await tx.insert(agents).values({
          id: userId,
          tenantId,
          name: "Signer",
          walletAddress: "0x0000000000000000000000000000000000000001",
          isProtected: protectedAgent,
          protectedConfig: protectedAgent
            ? {
                version: 1,
                pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
                officerUserIds: [userId],
                requiredApprovals: 1,
                reviewDigestPolicy: "required",
              }
            : null,
        });
        const key = { agentId: userId, ciphertext: "fixture", iv: "iv", tag: "tag", salt: "salt" };
        await tx.insert(encryptedKeys).values(key);
        await tx.insert(encryptedChainKeys).values({ ...key, chainFamily: "evm" });
        await tx.insert(refreshTokens).values({
          id: userId,
          userId,
          tenantId,
          tokenHash: userId,
          expiresAt: new Date(Date.now() + 60_000),
        });
      });
      const response = await mountedPlatformApp.request(`/platform/tenants/${tenantId}`, {
        method: "DELETE",
        headers: { "X-Steward-Platform-Key": PLATFORM_KEY },
      });
      expect(response.status).toBe(protectedAgent ? 403 : 200);
      const body = (await response.json()) as { ok: boolean; code?: string; error?: string };
      expect(body).toEqual(
        protectedAgent
          ? {
              ok: false,
              code: "PROTECTED_AGENT_IMMUTABLE",
              error: "Tenant owns a protected signer agent and cannot be deleted",
            }
          : { ok: true },
      );
      for (const rows of [
        await db.select().from(tenants).where(eq(tenants.id, tenantId)),
        await db.select().from(agents).where(eq(agents.tenantId, tenantId)),
        await db.select().from(userTenants).where(eq(userTenants.tenantId, tenantId)),
        await db.select().from(refreshTokens).where(eq(refreshTokens.tenantId, tenantId)),
        await db.select().from(encryptedKeys).where(eq(encryptedKeys.agentId, userId)),
        await db.select().from(encryptedChainKeys).where(eq(encryptedChainKeys.agentId, userId)),
      ])
        expect(rows).toHaveLength(protectedAgent ? 1 : 0);
      if (protectedAgent)
        expect(
          await db
            .select()
            .from(auditEvents)
            .where(or(eq(auditEvents.resourceId, tenantId), eq(auditEvents.tenantId, tenantId))),
        ).toHaveLength(0);
    });
  }

  it("rejects invalid batch applyPolicies before creating agents", async () => {
    const tenantId = `${TENANT_ID}-batch`;
    const agentId = `${tenantId}-agent`;
    await getDb()
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Platform Tenant Batch",
        apiKeyHash: `${tenantId}-hash`,
      });

    const response = await platformRoutes.request(`/tenants/${tenantId}/agents/batch`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Steward-Platform-Key": PLATFORM_KEY,
      },
      body: JSON.stringify({
        agents: [{ id: agentId, name: "Batch Agent" }],
        applyPolicies: [{ id: "bad", type: "not-a-policy", enabled: true, config: {} }],
      }),
    });

    expect(response.status).toBe(400);
    const createdAgents = await getDb()
      .select({ id: agents.id })
      .from(agents)
      .where(eq(agents.id, agentId));
    expect(createdAgents).toEqual([]);
  });

  it("binds the named Hono tenant parameter before a reachable route executes", async () => {
    const { bindPlatformTenantDatabase } = await import("../routes/platform");
    const probe = new Hono();
    probe.use("/tenants/:tenantId/*", bindPlatformTenantDatabase as never);
    probe.get("/tenants/:tenantId/probe", async (c) => {
      const result = await getDb().execute(
        sql`SELECT NULLIF(current_setting('steward.tenant_id', true), '') AS tenant_id`,
      );
      const [row] = Array.isArray(result) ? result : (result.rows ?? []);
      return c.json({ tenantId: (row as { tenant_id?: string })?.tenant_id ?? null });
    });

    const response = await probe.request(`/tenants/${TENANT_ID}/probe`);
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ tenantId: TENANT_ID });
  });
});
