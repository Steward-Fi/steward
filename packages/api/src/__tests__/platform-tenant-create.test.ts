import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { readFileSync } from "node:fs";
import {
  agents,
  auditEvents,
  closeDb,
  encryptedChainKeys,
  encryptedKeys,
  getDb,
  refreshTokens,
  tenants,
  transactions,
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
        "platform:tenant-member:write",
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

  it("rejects reserved principal and uuid-shaped agent ids on single and batch create", async () => {
    const tenantId = `${TENANT_ID}-reserved-agent`;
    await getDb().insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    const post = (path: string, body: unknown) =>
      mountedPlatformApp.request(`/platform/tenants/${tenantId}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", "X-Steward-Platform-Key": PLATFORM_KEY },
        body: JSON.stringify(body),
      });
    const reserved = ["api-key", "Api-Key", "system", "PLATFORM", "user", crypto.randomUUID()];
    for (const id of reserved) {
      const single = await post("/agents", { id, name: "Reserved" });
      expect(single.status).toBe(400);
      await expect(single.json()).resolves.toMatchObject({ ok: false, code: "AGENT_ID_RESERVED" });
      // One reserved id rejects the whole batch before any item is created.
      const batch = await post("/agents/batch", {
        agents: [
          { id: `${tenantId}-ok`, name: "Fine" },
          { id, name: "Reserved" },
        ],
      });
      expect(batch.status).toBe(400);
      await expect(batch.json()).resolves.toMatchObject({ ok: false, code: "AGENT_ID_RESERVED" });
    }
    const persisted = await getDb()
      .select({ id: agents.id })
      .from(agents)
      .where(eq(agents.tenantId, tenantId));
    expect(persisted).toEqual([]);
    await getDb().delete(tenants).where(eq(tenants.id, tenantId));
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

  it("creates single and batch agents as committed ordered units with policies and completion evidence (#966)", async () => {
    const tenantId = `${TENANT_ID}-ordered-create`;
    await getDb().insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    const post = (path: string, body: unknown) =>
      mountedPlatformApp.request(`/platform/tenants/${tenantId}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", "X-Steward-Platform-Key": PLATFORM_KEY },
        body: JSON.stringify(body),
      });
    // The request-scope checker is active on the platform router: the old
    // shape (append, then the vault's ordered locks) fails these requests.
    const single = await post("/agents", { id: "ordered-single", name: "Ordered single" });
    expect(single.status).toBe(201);
    const batch = await post("/agents/batch", {
      agents: [
        { id: "ordered-batch-b", name: "Ordered B" },
        { id: "ordered-batch-a", name: "Ordered A" },
      ],
      applyPolicies: [
        {
          id: "ordered-batch-limit",
          type: "spending-limit",
          enabled: true,
          config: { maxPerTx: "1" },
        },
      ],
    });
    expect(batch.status).toBe(200);
    const batchBody = (await batch.json()) as {
      data: { created: Array<{ id: string }>; errors: Array<{ id: string; error: string }> };
    };
    // The shared policy id can only be persisted once: the second item fails
    // inside its own unit and leaves no agent behind, with no compensating
    // delete; the first item is complete.
    expect(batchBody.data.created.map((agent) => agent.id)).toEqual(["ordered-batch-b"]);
    expect(batchBody.data.errors.map((error) => error.id)).toEqual(["ordered-batch-a"]);
    const persisted = await getDb()
      .select({ id: agents.id })
      .from(agents)
      .where(eq(agents.tenantId, tenantId));
    expect(persisted.map((row) => row.id).sort()).toEqual(["ordered-batch-b", "ordered-single"]);
    const actions = (
      await getDb()
        .select({
          action: auditEvents.action,
          resourceId: auditEvents.resourceId,
          seq: auditEvents.seq,
        })
        .from(auditEvents)
        .where(eq(auditEvents.tenantId, tenantId))
    )
      .sort((left, right) => Number(left.seq) - Number(right.seq))
      .map((row) => `${row.action}:${row.resourceId}`);
    expect(actions).toEqual([
      "agent.create.authorized:ordered-single",
      "agent.create:ordered-single",
      "agent.create.authorized:ordered-batch-b",
      "agent.create:ordered-batch-b",
      "agent.create.authorized:ordered-batch-a",
    ]);
  });

  it("deletes an ordinary tenant with members and linked transactions under the lifecycle-first order (#966)", async () => {
    const tenantId = `${TENANT_ID}-members`;
    const memberIds = [crypto.randomUUID(), crypto.randomUUID()];
    const db = getDb();
    await db.insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    for (const [index, userId] of memberIds.entries()) {
      await db.insert(users).values({ id: userId, email: `${userId}@example.test` });
      await db
        .insert(userTenants)
        .values({ tenantId, userId, role: index === 0 ? "owner" : "member" });
    }
    await db.insert(agents).values({
      id: `${tenantId}-agent`,
      tenantId,
      name: "Member tenant agent",
      walletAddress: "0x0000000000000000000000000000000000000003",
    });
    await db.insert(transactions).values({
      id: `${tenantId}-tx`,
      agentId: `${tenantId}-agent`,
      status: "confirmed",
      toAddress: "0x0000000000000000000000000000000000000004",
      value: "0",
      chainId: 8453,
    });
    // A real member writer first: role change and removal use the same
    // lifecycle, membership, children, audit order under the checker.
    const member = (method: string, body?: unknown) =>
      mountedPlatformApp.request(`/platform/tenants/${tenantId}/members/${memberIds[1]}`, {
        method,
        headers: { "content-type": "application/json", "X-Steward-Platform-Key": PLATFORM_KEY },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    expect((await member("PATCH", { role: "admin" })).status).toBe(200);
    const response = await mountedPlatformApp.request(`/platform/tenants/${tenantId}`, {
      method: "DELETE",
      headers: { "X-Steward-Platform-Key": PLATFORM_KEY },
    });
    expect(response.status).toBe(200);
    expect(await db.select().from(tenants).where(eq(tenants.id, tenantId))).toHaveLength(0);
    expect(
      await db.select().from(userTenants).where(eq(userTenants.tenantId, tenantId)),
    ).toHaveLength(0);
    expect(
      await db
        .select()
        .from(transactions)
        .where(eq(transactions.id, `${tenantId}-tx`)),
    ).toHaveLength(0);
    const deletionAudit = (
      await db.select().from(auditEvents).where(eq(auditEvents.tenantId, tenantId))
    ).find((row) => row.action === "tenant.delete");
    expect(
      [...((deletionAudit?.metadata as { userIds?: string[] } | null)?.userIds ?? [])].sort(),
    ).toEqual([...memberIds].sort());
    // Source order: lifecycle advisories, fence, membership revalidation,
    // linked transactions, then capability cleanup.
    const source = readFileSync(new URL("../routes/platform.ts", import.meta.url), "utf8");
    const route = source.slice(source.indexOf('platform.delete("/tenants/:id", async'));
    const order = [
      "lockPlatformUserAccount(tx, memberId)",
      "lockTenantOwnerLifecycle(tx, tenantId)",
      "lockTenantDeletionFence(tx, tenantId)",
      'status: "membership_changed"',
      "noteRowLock(tx, LockClass.linkedTransaction)",
      "cleanupOptionalTenantCapabilities(tx, tenantId)",
    ].map((needle) => route.indexOf(needle));
    expect(order.every((index) => index > 0)).toBe(true);
    expect([...order].sort((left, right) => left - right)).toEqual(order);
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
