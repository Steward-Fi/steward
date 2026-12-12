import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { generateApiKey } from "@stwd/auth";
import { getDb, tenantConfigs, tenants, users, userTenants } from "@stwd/db";
import { eq } from "drizzle-orm";

// ─── Test Config ──────────────────────────────────────────────────────────

const TEST_PORT = 3299;
const BASE_URL = `http://localhost:${TEST_PORT}`;
const hasDatabaseUrl = Boolean(process.env.DATABASE_URL);
const describeWithDatabase = hasDatabaseUrl ? describe : describe.skip;

// Tenant IDs for testing
const OPEN_TENANT = "test-ct-open";
const INVITE_TENANT = "test-ct-invite";
const CLOSED_TENANT = "test-ct-closed";
const NO_CONFIG_TENANT = "test-ct-noconfig"; // no tenant_configs row → defaults to open

let platformKey: string;

// We'll create test users directly in the DB for testing
const TEST_USER_EMAIL = "cross-tenant-test@example.com";
let testUserId: string;

// ─── Setup ────────────────────────────────────────────────────────────────

beforeAll(async () => {
  if (!hasDatabaseUrl) {
    return;
  }
  const db = getDb();

  // Platform key from env
  platformKey = process.env.STEWARD_PLATFORM_KEY || "test-platform-key";

  // Create test tenants
  const openKey = generateApiKey();

  await db
    .insert(tenants)
    .values({
      id: OPEN_TENANT,
      name: "Open Tenant",
      apiKeyHash: openKey.hash,
    })
    .onConflictDoNothing();

  await db
    .insert(tenants)
    .values({
      id: INVITE_TENANT,
      name: "Invite Tenant",
      apiKeyHash: generateApiKey().hash,
    })
    .onConflictDoNothing();

  await db
    .insert(tenants)
    .values({
      id: CLOSED_TENANT,
      name: "Closed Tenant",
      apiKeyHash: generateApiKey().hash,
    })
    .onConflictDoNothing();

  await db
    .insert(tenants)
    .values({
      id: NO_CONFIG_TENANT,
      name: "No Config Tenant",
      apiKeyHash: generateApiKey().hash,
    })
    .onConflictDoNothing();

  // Create tenant configs with different join modes
  await db
    .insert(tenantConfigs)
    .values({
      tenantId: OPEN_TENANT,
      joinMode: "open",
    })
    .onConflictDoNothing();

  await db
    .insert(tenantConfigs)
    .values({
      tenantId: INVITE_TENANT,
      joinMode: "invite",
    })
    .onConflictDoNothing();

  await db
    .insert(tenantConfigs)
    .values({
      tenantId: CLOSED_TENANT,
      joinMode: "closed",
    })
    .onConflictDoNothing();

  await db
    .insert(tenantConfigs)
    .values({
      tenantId: NO_CONFIG_TENANT,
      joinMode: "open",
    })
    .onConflictDoNothing();

  // Create test user
  const [user] = await db
    .insert(users)
    .values({ email: TEST_USER_EMAIL, emailVerified: true })
    .onConflictDoNothing()
    .returning();

  if (user) {
    testUserId = user.id;
  } else {
    const [existing] = await db.select().from(users).where(eq(users.email, TEST_USER_EMAIL));
    testUserId = existing.id;
  }

  // Link test user to open tenant
  await db.transaction(async (tx) => {
    await tx
      .insert(tenants)
      .values({
        id: `personal-${testUserId}`,
        name: "Personal Tenant",
        apiKeyHash: generateApiKey().hash,
      })
      .onConflictDoNothing();

    await tx
      .insert(userTenants)
      .values([
        { userId: testUserId, tenantId: `personal-${testUserId}`, role: "owner" },
        { userId: testUserId, tenantId: OPEN_TENANT, role: "member" },
      ])
      .onConflictDoNothing();
  });
});

afterAll(async () => {
  if (!hasDatabaseUrl) {
    return;
  }
  const db = getDb();
  // Clean up in reverse order of dependencies (delete personal tenant before
  // user_tenants so cascade avoids the reserved-membership delete guard).
  await db.delete(tenants).where(eq(tenants.id, `personal-${testUserId}`));
  await db.delete(userTenants).where(eq(userTenants.userId, testUserId));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, OPEN_TENANT));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, INVITE_TENANT));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, CLOSED_TENANT));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, NO_CONFIG_TENANT));
  await db.delete(tenants).where(eq(tenants.id, OPEN_TENANT));
  await db.delete(tenants).where(eq(tenants.id, INVITE_TENANT));
  await db.delete(tenants).where(eq(tenants.id, CLOSED_TENANT));
  await db.delete(tenants).where(eq(tenants.id, NO_CONFIG_TENANT));
  await db.delete(users).where(eq(users.id, testUserId));
});

// ─── Helper: get a JWT for the test user ──────────────────────────────────

function testUserAddress(): `0x${string}` {
  return `0x${testUserId.replace(/-/g, "").padEnd(40, "0").slice(0, 40)}` as `0x${string}`;
}

async function getTestUserToken(
  tenantId?: string,
  authMethod: "email" | null = "email",
): Promise<string> {
  const { createSessionToken } = await import("../routes/auth");
  const sessionTenantId = tenantId ?? `personal-${testUserId}`;
  return createSessionToken(testUserAddress(), sessionTenantId, {
    userId: testUserId,
    email: TEST_USER_EMAIL,
    tenantId: sessionTenantId,
    activeTenantId: sessionTenantId,
    // The fixture is a verified email user. Its synthetic address is not a SIWE login.
    ...(authMethod === null ? {} : { authMethod }),
    mfaVerifiedAt: Date.now(),
    mfaMethod: "totp",
  });
}

// ─── Tests: User Tenant APIs ──────────────────────────────────────────────

describeWithDatabase("Cross-Tenant Identity", () => {
  describe("GET /user/me/tenants", () => {
    it("lists tenants the user belongs to", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants`, {
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        data: Array<{ tenantId: string; role: string }>;
      };
      expect(body.ok).toBe(true);
      expect(Array.isArray(body.data)).toBe(true);

      const openMembership = body.data.find(
        (m: { tenantId: string }) => m.tenantId === OPEN_TENANT,
      );
      expect(openMembership).toBeDefined();
      expect(openMembership?.role).toBe("member");
    });
  });

  describe("POST /user/me/tenants", () => {
    it("creates a tenant and adds the user as owner", async () => {
      const token = await getTestUserToken();
      const tenantId = `test-ct-created-${Date.now()}`;

      const res = await fetch(`${BASE_URL}/user/me/tenants`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Created Tenant", slug: tenantId }),
      });

      expect(res.status).toBe(201);
      const body = (await res.json()) as {
        ok: boolean;
        data: { tenantId: string; role: string; apiKey: string };
      };
      expect(body.ok).toBe(true);
      expect(body.data.tenantId).toBe(tenantId);
      expect(body.data.role).toBe("owner");
      expect(body.data.apiKey.startsWith("stw_")).toBe(true);

      const db = getDb();
      const [membership] = await db
        .select({ role: userTenants.role })
        .from(userTenants)
        .where(eq(userTenants.tenantId, tenantId));
      expect(membership?.role).toBe("owner");

      await db.delete(userTenants).where(eq(userTenants.tenantId, tenantId));
      await db.delete(tenants).where(eq(tenants.id, tenantId));
    });

    it("rejects reserved personal wallet tenant slugs", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Reserved Tenant", slug: `personal-${testUserId}` }),
      });

      expect(res.status).toBe(400);
      const body = (await res.json()) as { ok: boolean; error: string };
      expect(body.ok).toBe(false);
      expect(body.error).toContain("reserved");
    });
  });

  describe("POST /user/me/tenants/switch", () => {
    it("validates membership and returns a new token", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/switch`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ tenantId: OPEN_TENANT }),
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        data: { token: string; tenantId: string; activeTenantId: string; role: string };
      };
      expect(body.ok).toBe(true);
      expect(typeof body.data.token).toBe("string");
      expect(body.data.tenantId).toBe(OPEN_TENANT);
      expect(body.data.activeTenantId).toBe(OPEN_TENANT);
    });

    it("rejects a member with recent MFA but no login provenance", async () => {
      const token = await getTestUserToken(undefined, null);
      const res = await fetch(`${BASE_URL}/user/me/tenants/switch`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ tenantId: OPEN_TENANT }),
      });
      expect({ status: res.status, body: await res.json() }).toEqual({
        status: 403,
        body: {
          ok: false,
          code: "login_method_not_allowed",
          error: "Session authentication method cannot be verified for tenant switching",
        },
      });
    });

    it("rejects switching to a tenant the user is not a member of", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/switch`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ tenantId: CLOSED_TENANT }),
      });

      expect(res.status).toBe(403);
    });
  });

  describe("GET /user/me/tenants/:tenantId", () => {
    it("returns membership info for a joined tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/${OPEN_TENANT}`, {
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        data: { tenantId: string; role: string };
      };
      expect(body.ok).toBe(true);
      expect(body.data.tenantId).toBe(OPEN_TENANT);
    });

    it("returns 404 for a tenant the user has not joined", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/${CLOSED_TENANT}`, {
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(404);
    });
  });

  describe("POST /user/me/tenants/:tenantId/join", () => {
    it("allows joining an open tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/${NO_CONFIG_TENANT}/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        tenantId: string;
        role: string;
      };
      expect(body.ok).toBe(true);
      expect(body.tenantId).toBe(NO_CONFIG_TENANT);
    });

    it("rejects joining an invite-only tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/${INVITE_TENANT}/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(403);
    });

    it("rejects joining a closed tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/${CLOSED_TENANT}/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(403);
    });

    it("returns 404 for a non-existent tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/nonexistent-tenant/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(404);
    });
  });

  describe("DELETE /user/me/tenants/:tenantId/leave", () => {
    it("allows leaving a non-personal tenant", async () => {
      const token = await getTestUserToken();

      // First ensure we joined NO_CONFIG_TENANT
      await fetch(`${BASE_URL}/user/me/tenants/${NO_CONFIG_TENANT}/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });

      const targetTenantToken = await getTestUserToken(NO_CONFIG_TENANT);

      const res = await fetch(`${BASE_URL}/user/me/tenants/${NO_CONFIG_TENANT}/leave`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${targetTenantToken}` },
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean };
      expect(body.ok).toBe(true);
    });

    it("prevents leaving personal tenant", async () => {
      const token = await getTestUserToken();

      const res = await fetch(`${BASE_URL}/user/me/tenants/personal-${testUserId}/leave`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });

      expect(res.status).toBe(400);
    });
  });

  describe("Platform tenant member management", () => {
    it("GET /platform/tenants/:id/members lists members", async () => {
      const res = await fetch(`${BASE_URL}/platform/tenants/${OPEN_TENANT}/members`, {
        headers: { "X-Steward-Platform-Key": platformKey },
      });

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        data: Array<{ userId: string }>;
      };
      expect(body.ok).toBe(true);
      expect(Array.isArray(body.data)).toBe(true);
    });

    it("POST /platform/tenants/:id/members invites a user", async () => {
      const res = await fetch(`${BASE_URL}/platform/tenants/${INVITE_TENANT}/members`, {
        method: "POST",
        headers: {
          "X-Steward-Platform-Key": platformKey,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: TEST_USER_EMAIL, role: "admin" }),
      });

      expect(res.status).toBe(201);
      const body = (await res.json()) as {
        ok: boolean;
        data: { userId: string; role: string };
      };
      expect(body.ok).toBe(true);
      expect(body.data.role).toBe("admin");
    });

    it("PATCH /platform/tenants/:id/members/:userId updates role", async () => {
      const res = await fetch(
        `${BASE_URL}/platform/tenants/${INVITE_TENANT}/members/${testUserId}`,
        {
          method: "PATCH",
          headers: {
            "X-Steward-Platform-Key": platformKey,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ role: "admin" }),
        },
      );

      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        ok: boolean;
        data: { role: string };
      };
      expect(body.ok).toBe(true);
      expect(body.data.role).toBe("admin");
    });

    it("DELETE /platform/tenants/:id/members/:userId removes member", async () => {
      const res = await fetch(
        `${BASE_URL}/platform/tenants/${INVITE_TENANT}/members/${testUserId}`,
        {
          method: "DELETE",
          headers: { "X-Steward-Platform-Key": platformKey },
        },
      );

      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean };
      expect(body.ok).toBe(true);
    });

    it("returns 404 for members of non-existent tenant", async () => {
      const res = await fetch(`${BASE_URL}/platform/tenants/nonexistent/members`, {
        headers: { "X-Steward-Platform-Key": platformKey },
      });

      expect(res.status).toBe(404);
    });
  });
});
