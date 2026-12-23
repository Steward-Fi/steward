/** Refusals on tenant role changes and invitations, through the mounted user routes. */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { signAccessToken } from "@stwd/auth";
import { closeDb, getDb, tenantInvitations, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";

setDefaultTimeout(60_000);

const TENANT = "role-change-a";
const OTHER_TENANT = "role-change-b";

let app: Hono;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  for (const id of [TENANT, OTHER_TENANT]) {
    await getDb()
      .insert(tenants)
      .values({ id, name: id, apiKeyHash: `hash-${id}` });
  }
  const { userRoutes, userSessionAuth } = await import("../routes/user");
  app = new Hono();
  app.use("/user/*", (c, next) => userSessionAuth(c as never, next));
  app.route("/user", userRoutes);
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function createUser(roles: Record<string, string>): Promise<string> {
  const userId = randomUUID();
  await getDb()
    .insert(users)
    .values({ id: userId, email: `${userId}@example.test`, emailVerified: true });
  for (const [tenantId, role] of Object.entries(roles)) {
    await getDb().insert(userTenants).values({ userId, tenantId, role });
  }
  return userId;
}

const token = (userId: string, { tenantId = TENANT, mfa = true } = {}) =>
  signAccessToken(
    {
      address: `0x${"1".repeat(40)}`,
      tenantId,
      userId,
      ...(mfa ? { mfaVerifiedAt: Date.now(), mfaMethod: "totp" } : {}),
    },
    "1h",
  );

async function send(method: string, path: string, bearer: string, body: unknown) {
  const res = await app.request(`/user/me/tenants/${TENANT}${path}`, {
    method,
    headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as { error?: string };
  return { status: res.status, error: json.error };
}

const setRole = (bearer: string, target: string, role: string) =>
  send("PATCH", `/users/${target}/role`, bearer, { role });

async function roleOf(userId: string) {
  const [row] = await getDb()
    .select({ role: userTenants.role })
    .from(userTenants)
    .where(and(eq(userTenants.tenantId, TENANT), eq(userTenants.userId, userId)));
  return row?.role;
}

describe("PATCH /user/me/tenants/:tenantId/users/:userId/role", () => {
  it("refuses non-admins, sessions without MFA and sessions of another tenant", async () => {
    const target = await createUser({ [TENANT]: "member" });
    const developer = await createUser({ [TENANT]: "developer" });
    const owner = await createUser({ [TENANT]: "owner", [OTHER_TENANT]: "owner" });

    expect((await setRole(await token(developer), target, "admin")).status).toBe(403);
    expect((await setRole(await token(owner, { mfa: false }), target, "admin")).status).toBe(403);
    expect(await setRole(await token(owner, { tenantId: OTHER_TENANT }), target, "admin")).toEqual({
      status: 403,
      error: "Session tenant does not match requested tenant",
    });
    expect(await roleOf(target)).toBe("member");

    expect((await setRole(await token(owner), target, "admin")).status).toBe(200);
    expect(await roleOf(target)).toBe("admin");
  });
});

describe("POST /user/me/tenants/:tenantId/invitations", () => {
  it("refuses non-admins, sessions without MFA and sessions of another tenant", async () => {
    const developer = await createUser({ [TENANT]: "developer" });
    const owner = await createUser({ [TENANT]: "owner", [OTHER_TENANT]: "owner" });
    const invite = (bearer: string) =>
      send("POST", "/invitations", bearer, { email: "new@example.test", role: "admin" });

    expect(await invite(await token(developer))).toEqual({
      status: 403,
      error: "Tenant admin access required",
    });
    expect((await invite(await token(owner, { mfa: false }))).status).toBe(403);
    expect((await invite(await token(owner, { tenantId: OTHER_TENANT }))).status).toBe(403);
    expect(await getDb().select().from(tenantInvitations)).toHaveLength(0);
  });
});
