/** MFA and session tenant checks for linking wallets, OAuth and phone accounts, and for tenant membership. */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { signAccessToken } from "@stwd/auth";
import { accounts, closeDb, getDb, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { Hono } from "hono";

setDefaultTimeout(60_000);

const TEAM = "step-up-team";
const OTHER_TEAM = "step-up-other";
/** Only the leave test uses this one, because it ends the membership. */
const LEAVE_TEAM = "step-up-leave";
const ENV = { STEWARD_PGLITE_MEMORY: "true", ALLOW_USER_TENANT_CREATION: "true" };
const savedEnv = new Map(Object.keys(ENV).map((name) => [name, process.env[name]]));
const userId = randomUUID();
const PERSONAL = `personal-${userId}`;

let app: Hono;

beforeAll(async () => {
  Object.assign(process.env, ENV);
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  await getDb().insert(users).values({ id: userId, email: "user@example.test" });
  // A personal tenant and its owner must be created in one transaction.
  await getDb().transaction(async (tx) => {
    for (const id of [TEAM, OTHER_TEAM, LEAVE_TEAM, PERSONAL]) {
      await tx.insert(tenants).values({ id, name: id, apiKeyHash: `hash-${id}` });
      await tx
        .insert(userTenants)
        .values({ userId, tenantId: id, role: id === PERSONAL ? "owner" : "member" });
    }
  });
  const { userRoutes, userSessionAuth } = await import("../routes/user");
  app = new Hono();
  app.use("/user/*", (c, next) => userSessionAuth(c as never, next));
  app.route("/user", userRoutes);
});

afterAll(async () => {
  await closeDb();
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const session = (tenantId: string, mfaVerifiedAt?: number) =>
  signAccessToken(
    {
      address: `0x${"1".repeat(40)}`,
      tenantId,
      userId,
      authMethod: "email",
      ...(mfaVerifiedAt ? { mfaVerifiedAt, mfaMethod: "totp" } : {}),
    },
    "1h",
  );

async function send(method: string, path: string, token: string, body: unknown = {}) {
  const res = await app.request(`/user/me${path}`, {
    method,
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    ...(method === "DELETE" ? {} : { body: JSON.stringify(body) }),
  });
  const json = (await res.json()) as { error?: string };
  return { status: res.status, error: json.error };
}

const membership = async () =>
  (await getDb().select().from(userTenants).where(eq(userTenants.userId, userId)))
    .map((row) => row.tenantId)
    .sort();

const personalRoutes: Array<[method: string, path: string, body?: unknown]> = [
  ["POST", "/accounts/wallet/ethereum"],
  ["POST", "/accounts/wallet/solana"],
  ["POST", "/accounts/oauth/google/challenge"],
  ["POST", "/accounts/oauth/google/token"],
  ["POST", "/accounts/phone/sms/send"],
  ["POST", "/accounts/phone/sms/verify"],
  ["POST", "/tenants", { name: "New team", slug: "new-team" }],
  ["POST", "/tenants/switch", { tenantId: TEAM }],
];

describe("personal account routes", () => {
  for (const [method, path, body] of personalRoutes) {
    it(`${method} /user/me${path} needs a personal session with recent MFA`, async () => {
      const before = await membership();
      for (const token of [
        await session(PERSONAL),
        await session(PERSONAL, Date.now() - 60 * 60_000),
      ]) {
        const result = await send(method, path, token, body);
        expect(result.status).toBe(403);
        expect(result.error).toContain("recent MFA");
      }
      expect(await send(method, path, await session(TEAM, Date.now()), body)).toEqual({
        status: 403,
        error: "Personal user route requires a personal user session",
      });
      expect(await membership()).toEqual(before);
      expect(await getDb().select().from(accounts)).toHaveLength(0);
    });
  }

  it("does not switch to a tenant the user is not a member of", async () => {
    await getDb()
      .insert(tenants)
      .values({ id: "step-up-foreign", name: "Foreign", apiKeyHash: "hash-foreign" });
    const token = await session(PERSONAL, Date.now());
    expect(await send("POST", "/tenants/switch", token, { tenantId: "step-up-foreign" })).toEqual({
      status: 403,
      error: "Not a member of this tenant",
    });
    expect((await send("POST", "/tenants/switch", token, { tenantId: TEAM })).status).toBe(200);
  });
});

describe("DELETE /user/me/tenants/:tenantId/leave", () => {
  it("needs recent MFA and a session of the tenant being left", async () => {
    const leave = (token: string) => send("DELETE", `/tenants/${LEAVE_TEAM}/leave`, token);
    expect((await leave(await session(LEAVE_TEAM))).status).toBe(403);
    expect((await leave(await session(OTHER_TEAM, Date.now()))).status).toBe(403);
    expect(await membership()).toContain(LEAVE_TEAM);
    expect((await leave(await session(LEAVE_TEAM, Date.now()))).status).toBe(200);
    expect(await membership()).not.toContain(LEAVE_TEAM);
  });
});
