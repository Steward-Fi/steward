/** Refusals of `POST /auth/refresh` that depend on stored token and user state. */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { hashSha256Hex, revocationStore } from "@stwd/auth";
import { closeDb, getDb, refreshTokens, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";

setDefaultTimeout(60_000);

const TENANT_ID = "refresh-refusal-tenant";
const DAY = 24 * 60 * 60_000;

let authRoutes: typeof import("../routes/auth").authRoutes;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  await getDb().insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: "hash" });
  ({ authRoutes } = await import("../routes/auth"));
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function createUser(): Promise<string> {
  const userId = randomUUID();
  await getDb()
    .insert(users)
    .values({ id: userId, email: `${userId}@example.test` });
  await getDb().insert(userTenants).values({ userId, tenantId: TENANT_ID, role: "member" });
  return userId;
}

async function issueRefreshToken(userId: string, expiresAt = new Date(Date.now() + DAY)) {
  const raw = `refresh-${randomUUID()}`;
  await getDb()
    .insert(refreshTokens)
    .values({
      id: randomUUID(),
      userId,
      tenantId: TENANT_ID,
      tokenHash: hashSha256Hex(raw),
      expiresAt,
    });
  return raw;
}

async function refresh(refreshToken: string) {
  const res = await authRoutes.request("/refresh", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ refreshToken }),
  });
  const body = (await res.json()) as { token?: string; error?: string };
  return { status: res.status, token: body.token, error: body.error };
}

const storedTokens = (userId: string) =>
  getDb().select().from(refreshTokens).where(eq(refreshTokens.userId, userId));

describe("POST /auth/refresh refusals", () => {
  it("refuses an expired token, removes it, and leaves the user's other session alone", async () => {
    const userId = await createUser();
    const expired = await issueRefreshToken(userId, new Date(Date.now() - 1_000));
    const live = await issueRefreshToken(userId);

    expect(await refresh(expired)).toEqual({
      status: 401,
      token: undefined,
      error: "Invalid or expired refresh token",
    });
    expect((await storedTokens(userId)).map((row) => row.tokenHash)).toEqual([hashSha256Hex(live)]);
    expect((await refresh(live)).status).toBe(200);
  });

  it("refuses a deactivated user and removes every session", async () => {
    const userId = await createUser();
    const token = await issueRefreshToken(userId);
    await issueRefreshToken(userId);
    await getDb().update(users).set({ deactivatedAt: new Date() }).where(eq(users.id, userId));

    expect(await refresh(token)).toEqual({
      status: 403,
      token: undefined,
      error: "User is deactivated",
    });
    expect(await storedTokens(userId)).toHaveLength(0);
  });

  it("refuses a token issued before the user's sessions were revoked", async () => {
    const userId = await createUser();
    const token = await issueRefreshToken(userId);
    await issueRefreshToken(userId);
    await revocationStore.revokeUserTokens(userId, Math.floor(Date.now() / 1000) + 1);

    expect(await refresh(token)).toEqual({
      status: 401,
      token: undefined,
      error: "Session was revoked. Please sign in again.",
    });
    expect(await storedTokens(userId)).toHaveLength(0);
  });
});
