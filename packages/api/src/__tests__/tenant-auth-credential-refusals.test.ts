/**
 * Refusals in `tenantAuth` for app-client secrets and session signers.
 *
 * Each case starts from a credential that works, then changes the one thing
 * under test.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { generateApiKey, signAccessToken, signAgentToken } from "@stwd/auth";
import {
  agents,
  closeDb,
  getDb,
  sessionSigners,
  tenantAppClientSecrets,
  tenantAppClients,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(60_000);

const TENANT = "cred-refusal-a";
const OTHER_TENANT = "cred-refusal-b";
const AGENT = "cred-refusal-agent";
const CLIENT = "web-client";
const HOUR = 60 * 60_000;

let app: Hono<{ Variables: AppVariables }>;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  for (const id of [TENANT, OTHER_TENANT]) {
    await getDb().insert(tenants).values({ id, name: id, apiKeyHash: generateApiKey().hash });
    await getDb().insert(tenantAppClients).values({ id: CLIENT, tenantId: id, name: CLIENT });
  }
  await getDb().insert(agents).values({
    id: AGENT,
    tenantId: TENANT,
    name: AGENT,
    walletAddress: "0x1234567890123456789012345678901234567890",
  });

  const { tenantAuth } = await import("../services/context");
  app = new Hono<{ Variables: AppVariables }>();
  app.use("/any", (c, next) => tenantAuth(c, next));
  app.use("/tenants/:id", (c, next) =>
    tenantAuth(c, next, { requireTenantMatch: c.req.param("id") }),
  );
  const whoami = (c: { get: (key: "tenantId" | "authType") => unknown }) => ({
    tenantId: c.get("tenantId"),
    authType: c.get("authType"),
  });
  app.get("/any", (c) => c.json(whoami(c)));
  app.get("/tenants/:id", (c) => c.json(whoami(c)));
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function issueSecret(
  overrides: Partial<typeof tenantAppClientSecrets.$inferInsert> = {},
): Promise<string> {
  const { key, hash } = generateApiKey();
  await getDb()
    .insert(tenantAppClientSecrets)
    .values({
      tenantId: TENANT,
      clientId: CLIENT,
      secretHash: hash,
      secretPrefix: key.slice(0, 8),
      ...overrides,
    });
  return key;
}

function appSecretHeaders(secret: string, appId = `${TENANT}/${CLIENT}`, username = appId) {
  return {
    authorization: `Basic ${btoa(`${username}:${secret}`)}`,
    "X-Steward-App-Id": appId,
  };
}

async function outcome(path: string, headers: Record<string, string>) {
  const res = await app.request(path, { headers });
  const body = (await res.json()) as { error?: string; tenantId?: string; authType?: string };
  return { status: res.status, ...body };
}

describe("app-client secret authentication", () => {
  it("accepts an active secret and binds the request to its tenant", async () => {
    const secret = await issueSecret();
    expect(await outcome("/any", appSecretHeaders(secret))).toEqual({
      status: 200,
      tenantId: TENANT,
      authType: "app-secret",
    });
  });

  it("accepts a retiring secret until it expires, then refuses it", async () => {
    const live = await issueSecret({
      status: "retiring",
      expiresAt: new Date(Date.now() + HOUR),
    });
    const expired = await issueSecret({
      status: "retiring",
      expiresAt: new Date(Date.now() - 1_000),
    });
    expect((await outcome("/any", appSecretHeaders(live))).status).toBe(200);
    expect((await outcome("/any", appSecretHeaders(expired))).status).toBe(403);
  });

  it("refuses a revoked secret", async () => {
    const byStatus = await issueSecret({ status: "revoked", revokedAt: new Date() });
    const byTimestamp = await issueSecret({ revokedAt: new Date() });
    expect((await outcome("/any", appSecretHeaders(byStatus))).status).toBe(403);
    expect((await outcome("/any", appSecretHeaders(byTimestamp))).status).toBe(403);
  });

  it("refuses an unknown secret", async () => {
    await issueSecret();
    const unknown = generateApiKey().key;
    expect((await outcome("/any", appSecretHeaders(unknown))).status).toBe(403);
  });

  it("refuses a secret presented for the same client id in another tenant", async () => {
    const secret = await issueSecret();
    const result = await outcome("/any", appSecretHeaders(secret, `${OTHER_TENANT}/${CLIENT}`));
    expect(result.status).toBe(403);
  });

  it("refuses an app id that differs from the Basic username", async () => {
    const secret = await issueSecret();
    const result = await outcome(
      "/any",
      appSecretHeaders(secret, `${OTHER_TENANT}/${CLIENT}`, `${TENANT}/${CLIENT}`),
    );
    expect(result).toMatchObject({ status: 403, error: "App id mismatch" });
  });

  it("refuses a valid secret on a route pinned to another tenant", async () => {
    const headers = appSecretHeaders(await issueSecret());
    expect((await outcome(`/tenants/${TENANT}`, headers)).status).toBe(200);
    expect((await outcome(`/tenants/${OTHER_TENANT}`, headers)).status).toBe(403);
  });

  it("refuses Basic credentials without an app id", async () => {
    const { authorization } = appSecretHeaders(await issueSecret());
    expect((await outcome("/any", { authorization })).status).toBe(401);
  });

  it("refuses every secret of a disabled client", async () => {
    const headers = appSecretHeaders(await issueSecret());
    const setEnabled = (enabled: boolean) =>
      getDb()
        .update(tenantAppClients)
        .set({ enabled })
        .where(eq(tenantAppClients.tenantId, TENANT));
    await setEnabled(false);
    try {
      expect((await outcome("/any", headers)).status).toBe(403);
    } finally {
      await setEnabled(true);
    }
    expect((await outcome("/any", headers)).status).toBe(200);
  });
});

describe("session signer tokens", () => {
  async function signerToken(row: { expiresAt: Date; revokedAt?: Date }) {
    const jti = randomUUID();
    await getDb()
      .insert(sessionSigners)
      .values({ tenantId: TENANT, agentId: AGENT, jti, label: "test", ...row });
    // The JWT itself stays valid, so only the signer row can refuse it.
    return signAgentToken({ agentId: AGENT, tenantId: TENANT, scopes: ["agent"], jti }, "1h");
  }

  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

  it("accepts a live signer and refuses a revoked or expired one", async () => {
    const live = await signerToken({ expiresAt: new Date(Date.now() + HOUR) });
    const revoked = await signerToken({
      expiresAt: new Date(Date.now() + HOUR),
      revokedAt: new Date(),
    });
    const expired = await signerToken({ expiresAt: new Date(Date.now() - 1_000) });

    expect(await outcome("/any", bearer(live))).toMatchObject({
      status: 200,
      authType: "agent-token",
    });
    for (const token of [revoked, expired]) {
      expect(await outcome("/any", bearer(token))).toMatchObject({
        status: 401,
        error: "Session signer is revoked or expired",
      });
    }
  });
});

describe("tenant binding of session tokens", () => {
  it("refuses a session on another tenant's route and with another tenant's header", async () => {
    const userId = randomUUID();
    await getDb()
      .insert(users)
      .values({ id: userId, email: `${userId}@example.test` });
    // Membership of both tenants proves the token's own tenant is what counts.
    await getDb()
      .insert(userTenants)
      .values([
        { userId, tenantId: TENANT, role: "owner" },
        { userId, tenantId: OTHER_TENANT, role: "owner" },
      ]);
    const token = await signAccessToken(
      { address: `0x${"1".repeat(40)}`, tenantId: TENANT, userId },
      "1h",
    );
    const authorization = `Bearer ${token}`;

    expect((await outcome(`/tenants/${TENANT}`, { authorization })).status).toBe(200);
    expect((await outcome(`/tenants/${OTHER_TENANT}`, { authorization })).status).toBe(403);
    expect(
      await outcome("/any", { authorization, "X-Steward-Tenant": OTHER_TENANT }),
    ).toMatchObject({ status: 403, error: "Tenant header does not match token" });
  });
});
