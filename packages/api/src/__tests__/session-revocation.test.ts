import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { assertTokenNotRevoked, hashSha256Hex, revocationStore } from "@stwd/auth";
import { accounts, closeDb, getDb, refreshTokens, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";
import { exportPKCS8, generateKeyPair, jwtVerify, SignJWT } from "jose";

process.env.STEWARD_MASTER_PASSWORD ??= "dev-secret";
process.env.STEWARD_JWT_SECRET ??= "session-revocation-jwt-secret-with-enough-bytes";
process.env.STEWARD_AUDIT_HMAC_KEY ??= "session-revocation-audit-hmac-key-with-enough-bytes";
process.env.STEWARD_PGLITE_MEMORY = "true";
setDefaultTimeout(30_000);

const JWT_SECRET = new TextEncoder().encode(
  process.env.STEWARD_SESSION_SECRET || process.env.STEWARD_MASTER_PASSWORD || "dev-secret",
);
const JWT_ISSUER = "steward";

let authRoutes: typeof import("../routes/auth").authRoutes;
let createSessionToken: typeof import("../routes/auth").createSessionToken;
let verifySessionToken: typeof import("../routes/auth").verifySessionToken;
let seedRefreshSessionClaims: typeof import("../routes/auth")._seedRefreshSessionClaimsForTests;
let identityPublicKey: Awaited<ReturnType<typeof generateKeyPair>>["publicKey"];

const ORIGINAL_IDENTITY_ENV = {
  STEWARD_IDENTITY_JWT_PRIVATE_KEY: process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY,
  STEWARD_IDENTITY_JWT_ALG: process.env.STEWARD_IDENTITY_JWT_ALG,
  STEWARD_IDENTITY_JWT_KID: process.env.STEWARD_IDENTITY_JWT_KID,
  STEWARD_IDENTITY_JWT_ISSUER: process.env.STEWARD_IDENTITY_JWT_ISSUER,
  STEWARD_IDENTITY_JWT_AUDIENCE: process.env.STEWARD_IDENTITY_JWT_AUDIENCE,
};

beforeAll(async () => {
  const identityKeys = await generateKeyPair("RS256", { extractable: true });
  identityPublicKey = identityKeys.publicKey;
  process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = await exportPKCS8(identityKeys.privateKey);
  process.env.STEWARD_IDENTITY_JWT_ALG = "RS256";
  process.env.STEWARD_IDENTITY_JWT_KID = "session-revocation-identity-test-key";
  process.env.STEWARD_IDENTITY_JWT_ISSUER = "https://api.example.test";
  process.env.STEWARD_IDENTITY_JWT_AUDIENCE = "steward-identity";

  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  const auth = await import("../routes/auth");
  authRoutes = auth.authRoutes;
  createSessionToken = auth.createSessionToken;
  verifySessionToken = auth.verifySessionToken;
  seedRefreshSessionClaims = auth._seedRefreshSessionClaimsForTests;
});

afterAll(async () => {
  await closeDb();
  for (const [key, value] of Object.entries(ORIGINAL_IDENTITY_ENV)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

async function createAgentToken(agentId: string, tenantId: string): Promise<string> {
  return new SignJWT({ agentId, tenantId, scope: "agent" })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setJti(randomUUID())
    .setIssuer(JWT_ISSUER)
    .setExpirationTime("1h")
    .sign(JWT_SECRET);
}

async function verifyAgentToken(token: string) {
  try {
    const { payload } = await jwtVerify(token, JWT_SECRET, {
      issuer: JWT_ISSUER,
    });
    await assertTokenNotRevoked(payload);
    return payload;
  } catch {
    return null;
  }
}

describe("API access-token revocation", () => {
  it("returns 401 for unknown and reused refresh tokens", async () => {
    const unknown = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: `unknown-${randomUUID()}` }),
    });
    expect(unknown.status).toBe(401);
    expect(await unknown.json()).toEqual({
      ok: false,
      error: "Invalid or expired refresh token",
    });

    const db = getDb();
    const userId = randomUUID();
    const tenantId = `tenant-refresh-reuse-${Date.now()}`;
    const rawRefreshToken = `refresh-reuse-${randomUUID()}`;

    await db.insert(tenants).values({
      id: tenantId,
      name: "Refresh Reuse Test Tenant",
      apiKeyHash: `test-hash-${tenantId}`,
    });
    await db.insert(users).values({ id: userId, email: `${userId}@example.com` });
    await db.insert(userTenants).values({ userId, tenantId, role: "owner" });
    await db.insert(refreshTokens).values({
      id: randomUUID(),
      userId,
      tenantId,
      tokenHash: hashSha256Hex(rawRefreshToken),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    });

    const firstUse = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rawRefreshToken }),
    });
    expect(firstUse.status).toBe(200);

    const reused = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rawRefreshToken }),
    });
    expect(reused.status).toBe(401);
    expect(await reused.json()).toEqual({
      ok: false,
      error: "Refresh token reuse detected. Please sign in again.",
    });

    const remaining = await db.select().from(refreshTokens);
    expect(remaining.some((row) => row.userId === userId)).toBe(false);
  });

  it("refresh flow still works without a valid access token", async () => {
    const db = getDb();
    const userId = randomUUID();
    const tenantId = `tenant-refresh-${Date.now()}`;
    const rawRefreshToken = `refresh-${randomUUID()}`;

    await db
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Refresh Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: `0x${tenantId
          .replace(/[^a-f0-9]/gi, "")
          .padEnd(40, "0")
          .slice(0, 40)}`,
      })
      .onConflictDoNothing();
    await db.insert(users).values({ id: userId, email: `${userId}@example.com` });
    await db
      .insert(userTenants)
      .values({ userId, tenantId, role: "owner", customMetadata: { tenantPlan: "pro" } });
    await db.insert(refreshTokens).values({
      id: randomUUID(),
      userId,
      tenantId,
      tokenHash: hashSha256Hex(rawRefreshToken),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    });

    const expiredAccessToken = await new SignJWT({
      address: "0xexpired",
      tenantId,
      userId,
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt(Math.floor(Date.now() / 1000) - 3600)
      .setJti(randomUUID())
      .setIssuer(JWT_ISSUER)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 1)
      .sign(JWT_SECRET);
    expect(await verifySessionToken(expiredAccessToken)).toBeNull();

    const res = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rawRefreshToken }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store, max-age=0");
    expect(res.headers.get("Pragma")).toBe("no-cache");
    expect(res.headers.get("Expires")).toBe("0");
    const json = (await res.json()) as {
      ok: boolean;
      token: string;
      refreshToken: string;
      expiresIn: number;
    };
    expect(json.ok).toBe(true);
    expect(json.expiresIn).toBe(900);
    expect(await verifySessionToken(json.token)).toMatchObject({
      userId,
      tenantId,
    });
  });

  it("rotates a refresh token across memberships and rejects a non-member target", async () => {
    const db = getDb();
    const userId = randomUUID();
    const sourceTenantId = `tenant-refresh-source-${Date.now()}`;
    const targetTenantId = `tenant-refresh-target-${Date.now()}`;
    const deniedTenantId = `tenant-refresh-denied-${Date.now()}`;
    const rawRefreshToken = `refresh-switch-${randomUUID()}`;

    for (const [id, name] of [
      [sourceTenantId, "Refresh Source"],
      [targetTenantId, "Refresh Target"],
      [deniedTenantId, "Refresh Denied"],
    ]) {
      await db.insert(tenants).values({ id, name, apiKeyHash: `hash-${id}` });
    }
    await db.insert(users).values({ id: userId, email: `${userId}@example.com` });
    await db.insert(userTenants).values([
      { userId, tenantId: sourceTenantId, role: "owner" },
      { userId, tenantId: targetTenantId, role: "member" },
    ]);
    await db.insert(refreshTokens).values({
      id: randomUUID(),
      userId,
      tenantId: sourceTenantId,
      tokenHash: hashSha256Hex(rawRefreshToken),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    });
    // A cross-tenant refresh requires login provenance and a recent MFA step-up.
    await seedRefreshSessionClaims(rawRefreshToken, {
      authMethod: "email",
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });

    const switched = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rawRefreshToken, tenantId: targetTenantId }),
    });
    expect(switched.status).toBe(200);
    const switchedBody = (await switched.json()) as { token: string; refreshToken: string };
    expect(await verifySessionToken(switchedBody.token)).toMatchObject({
      userId,
      tenantId: targetTenantId,
    });

    const deniedRefreshToken = `refresh-switch-denied-${randomUUID()}`;
    await db.insert(refreshTokens).values({
      id: randomUUID(),
      userId,
      tenantId: targetTenantId,
      tokenHash: hashSha256Hex(deniedRefreshToken),
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    });
    await seedRefreshSessionClaims(deniedRefreshToken, {
      authMethod: "email",
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });
    const denied = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        refreshToken: deniedRefreshToken,
        tenantId: deniedTenantId,
      }),
    });
    expect(denied.status).toBe(403);
    expect(await denied.json()).toMatchObject({
      ok: false,
      code: "not_member",
      error: "Not a member of this tenant",
    });
    // Refused cross-tenant switch must NOT wipe the user's valid source session.
    const remainingAfterSwitchRefusal = await db.select().from(refreshTokens);
    expect(
      remainingAfterSwitchRefusal.some(
        (row) => row.userId === userId && row.tokenHash === hashSha256Hex(deniedRefreshToken),
      ),
    ).toBe(true);

    // Losing membership in the session's OWN tenant still deletes its refresh tokens.
    await db
      .delete(userTenants)
      .where(and(eq(userTenants.userId, userId), eq(userTenants.tenantId, targetTenantId)));
    const lostOwnMembership = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: deniedRefreshToken }),
    });
    expect(lostOwnMembership.status).toBe(403);
    const remainingAfterOwnRemoval = await db.select().from(refreshTokens);
    expect(remainingAfterOwnRemoval.some((row) => row.userId === userId)).toBe(false);
  });

  it("/auth/logout revokes the presented access token", async () => {
    const token = await createSessionToken("0xlogout", "tenant-logout", {
      userId: "user-logout",
    });

    const res = await authRoutes.request("/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });

    expect(res.status).toBe(200);
    expect(await verifySessionToken(token)).toBeNull();
  });

  it("issues explicit identity tokens with normalized user claims", async () => {
    const db = getDb();
    const userId = randomUUID();
    const tenantId = `tenant-identity-${Date.now()}`;
    const walletAddress = `0x${"1".repeat(40)}`;

    await db
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Identity Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: walletAddress,
      })
      .onConflictDoNothing();
    await db.insert(users).values({
      id: userId,
      email: `${userId}@example.com`,
      emailVerified: true,
      walletAddress,
      walletChain: "ethereum",
      customMetadata: { plan: "pro" },
    });
    await db
      .insert(userTenants)
      .values({ userId, tenantId, role: "owner", customMetadata: { tenantPlan: "pro" } });
    await db.insert(accounts).values({
      userId,
      provider: "github",
      providerAccountId: "gh-123",
    });

    const accessToken = await createSessionToken(walletAddress, tenantId, {
      userId,
      email: `${userId}@example.com`,
    });
    const res = await authRoutes.request("/identity-token", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      token: string;
      expiresIn: number;
      claims: {
        sub: string;
        userId: string;
        tenantId: string;
        emailVerified: boolean;
        walletAddress: string;
        customMetadata: Record<string, unknown>;
        linkedAccounts?: Array<{ provider: string; providerAccountId: string }>;
        tenantIds?: string[];
      };
    };
    expect(body.ok).toBe(true);
    expect(body.expiresIn).toBe(900);
    expect(body.claims).toMatchObject({
      sub: userId,
      userId,
      tenantId,
      emailVerified: true,
      walletAddress,
      customMetadata: { tenantPlan: "pro" },
    });
    expect(body.claims.linkedAccounts).toBeUndefined();
    expect(body.claims.tenantIds).toBeUndefined();
    const { payload: identityPayload } = await jwtVerify(body.token, identityPublicKey, {
      issuer: `${process.env.STEWARD_IDENTITY_JWT_ISSUER}/tenants/${encodeURIComponent(tenantId)}`,
      audience: process.env.STEWARD_IDENTITY_JWT_AUDIENCE,
      algorithms: ["RS256"],
    });
    expect(identityPayload).toMatchObject({
      typ: "identity",
      sub: userId,
      userId,
      tenantId,
      walletAddress,
    });
    expect(await verifySessionToken(body.token)).toBeNull();
  });

  it("rejects session tokens for deactivated users", async () => {
    const db = getDb();
    const userId = randomUUID();
    const tenantId = `tenant-deactivated-${Date.now()}`;
    const walletAddress = `0x${"2".repeat(40)}`;

    await db
      .insert(tenants)
      .values({
        id: tenantId,
        name: "Deactivated Test Tenant",
        apiKeyHash: `test-hash-${tenantId}`,
        ownerAddress: walletAddress,
      })
      .onConflictDoNothing();
    await db.insert(users).values({
      id: userId,
      email: `${userId}@example.com`,
      walletAddress,
      deactivatedAt: new Date(),
    });
    await db.insert(userTenants).values({ userId, tenantId, role: "member" });

    const token = await createSessionToken(walletAddress, tenantId, { userId });
    expect(await verifySessionToken(token)).toBeNull();
  });

  it("global agent-token revoke rejects old tokens and permits tokens after the cutoff", async () => {
    const agentId = `agent-revoke-api-${Date.now()}`;
    const oldToken = await createAgentToken(agentId, "tenant-agent-revoke");
    const { payload: oldPayload } = await jwtVerify(oldToken, JWT_SECRET, {
      issuer: JWT_ISSUER,
    });

    await revocationStore.revokeAgentTokens(
      agentId,
      Number(oldPayload.iat) + 1,
      Date.now() + 60_000,
    );
    expect(await verifyAgentToken(oldToken)).toBeNull();

    const freshAgentId = `${agentId}-fresh`;
    const freshToken = await createAgentToken(freshAgentId, "tenant-agent-revoke");
    const { payload: freshPayload } = await jwtVerify(freshToken, JWT_SECRET, {
      issuer: JWT_ISSUER,
    });
    await revocationStore.revokeAgentTokens(
      freshAgentId,
      Number(freshPayload.iat) - 1,
      Date.now() + 60_000,
    );

    expect(await verifyAgentToken(freshToken)).toMatchObject({
      agentId: freshAgentId,
    });
  });
});
