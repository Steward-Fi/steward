import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { generateTotp, hashSha256Hex } from "@stwd/auth";
import {
  auditEvents,
  closeDb,
  getDb,
  refreshTokens,
  tenantConfigs,
  tenantSamlSsoConfigs,
  tenantSsoDomains,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";

process.env.NODE_ENV = "test";
process.env.STEWARD_MASTER_PASSWORD ??= "refresh-tenant-switch-master-password";
process.env.STEWARD_JWT_SECRET ??= "refresh-tenant-switch-jwt-secret-with-enough-bytes";
process.env.STEWARD_AUDIT_HMAC_KEY ??= "refresh-tenant-switch-audit-hmac-key-with-enough-bytes";
process.env.STEWARD_PGLITE_MEMORY = "true";
setDefaultTimeout(30_000);

let authRoutes: typeof import("../routes/auth").authRoutes;
let createSessionToken: typeof import("../routes/auth").createSessionToken;
let verifySessionToken: typeof import("../routes/auth").verifySessionToken;
let seedClaims: typeof import("../routes/auth")._seedRefreshSessionClaimsForTests;

beforeAll(async () => {
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  const auth = await import("../routes/auth");
  authRoutes = auth.authRoutes;
  createSessionToken = auth.createSessionToken;
  verifySessionToken = auth.verifySessionToken;
  seedClaims = auth._seedRefreshSessionClaimsForTests;
});

afterAll(async () => {
  await closeDb();
});

type Seeded = {
  userId: string;
  email: string;
  sourceTenantId: string;
  targetTenantId: string;
  rawRefreshToken: string;
};

async function seed(
  label: string,
  claims: Record<string, unknown> | null,
  options: { emailDomain?: string } = {},
): Promise<Seeded> {
  const db = getDb();
  const unique = randomUUID().slice(0, 8);
  const userId = randomUUID();
  const email = `${label}-${unique}@${options.emailDomain ?? "app.example.test"}`;
  const sourceTenantId = `rts-src-${label}-${unique}`;
  const targetTenantId = `rts-dst-${label}-${unique}`;
  const rawRefreshToken = `refresh-${label}-${randomUUID()}`;
  for (const id of [sourceTenantId, targetTenantId]) {
    await db.insert(tenants).values({ id, name: id, apiKeyHash: `hash-${id}` });
  }
  await db.insert(users).values({ id: userId, email });
  await db.insert(userTenants).values([
    { userId, tenantId: sourceTenantId, role: "owner" },
    { userId, tenantId: targetTenantId, role: "member" },
  ]);
  await db.insert(refreshTokens).values({
    id: randomUUID(),
    userId,
    tenantId: sourceTenantId,
    tokenHash: hashSha256Hex(rawRefreshToken),
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
  });
  if (claims) await seedClaims(rawRefreshToken, claims);
  return { userId, email, sourceTenantId, targetTenantId, rawRefreshToken };
}

function refresh(refreshToken: string, tenantId?: string) {
  return authRoutes.request("/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refreshToken, ...(tenantId ? { tenantId } : {}) }),
  });
}

async function liveRefreshRows(userId: string) {
  return getDb().select().from(refreshTokens).where(eq(refreshTokens.userId, userId));
}

/** The original token must still rotate inside its own tenant after a refused switch. */
async function expectTokenUnspent(s: Seeded) {
  const rows = await liveRefreshRows(s.userId);
  expect(rows).toHaveLength(1);
  expect(rows[0]?.tokenHash).toBe(hashSha256Hex(s.rawRefreshToken));
  const sameTenant = await refresh(s.rawRefreshToken);
  expect(sameTenant.status).toBe(200);
  const body = (await sameTenant.json()) as { token: string };
  expect(await verifySessionToken(body.token)).toMatchObject({ tenantId: s.sourceTenantId });
}

describe("POST /auth/refresh cross-tenant switch", () => {
  it("refuses a switch when the session has no MFA step-up and leaves the token unspent", async () => {
    const s = await seed("nomfa", { authMethod: "email" });
    const res = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ ok: false, code: "step_up_required" });
    await expectTokenUnspent(s);
  });

  it("refuses a switch when the MFA step-up is stale", async () => {
    const s = await seed("stale", {
      authMethod: "email",
      mfaVerifiedAt: Date.now() - 30 * 60_000,
      mfaMethod: "totp",
    });
    const res = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ ok: false, code: "step_up_required" });
    await expectTokenUnspent(s);
  });

  it("allows a switch after a fresh step-up and strips MFA freshness from the new tenant", async () => {
    const now = Date.now();
    const s = await seed("fresh", {
      authMethod: "email",
      mfaVerifiedAt: now,
      mfaMethod: "totp",
      factorEnrollmentVerifiedAt: now,
      tenantId: "stale-claim-tenant",
      activeTenantId: "stale-claim-tenant",
    });
    const res = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { token: string; refreshToken: string };
    const payload = (await verifySessionToken(body.token)) as Record<string, unknown>;
    expect(payload).toMatchObject({ userId: s.userId, tenantId: s.targetTenantId });
    expect(payload.mfaVerifiedAt).toBeUndefined();
    expect(payload.mfaMethod).toBeUndefined();
    expect(payload.factorEnrollmentVerifiedAt).toBeUndefined();
    expect(payload.activeTenantId).toBeUndefined();
    expect(payload.authMethod).toBe("email");

    // The successor refresh token must not resurrect the stripped claims.
    const next = await refresh(body.refreshToken);
    expect(next.status).toBe(200);
    const nextBody = (await next.json()) as { token: string; refreshToken: string };
    const nextPayload = (await verifySessionToken(nextBody.token)) as Record<string, unknown>;
    expect(nextPayload.tenantId).toBe(s.targetTenantId);
    expect(nextPayload.mfaVerifiedAt).toBeUndefined();
    expect(nextPayload.factorEnrollmentVerifiedAt).toBeUndefined();

    // A further switch back needs its own step-up.
    const back = await refresh(nextBody.refreshToken, s.sourceTenantId);
    expect(back.status).toBe(403);
  });

  it("enforces the target tenant's login-method policy", async () => {
    const s = await seed("method", {
      authMethod: "email",
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });
    await getDb()
      .insert(tenantConfigs)
      .values({ tenantId: s.targetTenantId, authAbuseConfig: { loginMethods: { email: false } } });
    const res = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ ok: false, code: "login_method_not_allowed" });
    await expectTokenUnspent(s);
  });

  it("enforces the target tenant's SSO-required email domain", async () => {
    const domain = `sso-${randomUUID().slice(0, 8)}.alt.example.test`;
    const s = await seed(
      "sso",
      { authMethod: "email", mfaVerifiedAt: Date.now(), mfaMethod: "totp" },
      { emailDomain: domain },
    );
    await getDb()
      .insert(tenantSsoDomains)
      .values({
        tenantId: s.targetTenantId,
        domain,
        verificationToken: `vt-${randomUUID()}`,
        status: "verified",
        ssoRequired: true,
        verifiedAt: new Date(),
      });
    const res = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ ok: false, code: "login_method_not_allowed" });
    await expectTokenUnspent(s);
  });

  it("keeps same-tenant rotation (including an explicit same tenantId) and its MFA claims", async () => {
    const verifiedAt = Date.now() - 30 * 60_000;
    const s = await seed("same", {
      authMethod: "email",
      mfaVerifiedAt: verifiedAt,
      mfaMethod: "totp",
    });
    const res = await refresh(s.rawRefreshToken, s.sourceTenantId);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { token: string };
    expect(await verifySessionToken(body.token)).toMatchObject({
      tenantId: s.sourceTenantId,
      mfaVerifiedAt: verifiedAt,
      mfaMethod: "totp",
    });
  });

  it("fails closed when login provenance is missing or unrecognized", async () => {
    const missing = await seed("noprovenance", {
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });
    const missingRes = await refresh(missing.rawRefreshToken, missing.targetTenantId);
    expect(missingRes.status).toBe(403);
    expect(await missingRes.json()).toMatchObject({
      ok: false,
      code: "login_method_not_allowed",
    });
    await expectTokenUnspent(missing);

    const unknown = await seed("unknownmethod", {
      authMethod: "guest",
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });
    const unknownRes = await refresh(unknown.rawRefreshToken, unknown.targetTenantId);
    expect(unknownRes.status).toBe(403);
    expect(await unknownRes.json()).toMatchObject({
      ok: false,
      code: "login_method_not_allowed",
    });
    await expectTokenUnspent(unknown);
  });

  it("fails closed on empty and prototype-inherited authMethod claims", async () => {
    // A plain-object lookup would resolve these names through Object.prototype.
    for (const authMethod of ["constructor", "toString", "__proto__", "hasOwnProperty", ""]) {
      const s = await seed("protomethod", {
        authMethod,
        mfaVerifiedAt: Date.now(),
        mfaMethod: "totp",
      });
      await getDb()
        .insert(tenantConfigs)
        .values({ tenantId: s.targetTenantId, authAbuseConfig: { loginMethods: { email: true } } });
      const res = await refresh(s.rawRefreshToken, s.targetTenantId);
      expect({ authMethod, status: res.status }).toEqual({ authMethod, status: 403 });
      expect(await res.json()).toMatchObject({
        ok: false,
        code: "login_method_not_allowed",
        error: "Session authentication method cannot be verified for tenant switching",
      });
      await expectTokenUnspent(s);
    }
  });

  it("revokes the destination successor when the spent source token is replayed", async () => {
    const now = Date.now();
    const s = await seed("crossreuse", {
      authMethod: "email",
      mfaVerifiedAt: now,
      mfaMethod: "totp",
      factorEnrollmentVerifiedAt: now,
    });

    // 1. Switch A -> B. The successor row belongs to the destination tenant.
    const switched = await refresh(s.rawRefreshToken, s.targetTenantId);
    expect(switched.status).toBe(200);
    const { refreshToken: successor } = (await switched.json()) as { refreshToken: string };
    const afterSwitch = await liveRefreshRows(s.userId);
    expect(afterSwitch).toHaveLength(1);
    expect(afterSwitch[0]).toMatchObject({
      tenantId: s.targetTenantId,
      tokenHash: hashSha256Hex(successor),
    });

    // Seed an independent same-user refresh row in a third tenant C so user-wide
    // revocation is proven independently of the B successor row.
    const db = getDb();
    const thirdTenantId = `rts-third-${randomUUID().slice(0, 8)}`;
    const thirdRefreshToken = `refresh-third-${randomUUID()}`;
    await db
      .insert(tenants)
      .values({ id: thirdTenantId, name: thirdTenantId, apiKeyHash: `hash-${thirdTenantId}` });
    await db
      .insert(userTenants)
      .values({ userId: s.userId, tenantId: thirdTenantId, role: "member" });
    await db.insert(refreshTokens).values({
      id: randomUUID(),
      userId: s.userId,
      tenantId: thirdTenantId,
      tokenHash: hashSha256Hex(thirdRefreshToken),
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
    });
    expect(await liveRefreshRows(s.userId)).toHaveLength(2);

    // 2. Replay the spent source token. Its spent marker names tenant A, so a
    // tenant-scoped delete alone would miss B and C; the route must revoke user-wide.
    const replay = await refresh(s.rawRefreshToken);
    expect(replay.status).toBe(401);
    expect(await replay.json()).toMatchObject({
      ok: false,
      error: "Refresh token reuse detected. Please sign in again.",
    });
    expect(await liveRefreshRows(s.userId)).toHaveLength(0);

    // Confirm the reuse audit event attributes the spent marker to source tenant A.
    const reuseAudit = await db
      .select({ tenantId: auditEvents.tenantId, action: auditEvents.action })
      .from(auditEvents)
      .where(
        and(
          eq(auditEvents.actorId, s.userId),
          eq(auditEvents.action, "auth.refresh.reuse_detected"),
        ),
      );
    expect(reuseAudit).toHaveLength(1);
    expect(reuseAudit[0]?.tenantId).toBe(s.sourceTenantId);

    // 3. Both the B destination successor and the C sibling row are dead.
    for (const [token, tenantId] of [
      [successor, undefined],
      [successor, s.targetTenantId],
      [successor, s.sourceTenantId],
      [thirdRefreshToken, thirdTenantId],
    ] as const) {
      const res = await refresh(token, tenantId);
      expect({ tenantId, status: res.status }).toEqual({ tenantId, status: 401 });
    }
    expect(await liveRefreshRows(s.userId)).toHaveLength(0);
  });

  it("carries original OAuth provenance through real TOTP step-up and enforces target OAuth policy", async () => {
    const s = await seed("oauth-stepup", null);
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: s.targetTenantId,
        authAbuseConfig: { loginMethods: { oauth: { google: false } } },
      });

    // Real session minted from an OAuth google login.
    const initialAccess = await createSessionToken(
      "0x1111111111111111111111111111111111111111",
      s.sourceTenantId,
      {
        userId: s.userId,
        email: s.email,
        authMethod: "oauth",
        oauthProvider: "google",
        factorEnrollmentVerifiedAt: Date.now(),
      },
    );

    const enrollRes = await authRoutes.request("/mfa/totp/enroll", {
      method: "POST",
      headers: { Authorization: `Bearer ${initialAccess}` },
    });
    expect(enrollRes.status).toBe(200);
    const { secret } = (await enrollRes.json()) as { secret: string };

    const verifyRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${initialAccess}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: await generateTotp(secret) }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyBody = (await verifyRes.json()) as { recoveryCodes: string[] };
    expect(verifyBody.recoveryCodes.length).toBeGreaterThan(0);

    // Enabling TOTP revokes pre-MFA sessions; mint a post-enable OAuth session
    // (1s later so iat > revokedBefore) and run real /mfa/totp/step-up on it.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    const postEnableAccess = await createSessionToken(
      "0x1111111111111111111111111111111111111111",
      s.sourceTenantId,
      {
        userId: s.userId,
        email: s.email,
        authMethod: "oauth",
        oauthProvider: "google",
      },
    );

    const stepUpRes = await authRoutes.request("/mfa/totp/step-up", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${postEnableAccess}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        recoveryCode: verifyBody.recoveryCodes[0],
      }),
    });
    expect(stepUpRes.status).toBe(200);
    const stepUpBody = (await stepUpRes.json()) as { token: string; refreshToken: string };
    const stepUpPayload = await verifySessionToken(stepUpBody.token);
    expect(stepUpPayload).toMatchObject({
      authMethod: "oauth",
      oauthProvider: "google",
    });

    // Target tenant disables google OAuth: switch must be refused even after real step-up.
    const refused = await refresh(stepUpBody.refreshToken, s.targetTenantId);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({
      ok: false,
      code: "login_method_not_allowed",
    });

    // Source refresh token issued by step-up remains valid for same-tenant refresh.
    const stayed = await refresh(stepUpBody.refreshToken, s.sourceTenantId);
    expect(stayed.status).toBe(200);
  });

  it("requires a target-trusted SSO issuer on SSO-required domains for SAML and OIDC", async () => {
    const samlDomain = `saml-${randomUUID().slice(0, 8)}.corp.example.test`;
    const sSaml = await seed(
      "saml-sso",
      {
        authMethod: "saml",
        samlIdpEntityId: "https://idp-source.example.test/saml",
        mfaVerifiedAt: Date.now(),
        mfaMethod: "totp",
      },
      { emailDomain: samlDomain },
    );
    await getDb()
      .insert(tenantSsoDomains)
      .values({
        tenantId: sSaml.targetTenantId,
        domain: samlDomain,
        verificationToken: `vt-${randomUUID()}`,
        status: "verified",
        ssoRequired: true,
        verifiedAt: new Date(),
      });
    // Target trusts a different SAML IdP -> must refuse.
    const baseUrl = process.env.APP_URL || "http://localhost:3200";
    await getDb()
      .insert(tenantSamlSsoConfigs)
      .values({
        tenantId: sSaml.targetTenantId,
        enabled: true,
        status: "active",
        idpEntityId: "https://idp-target-other.example.test/saml",
        idpSsoUrl: "https://idp-target-other.example.test/sso",
        idpCertPems: ["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"],
        spEntityId: `${baseUrl.replace(/\/+$/, "")}/auth/saml/${sSaml.targetTenantId}/metadata`,
        acsUrl: `${baseUrl.replace(/\/+$/, "")}/auth/saml/${sSaml.targetTenantId}/acs`,
      });
    const wrongSaml = await refresh(sSaml.rawRefreshToken, sSaml.targetTenantId);
    expect(wrongSaml.status).toBe(403);
    expect(await wrongSaml.json()).toMatchObject({
      ok: false,
      code: "login_method_not_allowed",
    });
    await expectTokenUnspent(sSaml);

    // OIDC: untrusted issuer refused, matching enabled target issuer allowed.
    const oidcDomain = `oidc-${randomUUID().slice(0, 8)}.corp.example.com`;
    const untrustedOidc = await seed(
      "oidc-untrusted",
      {
        authMethod: "oidc",
        oidcProviderId: "okta",
        oidcIssuer: "https://untrusted.okta.example.com",
        mfaVerifiedAt: Date.now(),
        mfaMethod: "totp",
      },
      { emailDomain: oidcDomain },
    );
    await getDb()
      .insert(tenantSsoDomains)
      .values({
        tenantId: untrustedOidc.targetTenantId,
        domain: oidcDomain,
        verificationToken: `vt-${randomUUID()}`,
        status: "verified",
        ssoRequired: true,
        verifiedAt: new Date(),
      });
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: untrustedOidc.targetTenantId,
        oidcProviders: [
          {
            id: "okta",
            name: "Okta",
            issuer: "https://trusted.okta.example.com",
            jwksUri: "https://trusted.okta.example.com/.well-known/jwks.json",
            audience: ["steward-test"],
            enabled: true,
          },
        ],
      });
    const wrongOidc = await refresh(untrustedOidc.rawRefreshToken, untrustedOidc.targetTenantId);
    expect(wrongOidc.status).toBe(403);
    expect(await wrongOidc.json()).toMatchObject({
      ok: false,
      code: "login_method_not_allowed",
    });

    const oidcDomainTrusted = `oidc-ok-${randomUUID().slice(0, 8)}.corp.example.com`;
    const trustedOidc = await seed(
      "oidc-trusted",
      {
        authMethod: "oidc",
        oidcProviderId: "okta",
        oidcIssuer: "https://trusted.okta.example.com",
        mfaVerifiedAt: Date.now(),
        mfaMethod: "totp",
      },
      { emailDomain: oidcDomainTrusted },
    );
    await getDb()
      .insert(tenantSsoDomains)
      .values({
        tenantId: trustedOidc.targetTenantId,
        domain: oidcDomainTrusted,
        verificationToken: `vt-${randomUUID()}`,
        status: "verified",
        ssoRequired: true,
        verifiedAt: new Date(),
      });
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: trustedOidc.targetTenantId,
        oidcProviders: [
          {
            id: "okta",
            name: "Okta",
            issuer: "https://trusted.okta.example.com",
            jwksUri: "https://trusted.okta.example.com/.well-known/jwks.json",
            audience: ["steward-test"],
            enabled: true,
          },
        ],
      });
    const okOidc = await refresh(trustedOidc.rawRefreshToken, trustedOidc.targetTenantId);
    expect(okOidc.status).toBe(200);
  });

  it("does not delete source refresh sessions when a cross-tenant switch targets a non-member tenant", async () => {
    const s = await seed("nonmember", {
      authMethod: "email",
      mfaVerifiedAt: Date.now(),
      mfaMethod: "totp",
    });
    const foreignTenantId = `rts-foreign-${randomUUID().slice(0, 8)}`;
    await getDb()
      .insert(tenants)
      .values({
        id: foreignTenantId,
        name: foreignTenantId,
        apiKeyHash: `hash-${foreignTenantId}`,
      });

    const refused = await refresh(s.rawRefreshToken, foreignTenantId);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ ok: false, code: "not_member" });

    // Source tenant session must still be intact and usable.
    await expectTokenUnspent(s);
  });
});
