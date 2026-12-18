import { afterAll, afterEach, beforeAll, describe, expect, it } from "bun:test";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { auditEvents, closeDb, getDb, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";
import {
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  exportPKCS8,
  exportSPKI,
  generateKeyPair,
  jwtVerify,
  SignJWT,
} from "jose";
import { identityDiscoveryRoutes } from "../routes/discovery";
import { isAcceptableRedirectUri, oidcProviderRoutes } from "../routes/oidc-provider";

const ISSUER = "https://api.oidc-provider.test";
const CLIENT_ID = "rp-app";
const OTHER_CLIENT_ID = "rp-other";
const REDIRECT_URI = "https://rp.example.test/callback";
const OTHER_REDIRECT_URI = "https://other.example.test/cb";
const TENANT_ID = "oidc-pkce-tenant";

const MANAGED_KEYS = [
  "NODE_ENV",
  "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
  "STEWARD_IDENTITY_JWT_ALG",
  "STEWARD_IDENTITY_JWT_KID",
  "STEWARD_IDENTITY_JWT_ISSUER",
  "STEWARD_IDENTITY_JWT_AUDIENCE",
  "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS",
  "STEWARD_IDENTITY_JWT_KEYRING",
  "STEWARD_IDENTITY_JWT_GATE_TTL",
  "STEWARD_OIDC_CLIENTS",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_PGLITE_MEMORY",
] as const;
const saved = new Map<string, string | undefined>();

let userId: string;
let sessionToken: string;
let activeKeys: CryptoKeyPair;
let previousKeys: CryptoKeyPair;

function s256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

function newVerifier(): string {
  return randomBytes(32).toString("base64url");
}

async function authorize(
  params: Record<string, string>,
  init: { token?: string | null; method?: "GET" | "POST" } = {},
): Promise<Response> {
  const token = init.token === undefined ? sessionToken : init.token;
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  if (init.method === "GET") {
    const query = new URLSearchParams(params).toString();
    return oidcProviderRoutes.request(`${ISSUER}/authorize?${query}`, { headers });
  }
  return oidcProviderRoutes.request(`${ISSUER}/authorize`, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
}

function authorizeParams(challenge: string, overrides: Record<string, string> = {}) {
  return {
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "openid email",
    state: "state-123",
    nonce: "nonce-abc",
    ...overrides,
  };
}

async function token(params: Record<string, string>, form = true): Promise<Response> {
  return oidcProviderRoutes.request(`${ISSUER}/token`, {
    method: "POST",
    headers: {
      "Content-Type": form ? "application/x-www-form-urlencoded" : "application/json",
    },
    body: form ? new URLSearchParams(params).toString() : JSON.stringify(params),
  });
}

async function mintCode(verifier: string, overrides: Record<string, string> = {}) {
  const response = await authorize(authorizeParams(s256(verifier), overrides));
  expect(response.status).toBe(200);
  return (await response.json()) as { code: string; state: string; redirect_to: string };
}

beforeAll(async () => {
  for (const key of MANAGED_KEYS) saved.set(key, process.env[key]);
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD ??= "oidc-pkce-provider-master-password";
  activeKeys = await generateKeyPair("RS256", { extractable: true });
  previousKeys = await generateKeyPair("ES256", { extractable: true });
  process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = await exportPKCS8(activeKeys.privateKey);
  process.env.STEWARD_IDENTITY_JWT_ALG = "RS256";
  process.env.STEWARD_IDENTITY_JWT_KID = "active-2026-12";
  process.env.STEWARD_IDENTITY_JWT_ISSUER = ISSUER;
  process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify([
    { kid: "previous-2026-11", pem: await exportSPKI(previousKeys.publicKey) },
  ]);
  process.env.STEWARD_OIDC_CLIENTS = JSON.stringify([
    { client_id: CLIENT_ID, redirect_uris: [REDIRECT_URI] },
    { client_id: OTHER_CLIENT_ID, redirect_uris: [OTHER_REDIRECT_URI] },
    { client_id: "bad-client", redirect_uris: ["javascript:alert(1)", "https://x.test/a\\b"] },
  ]);

  const { createSessionToken } = await import("../routes/auth");
  userId = randomUUID();
  await getDb().insert(tenants).values({
    id: TENANT_ID,
    name: "OIDC PKCE",
    apiKeyHash: "hash",
    ownerAddress: "0x0000000000000000000000000000000000000000",
  });
  await getDb().insert(users).values({ id: userId, email: "rp-user@example.test" });
  await getDb().insert(userTenants).values({ userId, tenantId: TENANT_ID });
  sessionToken = await createSessionToken("0xoidc", TENANT_ID, {
    userId,
    email: "rp-user@example.test",
    authMethod: "passkey",
  });
});

afterEach(() => {
  process.env.STEWARD_IDENTITY_JWT_ISSUER = ISSUER;
});

afterAll(async () => {
  await closeDb();
  for (const [key, value] of saved) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("downstream OIDC provider: authorization code + S256 PKCE", () => {
  it("advertises the code flow with S256-only PKCE in discovery", async () => {
    const response = await identityDiscoveryRoutes.request(
      `${ISSUER}/.well-known/openid-configuration`,
    );
    expect(response.status).toBe(200);
    const config = (await response.json()) as Record<string, unknown>;
    expect(config).toMatchObject({
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/auth/oidc/authorize`,
      token_endpoint: `${ISSUER}/auth/oidc/token`,
      grant_types_supported: ["authorization_code"],
      code_challenge_methods_supported: ["S256"],
    });
    expect(config.response_types_supported).toContain("code");
    expect(config.response_types_supported).toContain("id_token");
    expect(config.code_challenge_methods_supported).not.toContain("plain");
  });

  it("keeps prototype-named methods as strings and records only explicit MFA", async () => {
    const { createSessionToken } = await import("../routes/auth");
    for (const withMfa of [false, true]) {
      const session = await createSessionToken("0xoidc", TENANT_ID, {
        userId,
        authMethod: "constructor",
        ...(withMfa ? { mfaVerifiedAt: Date.now() } : {}),
      });
      const verifier = newVerifier();
      const auth = await authorize(authorizeParams(s256(verifier)), { token: session });
      expect(auth.status).toBe(200);
      const { code } = (await auth.json()) as { code: string };
      const response = await token({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      });
      expect(response.status).toBe(200);
      const { id_token } = (await response.json()) as { id_token: string };
      expect(decodeJwt(id_token).amr).toEqual(withMfa ? ["constructor", "mfa"] : ["constructor"]);
    }
  });

  it("runs the full authorize -> token -> JWKS verification flow", async () => {
    const verifier = newVerifier();
    const authorized = await mintCode(verifier);
    expect(authorized.state).toBe("state-123");
    const redirect = new URL(authorized.redirect_to);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(REDIRECT_URI);
    expect(redirect.searchParams.get("code")).toBe(authorized.code);
    expect(redirect.searchParams.get("state")).toBe("state-123");

    const response = await token({
      grant_type: "authorization_code",
      code: authorized.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store, max-age=0");
    const tokens = (await response.json()) as {
      id_token: string;
      access_token: string;
      token_type: string;
      expires_in: number;
    };
    expect(tokens.expires_in).toBe(900);
    expect(tokens.token_type).toBe("Bearer");
    expect(decodeProtectedHeader(tokens.id_token)).toMatchObject({
      alg: "RS256",
      kid: "active-2026-12",
    });

    const jwksResponse = await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`);
    const jwks = (await jwksResponse.json()) as { keys: Array<Record<string, unknown>> };
    const keySet = createLocalJWKSet(jwks as never);
    const { payload } = await jwtVerify(tokens.id_token, keySet, {
      issuer: ISSUER,
      audience: CLIENT_ID,
    });
    expect(payload).toMatchObject({
      sub: userId,
      aud: CLIENT_ID,
      nonce: "nonce-abc",
      tenant_id: TENANT_ID,
      email: "rp-user@example.test",
    });
    expect(payload.amr).toEqual(["hwk"]);
    expect(typeof payload.exp).toBe("number");
    expect(typeof payload.iat).toBe("number");
    const access = await jwtVerify(tokens.access_token, keySet, {
      issuer: ISSUER,
      audience: CLIENT_ID,
    });
    expect(access.payload).toMatchObject({ sub: userId, client_id: CLIENT_ID });
    for (const claims of [payload, access.payload]) {
      expect(Number(claims.exp) - Number(claims.iat)).toBe(tokens.expires_in);
    }
  });

  it("accepts JSON token requests and GET authorize with redirect response_mode", async () => {
    const verifier = newVerifier();
    const redirect = await authorize(
      authorizeParams(s256(verifier), { response_mode: "redirect" }),
      { method: "GET" },
    );
    expect(redirect.status).toBe(302);
    const location = new URL(redirect.headers.get("Location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
    const code = location.searchParams.get("code") ?? "";
    const response = await token(
      {
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      },
      false,
    );
    expect(response.status).toBe(200);
  });

  it("never mints codes for unauthenticated callers", async () => {
    const challenge = s256(newVerifier());
    expect((await authorize(authorizeParams(challenge), { token: null })).status).toBe(401);
    expect((await authorize(authorizeParams(challenge), { token: "not-a-jwt" })).status).toBe(401);
  });

  it("rejects authorization-code replay (single-use, fails closed)", async () => {
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const body = {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    };
    expect((await token(body)).status).toBe(200);
    const replay = await token(body);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("rejects a wrong code_verifier and burns the code", async () => {
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const wrong = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: newVerifier(),
    });
    expect(wrong.status).toBe(400);
    expect(await wrong.json()).toMatchObject({ error: "invalid_grant" });
    const retry = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    expect(retry.status).toBe(400);
  });

  it("rejects code_challenge_method=plain and malformed challenges", async () => {
    const verifier = newVerifier();
    const plain = await authorize(authorizeParams(verifier, { code_challenge_method: "plain" }));
    expect(plain.status).toBe(400);
    const missing = await authorize(authorizeParams(s256(verifier), { code_challenge_method: "" }));
    expect(missing.status).toBe(400);
    const shortChallenge = await authorize(authorizeParams("abc"));
    expect(shortChallenge.status).toBe(400);
    const badResponseType = await authorize(
      authorizeParams(s256(verifier), { response_type: "token" }),
    );
    expect(badResponseType.status).toBe(400);
  });

  it("rejects redirect_uri mismatch and open-redirect variants", async () => {
    const challenge = s256(newVerifier());
    for (const redirectUri of [
      `${REDIRECT_URI}/extra`,
      `${REDIRECT_URI}?next=https://evil.test`,
      "https://rp.example.test/callbac",
      "https://rp.example.test.evil.test/callback",
      "https://rp.example.test\\@evil.test/callback",
      "//evil.test/callback",
      "https://evil.test/callback",
      OTHER_REDIRECT_URI,
    ]) {
      const response = await authorize(authorizeParams(challenge, { redirect_uri: redirectUri }));
      expect(response.status).toBe(400);
    }
    expect(isAcceptableRedirectUri("https://x.test/a\\b")).toBe(false);
    expect(isAcceptableRedirectUri("http://evil.test/cb")).toBe(false);
    expect(isAcceptableRedirectUri("http://localhost:3000/cb")).toBe(true);

    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const mismatch = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: `${REDIRECT_URI}/other`,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    expect(mismatch.status).toBe(400);
  });

  it("rejects unknown and mismatched client_id", async () => {
    const challenge = s256(newVerifier());
    expect((await authorize(authorizeParams(challenge, { client_id: "nope" }))).status).toBe(400);
    expect((await authorize(authorizeParams(challenge, { client_id: "bad-client" }))).status).toBe(
      400,
    );

    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const wrongClient = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: OTHER_CLIENT_ID,
      code_verifier: verifier,
    });
    expect(wrongClient.status).toBe(400);
    expect(await wrongClient.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("rejects unsupported grant types and missing parameters", async () => {
    expect((await token({ grant_type: "client_credentials" })).status).toBe(400);
    expect((await token({ grant_type: "authorization_code", code: "x" })).status).toBe(400);
  });

  it("publishes active + previous keys so pre-rotation tokens still verify", async () => {
    const jwksResponse = await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`);
    const tenantJwksResponse = await identityDiscoveryRoutes.request(
      `${ISSUER}/tenants/${TENANT_ID}/.well-known/jwks.json`,
    );
    for (const res of [jwksResponse, tenantJwksResponse]) {
      expect(res.status).toBe(200);
      const jwks = (await res.json()) as { keys: Array<Record<string, unknown>> };
      expect(jwks.keys.map((key) => key.kid)).toEqual(["active-2026-12", "previous-2026-11"]);
      expect(jwks.keys[0]).toMatchObject({ kty: "RSA", alg: "RS256", use: "sig" });
      expect(jwks.keys[1]).toMatchObject({ kty: "EC", alg: "ES256", crv: "P-256", use: "sig" });
      for (const key of jwks.keys) {
        for (const member of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) {
          expect(key[member]).toBeUndefined();
        }
      }
    }
    const jwks = (await (
      await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`)
    ).json()) as { keys: never[] };
    const keySet = createLocalJWKSet({ keys: jwks.keys });

    // A token signed before rotation with the previous key still verifies.
    const legacy = await new SignJWT({ sub: userId })
      .setProtectedHeader({ alg: "ES256", kid: "previous-2026-11" })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(previousKeys.privateKey);
    await expect(
      jwtVerify(legacy, keySet, { issuer: ISSUER, audience: CLIENT_ID }),
    ).resolves.toBeDefined();

    // New tokens are signed with the active key.
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const fresh = (await (
      await token({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      })
    ).json()) as { id_token: string };
    expect(decodeProtectedHeader(fresh.id_token).kid).toBe("active-2026-12");
    await expect(
      jwtVerify(fresh.id_token, keySet, { issuer: ISSUER, audience: CLIENT_ID }),
    ).resolves.toBeDefined();
  });

  it("fails closed when previous keys contain private material", async () => {
    const original = process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
    process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify([
      await exportPKCS8(previousKeys.privateKey),
    ]);
    try {
      const response = await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`);
      expect(response.status).toBe(503);
      expect(await response.text()).not.toContain("PRIVATE");
    } finally {
      process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = original;
    }
  });

  it("supports comma-separated previous PEMs with deterministic thumbprint kids", async () => {
    const original = process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
    const extra = await generateKeyPair("RS256", { extractable: true });
    process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = [
      await exportSPKI(previousKeys.publicKey),
      await exportSPKI(extra.publicKey),
    ].join(",");
    try {
      const first = (await (
        await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`)
      ).json()) as { keys: Array<{ kid: string }> };
      const second = (await (
        await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`)
      ).json()) as { keys: Array<{ kid: string }> };
      expect(first.keys).toHaveLength(3);
      expect(first.keys.map((k) => k.kid)).toEqual(second.keys.map((k) => k.kid));
    } finally {
      process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = original;
    }
  });

  it("refuses to mint tokens while the previous-keys list cannot be published", async () => {
    const original = process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = "[not json";
    try {
      const jwks = await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`);
      expect(jwks.status).toBe(503);
      const res = await token({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      });
      expect(res.status).toBe(503);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.error).toBe("temporarily_unavailable");
      expect(body.id_token).toBeUndefined();
    } finally {
      process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = original;
    }
  });

  it("signs id and access tokens with the keyring handoff key and publishes both keys", async () => {
    const saved = ["PRIVATE_KEY", "KID", "PREVIOUS_PUBLIC_KEYS"].map((k) => {
      const name = `STEWARD_IDENTITY_JWT_${k}`;
      const value = process.env[name];
      delete process.env[name];
      return [name, value] as const;
    });
    const next = await generateKeyPair("RS256", { extractable: true });
    const longAgo = new Date(Date.now() - 2 * 86_400_000).toISOString();
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    process.env.STEWARD_IDENTITY_JWT_KEYRING = JSON.stringify([
      {
        kid: "ring-old",
        alg: "RS256",
        state: "active",
        privateKey: await exportPKCS8(activeKeys.privateKey),
        publishedAt: longAgo,
      },
      {
        kid: "ring-new",
        alg: "RS256",
        state: "next",
        privateKey: await exportPKCS8(next.privateKey),
        publishedAt: longAgo,
        activateNotBefore: longAgo,
      },
    ]);
    try {
      const jwks = (await (
        await identityDiscoveryRoutes.request(`${ISSUER}/.well-known/jwks.json`)
      ).json()) as { keys: Array<{ kid: string }> };
      expect(jwks.keys.map((k) => k.kid)).toEqual(["ring-new", "ring-old"]);
      const res = await token({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { id_token: string; access_token: string };
      const keySet = createLocalJWKSet(jwks as never);
      for (const t of [body.id_token, body.access_token]) {
        expect(decodeProtectedHeader(t).kid).toBe("ring-new");
        await expect(
          jwtVerify(t, keySet, { issuer: ISSUER, audience: CLIENT_ID }),
        ).resolves.toBeDefined();
      }
    } finally {
      delete process.env.STEWARD_IDENTITY_JWT_KEYRING;
      for (const [name, value] of saved) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  it("writes verified-tenant RLS audit events on authorize and token exchange", async () => {
    const verifier = newVerifier();
    const { code } = await mintCode(verifier);
    const tokenRes = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    expect(tokenRes.status).toBe(200);

    const rows = await getDb()
      .select({ action: auditEvents.action, actorId: auditEvents.actorId })
      .from(auditEvents)
      .where(and(eq(auditEvents.tenantId, TENANT_ID), eq(auditEvents.actorId, userId)));
    const actions = rows.map((r) => r.action);
    expect(actions).toContain("auth.oidc_provider.authorize");
    expect(actions).toContain("auth.oidc_provider.token");
  });

  it("rejects authorize when the session user is not an active member of the tenant", async () => {
    const { createSessionToken } = await import("../routes/auth");
    const outsiderId = randomUUID();
    await getDb().insert(users).values({ id: outsiderId, email: "outsider@example.test" });
    const outsiderToken = await createSessionToken("0xoutsider", TENANT_ID, {
      userId: outsiderId,
      email: "outsider@example.test",
      authMethod: "passkey",
    });

    const response = await authorize(authorizeParams(s256(newVerifier())), {
      token: outsiderToken,
    });
    // verifySessionToken fails closed with 401 login_required when membership is absent.
    expect(response.status).toBe(401);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("login_required");
  });

  it("rejects token exchange if tenant membership was revoked after authorize", async () => {
    const { createSessionToken } = await import("../routes/auth");
    const revokedUserId = randomUUID();
    await getDb().insert(users).values({ id: revokedUserId, email: "revoked@example.test" });
    await getDb().insert(userTenants).values({ userId: revokedUserId, tenantId: TENANT_ID });
    const revokedToken = await createSessionToken("0xrevoked", TENANT_ID, {
      userId: revokedUserId,
      email: "revoked@example.test",
      authMethod: "passkey",
    });

    const verifier = newVerifier();
    const authRes = await authorize(authorizeParams(s256(verifier)), { token: revokedToken });
    expect(authRes.status).toBe(200);
    const { code } = (await authRes.json()) as { code: string };

    // Remove tenant membership before token exchange.
    await getDb()
      .delete(userTenants)
      .where(and(eq(userTenants.userId, revokedUserId), eq(userTenants.tenantId, TENANT_ID)));

    const tokenRes = await token({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    expect(tokenRes.status).toBe(403);
    const body = (await tokenRes.json()) as { error: string };
    expect(body.error).toBe("access_denied");
  });

  describe("client tenant binding re-check at token redemption", () => {
    const OTHER_TENANT_ID = "oidc-pkce-other-tenant";
    let defaultClients: string | undefined;

    function setClientBinding(tenantId: string | null): void {
      process.env.STEWARD_OIDC_CLIENTS = JSON.stringify([
        {
          client_id: CLIENT_ID,
          redirect_uris: [REDIRECT_URI],
          ...(tenantId ? { tenant_id: tenantId } : {}),
        },
      ]);
    }

    function redeem(code: string, verifier: string): Promise<Response> {
      return token({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      });
    }

    beforeAll(() => {
      defaultClients = process.env.STEWARD_OIDC_CLIENTS;
    });

    afterEach(() => {
      process.env.STEWARD_OIDC_CLIENTS = defaultClients;
    });

    it("rejects a code when the client was re-bound to another tenant and burns it", async () => {
      setClientBinding(TENANT_ID);
      const verifier = newVerifier();
      const { code } = await mintCode(verifier);

      setClientBinding(OTHER_TENANT_ID);
      const rebound = await redeem(code, verifier);
      expect(rebound.status).toBe(400);
      const body = (await rebound.json()) as { error: string; error_description: string };
      expect(body.error).toBe("invalid_grant");
      expect(body.error_description).not.toContain(OTHER_TENANT_ID);
      expect(body.error_description).not.toContain(TENANT_ID);

      // Restoring the original binding does not revive the code: it was consumed.
      setClientBinding(TENANT_ID);
      const retry = await redeem(code, verifier);
      expect(retry.status).toBe(400);
      expect(await retry.json()).toMatchObject({ error: "invalid_grant" });
    });

    it("still redeems a code when the client tenant binding is unchanged", async () => {
      setClientBinding(TENANT_ID);
      const verifier = newVerifier();
      const { code } = await mintCode(verifier);
      const response = await redeem(code, verifier);
      expect(response.status).toBe(200);
      const body = (await response.json()) as { access_token: string };
      expect(decodeJwt(body.access_token).tenant_id).toBe(TENANT_ID);
    });

    it("still redeems a code for an unbound client", async () => {
      setClientBinding(null);
      const verifier = newVerifier();
      const { code } = await mintCode(verifier);
      const response = await redeem(code, verifier);
      expect(response.status).toBe(200);
      const body = (await response.json()) as { access_token: string };
      expect(decodeJwt(body.access_token).tenant_id).toBe(TENANT_ID);
    });
  });
});
