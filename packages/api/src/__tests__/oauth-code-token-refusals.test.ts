/**
 * `POST /auth/oauth/:provider/token` redeems a one-time code that is bound to a
 * redirect URI, tenant, provider and PKCE challenge. Each case breaks one
 * binding and then shows that the untouched code still redeems.
 */
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  setDefaultTimeout,
  spyOn,
} from "bun:test";
import { createHash, randomUUID } from "node:crypto";
import { closeDb } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";

setDefaultTimeout(60_000);

const REDIRECT_URI = "https://app.example.test/callback";
const OTHER_REDIRECT_URI = "https://app.example.test/other";
const TENANT_ID = "oauth-token-tenant";
const VERIFIER = "correct-verifier-0123456789-0123456789-0123456789";
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");

let auth: typeof import("../routes/auth");
let providerFetch: ReturnType<typeof spyOn<typeof globalThis, "fetch">>;
const savedRedirects = process.env.STEWARD_OAUTH_ALLOWED_REDIRECTS;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  // Both URIs are allowed, so only the binding inside the code can refuse one.
  process.env.STEWARD_OAUTH_ALLOWED_REDIRECTS = `${REDIRECT_URI},${OTHER_REDIRECT_URI}`;
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  auth = await import("../routes/auth");
  providerFetch = spyOn(globalThis, "fetch").mockImplementation((async () => {
    throw new Error("the provider must not be contacted");
  }) as unknown as typeof fetch);
});

afterAll(async () => {
  providerFetch.mockRestore();
  auth._clearOAuthCodeStoreForTests();
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
  if (savedRedirects === undefined) delete process.env.STEWARD_OAUTH_ALLOWED_REDIRECTS;
  else process.env.STEWARD_OAUTH_ALLOWED_REDIRECTS = savedRedirects;
});

beforeEach(() => {
  auth._clearOAuthCodeStoreForTests();
});

function seedCode(overrides: { expiresAt?: number } = {}): string {
  const code = `code-${randomUUID()}`;
  auth._seedOAuthExchangeCodeForTests(code, {
    token: "access-token",
    refreshToken: "refresh-token",
    redirectUri: REDIRECT_URI,
    tenantId: TENANT_ID,
    providerName: "google",
    codeChallenge: CHALLENGE,
    codeChallengeMethod: "S256",
    ...overrides,
  });
  return code;
}

async function redeem(
  code: string,
  overrides: Record<string, unknown> = {},
  { provider = "google", headers = {} as Record<string, string> } = {},
) {
  const res = await auth.authRoutes.request(`/oauth/${provider}/token`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({
      code,
      redirectUri: REDIRECT_URI,
      tenantId: TENANT_ID,
      codeVerifier: VERIFIER,
      ...overrides,
    }),
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, error: body.error, token: body.token };
}

describe("POST /auth/oauth/:provider/token", () => {
  const cases: Array<{
    name: string;
    error: string;
    body?: Record<string, unknown>;
    provider?: string;
  }> = [
    {
      name: "a different allowed redirect URI",
      body: { redirectUri: OTHER_REDIRECT_URI },
      error: "OAuth code redirectUri mismatch",
    },
    {
      name: "another tenant",
      body: { tenantId: "oauth-token-other" },
      error: "OAuth code tenant mismatch",
    },
    { name: "no tenant", body: { tenantId: undefined }, error: "OAuth code tenant mismatch" },
    { name: "another provider", provider: "discord", error: "OAuth code provider mismatch" },
    {
      name: "a missing PKCE verifier",
      body: { codeVerifier: undefined },
      error: "Invalid code verifier",
    },
    {
      name: "a wrong PKCE verifier",
      body: { codeVerifier: `${VERIFIER}-x` },
      error: "Code verifier mismatch",
    },
  ];

  for (const { name, body, provider, error } of cases) {
    it(`refuses ${name} without spending the code`, async () => {
      const code = seedCode();
      expect(await redeem(code, body, { provider })).toEqual({
        status: 401,
        error,
        token: undefined,
      });
      expect(await redeem(code)).toMatchObject({ status: 200, token: "access-token" });
    });
  }

  it("refuses an expired code", async () => {
    const code = seedCode({ expiresAt: Date.now() - 1 });
    expect(await redeem(code)).toEqual({
      status: 401,
      error: "OAuth code expired",
      token: undefined,
    });
  });

  it("refuses a second redemption", async () => {
    const code = seedCode();
    expect((await redeem(code)).status).toBe(200);
    const replay = await redeem(code);
    expect(replay.status).toBe(401);
    expect(replay.token).toBeUndefined();
    expect(providerFetch).not.toHaveBeenCalled();
  });

  it("refuses a body tenant that disagrees with the tenant header", async () => {
    const code = seedCode();
    const result = await redeem(code, {}, { headers: { "X-Steward-Tenant": "oauth-token-other" } });
    expect(result).toMatchObject({ status: 400, token: undefined });
    expect((await redeem(code)).status).toBe(200);
  });
});
