import { beforeAll, describe, expect, it } from "bun:test";
import { exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import {
  computeS256CodeChallenge,
  createStewardAuth,
  generatePkcePair,
  stewardAuth,
  withStewardAuth,
} from "../steward-auth-middleware";

const ISSUER = "https://steward.example.test";
const CLIENT_ID = "rp-app";
const REDIRECT_URI = "https://rp.example.test/callback";

type KeyRecord = { kid: string; privateKey: CryptoKey; publicJwk: JWK };
let keyA: KeyRecord;
let keyB: KeyRecord;

async function makeKey(kid: string, alg: "RS256" | "ES256"): Promise<KeyRecord> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  const publicJwk = { ...(await exportJWK(publicKey)), kid, alg, use: "sig" };
  return { kid, privateKey, publicJwk };
}

async function sign(
  key: KeyRecord,
  claims: Record<string, unknown> = {},
  opts: { iss?: string; aud?: string; alg?: string } = {},
) {
  return new SignJWT({ sub: "user-1", tenant_id: "t1", ...claims })
    .setProtectedHeader({ alg: opts.alg ?? (key.publicJwk.alg as string), kid: key.kid })
    .setIssuer(opts.iss ?? ISSUER)
    .setAudience(opts.aud ?? CLIENT_ID)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(key.privateKey);
}

function jwksServer(initial: KeyRecord[]) {
  let published = initial;
  const calls: string[] = [];
  const fetchImpl = (async (input: string, init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    if (url === `${ISSUER}/.well-known/jwks.json`) {
      return Response.json({
        keys: published.map((k) => ({ ...k.publicJwk, d: "should-be-stripped" })),
      });
    }
    if (url === `${ISSUER}/auth/oidc/token`) {
      const body = new URLSearchParams(String(init?.body));
      if (
        body.get("grant_type") !== "authorization_code" ||
        body.get("client_id") !== CLIENT_ID ||
        body.get("redirect_uri") !== REDIRECT_URI ||
        body.get("code") !== "good-code"
      ) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }
      return Response.json({
        access_token: "at",
        token_type: "Bearer",
        expires_in: 900,
        id_token: await sign(keyA, { nonce: "n-1" }),
      });
    }
    return new Response("not found", { status: 404 });
  }) as (input: string, init?: RequestInit) => Promise<Response>;
  return {
    fetchImpl,
    calls,
    publish(keys: KeyRecord[]) {
      published = keys;
    },
    jwksCalls: () => calls.filter((c) => c.endsWith("/jwks.json")).length,
  };
}

beforeAll(async () => {
  keyA = await makeKey("key-a", "RS256");
  keyB = await makeKey("key-b", "ES256");
});

describe("PKCE helpers", () => {
  it("generates an S256 pair from WebCrypto", async () => {
    const pair = await generatePkcePair();
    expect(pair.codeChallengeMethod).toBe("S256");
    expect(pair.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(pair.codeChallenge).toBe(await computeS256CodeChallenge(pair.codeVerifier));
    // RFC 7636 Appendix B vector.
    expect(await computeS256CodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe(
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
    expect(computeS256CodeChallenge("short")).rejects.toThrow();
  });
});

describe("createStewardAuth", () => {
  it("builds an authorization URL with S256 PKCE", async () => {
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
    });
    const { codeChallenge } = await generatePkcePair();
    const url = new URL(auth.buildAuthorizationUrl({ state: "s", nonce: "n", codeChallenge }));
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/auth/oidc/authorize`);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid",
      state: "s",
      nonce: "n",
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    });
    expect(() =>
      auth.buildAuthorizationUrl({ state: "s", nonce: "n", codeChallenge: "x" }),
    ).toThrow();
  });

  it("derives API endpoints from tenant-scoped issuers", () => {
    const auth = createStewardAuth({
      issuer: `${ISSUER}/tenants/acme`,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
    });
    const url = new URL(
      auth.buildAuthorizationUrl({ state: "s", nonce: "n", codeChallenge: "a".repeat(43) }),
    );
    expect(url.pathname).toBe("/auth/oidc/authorize");
  });

  it("rejects insecure configuration", () => {
    expect(() => createStewardAuth({ issuer: "http://evil.test", clientId: CLIENT_ID })).toThrow();
    expect(() => createStewardAuth({ issuer: ISSUER, clientId: "" })).toThrow();
    expect(stewardAuth).toBe(createStewardAuth);
  });

  it("exchanges a code and verifies state + nonce", async () => {
    const server = jwksServer([keyA]);
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      fetchImpl: server.fetchImpl,
    });
    const { codeVerifier } = await generatePkcePair();
    const result = await auth.exchangeCode({
      code: "good-code",
      codeVerifier,
      state: "st",
      expectedState: "st",
      expectedNonce: "n-1",
    });
    expect(result.claims).toMatchObject({ sub: "user-1", aud: CLIENT_ID, nonce: "n-1" });
    await expect(
      auth.exchangeCode({ code: "good-code", codeVerifier, state: "x", expectedState: "st" }),
    ).rejects.toThrow("state mismatch");
    await expect(
      auth.exchangeCode({ code: "good-code", codeVerifier, expectedNonce: "other" }),
    ).rejects.toThrow("nonce");
    await expect(auth.exchangeCode({ code: "bad-code", codeVerifier })).rejects.toThrow(
      "Token exchange failed",
    );
  });

  it("caches JWKS and refreshes exactly once on an unknown kid (key rotation)", async () => {
    const server = jwksServer([keyA]);
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetchImpl: server.fetchImpl,
      jwksRefreshCooldownMs: 0,
    });
    await auth.verifyIdToken(await sign(keyA));
    await auth.verifyIdToken(await sign(keyA));
    expect(server.jwksCalls()).toBe(1);

    // Issuer rotates: publishes new active key B alongside previous key A.
    server.publish([keyB, keyA]);
    await expect(auth.verifyIdToken(await sign(keyB))).resolves.toMatchObject({ sub: "user-1" });
    expect(server.jwksCalls()).toBe(2);
    // Previous-key tokens keep verifying without another fetch.
    await auth.verifyIdToken(await sign(keyA));
    expect(server.jwksCalls()).toBe(2);

    // A totally unknown kid triggers one refresh, then fails.
    const rogue = await makeKey("rogue", "ES256");
    await expect(auth.verifyIdToken(await sign(rogue))).rejects.toThrow("kid");
    expect(server.jwksCalls()).toBe(3);
  });

  it("rate-limits unknown-kid refreshes with a cooldown", async () => {
    const server = jwksServer([keyA]);
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetchImpl: server.fetchImpl,
      jwksRefreshCooldownMs: 60_000,
    });
    const rogue = await makeKey("rogue", "ES256");
    await expect(auth.verifyIdToken(await sign(rogue))).rejects.toThrow();
    await expect(auth.verifyIdToken(await sign(rogue))).rejects.toThrow();
    expect(server.jwksCalls()).toBe(2);
  });

  it("rejects wrong audience and wrong issuer", async () => {
    const server = jwksServer([keyA]);
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetchImpl: server.fetchImpl,
    });
    await expect(auth.verifyIdToken(await sign(keyA, {}, { aud: "other-app" }))).rejects.toThrow(
      "verification failed",
    );
    await expect(
      auth.verifyIdToken(await sign(keyA, {}, { iss: "https://evil.test" })),
    ).rejects.toThrow("verification failed");
    await expect(auth.verifyIdToken("not.a.jwt")).rejects.toThrow();
  });

  it("authenticates Fetch Requests (Workers / Node / Bun handlers)", async () => {
    const server = jwksServer([keyA]);
    const auth = createStewardAuth({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetchImpl: server.fetchImpl,
    });
    const good = await sign(keyA);

    const bearer = await auth.authenticateRequest(
      new Request("https://rp.example.test/api", { headers: { Authorization: `Bearer ${good}` } }),
    );
    expect(bearer).toMatchObject({ authenticated: true, claims: { sub: "user-1" } });

    const session = await auth.authenticateRequest(
      new Request("https://rp.example.test/api", { headers: { "X-Steward-Session": good } }),
    );
    expect(session.authenticated).toBe(true);

    const missing = await auth.authenticateRequest(new Request("https://rp.example.test/api"));
    expect(missing).toEqual({ authenticated: false, error: "missing_token", status: 401 });

    const wrongAud = await auth.authenticateRequest(
      new Request("https://rp.example.test/api", {
        headers: { Authorization: `Bearer ${await sign(keyA, {}, { aud: "x" })}` },
      }),
    );
    expect(wrongAud).toMatchObject({ authenticated: false, status: 401 });

    // Cloudflare Workers style: export default { fetch: withStewardAuth(...) }
    const worker = {
      fetch: withStewardAuth(auth, (_req, claims, _env: unknown) =>
        Response.json({ sub: claims.sub }),
      ),
    };
    const ok = await worker.fetch(
      new Request("https://rp.example.test/", { headers: { Authorization: `Bearer ${good}` } }),
      {},
    );
    expect(await ok.json()).toEqual({ sub: "user-1" });
    const denied = await worker.fetch(new Request("https://rp.example.test/"), {});
    expect(denied.status).toBe(401);
    expect(denied.headers.get("WWW-Authenticate")).toContain("Bearer");
  });

  it("has no node: imports (runs on Workers)", async () => {
    const source = await Bun.file(new URL("../steward-auth-middleware.ts", import.meta.url)).text();
    expect(source).not.toMatch(/from\s+["']node:/);
  });
});
