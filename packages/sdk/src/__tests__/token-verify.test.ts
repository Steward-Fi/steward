import { describe, expect, test } from "bun:test";
import { exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";

import {
  createStewardJwtVerifier,
  extractBearerToken,
  type StewardJsonWebKeySet,
  type StewardTokenErrorCode,
  StewardTokenVerificationError,
  verifyStewardToken,
} from "../index";

const ISSUER = "https://auth.example.test";
const AUDIENCE = "example-api";
const TENANT = "tenant-a";
const SECRET = "0123456789abcdef0123456789abcdef-hs256-test-secret";
const NOW_MS = Date.UTC(2026, 0, 15, 12, 0, 0);
const NOW_S = Math.floor(NOW_MS / 1000);
const now = () => NOW_MS;

function b64url(value: string | Uint8Array): string {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function baseClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "user-1",
    tenant_id: TENANT,
    iat: NOW_S - 10,
    exp: NOW_S + 600,
    ...overrides,
  };
}

function stripUndefined(claims: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(claims).filter(([, value]) => value !== undefined));
}

async function signHs(
  claims: Record<string, unknown> = baseClaims(),
  header: Record<string, unknown> = { alg: "HS256", typ: "JWT" },
  secret = SECRET,
): Promise<string> {
  return new SignJWT(stripUndefined(claims))
    .setProtectedHeader(header as { alg: string })
    .sign(new TextEncoder().encode(secret));
}

/** Hand-rolled HS256 signer so tests can emit headers jose refuses to produce. */
async function signHsRaw(claims: Record<string, unknown>, header: Record<string, unknown>) {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(input));
  return `${input}.${b64url(new Uint8Array(sig))}`;
}

async function rsaKey(kid: string) {
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = (await exportJWK(publicKey)) as JWK;
  return { privateKey, jwk: { ...jwk, kid, alg: "RS256", use: "sig" } };
}

async function signRs(
  privateKey: CryptoKey,
  kid: string | undefined,
  claims: Record<string, unknown> = baseClaims(),
): Promise<string> {
  const header: { alg: string; kid?: string; typ: string } = { alg: "RS256", typ: "JWT" };
  if (kid) header.kid = kid;
  return new SignJWT(stripUndefined(claims)).setProtectedHeader(header).sign(privateKey);
}

function hsVerifier(overrides: Record<string, unknown> = {}) {
  return createStewardJwtVerifier({
    algorithm: "HS256",
    secret: SECRET,
    issuer: ISSUER,
    audience: AUDIENCE,
    tenantId: TENANT,
    now,
    ...overrides,
  } as Parameters<typeof createStewardJwtVerifier>[0]);
}

async function expectCode(promise: Promise<unknown>, code: StewardTokenErrorCode): Promise<void> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(StewardTokenVerificationError);
    expect((error as StewardTokenVerificationError).code).toBe(code);
    return;
  }
  throw new Error(`expected rejection with ${code}`);
}

function expectConfigError(fn: () => unknown): void {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(StewardTokenVerificationError);
    expect((error as StewardTokenVerificationError).code).toBe("config_invalid");
    return;
  }
  throw new Error("expected config_invalid");
}

function jwksFetch(state: { body: unknown; status?: number; calls: number; throws?: boolean }) {
  return (async () => {
    state.calls += 1;
    if (state.throws) throw new Error("network down");
    return new Response(JSON.stringify(state.body), {
      status: state.status ?? 200,
      headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;
}

describe("HS256 verification", () => {
  test("accepts a valid token and returns the tenant and subject", async () => {
    const result = await hsVerifier().verify(await signHs());
    expect(result.tenantId).toBe(TENANT);
    expect(result.subject).toBe("user-1");
    expect(result.algorithm).toBe("HS256");
  });

  test("accepts Steward's native tenantId claim", async () => {
    const token = await signHs(baseClaims({ tenant_id: undefined, tenantId: TENANT }));
    expect((await hsVerifier().verify(token)).tenantId).toBe(TENANT);
  });

  test("one-shot verifyStewardToken works", async () => {
    const result = await verifyStewardToken(await signHs(), {
      algorithm: "HS256",
      secret: SECRET,
      issuer: ISSUER,
      audience: AUDIENCE,
      now,
    });
    expect(result.tenantId).toBe(TENANT);
  });

  test("rejects a token signed with a different secret", async () => {
    const token = await signHs(baseClaims(), undefined, `${SECRET}-other`);
    await expectCode(hsVerifier().verify(token), "invalid_signature");
  });

  test("rejects a tampered payload", async () => {
    const [h, , s] = (await signHs()).split(".");
    const forged = `${h}.${b64url(JSON.stringify(baseClaims({ tenant_id: "tenant-b" })))}.${s}`;
    await expectCode(hsVerifier({ tenantId: undefined }).verify(forged), "invalid_signature");
  });
});

describe("algorithm pinning", () => {
  test("rejects alg=none (unsigned) tokens", async () => {
    const token = `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(
      JSON.stringify(baseClaims()),
    )}.`;
    await expectCode(hsVerifier().verify(token), "unsupported_alg");
    const withSig = `${token}AAAA`;
    await expectCode(hsVerifier().verify(withSig), "unsupported_alg");
  });

  test("rejects case variants of the pinned alg", async () => {
    const token = await signHs(baseClaims(), { alg: "HS256" });
    const [, p, s] = token.split(".");
    const lower = `${b64url(JSON.stringify({ alg: "hs256" }))}.${p}.${s}`;
    await expectCode(hsVerifier().verify(lower), "unsupported_alg");
  });

  test("rejects HS384/HS512 on an HS256 verifier", async () => {
    const token = await new SignJWT(baseClaims())
      .setProtectedHeader({ alg: "HS512" })
      .sign(new TextEncoder().encode(SECRET));
    await expectCode(hsVerifier().verify(token), "unsupported_alg");
  });

  test("rejects RS256 tokens on an HS256 verifier", async () => {
    const { privateKey } = await rsaKey("k1");
    await expectCode(hsVerifier().verify(await signRs(privateKey, "k1")), "unsupported_alg");
  });

  test("rejects HS256 alg-confusion against an RS256 verifier (public key as HMAC secret)", async () => {
    const { jwk } = await rsaKey("k1");
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwks: { keys: [jwk] } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      now,
    });
    const confused = await signHs(baseClaims(), { alg: "HS256", kid: "k1" }, JSON.stringify(jwk));
    await expectCode(verifier.verify(confused), "unsupported_alg");
  });

  test("rejects header-supplied key material and crit", async () => {
    for (const extra of [
      { jwk: { kty: "oct", k: "AA" } },
      { jku: "https://evil.test/jwks" },
      { x5u: "https://evil.test/cert" },
      { x5c: ["AAAA"] },
      { crit: ["exp"] },
    ]) {
      const token = await signHsRaw(baseClaims(), { alg: "HS256", ...extra });
      await expectCode(hsVerifier().verify(token), "unsupported_header");
    }
  });
});

describe("claim enforcement", () => {
  test("wrong issuer", async () => {
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ iss: `${ISSUER}/` }))),
      "invalid_issuer",
    );
  });

  test("wrong audience", async () => {
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ aud: "other-api" }))),
      "invalid_audience",
    );
  });

  test("multi-valued aud is rejected unless explicitly allowed", async () => {
    const token = await signHs(baseClaims({ aud: [AUDIENCE, "other-api"] }));
    await expectCode(hsVerifier().verify(token), "invalid_audience");
    expect((await hsVerifier({ allowAudienceArray: true }).verify(token)).tenantId).toBe(TENANT);
    const single = await signHs(baseClaims({ aud: [AUDIENCE] }));
    expect((await hsVerifier().verify(single)).tenantId).toBe(TENANT);
  });

  test("wrong tenant", async () => {
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ tenant_id: "tenant-b" }))),
      "tenant_mismatch",
    );
  });

  test("disagreeing tenant_id and tenantId", async () => {
    await expectCode(
      hsVerifier({ tenantId: undefined }).verify(
        await signHs(baseClaims({ tenant_id: TENANT, tenantId: "tenant-b" })),
      ),
      "invalid_claim",
    );
  });

  test("expired token, with bounded skew", async () => {
    const expired = await signHs(baseClaims({ exp: NOW_S - 31 }));
    await expectCode(hsVerifier().verify(expired), "token_expired");
    const withinSkew = await signHs(baseClaims({ exp: NOW_S - 10 }));
    expect((await hsVerifier().verify(withinSkew)).tenantId).toBe(TENANT);
    await expectCode(hsVerifier({ clockSkewSeconds: 0 }).verify(withinSkew), "token_expired");
  });

  test("not-yet-valid and future iat", async () => {
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ nbf: NOW_S + 120 }))),
      "token_not_yet_valid",
    );
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ iat: NOW_S + 120 }))),
      "invalid_claim",
    );
  });

  for (const claim of ["iss", "aud", "exp", "tenant_id"]) {
    test(`missing ${claim}`, async () => {
      const token = await signHs(baseClaims({ [claim]: undefined }));
      await expectCode(hsVerifier().verify(token), "missing_claim");
    });
  }

  test("malformed claim types", async () => {
    await expectCode(
      hsVerifier().verify(await signHs(baseClaims({ exp: "tomorrow" }))),
      "invalid_claim",
    );
    await expectCode(
      hsVerifier({ tenantId: undefined }).verify(await signHs(baseClaims({ tenant_id: 42 }))),
      "invalid_claim",
    );
    await expectCode(
      hsVerifier({ tenantId: undefined }).verify(await signHs(baseClaims({ tenant_id: "" }))),
      "invalid_claim",
    );
  });

  test("malformed tokens", async () => {
    const verifier = hsVerifier();
    for (const bad of ["", "abc", "a.b", "a.b.c.d", "!!.!!.!!", `${b64url("[]")}.e30.AA`]) {
      await expectCode(verifier.verify(bad), "malformed_token");
    }
    await expectCode(verifier.verify(undefined as unknown as string), "malformed_token");
  });

  test("verifyResult never throws", async () => {
    const result = await hsVerifier().verifyResult("garbage");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("malformed_token");
    const ok = await hsVerifier().verifyResult(await signHs());
    expect(ok.ok).toBe(true);
  });
});

describe("RS256 with JWKS and overlapping rotation", () => {
  test("static JWKS verifies tokens from either overlapping key", async () => {
    const oldKey = await rsaKey("2026-01");
    const newKey = await rsaKey("2026-02");
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwks: { keys: [oldKey.jwk, newKey.jwk] } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      tenantId: TENANT,
      now,
    });
    const a = await verifier.verify(await signRs(oldKey.privateKey, "2026-01"));
    const b = await verifier.verify(await signRs(newKey.privateKey, "2026-02"));
    expect(a.keyId).toBe("2026-01");
    expect(b.keyId).toBe("2026-02");
    // A token without kid is ambiguous while two keys are published.
    await expectCode(verifier.verify(await signRs(newKey.privateKey, undefined)), "unknown_kid");
    // A kid pointing at the other key fails signature verification.
    await expectCode(
      verifier.verify(await signRs(newKey.privateKey, "2026-01")),
      "invalid_signature",
    );
  });

  test("JWKS URL: new kid triggers refetch, retired key stops verifying", async () => {
    const oldKey = await rsaKey("old");
    const newKey = await rsaKey("new");
    const state = { body: { keys: [oldKey.jwk] } as unknown, calls: 0 };
    let clock = NOW_MS;
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwksUrl: "https://auth.example.test/.well-known/jwks.json",
      issuer: ISSUER,
      audience: AUDIENCE,
      tenantId: TENANT,
      jwksRefetchCooldownMs: 0,
      fetch: jwksFetch(state),
      now: () => clock,
    });

    await verifier.verify(await signRs(oldKey.privateKey, "old"));
    await verifier.verify(await signRs(oldKey.privateKey, "old"));
    expect(state.calls).toBe(1); // cached

    // Publish the new key alongside the old one (overlap window).
    state.body = { keys: [oldKey.jwk, newKey.jwk] };
    const fresh = await verifier.verify(await signRs(newKey.privateKey, "new"));
    expect(fresh.keyId).toBe("new");
    expect(state.calls).toBe(2);
    await verifier.verify(await signRs(oldKey.privateKey, "old"));

    // Retire the old key; after the cache TTL elapses old tokens fail.
    state.body = { keys: [newKey.jwk] };
    clock += 6 * 60_000;
    await expectCode(verifier.verify(await signRs(oldKey.privateKey, "old")), "unknown_kid");
    await verifier.verify(await signRs(newKey.privateKey, "new"));
  });

  test("JWKS URL plus a pinned retiring key keeps old tokens valid across a single-key endpoint", async () => {
    // Steward publishes only its current identity key. A relying party keeps
    // the retiring public key pinned locally until old tokens expire.
    const oldKey = await rsaKey("old");
    const newKey = await rsaKey("new");
    const state = { body: { keys: [newKey.jwk] } as unknown, calls: 0 };
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwksUrl: "https://auth.example.test/jwks",
      jwks: { keys: [oldKey.jwk] } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      fetch: jwksFetch(state),
      now,
    });
    expect((await verifier.verify(await signRs(oldKey.privateKey, "old"))).keyId).toBe("old");
    expect((await verifier.verify(await signRs(newKey.privateKey, "new"))).keyId).toBe("new");

    // Same kid, different key material between pinned and fetched sets: fail closed.
    const impostor = await rsaKey("old");
    state.body = { keys: [impostor.jwk] };
    const conflicted = createStewardJwtVerifier({
      algorithm: "RS256",
      jwksUrl: "https://auth.example.test/jwks",
      jwks: { keys: [oldKey.jwk] } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      fetch: jwksFetch(state),
      now,
    });
    await expectCode(conflicted.verify(await signRs(impostor.privateKey, "old")), "unknown_kid");
  });

  test("unknown kid refetches are rate limited by the cooldown", async () => {
    const key = await rsaKey("k1");
    const state = { body: { keys: [key.jwk] } as unknown, calls: 0 };
    let clock = NOW_MS;
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwksUrl: "https://auth.example.test/jwks",
      issuer: ISSUER,
      audience: AUDIENCE,
      fetch: jwksFetch(state),
      now: () => clock,
    });
    await verifier.verify(await signRs(key.privateKey, "k1"));
    for (let i = 0; i < 5; i++) {
      await expectCode(verifier.verify(await signRs(key.privateKey, `bogus-${i}`)), "unknown_kid");
    }
    // Within the default 30 s cooldown no unknown kid can force a refetch.
    expect(state.calls).toBe(1);
    clock += 31_000;
    for (let i = 0; i < 5; i++) {
      await expectCode(verifier.verify(await signRs(key.privateKey, `again-${i}`)), "unknown_kid");
    }
    expect(state.calls).toBe(2);
  });

  test("JWKS fetch failures fail closed with no stale fallback", async () => {
    const key = await rsaKey("k1");
    const state = { body: { keys: [key.jwk] } as unknown, calls: 0, throws: true };
    let clock = NOW_MS;
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwksUrl: "https://auth.example.test/jwks",
      issuer: ISSUER,
      audience: AUDIENCE,
      fetch: jwksFetch(state),
      now: () => clock,
    });
    const token = await signRs(key.privateKey, "k1", baseClaims({ exp: NOW_S + 3600 }));
    await expectCode(verifier.verify(token), "jwks_unavailable");

    state.throws = false;
    await verifier.verify(token);

    // Cache expires and the endpoint now returns 500: reject, do not reuse stale keys.
    state.status = 500;
    clock += 10 * 60_000;
    await expectCode(verifier.verify(token), "jwks_unavailable");

    state.status = 200;
    state.body = "not a keyset";
    clock += 10 * 60_000;
    await expectCode(verifier.verify(token), "jwks_unavailable");

    state.body = { keys: [{ ...key.jwk, d: "private" }] };
    clock += 10 * 60_000;
    await expectCode(verifier.verify(token), "jwks_unavailable");

    state.body = { keys: [] };
    clock += 10 * 60_000;
    await expectCode(verifier.verify(token), "jwks_unavailable");
  });

  test("ignores non-RS256 keys in the set", async () => {
    const key = await rsaKey("k1");
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwks: {
        keys: [
          { kty: "oct", kid: "hmac", k: "c2VjcmV0" },
          { ...key.jwk, kid: "enc", use: "enc" },
          key.jwk,
        ],
      } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      now,
    });
    await expectCode(verifier.verify(await signRs(key.privateKey, "hmac")), "unknown_kid");
    await expectCode(verifier.verify(await signRs(key.privateKey, "enc")), "unknown_kid");
    expect((await verifier.verify(await signRs(key.privateKey, "k1"))).keyId).toBe("k1");
  });

  test("wrong issuer / tenant / expiry still enforced on RS256", async () => {
    const key = await rsaKey("k1");
    const verifier = createStewardJwtVerifier({
      algorithm: "RS256",
      jwks: { keys: [key.jwk] } as StewardJsonWebKeySet,
      issuer: ISSUER,
      audience: AUDIENCE,
      tenantId: TENANT,
      now,
    });
    await expectCode(
      verifier.verify(await signRs(key.privateKey, "k1", baseClaims({ iss: "https://evil" }))),
      "invalid_issuer",
    );
    await expectCode(
      verifier.verify(await signRs(key.privateKey, "k1", baseClaims({ tenant_id: "x" }))),
      "tenant_mismatch",
    );
    await expectCode(
      verifier.verify(await signRs(key.privateKey, "k1", baseClaims({ exp: NOW_S - 600 }))),
      "token_expired",
    );
  });
});

describe("fail-closed configuration", () => {
  const base = { issuer: ISSUER, audience: AUDIENCE };

  test("rejects missing or unpinned algorithm", () => {
    expectConfigError(() =>
      createStewardJwtVerifier({ ...base, secret: SECRET } as unknown as Parameters<
        typeof createStewardJwtVerifier
      >[0]),
    );
    for (const algorithm of ["none", "ES256", "HS512", "hs256"]) {
      expectConfigError(() =>
        createStewardJwtVerifier({ ...base, algorithm, secret: SECRET } as unknown as Parameters<
          typeof createStewardJwtVerifier
        >[0]),
      );
    }
  });

  test("rejects missing issuer / audience / blank tenant", () => {
    expectConfigError(() =>
      createStewardJwtVerifier({ algorithm: "HS256", secret: SECRET, issuer: "", audience: "a" }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({
        algorithm: "HS256",
        secret: SECRET,
        issuer: ISSUER,
      } as unknown as Parameters<typeof createStewardJwtVerifier>[0]),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({ ...base, algorithm: "HS256", secret: SECRET, tenantId: " t " }),
    );
  });

  test("rejects weak HS256 secrets and mixed key material", () => {
    expectConfigError(() => createStewardJwtVerifier({ ...base, algorithm: "HS256", secret: "" }));
    expectConfigError(() =>
      createStewardJwtVerifier({ ...base, algorithm: "HS256", secret: "short-secret" }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({
        ...base,
        algorithm: "HS256",
        secret: SECRET,
        jwksUrl: "https://x.test/jwks",
      } as unknown as Parameters<typeof createStewardJwtVerifier>[0]),
    );
  });

  test("rejects RS256 without exactly one key source, or insecure JWKS URL", async () => {
    const key = await rsaKey("k1");
    expectConfigError(() => createStewardJwtVerifier({ ...base, algorithm: "RS256" }));
    expectConfigError(() =>
      createStewardJwtVerifier({ ...base, algorithm: "RS256", jwksUrl: "http://x.test/jwks" }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({
        ...base,
        algorithm: "RS256",
        jwksUrl: "https://user:pw@x.test/jwks",
      }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({ ...base, algorithm: "RS256", jwks: { keys: [] } }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({
        ...base,
        algorithm: "RS256",
        jwks: { keys: [key.jwk, { ...key.jwk }] } as StewardJsonWebKeySet,
      }),
    );
    // Loopback http is permitted for local development.
    createStewardJwtVerifier({
      ...base,
      algorithm: "RS256",
      jwksUrl: "http://127.0.0.1:3200/.well-known/jwks.json",
    });
  });

  test("rejects out-of-range clock skew", () => {
    expectConfigError(() =>
      createStewardJwtVerifier({
        ...base,
        algorithm: "HS256",
        secret: SECRET,
        clockSkewSeconds: 3600,
      }),
    );
    expectConfigError(() =>
      createStewardJwtVerifier({
        ...base,
        algorithm: "HS256",
        secret: SECRET,
        clockSkewSeconds: -1,
      }),
    );
  });
});

describe("extractBearerToken", () => {
  test("parses only strict Bearer headers", () => {
    expect(extractBearerToken("Bearer a.b.c")).toBe("a.b.c");
    expect(extractBearerToken("bearer a.b.c")).toBeNull();
    expect(extractBearerToken("Bearer  a.b.c")).toBeNull();
    expect(extractBearerToken("Basic abc")).toBeNull();
    expect(extractBearerToken(undefined)).toBeNull();
  });
});
