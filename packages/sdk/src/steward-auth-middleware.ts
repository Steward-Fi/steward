/**
 * Drop-in Steward OIDC relying-party helpers and Fetch middleware.
 *
 * Runtime-neutral: uses only the standard Fetch API, `crypto.subtle` /
 * `crypto.getRandomValues`, and `jose` (WebCrypto build). No `node:*`
 * imports, so the same module runs on Cloudflare Workers, Bun, Node 20+,
 * Deno, Hono, or any `Request -> Response` handler.
 *
 * ```ts
 * const auth = createStewardAuth({ issuer: "https://steward.example", clientId: "my-app",
 *   redirectUri: "https://app.example/callback" });
 * const { codeVerifier, codeChallenge } = await generatePkcePair();
 * const url = auth.buildAuthorizationUrl({ state, nonce, codeChallenge });
 * // ... after redirect:
 * const tokens = await auth.exchangeCode({ code, codeVerifier, state, expectedState });
 * const result = await auth.authenticateRequest(request);
 * ```
 */

import { decodeProtectedHeader, importJWK, type JWK, type JWTPayload, jwtVerify } from "jose";

export interface StewardAuthMiddlewareOptions {
  /** Steward identity issuer (e.g. `https://steward.example` or `.../tenants/<id>`). */
  issuer: string;
  /** Registered OIDC client id; enforced as the token `aud`. */
  clientId: string;
  /** Registered redirect URI (required for buildAuthorizationUrl / exchangeCode). */
  redirectUri?: string;
  /** JWKS URL. Defaults to `${issuer}/.well-known/jwks.json`. */
  jwksUri?: string;
  /** Authorization endpoint. Defaults to `${apiBase}/auth/oidc/authorize`. */
  authorizationEndpoint?: string;
  /** Token endpoint. Defaults to `${apiBase}/auth/oidc/token`. */
  tokenEndpoint?: string;
  /** JWKS cache lifetime. Default 5 minutes, clamped to [1s, 24h]. */
  jwksCacheTtlMs?: number;
  /** Minimum gap between unknown-kid refreshes. Default 30s. */
  jwksRefreshCooldownMs?: number;
  /** Allowed clock skew when validating exp/nbf/iat. Default 60s. */
  clockToleranceSec?: number;
  /** Header carrying a signed session id_token when no Bearer token is sent. */
  sessionHeader?: string;
  /** Custom fetch (tests, service bindings). Defaults to globalThis.fetch. */
  fetchImpl?: StewardFetch;
}

/** Minimal Fetch signature so Workers, Bun, Node, and test doubles all fit. */
export type StewardFetch = (input: string, init?: RequestInit) => Promise<Response>;

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

export interface StewardIdTokenClaims extends JWTPayload {
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nonce?: string;
  tenant_id?: string;
  amr?: string[];
  email?: string;
  [claim: string]: unknown;
}

export interface StewardTokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  id_token: string;
  scope?: string;
}

export type StewardAuthenticateResult =
  | { authenticated: true; claims: StewardIdTokenClaims; token: string }
  | { authenticated: false; error: string; status: 401 };

export class StewardAuthMiddlewareError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
    this.name = "StewardAuthMiddlewareError";
  }
}

const SUPPORTED_ALGS = ["RS256", "ES256"] as const;
const DEFAULT_JWKS_TTL_MS = 5 * 60 * 1000;
const MAX_JWKS_KEYS = 32;
const MAX_JWKS_BYTES = 64 * 1024;
const MAX_TOKEN_LENGTH = 16 * 1024;
const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replaceAll("=", "");
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** BASE64URL(SHA-256(code_verifier)) using WebCrypto. */
export async function computeS256CodeChallenge(codeVerifier: string): Promise<string> {
  if (!PKCE_VERIFIER_PATTERN.test(codeVerifier)) {
    throw new StewardAuthMiddlewareError(
      "code_verifier must be 43-128 unreserved chars",
      "invalid_verifier",
    );
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

/** Generate a 256-bit PKCE verifier and its S256 challenge. */
export async function generatePkcePair(): Promise<PkcePair> {
  const codeVerifier = randomBase64Url(32);
  return {
    codeVerifier,
    codeChallenge: await computeS256CodeChallenge(codeVerifier),
    codeChallengeMethod: "S256",
  };
}

/** Random opaque value suitable for `state` or `nonce`. */
export function generateOidcRandomValue(byteLength = 32): string {
  return randomBase64Url(byteLength);
}

function constantTimeEqual(left: string, right: string): boolean {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

function trimSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 0x2f) end -= 1;
  return value.slice(0, end);
}

function assertHttpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new StewardAuthMiddlewareError(`${label} must be an absolute URL`, "invalid_config");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new StewardAuthMiddlewareError(`${label} must use HTTPS`, "invalid_config");
  }
  if (url.username || url.password || url.hash) {
    throw new StewardAuthMiddlewareError(
      `${label} must not contain credentials or a fragment`,
      "invalid_config",
    );
  }
  return url;
}

function stripPrivateMembers(jwk: JWK): JWK {
  const copy: Record<string, unknown> = { ...jwk };
  for (const member of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) delete copy[member];
  return copy as JWK;
}

export interface StewardAuth {
  readonly issuer: string;
  readonly clientId: string;
  buildAuthorizationUrl(input: {
    state: string;
    nonce: string;
    codeChallenge: string;
    scope?: string;
  }): string;
  exchangeCode(input: {
    code: string;
    codeVerifier: string;
    state?: string;
    expectedState?: string;
    expectedNonce?: string;
  }): Promise<StewardTokenResponse & { claims: StewardIdTokenClaims }>;
  verifyIdToken(token: string, options?: { expectedNonce?: string }): Promise<StewardIdTokenClaims>;
  authenticateRequest(request: Request): Promise<StewardAuthenticateResult>;
  /** Drop cached JWKS (e.g. after an incident-driven key revocation). */
  clearJwksCache(): void;
}

export function createStewardAuth(options: StewardAuthMiddlewareOptions): StewardAuth {
  const issuer = trimSlashes(options.issuer?.trim() ?? "");
  const issuerUrl = assertHttpsUrl(issuer, "issuer");
  if (!options.clientId?.trim()) {
    throw new StewardAuthMiddlewareError("clientId is required", "invalid_config");
  }
  const clientId = options.clientId.trim();
  // Tenant-scoped issuers live under /tenants/<id>; endpoints live at the API base.
  const apiBase = trimSlashes(
    `${issuerUrl.origin}${issuerUrl.pathname.replace(/\/tenants\/[^/]+$/, "")}`,
  );
  const jwksUri = assertHttpsUrl(
    options.jwksUri ?? `${issuer}/.well-known/jwks.json`,
    "jwksUri",
  ).toString();
  const authorizationEndpoint = assertHttpsUrl(
    options.authorizationEndpoint ?? `${apiBase}/auth/oidc/authorize`,
    "authorizationEndpoint",
  ).toString();
  const tokenEndpoint = assertHttpsUrl(
    options.tokenEndpoint ?? `${apiBase}/auth/oidc/token`,
    "tokenEndpoint",
  ).toString();
  const redirectUri = options.redirectUri;
  if (redirectUri !== undefined) assertHttpsUrl(redirectUri, "redirectUri");
  const ttlMs = Math.min(
    Math.max(options.jwksCacheTtlMs ?? DEFAULT_JWKS_TTL_MS, 1000),
    24 * 60 * 60 * 1000,
  );
  const refreshCooldownMs = Math.max(options.jwksRefreshCooldownMs ?? 30_000, 0);
  const clockTolerance = options.clockToleranceSec ?? 60;
  const sessionHeader = (options.sessionHeader ?? "x-steward-session").toLowerCase();
  const fetchImpl: StewardFetch =
    options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  let cache: { keys: Map<string, JWK>; fetchedAt: number } | null = null;
  let inflight: Promise<Map<string, JWK>> | null = null;
  let lastForcedRefreshAt = Number.NEGATIVE_INFINITY;

  async function loadJwks(): Promise<Map<string, JWK>> {
    const response = await fetchImpl(jwksUri, {
      headers: { Accept: "application/json" },
      redirect: "error",
    });
    if (!response.ok) {
      throw new StewardAuthMiddlewareError(
        `JWKS fetch failed (${response.status})`,
        "jwks_unavailable",
      );
    }
    const text = await response.text();
    if (text.length > MAX_JWKS_BYTES) {
      throw new StewardAuthMiddlewareError("JWKS response too large", "jwks_unavailable");
    }
    const body = JSON.parse(text) as { keys?: unknown };
    if (!Array.isArray(body.keys)) {
      throw new StewardAuthMiddlewareError("JWKS response is malformed", "jwks_unavailable");
    }
    const keys = new Map<string, JWK>();
    for (const key of body.keys.slice(0, MAX_JWKS_KEYS)) {
      if (!key || typeof key !== "object") continue;
      const jwk = stripPrivateMembers(key as JWK);
      if (typeof jwk.kid !== "string" || !jwk.kid) continue;
      if (jwk.use !== undefined && jwk.use !== "sig") continue;
      if (jwk.kty !== "RSA" && jwk.kty !== "EC") continue;
      keys.set(jwk.kid, jwk);
    }
    return keys;
  }

  async function getKeys(force: boolean): Promise<Map<string, JWK>> {
    const now = Date.now();
    if (!force && cache && now - cache.fetchedAt < ttlMs) return cache.keys;
    if (!inflight) {
      inflight = loadJwks()
        .then((keys) => {
          cache = { keys, fetchedAt: Date.now() };
          return keys;
        })
        .finally(() => {
          inflight = null;
        });
    }
    return inflight;
  }

  async function resolveKey(kid: string): Promise<JWK> {
    let keys = await getKeys(false);
    let jwk = keys.get(kid);
    if (!jwk && Date.now() - lastForcedRefreshAt >= refreshCooldownMs) {
      // Unknown kid: the issuer may have rotated. Refresh exactly once.
      lastForcedRefreshAt = Date.now();
      keys = await getKeys(true);
      jwk = keys.get(kid);
    }
    if (!jwk) throw new StewardAuthMiddlewareError("No JWKS key matches token kid", "unknown_kid");
    return jwk;
  }

  async function verifyIdToken(
    token: string,
    verifyOptions: { expectedNonce?: string } = {},
  ): Promise<StewardIdTokenClaims> {
    if (typeof token !== "string" || !token || token.length > MAX_TOKEN_LENGTH) {
      throw new StewardAuthMiddlewareError("Token is malformed", "invalid_token");
    }
    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new StewardAuthMiddlewareError("Token is malformed", "invalid_token");
    }
    if (!header.alg || !(SUPPORTED_ALGS as readonly string[]).includes(header.alg)) {
      throw new StewardAuthMiddlewareError("Unsupported token algorithm", "invalid_token");
    }
    if (typeof header.kid !== "string" || !header.kid) {
      throw new StewardAuthMiddlewareError("Token kid is missing", "invalid_token");
    }
    const jwk = await resolveKey(header.kid);
    if (jwk.alg !== undefined && jwk.alg !== header.alg) {
      throw new StewardAuthMiddlewareError("Token alg does not match key", "invalid_token");
    }
    const key = await importJWK(jwk, header.alg);
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, key, {
        issuer,
        audience: clientId,
        algorithms: [header.alg],
        clockTolerance,
        requiredClaims: ["sub", "exp", "iat"],
      }));
    } catch {
      throw new StewardAuthMiddlewareError("Token verification failed", "invalid_token");
    }
    if (verifyOptions.expectedNonce !== undefined) {
      if (
        typeof payload.nonce !== "string" ||
        !constantTimeEqual(payload.nonce, verifyOptions.expectedNonce)
      ) {
        throw new StewardAuthMiddlewareError("Token nonce mismatch", "invalid_nonce");
      }
    }
    return payload as StewardIdTokenClaims;
  }

  return {
    issuer,
    clientId,
    buildAuthorizationUrl({ state, nonce, codeChallenge, scope }) {
      if (!redirectUri) {
        throw new StewardAuthMiddlewareError("redirectUri is required", "invalid_config");
      }
      if (!state || !nonce) {
        throw new StewardAuthMiddlewareError("state and nonce are required", "invalid_request");
      }
      if (!/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
        throw new StewardAuthMiddlewareError(
          "codeChallenge must be S256 base64url",
          "invalid_request",
        );
      }
      const url = new URL(authorizationEndpoint);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", clientId);
      url.searchParams.set("redirect_uri", redirectUri);
      url.searchParams.set("scope", scope ?? "openid");
      url.searchParams.set("state", state);
      url.searchParams.set("nonce", nonce);
      url.searchParams.set("code_challenge", codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
      return url.toString();
    },
    async exchangeCode({ code, codeVerifier, state, expectedState, expectedNonce }) {
      if (!redirectUri) {
        throw new StewardAuthMiddlewareError("redirectUri is required", "invalid_config");
      }
      if (expectedState !== undefined) {
        if (state === undefined || !constantTimeEqual(state, expectedState)) {
          throw new StewardAuthMiddlewareError("state mismatch", "invalid_state");
        }
      }
      if (!PKCE_VERIFIER_PATTERN.test(codeVerifier)) {
        throw new StewardAuthMiddlewareError("code_verifier is invalid", "invalid_verifier");
      }
      const response = await fetchImpl(tokenEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: codeVerifier,
        }).toString(),
        redirect: "error",
      });
      const body = (await response.json().catch(() => null)) as
        | (Partial<StewardTokenResponse> & { error?: string })
        | null;
      if (!response.ok || !body || typeof body.id_token !== "string") {
        throw new StewardAuthMiddlewareError(
          `Token exchange failed (${response.status})`,
          typeof body?.error === "string" ? body.error : "token_exchange_failed",
        );
      }
      const claims = await verifyIdToken(body.id_token, { expectedNonce });
      return { ...(body as StewardTokenResponse), claims };
    },
    verifyIdToken,
    async authenticateRequest(request) {
      const authorization = request.headers.get("authorization");
      let token: string | null = null;
      if (authorization) {
        const match = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
        if (!match) return { authenticated: false, error: "invalid_authorization", status: 401 };
        token = match[1] ?? null;
      } else {
        token = request.headers.get(sessionHeader)?.trim() || null;
      }
      if (!token) return { authenticated: false, error: "missing_token", status: 401 };
      try {
        const claims = await verifyIdToken(token);
        return { authenticated: true, claims, token };
      } catch (err) {
        const code = err instanceof StewardAuthMiddlewareError ? err.code : "invalid_token";
        return { authenticated: false, error: code, status: 401 };
      }
    },
    clearJwksCache() {
      cache = null;
    },
  };
}

/** Alias of {@link createStewardAuth}. */
export const stewardAuth = createStewardAuth;

/**
 * Wrap a Fetch handler (Workers `fetch`, Bun.serve, Hono `app.fetch`) so only
 * requests carrying a valid Steward token reach it. Rejections get a JSON 401.
 */
export function withStewardAuth<Ctx extends unknown[]>(
  auth: StewardAuth,
  handler: (
    request: Request,
    claims: StewardIdTokenClaims,
    ...rest: Ctx
  ) => Response | Promise<Response>,
): (request: Request, ...rest: Ctx) => Promise<Response> {
  return async (request, ...rest) => {
    const result = await auth.authenticateRequest(request);
    if (!result.authenticated) {
      return new Response(JSON.stringify({ ok: false, error: result.error }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": 'Bearer realm="steward", error="invalid_token"',
          "Cache-Control": "no-store",
        },
      });
    }
    return handler(request, result.claims, ...rest);
  };
}
