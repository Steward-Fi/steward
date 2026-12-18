/**
 * Downstream OIDC provider profile: Authorization Code + S256 PKCE.
 *
 * Steward acts as an OpenID Provider for registered relying parties (RPs):
 *
 *   1. An RP sends its already-authenticated Steward user (Bearer session JWT)
 *      to `GET|POST /auth/oidc/authorize` with a registered `client_id`, an
 *      exact-match `redirect_uri`, `response_type=code` and an S256
 *      `code_challenge`. Steward mints a short-lived (120s), single-use code
 *      bound to the user, tenant, client, redirect URI and challenge.
 *   2. The RP redeems the code at `POST /auth/oidc/token` with the matching
 *      `code_verifier`. The code is consumed atomically BEFORE any check, so a
 *      replay (or a failed attempt) can never redeem it again.
 *   3. Steward returns an asymmetric (RS256/ES256) `id_token` and an
 *      `access_token`, both with `aud = client_id`, verifiable against
 *      `/.well-known/jwks.json` (which also publishes retired rotation keys).
 *
 * Security posture:
 *   - Codes are never minted for unauthenticated callers.
 *   - Only `S256` PKCE is accepted; `plain` is rejected and never advertised.
 *   - `redirect_uri` must exactly equal a registered value (no prefix match,
 *     no backslashes, no off-origin rewriting), so this cannot be an open
 *     redirect.
 *   - Codes are stored hashed in the shared (Redis/Postgres in production)
 *     challenge store; the raw code only ever leaves in the authorize response.
 *   - The verifier is compared against the stored challenge in constant time.
 *
 * Client registry: `STEWARD_OIDC_CLIENTS` is a JSON array (or object keyed by
 * client id) of `{ client_id, redirect_uris, tenant_id?, name? }`. Clients are
 * public (PKCE-only, `token_endpoint_auth_method=none`).
 */

import {
  getIdentityDiscoveryBaseUrl,
  hashSha256Hex,
  IdentityJwtConfigurationError,
  isAsymmetricIdentityJwtConfigured,
  OIDC_TOKEN_EXPIRY,
  OIDC_TOKEN_EXPIRY_SECONDS,
  readOwnStringClaim,
  signIdentityJwtPayload,
} from "@stwd/auth";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { runtimeEnvironmentValue } from "@stwd/shared/runtime-env";
import { type Context, Hono } from "hono";
import { writeAuditEvent } from "../services/audit";
import type { AppVariables } from "../services/context";
import {
  checkAuthRateLimit,
  getAuthChallengeStore,
  isActiveTenantMember,
  verifySessionToken,
  withVerifiedAuthTenant,
} from "./auth";

export const OIDC_AUTHORIZATION_CODE_TTL_MS = 120 * 1000;
export { OIDC_TOKEN_EXPIRY_SECONDS };

const CODE_KEY_PREFIX = "oidc-provider-code:";
const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
const CLIENT_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_REDIRECT_URI_LENGTH = 2048;
const MAX_STATE_LENGTH = 512;
const MAX_NONCE_LENGTH = 256;
const MAX_SCOPE_LENGTH = 256;
const MAX_REGISTERED_CLIENTS = 100;
const SUPPORTED_SCOPES = new Set(["openid", "email", "profile"]);

export interface OidcClientRegistration {
  clientId: string;
  redirectUris: readonly string[];
  tenantId?: string;
  name?: string;
}

interface StoredAuthorizationCode {
  v: 1;
  userId: string;
  tenantId: string;
  email?: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  nonce?: string;
  scope: string;
  authTime: number;
  amr: string[];
}

type OidcErrorCode =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "unsupported_response_type"
  | "invalid_scope"
  | "login_required"
  | "access_denied"
  | "temporarily_unavailable"
  | "server_error";

function oidcError(
  c: Context,
  error: OidcErrorCode,
  description: string,
  status: 400 | 401 | 403 | 429 | 500 | 503,
) {
  return c.json({ ok: false, error, error_description: description }, status);
}

function setNoStore(c: Context): void {
  c.header("Cache-Control", "no-store, max-age=0");
  c.header("Pragma", "no-cache");
  c.header("Expires", "0");
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/**
 * A registered redirect URI must be an absolute, credential-free, fragment-free
 * HTTPS URL (HTTP only for loopback) with no backslashes or whitespace, and it
 * must already be in canonical form so exact string matching is meaningful.
 */
export function isAcceptableRedirectUri(value: string): boolean {
  if (!value || value.length > MAX_REDIRECT_URI_LENGTH) return false;
  if (/[\\\s]/.test(value)) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username || url.password || url.hash || value.includes("#")) return false;
  if (url.protocol === "https:") return url.href === value;
  if (url.protocol === "http:" && isLoopbackHost(url.hostname)) return url.href === value;
  return false;
}

/** Parse STEWARD_OIDC_CLIENTS. Invalid entries are dropped (fail closed). */
export function parseOidcClientRegistry(
  raw: string | undefined,
): Map<string, OidcClientRegistration> {
  const registry = new Map<string, OidcClientRegistration>();
  if (!raw?.trim()) return registry;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return registry;
  }
  const entries: unknown[] = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === "object"
      ? Object.entries(parsed as Record<string, unknown>).map(([clientId, value]) =>
          value && typeof value === "object" ? { client_id: clientId, ...value } : null,
        )
      : [];
  for (const entry of entries.slice(0, MAX_REGISTERED_CLIENTS)) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as Record<string, unknown>;
    const clientId = record.client_id ?? record.clientId;
    const redirectUris = record.redirect_uris ?? record.redirectUris;
    const tenantId = record.tenant_id ?? record.tenantId;
    if (typeof clientId !== "string" || !CLIENT_ID_PATTERN.test(clientId)) continue;
    if (!Array.isArray(redirectUris)) continue;
    const validUris = redirectUris.filter(
      (uri): uri is string => typeof uri === "string" && isAcceptableRedirectUri(uri),
    );
    if (validUris.length === 0) continue;
    registry.set(clientId, {
      clientId,
      redirectUris: Object.freeze([...validUris]),
      ...(typeof tenantId === "string" && tenantId ? { tenantId } : {}),
      ...(typeof record.name === "string" ? { name: record.name } : {}),
    });
  }
  return registry;
}

function getOidcClient(clientId: string): OidcClientRegistration | null {
  if (!CLIENT_ID_PATTERN.test(clientId)) return null;
  return (
    parseOidcClientRegistry(runtimeEnvironmentValue("STEWARD_OIDC_CLIENTS")).get(clientId) ?? null
  );
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replaceAll("=", "");
}

/** BASE64URL(SHA-256(ASCII(code_verifier))) per RFC 7636 §4.2. */
export async function s256CodeChallenge(codeVerifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

function constantTimeEqual(left: string, right: string): boolean {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    diff |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }
  return diff === 0;
}

function codeKey(code: string): string {
  return `${CODE_KEY_PREFIX}${hashSha256Hex(code)}`;
}

function normalizeScope(raw: string | undefined): string | null {
  const scope = (raw ?? "openid").trim() || "openid";
  if (scope.length > MAX_SCOPE_LENGTH) return null;
  const parts = [...new Set(scope.split(/ +/).filter(Boolean))];
  if (!parts.includes("openid")) return null;
  if (parts.some((part) => !SUPPORTED_SCOPES.has(part))) return null;
  return parts.join(" ");
}

async function readParams(c: Context): Promise<Record<string, string> | null> {
  const params: Record<string, string> = {};
  if (c.req.method === "GET") {
    for (const [key, value] of Object.entries(c.req.query())) {
      if (typeof value === "string") params[key] = value;
    }
    return params;
  }
  const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
  if (contentType.startsWith("application/json")) {
    const body = await c.req.json().catch(() => null);
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    for (const [key, value] of Object.entries(body as Record<string, unknown>)) {
      if (typeof value === "string") params[key] = value;
    }
    return params;
  }
  if (contentType.startsWith("application/x-www-form-urlencoded")) {
    const text = await c.req.text().catch(() => null);
    if (text === null) return null;
    const form = new URLSearchParams(text);
    for (const [key, value] of form) {
      // Duplicate parameters are ambiguous (RFC 6749 §3.1) and rejected.
      if (key in params) return null;
      params[key] = value;
    }
    return params;
  }
  return null;
}

function amrFromSession(payload: { authMethod?: string; mfaVerifiedAt?: number }): string[] {
  const methodMap: Record<string, string> = {
    passkey: "hwk",
    email: "otp",
    sms: "sms",
    whatsapp: "sms",
    siwe: "pop",
    siws: "pop",
    oauth: "fed",
    oidc: "fed",
    saml: "fed",
  };
  const claims = payload as Record<string, unknown>;
  const amr = new Set<string>();
  const method = readOwnStringClaim(claims, "authMethod");
  if (method) amr.add(Object.hasOwn(methodMap, method) ? methodMap[method] : method);
  if (
    Object.hasOwn(claims, "mfaVerifiedAt") &&
    typeof claims.mfaVerifiedAt === "number" &&
    Number.isFinite(claims.mfaVerifiedAt)
  ) {
    amr.add("mfa");
  }
  return amr.size ? [...amr] : ["unknown"];
}

export const oidcProviderRoutes = new Hono<{ Variables: AppVariables }>();

oidcProviderRoutes.use("*", async (c, next) => {
  setNoStore(c);
  await next();
});

async function handleAuthorize(c: Context<{ Variables: AppVariables }>) {
  const authHeader = c.req.header("Authorization");
  if (!authHeader?.startsWith("Bearer ")) {
    return oidcError(c, "login_required", "An authenticated Steward session is required", 401);
  }
  const session = await verifySessionToken(authHeader.slice(7));
  if (!session?.userId || !session.tenantId) {
    return oidcError(c, "login_required", "Invalid or expired Steward session", 401);
  }
  if (!(await isActiveTenantMember(session.userId, session.tenantId))) {
    return oidcError(c, "access_denied", "User is not an active member of this tenant", 403);
  }

  const params = await readParams(c);
  if (!params) return oidcError(c, "invalid_request", "Malformed authorization request", 400);

  const clientId = params.client_id ?? "";
  const client = getOidcClient(clientId);
  if (!client) return oidcError(c, "invalid_client", "Unknown client_id", 400);

  const redirectUri = params.redirect_uri ?? "";
  // Exact string equality only: no prefix, no normalization, no wildcard.
  if (
    !isAcceptableRedirectUri(redirectUri) ||
    !client.redirectUris.some((registered) => registered === redirectUri)
  ) {
    return oidcError(c, "invalid_request", "redirect_uri is not registered for this client", 400);
  }
  if (client.tenantId && client.tenantId !== session.tenantId) {
    return oidcError(c, "access_denied", "Client is not available to this tenant", 403);
  }
  if (params.response_type !== "code") {
    return oidcError(c, "unsupported_response_type", "response_type must be code", 400);
  }
  if (params.code_challenge_method !== "S256") {
    return oidcError(c, "invalid_request", "code_challenge_method must be S256", 400);
  }
  const codeChallenge = params.code_challenge ?? "";
  if (!CODE_CHALLENGE_PATTERN.test(codeChallenge)) {
    return oidcError(c, "invalid_request", "code_challenge must be 43-128 base64url chars", 400);
  }
  const scope = normalizeScope(params.scope);
  if (!scope) return oidcError(c, "invalid_scope", "scope must include openid", 400);
  const state = params.state;
  if (state !== undefined && state.length > MAX_STATE_LENGTH) {
    return oidcError(c, "invalid_request", "state is too long", 400);
  }
  const nonce = params.nonce;
  if (nonce !== undefined && (nonce.length === 0 || nonce.length > MAX_NONCE_LENGTH)) {
    return oidcError(c, "invalid_request", "nonce is invalid", 400);
  }

  const codeBytes = new Uint8Array(32);
  crypto.getRandomValues(codeBytes);
  const code = base64UrlEncode(codeBytes);
  const stored: StoredAuthorizationCode = {
    v: 1,
    userId: session.userId,
    tenantId: session.tenantId,
    ...(session.email ? { email: session.email } : {}),
    clientId,
    redirectUri,
    codeChallenge,
    ...(nonce ? { nonce } : {}),
    scope,
    authTime: typeof session.iat === "number" ? session.iat : Math.floor(Date.now() / 1000),
    amr: amrFromSession(session),
  };
  try {
    await withVerifiedAuthTenant(session.tenantId, session.userId, () =>
      writeAuditEvent({
        tenantId: session.tenantId,
        actorType: "user",
        actorId: session.userId,
        action: "auth.oidc_provider.authorize",
        resourceType: "session",
        metadata: {
          clientId,
          scope,
          amr: stored.amr,
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      }),
    );
  } catch (err) {
    console.error("[oidc-provider] authorize audit failed", redactedThrownDiagnostics(err));
    return oidcError(c, "server_error", "Audit logging failed", 500);
  }

  try {
    const created = await getAuthChallengeStore().setIfNotExists(
      codeKey(code),
      JSON.stringify(stored),
      OIDC_AUTHORIZATION_CODE_TTL_MS,
    );
    if (!created) return oidcError(c, "server_error", "Authorization code collision", 500);
  } catch (err) {
    console.error(
      "[oidc-provider] authorization code store failed",
      redactedThrownDiagnostics(err),
    );
    return oidcError(c, "temporarily_unavailable", "Authorization store unavailable", 503);
  }

  const redirect = new URL(redirectUri);
  redirect.searchParams.set("code", code);
  if (state !== undefined) redirect.searchParams.set("state", state);
  redirect.searchParams.set("iss", getIdentityDiscoveryBaseUrl(c.req.url));

  if (params.response_mode === "redirect") {
    return c.redirect(redirect.toString(), 302);
  }
  return c.json({
    ok: true,
    code,
    ...(state !== undefined ? { state } : {}),
    redirect_uri: redirectUri,
    redirect_to: redirect.toString(),
    expires_in: OIDC_AUTHORIZATION_CODE_TTL_MS / 1000,
  });
}

oidcProviderRoutes.get("/authorize", (c) => handleAuthorize(c));
oidcProviderRoutes.post("/authorize", (c) => handleAuthorize(c));

oidcProviderRoutes.post("/token", async (c) => {
  const limited = await checkAuthRateLimit(c, "oidc-token", 60_000, 60);
  if (!limited.allowed) return oidcError(c, "invalid_request", "Too many token requests", 429);

  const params = await readParams(c);
  if (!params) return oidcError(c, "invalid_request", "Malformed token request", 400);
  if (params.grant_type !== "authorization_code") {
    return oidcError(c, "unsupported_grant_type", "grant_type must be authorization_code", 400);
  }
  const code = params.code ?? "";
  const redirectUri = params.redirect_uri ?? "";
  const clientId = params.client_id ?? "";
  const codeVerifier = params.code_verifier ?? "";
  if (!code || code.length > 256 || !redirectUri || !clientId || !codeVerifier) {
    return oidcError(
      c,
      "invalid_request",
      "code, redirect_uri, client_id and code_verifier are required",
      400,
    );
  }

  // Consume FIRST: any redemption attempt (successful or not) burns the code,
  // so a replay or a verifier-guessing attempt fails closed.
  let raw: string | null;
  try {
    raw = await getAuthChallengeStore().consume(codeKey(code));
  } catch (err) {
    console.error(
      "[oidc-provider] authorization code consume failed",
      redactedThrownDiagnostics(err),
    );
    return oidcError(c, "temporarily_unavailable", "Authorization store unavailable", 503);
  }
  if (!raw) return oidcError(c, "invalid_grant", "Authorization code is invalid or expired", 400);
  let stored: StoredAuthorizationCode;
  try {
    stored = JSON.parse(raw) as StoredAuthorizationCode;
  } catch {
    return oidcError(c, "invalid_grant", "Authorization code is invalid or expired", 400);
  }
  if (stored?.v !== 1) return oidcError(c, "invalid_grant", "Authorization code is invalid", 400);

  // One registry lookup serves both the still-registered check and the tenant
  // re-check. The registry is re-read from config on every lookup, so a client
  // re-bound to another tenant after /authorize must not redeem a code issued
  // for the old tenant. The code is already burned above, so this fails closed.
  const client = constantTimeEqual(clientId, stored.clientId) ? getOidcClient(clientId) : null;
  if (!client) {
    return oidcError(c, "invalid_grant", "client_id does not match the authorization code", 400);
  }
  if (client.tenantId && client.tenantId !== stored.tenantId) {
    return oidcError(
      c,
      "invalid_grant",
      "Authorization code is not valid for this client's current tenant binding",
      400,
    );
  }
  if (!constantTimeEqual(redirectUri, stored.redirectUri)) {
    return oidcError(c, "invalid_grant", "redirect_uri does not match the authorization code", 400);
  }
  if (!CODE_VERIFIER_PATTERN.test(codeVerifier)) {
    return oidcError(c, "invalid_grant", "code_verifier is invalid", 400);
  }
  const computed = await s256CodeChallenge(codeVerifier);
  if (!constantTimeEqual(computed, stored.codeChallenge)) {
    return oidcError(c, "invalid_grant", "PKCE verification failed", 400);
  }
  if (!(await isActiveTenantMember(stored.userId, stored.tenantId))) {
    return oidcError(c, "access_denied", "User is not an active member of this tenant", 403);
  }

  if (!isAsymmetricIdentityJwtConfigured()) {
    return oidcError(c, "temporarily_unavailable", "Identity signing is not configured", 503);
  }
  try {
    const issuer = getIdentityDiscoveryBaseUrl(c.req.url);
    const scopeList = stored.scope.split(" ");
    const idToken = await signIdentityJwtPayload(
      {
        typ: "id_token",
        sub: stored.userId,
        tenant_id: stored.tenantId,
        auth_time: stored.authTime,
        amr: stored.amr,
        azp: stored.clientId,
        ...(stored.nonce ? { nonce: stored.nonce } : {}),
        ...(stored.email && scopeList.includes("email") ? { email: stored.email } : {}),
      },
      OIDC_TOKEN_EXPIRY,
      issuer,
      stored.clientId,
    );
    const accessToken = await signIdentityJwtPayload(
      {
        typ: "oidc_access",
        sub: stored.userId,
        tenant_id: stored.tenantId,
        client_id: stored.clientId,
        scope: stored.scope,
      },
      OIDC_TOKEN_EXPIRY,
      issuer,
      stored.clientId,
    );
    await withVerifiedAuthTenant(stored.tenantId, stored.userId, () =>
      writeAuditEvent({
        tenantId: stored.tenantId,
        actorType: "user",
        actorId: stored.userId,
        action: "auth.oidc_provider.token",
        resourceType: "session",
        metadata: {
          clientId: stored.clientId,
          scope: stored.scope,
          amr: stored.amr,
        },
        ipAddress: c.req.header("x-forwarded-for") ?? null,
        userAgent: c.req.header("user-agent") ?? null,
        requestId: c.get("requestId") ?? null,
      }),
    );
    return c.json({
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: OIDC_TOKEN_EXPIRY_SECONDS,
      id_token: idToken,
      scope: stored.scope,
    });
  } catch (err) {
    if (err instanceof IdentityJwtConfigurationError) {
      return oidcError(c, "temporarily_unavailable", "Identity signing is not configured", 503);
    }
    console.error("[oidc-provider] token minting failed", redactedThrownDiagnostics(err));
    return oidcError(c, "server_error", "Token minting failed", 500);
  }
});
