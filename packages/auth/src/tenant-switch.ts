import type { TenantAuthAbuseConfig } from "@stwd/shared";

/** Validate a privileged MFA step-up without accepting any future timestamp. */
export function isRecentMfaTimestamp(
  verifiedAt: unknown,
  maxAgeMs: number,
  nowMs = Date.now(),
): boolean {
  if (
    typeof verifiedAt !== "number" ||
    !Number.isFinite(verifiedAt) ||
    !Number.isFinite(maxAgeMs) ||
    maxAgeMs < 0 ||
    !Number.isFinite(nowMs)
  ) {
    return false;
  }
  const ageMs = nowMs - verifiedAt;
  return ageMs >= 0 && ageMs <= maxAgeMs;
}

/** Shared MFA age limit for refresh rotation across tenants and personal session exchange. */
export const REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS = 5 * 60_000;

/**
 * Recent MFA check for a stored session claim set. Only an own `mfaVerifiedAt`
 * counts, so a timestamp reachable through the claims prototype never admits.
 */
export function hasRecentOwnMfaStepUp(
  claims: Record<string, unknown> | undefined,
  maxAgeMs: number,
  nowMs = Date.now(),
): boolean {
  if (!claims || !Object.hasOwn(claims, "mfaVerifiedAt")) return false;
  return isRecentMfaTimestamp(claims.mfaVerifiedAt, maxAgeMs, nowMs);
}

const FACTOR_ENROLLMENT_STEP_UP_MAX_AGE_MS = 5 * 60_000;

/** Existing factors require MFA or fresh passkey authentication, not just sign-in. */
export function sessionHasRecentFactorEnrollmentStepUp(
  payload: Record<string, unknown>,
  existingDurableFactor: boolean,
  now = Date.now(),
): boolean {
  if (hasRecentOwnMfaStepUp(payload, FACTOR_ENROLLMENT_STEP_UP_MAX_AGE_MS, now)) {
    return true;
  }
  if (existingDurableFactor && readOwnStringClaim(payload, "authMethod") !== "passkey") {
    return false;
  }
  if (
    Object.hasOwn(payload, "factorEnrollmentVerifiedAt") &&
    isRecentMfaTimestamp(
      payload.factorEnrollmentVerifiedAt,
      FACTOR_ENROLLMENT_STEP_UP_MAX_AGE_MS,
      now,
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Session claims that are scoped to the tenant where they were earned. They are
 * never carried into another tenant's token: MFA freshness must be re-proven
 * there, and tenant/app-client bindings belong to the source tenant.
 */
const TENANT_SCOPED_SESSION_CLAIMS = [
  "mfaVerifiedAt",
  "mfaMethod",
  "factorEnrollmentVerifiedAt",
  "tenantId",
  "activeTenantId",
  "appClientId",
  "clientId",
  "client_id",
] as const;

export function stripTenantScopedSessionClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const next = { ...claims };
  for (const key of TENANT_SCOPED_SESSION_CLAIMS) delete next[key];
  return next;
}

/** Login methods a tenant policy can allow or deny. */
export type LoginMethodName =
  | "passkey"
  | "email"
  | "sms"
  | "whatsapp"
  | "totp"
  | "siwe"
  | "siws"
  | "telegram"
  | "farcaster"
  | "oauth"
  | "oidc";

/** Methods with a boolean policy entry. OAuth and OIDC use per-provider records. */
export type DirectLoginMethodName = Exclude<LoginMethodName, "oauth" | "oidc">;

/** Provenance a session can carry: a policy-checked login method, or SAML. */
export type SessionLoginMethod = LoginMethodName | "saml";

type LoginMethodsPolicy = TenantAuthAbuseConfig["loginMethods"];

const DIRECT_LOGIN_METHODS: ReadonlySet<string> = new Set<DirectLoginMethodName>([
  "passkey",
  "email",
  "sms",
  "whatsapp",
  "totp",
  "siwe",
  "siws",
  "telegram",
  "farcaster",
]);

/**
 * Session `authMethod` claims that map to a tenant login method. A Map is used
 * so a claim such as "constructor" or "toString" never resolves through the
 * Object prototype. `totp` is a second factor, never a session's first method.
 */
const SESSION_AUTH_METHOD_TO_LOGIN_METHOD: ReadonlyMap<string, LoginMethodName> = new Map<
  string,
  LoginMethodName
>([
  ["passkey", "passkey"],
  ["email", "email"],
  ["sms", "sms"],
  ["whatsapp", "whatsapp"],
  ["siwe", "siwe"],
  ["siws", "siws"],
  ["telegram", "telegram"],
  ["farcaster", "farcaster"],
  ["oauth", "oauth"],
  ["oidc", "oidc"],
]);

/**
 * Resolve a session's `authMethod` claim. Returns undefined (fail closed) for
 * anything that is not an own, recognized method: missing, empty, non-string,
 * unknown, or a prototype-inherited name.
 */
export function resolveSessionLoginMethod(authMethod: unknown): SessionLoginMethod | undefined {
  if (typeof authMethod !== "string" || authMethod.length === 0) return undefined;
  if (authMethod === "saml") return "saml";
  return SESSION_AUTH_METHOD_TO_LOGIN_METHOD.get(authMethod);
}

/** Normalize a provider id the same way tenant config normalizes policy keys. */
export function loginMethodProviderKey(providerId: string | undefined): string {
  return providerId?.trim().toLowerCase() ?? "";
}

/**
 * Direct login methods have boolean policy entries. Only an own `false` entry
 * disables a method (absent means the default, enabled). A value that is not a
 * direct method at runtime is treated as disabled, so a widened caller fails closed.
 */
export function directLoginMethodDisabled(
  loginMethods: LoginMethodsPolicy,
  method: DirectLoginMethodName,
): boolean {
  if (!DIRECT_LOGIN_METHODS.has(method)) return true;
  if (!loginMethods || !Object.hasOwn(loginMethods, method)) return false;
  return loginMethods[method] === false;
}

/** Provider policy lookup that only reads own keys of the provider record. */
export function providerLoginMethodDisabled(
  loginMethods: LoginMethodsPolicy,
  kind: "oauth" | "oidc",
  providerId: string | undefined,
): boolean {
  if (!loginMethods || !Object.hasOwn(loginMethods, kind)) return false;
  const providers = loginMethods[kind];
  if (!providers) return false;
  const key = loginMethodProviderKey(providerId);
  return Object.hasOwn(providers, key) && providers[key] === false;
}

export type TenantSwitchLoginPolicyDenial =
  | "provenance_unverified"
  | "method_disabled"
  | "provider_provenance_required"
  | "provider_disabled";

export type TenantSwitchLoginPolicyResult =
  | { ok: true; method: SessionLoginMethod }
  | { ok: false; reason: TenantSwitchLoginPolicyDenial; error: string };

export const SESSION_PROVENANCE_CLAIM_KEYS = [
  "authMethod",
  "oauthProvider",
  "oidcProviderId",
  "oidcIssuer",
  "samlIdpEntityId",
] as const;

/** Read a non-empty own string claim without walking the object prototype. */
export function readOwnStringClaim(
  claims: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!claims || !Object.hasOwn(claims, key)) return undefined;
  const value = claims[key];
  return typeof value === "string" && value.trim().length > 0 ? value : undefined;
}

/** Extract own session provenance claims to carry across a same-tenant step-up. */
export function extractSessionProvenanceClaims(
  source: Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (!source) return {};
  const provenance: Record<string, unknown> = {};
  for (const key of SESSION_PROVENANCE_CLAIM_KEYS) {
    const value = readOwnStringClaim(source, key);
    if (value !== undefined) {
      provenance[key] = value;
    }
  }
  return provenance;
}

/**
 * Synchronous part of both tenant-switch routes' login policy: the session must
 * carry recognized provenance, and the destination must not disable that
 * method or provider. SSO-required email domains are checked by the caller.
 */
export function evaluateTenantSwitchLoginPolicy(
  claims: Record<string, unknown>,
  loginMethods: LoginMethodsPolicy,
): TenantSwitchLoginPolicyResult {
  const method = resolveSessionLoginMethod(readOwnStringClaim(claims, "authMethod"));
  if (!method) {
    return {
      ok: false,
      reason: "provenance_unverified",
      error: "Session authentication method cannot be verified for tenant switching",
    };
  }
  if (method === "saml" || !loginMethods) return { ok: true, method };
  if (method === "oauth" || method === "oidc") {
    const label = method === "oauth" ? "OAuth" : "OIDC";
    if (!Object.hasOwn(loginMethods, method) || !loginMethods[method]) return { ok: true, method };
    const providerId = readOwnStringClaim(
      claims,
      method === "oauth" ? "oauthProvider" : "oidcProviderId",
    );
    if (!providerId) {
      return {
        ok: false,
        reason: "provider_provenance_required",
        error: `${label} provider provenance is required for tenant switching`,
      };
    }
    if (providerLoginMethodDisabled(loginMethods, method, providerId)) {
      return {
        ok: false,
        reason: "provider_disabled",
        error: `${label} login is disabled for this tenant`,
      };
    }
    return { ok: true, method };
  }
  if (directLoginMethodDisabled(loginMethods, method)) {
    return {
      ok: false,
      reason: "method_disabled",
      error: `${method} login is disabled for this tenant`,
    };
  }
  return { ok: true, method };
}
