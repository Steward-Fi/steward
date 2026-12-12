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

/** MFA step-up age accepted for a cross-tenant switch (matches /user/me/tenants/switch). */
export const REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS = 5 * 60_000;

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
] as const;

export function stripTenantScopedSessionClaims(
  claims: Record<string, unknown>,
): Record<string, unknown> {
  const next = { ...claims };
  for (const key of TENANT_SCOPED_SESSION_CLAIMS) delete next[key];
  return next;
}

/** Direct login methods have boolean policy entries. Provider policies are separate. */
export function directLoginMethodDisabled(
  loginMethods: TenantAuthAbuseConfig["loginMethods"],
  method: Exclude<keyof NonNullable<TenantAuthAbuseConfig["loginMethods"]>, "oauth" | "oidc">,
): boolean {
  return loginMethods?.[method] === false;
}
