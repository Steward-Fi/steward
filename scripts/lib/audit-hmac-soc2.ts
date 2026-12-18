/**
 * SOC2 CC7.2 audit HMAC keyring check, shared by scripts/soc2-check.ts and its
 * tests. Uses the real @stwd/db keyring validation; never returns key material.
 */
import { AuditHmacConfigError, parseAuditHmacKeyring } from "@stwd/db/audit-hmac-keyring";
// One definition of the other secrets' effective forms and of the comparison,
// shared with the operator CLI (dependency-free) so the two cannot drift.
import { auditKeyReused, otherSecretForms } from "../../packages/cli/src/audit-hmac";

type Status = "pass" | "fail" | "warn";
export interface AuditHmacSoc2Result {
  id: string;
  status: Status;
  reason: string;
}

export function checkAuditHmacKeyring(
  env: Record<string, string | undefined>,
): AuditHmacSoc2Result {
  const prod = env.NODE_ENV === "production";
  const configured =
    env.STEWARD_AUDIT_HMAC_KEY !== undefined ||
    env.STEWARD_AUDIT_HMAC_KEYS !== undefined ||
    env.STEWARD_AUDIT_HMAC_ACTIVE_KID !== undefined;
  if (!configured) {
    return {
      id: "audit_hmac_key_set",
      status: prod ? "fail" : "warn",
      reason: "No audit HMAC key configured (STEWARD_AUDIT_HMAC_KEY or STEWARD_AUDIT_HMAC_KEYS)",
    };
  }
  let ring: ReturnType<typeof parseAuditHmacKeyring>;
  try {
    // No dev fallback: SOC2 evidence must name real keys.
    ring = parseAuditHmacKeyring({ ...env, STEWARD_ALLOW_DEV_SECRETS: undefined });
  } catch (error) {
    if (!(error instanceof AuditHmacConfigError)) throw error;
    return { id: "audit_hmac_keyring_valid", status: "fail", reason: error.message };
  }
  // Trust boundary: no audit HMAC key (active or verify-only) may double as the
  // JWT secret (or its deprecated STEWARD_SESSION_SECRET fallback), the master
  // password (as configured or trimmed) or an execution-auth secret, compared
  // as strings and as effective key bytes. parseAuditHmacKeyring above already
  // validated every key, so the shared comparison sees exactly those keys.
  if (auditKeyReused(env, otherSecretForms(env, ["jwt", "master", "execution"]))) {
    return {
      id: "audit_hmac_key_isolation",
      status: "fail",
      reason:
        "Every audit HMAC key must be distinct from the JWT, master and execution-auth secrets (trust-boundary violation)",
    };
  }
  return {
    id: "audit_hmac_key_set",
    status: "pass",
    reason: `Audit HMAC keyring valid (${ring.keys.size} kid(s), active '${ring.activeKid}') and isolated from other secrets`,
  };
}
