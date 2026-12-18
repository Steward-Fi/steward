/**
 * SOC2 CC7.2 audit HMAC keyring check, shared by scripts/soc2-check.ts and its
 * tests. Uses the real @stwd/db keyring validation; never returns key material.
 */
import { AuditHmacConfigError, parseAuditHmacKeyring } from "@stwd/db/audit-hmac-keyring";

type Status = "pass" | "fail" | "warn";
export interface AuditHmacSoc2Result {
  id: string;
  status: Status;
  reason: string;
}

function rawKeys(env: Record<string, string | undefined>): string[] {
  const keys = env.STEWARD_AUDIT_HMAC_KEY ? [env.STEWARD_AUDIT_HMAC_KEY] : [];
  try {
    const entries = JSON.parse(env.STEWARD_AUDIT_HMAC_KEYS ?? "[]") as { key?: unknown }[];
    for (const e of entries) if (typeof e?.key === "string") keys.push(e.key);
  } catch {
    // parseAuditHmacKeyring reports malformed JSON
  }
  return keys;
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
  // Trust boundary: no audit HMAC key may double as the JWT secret or master password.
  const others = [env.STEWARD_JWT_SECRET, env.STEWARD_MASTER_PASSWORD].filter(Boolean);
  if (rawKeys(env).some((key) => others.includes(key))) {
    return {
      id: "audit_hmac_key_isolation",
      status: "fail",
      reason:
        "Every audit HMAC key must be distinct from JWT/master secrets (trust-boundary violation)",
    };
  }
  return {
    id: "audit_hmac_key_set",
    status: "pass",
    reason: `Audit HMAC keyring valid (${ring.keys.size} kid(s), active '${ring.activeKid}') and isolated from other secrets`,
  };
}
