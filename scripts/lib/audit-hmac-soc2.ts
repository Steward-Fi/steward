/**
 * SOC2 CC7.2 audit HMAC keyring check, shared by scripts/soc2-check.ts and its
 * tests. Uses the real @stwd/db keyring validation; never returns key material.
 */
import { createHash } from "node:crypto";
import { AuditHmacConfigError, parseAuditHmacKeyring } from "@stwd/db/audit-hmac-keyring";

/** HMAC-SHA256 key block: SHA-256 first when longer than 64 bytes, then zero-padded. */
function keyBlock(key: Uint8Array): string {
  const k = key.length > 64 ? createHash("sha256").update(key).digest() : Buffer.from(key);
  return Buffer.concat([k, Buffer.alloc(64 - k.length)]).toString("hex");
}

/** Secret strings of STEWARD_EXECUTION_AUTH_SECRET entries (`keyId:secret` or a bare secret). */
function executionAuthSecrets(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((part) => part.trim())
    .map((part) => (part.indexOf(":") === -1 ? part : part.slice(part.indexOf(":") + 1).trim()))
    .filter(Boolean);
}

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
  // Trust boundary: no audit HMAC key (active or verify-only) may double as the
  // JWT secret, master password or an execution-auth secret, compared as the
  // configured strings and as effective key material. Those consumers use their
  // secret's UTF-8 bytes (HS256 key, scrypt password, HKDF input), so each is
  // compared with every decoded audit key as a normalized HMAC-SHA256 key block.
  const others = [
    env.STEWARD_JWT_SECRET,
    env.STEWARD_MASTER_PASSWORD,
    env.STEWARD_EXECUTION_AUTH_SECRET,
  ].filter((o): o is string => Boolean(o));
  const otherBlocks = new Set(
    [...others, ...executionAuthSecrets(env.STEWARD_EXECUTION_AUTH_SECRET)].map((o) =>
      keyBlock(new TextEncoder().encode(o)),
    ),
  );
  if (
    rawKeys(env).some((key) => others.includes(key)) ||
    [...ring.keys.values()].some((key) => otherBlocks.has(keyBlock(key)))
  ) {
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
