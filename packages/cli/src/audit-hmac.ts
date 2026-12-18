/**
 * Audit HMAC keyring rules for the operator CLI. Kept local because the CLI
 * has no workspace dependencies; doctor.test.ts pins this to the real
 * `parseAuditHmacKeyring` in @stwd/db for every case it enumerates.
 * Results never contain key material.
 */
import { createHash } from "node:crypto";

type Env = Record<string, string | undefined>;

export const AUDIT_HMAC_ENV_KEYS = [
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_HMAC_KEYS",
  "STEWARD_AUDIT_HMAC_ACTIVE_KID",
] as const;

const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DEV_KEY = "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa";

function decode(raw: string): Buffer | null {
  const isHex = /^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0;
  if ((isHex ? raw.length / 2 : raw.length) < 32) return null;
  return isHex ? Buffer.from(raw, "hex") : Buffer.from(raw, "utf8");
}

function block(key: Buffer): string {
  const k = key.length > 64 ? createHash("sha256").update(key).digest() : key;
  return Buffer.concat([k, Buffer.alloc(64 - k.length)]).toString("hex");
}

/** Secret strings of STEWARD_EXECUTION_AUTH_SECRET entries, parsed as the API does. */
function executionAuthSecrets(raw: string | undefined): string[] {
  return (raw?.trim() ?? "")
    .split(",")
    .map((part) => part.trim())
    .map((part) => (part.indexOf(":") === -1 ? part : part.slice(part.indexOf(":") + 1).trim()))
    .filter(Boolean);
}

/** Which other secrets an audit HMAC key must not reuse. */
export type OtherSecret = "jwt" | "master" | "execution";

/**
 * Every effective form of another root secret, as the API consumes it. Each
 * consumer uses its string's UTF-8 bytes, so a form is compared both as a
 * string and as bytes:
 * - jwt: STEWARD_JWT_SECRET, or the deprecated STEWARD_SESSION_SECRET when the
 *   canonical secret is unset (getJwtSecret, packages/auth/src/jwt.ts). No trim.
 * - master: STEWARD_MASTER_PASSWORD as configured and trimmed (the vault
 *   factory trims before scrypt).
 * - execution: the whole STEWARD_EXECUTION_AUTH_SECRET value and each entry's
 *   secret (the HKDF input), after the parser's trims.
 */
export function otherSecretForms(env: Env, which: readonly OtherSecret[]): string[] {
  const forms: string[] = [];
  if (which.includes("jwt")) {
    const jwt = env.STEWARD_JWT_SECRET || env.STEWARD_SESSION_SECRET;
    if (jwt) forms.push(jwt);
  }
  if (which.includes("master") && env.STEWARD_MASTER_PASSWORD) {
    forms.push(env.STEWARD_MASTER_PASSWORD, env.STEWARD_MASTER_PASSWORD.trim());
  }
  if (which.includes("execution") && env.STEWARD_EXECUTION_AUTH_SECRET) {
    forms.push(
      env.STEWARD_EXECUTION_AUTH_SECRET,
      ...executionAuthSecrets(env.STEWARD_EXECUTION_AUTH_SECRET),
    );
  }
  return [...new Set(forms.filter(Boolean))];
}

/**
 * True when any configured audit HMAC key (active or verify-only) is the same
 * secret as any of `forms`: as the configured string, or as decoded key bytes
 * versus the form's UTF-8 bytes, compared as a normalized HMAC-SHA256 key
 * block (equal bytes, trailing zero bytes, or a long key and its SHA-256).
 */
export function auditKeyReused(env: Env, forms: readonly string[]): boolean {
  const raws = configuredAuditHmacKeys(env);
  if (raws.some((raw) => forms.includes(raw))) return true;
  const otherBlocks = new Set(forms.map((o) => block(Buffer.from(o, "utf8"))));
  return raws.some((raw) => {
    const key = decode(raw);
    return key !== null && otherBlocks.has(block(key));
  });
}

/** Raw configured audit HMAC key strings (legacy and every parseable keyring entry). */
export function configuredAuditHmacKeys(env: Env): string[] {
  const keys: string[] = [];
  if (env.STEWARD_AUDIT_HMAC_KEY) keys.push(env.STEWARD_AUDIT_HMAC_KEY);
  try {
    const entries = JSON.parse(env.STEWARD_AUDIT_HMAC_KEYS ?? "[]") as unknown;
    if (Array.isArray(entries)) {
      for (const e of entries) {
        const key = (e as { key?: unknown } | null)?.key;
        if (typeof key === "string" && key) keys.push(key);
      }
    }
  } catch {
    // reported by validateAuditHmacEnv
  }
  return keys;
}

/**
 * Same verdict as the API's keyring validation with no dev fallback: unset
 * and set-but-empty differ, at least one key must be configured, exactly one
 * kid is active, every key has 32 bytes of entropy, no two kids share an HMAC
 * key, and production never uses the dev key.
 */
export function validateAuditHmacEnv(env: Env): { ok: boolean; detail: string } {
  const fail = (detail: string) => ({ ok: false, detail });
  for (const name of AUDIT_HMAC_ENV_KEYS) {
    const value = env[name];
    if (value !== undefined && value.trim() === "") return fail(`${name} is set but empty`);
  }
  const legacy = env.STEWARD_AUDIT_HMAC_KEY;
  const ring = env.STEWARD_AUDIT_HMAC_KEYS;
  const active = env.STEWARD_AUDIT_HMAC_ACTIVE_KID;
  const keys = new Map<string, Buffer>();
  if (legacy !== undefined) {
    const key = decode(legacy);
    if (!key) return fail("STEWARD_AUDIT_HMAC_KEY is too weak");
    keys.set("legacy", key);
  }
  let activeKid = "legacy";
  if (ring === undefined) {
    if (active !== undefined) return fail("STEWARD_AUDIT_HMAC_ACTIVE_KID requires the keyring");
    if (keys.size === 0) return fail("no audit HMAC key configured");
  } else {
    let entries: unknown;
    try {
      entries = JSON.parse(ring);
    } catch {
      return fail("STEWARD_AUDIT_HMAC_KEYS is not valid JSON");
    }
    if (!Array.isArray(entries) || entries.length === 0 || entries.length > 16) {
      return fail("STEWARD_AUDIT_HMAC_KEYS must be a JSON array of 1 to 16 entries");
    }
    const states = new Map<string, string>();
    if (legacy !== undefined) states.set("legacy", "verify");
    for (const [i, entry] of entries.entries()) {
      const e = entry as { kid?: unknown; key?: unknown; state?: unknown };
      if (!e || typeof e !== "object" || Array.isArray(e) || Object.keys(e).length !== 3) {
        return fail(`keyring entry ${i} must be exactly {kid, key, state}`);
      }
      if (typeof e.kid !== "string" || !KID_RE.test(e.kid)) return fail(`keyring entry ${i} kid`);
      if (e.state !== "active" && e.state !== "verify") return fail(`keyring entry ${i} state`);
      if (typeof e.key !== "string") return fail(`keyring entry ${i} key must be a string`);
      if (keys.has(e.kid)) return fail(`duplicate or reserved audit HMAC kid '${e.kid}'`);
      const key = decode(e.key);
      if (!key) return fail(`keyring entry ${i} key is too weak`);
      keys.set(e.kid, key);
      states.set(e.kid, e.state);
    }
    if (active === undefined) return fail("STEWARD_AUDIT_HMAC_ACTIVE_KID is required");
    if (active === "legacy" && legacy !== undefined) states.set("legacy", "active");
    const actives = [...states].filter(([, s]) => s === "active").map(([k]) => k);
    if (actives.length !== 1) return fail(`exactly one audit HMAC kid must be active`);
    if (actives[0] !== active) return fail("STEWARD_AUDIT_HMAC_ACTIVE_KID mismatch");
    activeKid = active;
  }
  const dev = block(Buffer.from(DEV_KEY, "utf8"));
  const seen = new Set<string>();
  for (const [kid, key] of keys) {
    const b = block(key);
    if (env.NODE_ENV === "production" && b === dev) return fail(`kid '${kid}' uses the dev key`);
    if (seen.has(b)) return fail("two audit HMAC kids share the same key material");
    seen.add(b);
  }
  return { ok: true, detail: `${keys.size} kid(s) configured; active kid '${activeKid}'` };
}
