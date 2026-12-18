/**
 * Audit-chain HMAC keyring: one active kid signs, every configured kid verifies.
 *
 * Configuration (see packages/api/CLOUDFLARE.md "Audit HMAC key rotation"):
 * - `STEWARD_AUDIT_HMAC_KEY`: the key of the implicit `legacy` kid. Alone, it
 *   is the active signer, exactly as before keyrings existed.
 * - `STEWARD_AUDIT_HMAC_KEYS`: JSON array of `{kid, key, state}` where state
 *   is `active` or `verify`.
 * - `STEWARD_AUDIT_HMAC_ACTIVE_KID`: required with the keyring; names the one
 *   active kid. The legacy key is active only when this is `legacy`.
 *
 * Rows signed before kids existed carry a NULL kid and are verified under the
 * legacy key with the original preimage. Every newer row binds its kid into
 * the MAC input (`hmac_kid` joins the canonical JSON), so relabelling a row to
 * another kid, or to NULL, breaks its MAC. A kid that is not configured never
 * verifies. Errors never include key material.
 */
import { createHmac } from "node:crypto";

export const LEGACY_AUDIT_HMAC_KID = "legacy";
const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_KEYRING_ENTRIES = 16;
// Minimum entropy: 32 bytes. Hex keys need >= 64 hex chars, raw keys >= 32 chars.
const MIN_HMAC_RAW_BYTES = 32;
const DEV_KEY = "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa";

export class AuditHmacConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditHmacConfigError";
  }
}

export interface AuditHmacKeyring {
  readonly activeKid: string;
  readonly keys: ReadonlyMap<string, Uint8Array>;
}

/** Test-only fault seam for the formal replay mutants. Refused unless NODE_ENV is exactly "test". */
export type AuditHmacFault =
  | "unbound_kid"
  | "accept_unknown_kid"
  | "sign_verify_only"
  | "unlinked_rotation";
let fault: AuditHmacFault | null = null;
export function __setAuditHmacFaultForTests(next: AuditHmacFault | null): void {
  // Fail closed: staging, development or an unset NODE_ENV must never be able
  // to weaken the audit chain's sign or verify checks.
  if (process.env.NODE_ENV !== "test") throw new Error("audit HMAC fault seam is test-only");
  fault = next;
}
export function auditHmacFault(): AuditHmacFault | null {
  return fault;
}

function decodeKey(name: string, raw: string): Uint8Array {
  const isHex = /^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0;
  const effectiveBytes = isHex ? raw.length / 2 : raw.length;
  if (effectiveBytes < MIN_HMAC_RAW_BYTES) {
    throw new AuditHmacConfigError(
      `${name} is too weak: needs >= ${MIN_HMAC_RAW_BYTES} bytes of entropy ` +
        `(>= ${MIN_HMAC_RAW_BYTES * 2} hex chars, or >= ${MIN_HMAC_RAW_BYTES} raw chars). ` +
        "Generate with `openssl rand -hex 32`.",
    );
  }
  return isHex ? new Uint8Array(Buffer.from(raw, "hex")) : new TextEncoder().encode(raw);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

let warnedDevFallback = false;
let cached: { source: string; ring: AuditHmacKeyring } | null = null;

/**
 * Forget the memoized keyring so env changes take effect (tests only). Left
 * unguarded: it changes no security state, because the next call re-derives
 * and re-validates the keyring from the same environment.
 */
export function __resetAuditHmacKeyringCacheForTests(): void {
  cached = null;
  warnedDevFallback = false;
}

function parseKeyring(
  legacyEnv: string | undefined,
  keysEnv: string | undefined,
  activeEnv: string | undefined,
): AuditHmacKeyring {
  const production = process.env.NODE_ENV === "production";
  const keys = new Map<string, Uint8Array>();
  if (legacyEnv) keys.set(LEGACY_AUDIT_HMAC_KID, decodeKey("STEWARD_AUDIT_HMAC_KEY", legacyEnv));

  if (!keysEnv) {
    if (activeEnv) {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_ACTIVE_KID requires STEWARD_AUDIT_HMAC_KEYS",
      );
    }
    if (keys.size > 0) return { activeKid: LEGACY_AUDIT_HMAC_KID, keys };
    if (production) {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_KEY is required in production. Generate with `openssl rand -hex 32`.",
      );
    }
    // Default-deny: the dev fallback needs the explicit STEWARD_ALLOW_DEV_SECRETS opt-in.
    if (process.env.STEWARD_ALLOW_DEV_SECRETS !== "true") {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_KEY is required. For local development only, set " +
          "STEWARD_ALLOW_DEV_SECRETS=true to use the insecure dev key.",
      );
    }
    if (!warnedDevFallback) {
      warnedDevFallback = true;
      console.warn(
        "[audit] STEWARD_AUDIT_HMAC_KEY not set: using INSECURE dev fallback " +
          "(STEWARD_ALLOW_DEV_SECRETS=true). Audit chain is NOT tamper-evident. Never use in production.",
      );
    }
    keys.set(LEGACY_AUDIT_HMAC_KID, new TextEncoder().encode(DEV_KEY));
    return { activeKid: LEGACY_AUDIT_HMAC_KID, keys };
  }

  let entries: unknown;
  try {
    entries = JSON.parse(keysEnv);
  } catch {
    // The parser message can quote key material; never surface it.
    throw new AuditHmacConfigError("STEWARD_AUDIT_HMAC_KEYS is not valid JSON");
  }
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_KEYRING_ENTRIES) {
    throw new AuditHmacConfigError(
      `STEWARD_AUDIT_HMAC_KEYS must be a JSON array of 1 to ${MAX_KEYRING_ENTRIES} entries`,
    );
  }
  const states = new Map<string, string>();
  if (legacyEnv) states.set(LEGACY_AUDIT_HMAC_KID, "verify");
  entries.forEach((entry, i) => {
    const e = entry as { kid?: unknown; key?: unknown; state?: unknown };
    if (!e || typeof e !== "object" || Array.isArray(e) || Object.keys(e).length !== 3) {
      throw new AuditHmacConfigError(
        `STEWARD_AUDIT_HMAC_KEYS[${i}] must be exactly {kid, key, state}`,
      );
    }
    if (typeof e.kid !== "string" || !KID_RE.test(e.kid)) {
      throw new AuditHmacConfigError(`STEWARD_AUDIT_HMAC_KEYS[${i}].kid must match ${KID_RE}`);
    }
    if (e.state !== "active" && e.state !== "verify") {
      throw new AuditHmacConfigError(
        `STEWARD_AUDIT_HMAC_KEYS[${i}].state must be "active" or "verify"`,
      );
    }
    if (typeof e.key !== "string") {
      throw new AuditHmacConfigError(`STEWARD_AUDIT_HMAC_KEYS[${i}].key must be a string`);
    }
    if (keys.has(e.kid)) {
      throw new AuditHmacConfigError(
        e.kid === LEGACY_AUDIT_HMAC_KID
          ? "kid 'legacy' is reserved for STEWARD_AUDIT_HMAC_KEY"
          : `duplicate audit HMAC kid '${e.kid}'`,
      );
    }
    keys.set(e.kid, decodeKey(`STEWARD_AUDIT_HMAC_KEYS[${i}].key`, e.key));
    states.set(e.kid, e.state);
  });

  if (!activeEnv) {
    throw new AuditHmacConfigError(
      "STEWARD_AUDIT_HMAC_ACTIVE_KID is required with STEWARD_AUDIT_HMAC_KEYS",
    );
  }
  if (activeEnv === LEGACY_AUDIT_HMAC_KID && legacyEnv) states.set(activeEnv, "active");
  const active = [...states].filter(([, s]) => s === "active").map(([k]) => k);
  if (active.length !== 1) {
    throw new AuditHmacConfigError(
      `exactly one audit HMAC kid must be active, found ${active.length}`,
    );
  }
  if (active[0] !== activeEnv) {
    throw new AuditHmacConfigError(
      "STEWARD_AUDIT_HMAC_ACTIVE_KID does not name the keyring's active entry",
    );
  }

  const devKey = new TextEncoder().encode(DEV_KEY);
  const seen: [string, Uint8Array][] = [];
  for (const [kid, key] of keys) {
    if (production && sameBytes(key, devKey)) {
      throw new AuditHmacConfigError(`audit HMAC kid '${kid}' uses the dev key in production`);
    }
    const twin = seen.find(([, other]) => sameBytes(other, key));
    if (twin) {
      throw new AuditHmacConfigError(
        `audit HMAC kids '${twin[0]}' and '${kid}' share the same key material`,
      );
    }
    seen.push([kid, key]);
  }
  return { activeKid: activeEnv, keys };
}

/** Resolve the configured keyring. Throws AuditHmacConfigError on any config error. */
export function getAuditHmacKeyring(): AuditHmacKeyring {
  const legacyEnv = process.env.STEWARD_AUDIT_HMAC_KEY || undefined;
  const keysEnv = process.env.STEWARD_AUDIT_HMAC_KEYS || undefined;
  const activeEnv = process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID || undefined;
  const source = JSON.stringify([
    legacyEnv,
    keysEnv,
    activeEnv,
    process.env.NODE_ENV,
    process.env.STEWARD_ALLOW_DEV_SECRETS,
  ]);
  if (cached?.source === source) return cached.ring;
  const ring = parseKeyring(legacyEnv, keysEnv, activeEnv);
  cached = { source, ring };
  return ring;
}

/** The kid and key that sign new entries. */
export function auditHmacSigner(): { kid: string; key: Uint8Array } {
  const ring = getAuditHmacKeyring();
  let kid = ring.activeKid;
  if (fault === "sign_verify_only") kid = [...ring.keys.keys()].find((k) => k !== kid) ?? kid;
  return { kid, key: ring.keys.get(kid) as Uint8Array };
}

/** Key for a stored row's kid (NULL = legacy). Null when the kid is not configured. */
export function auditHmacKeyFor(kid: string | null): Uint8Array | null {
  return getAuditHmacKeyring().keys.get(kid ?? LEGACY_AUDIT_HMAC_KID) ?? null;
}

/** Canonical JSON: keys sorted, no whitespace, ISO timestamps, null for undefined. */
export function canonicalAuditJsonValue(value: unknown): unknown {
  if (value === undefined || value === null) return null;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((item) => canonicalAuditJsonValue(item));
  if (typeof value === "object") {
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      ordered[key] = canonicalAuditJsonValue((value as Record<string, unknown>)[key]);
    }
    return ordered;
  }
  return value;
}

/**
 * Row MAC. A NULL kid keeps the original preimage `prev || canonical(event)`;
 * any kid adds `hmac_kid` to the canonical event, so the kid is authenticated.
 */
export function computeAuditRowHmac(
  key: Uint8Array,
  prevHash: Uint8Array,
  fields: Record<string, unknown>,
  kid: string | null,
): Uint8Array {
  const bound = kid !== null && fault !== "unbound_kid" ? { ...fields, hmac_kid: kid } : fields;
  const h = createHmac("sha256", key);
  h.update(prevHash);
  h.update(JSON.stringify(canonicalAuditJsonValue(bound)));
  return new Uint8Array(h.digest());
}
