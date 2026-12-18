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
import { createHash, createHmac } from "node:crypto";

export const LEGACY_AUDIT_HMAC_KID = "legacy";
const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_KEYRING_ENTRIES = 16;
// Minimum entropy: 32 bytes. Hex keys need >= 64 hex chars, raw keys >= 32 chars.
const MIN_HMAC_RAW_BYTES = 32;
const DEV_KEY = "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa";
// HMAC-SHA256 block size: keys are zero-padded to it, longer keys hashed first.
const HMAC_BLOCK_BYTES = 64;

/** The three audit HMAC variables, exactly as configured (undefined = unset). */
export interface AuditHmacEnv {
  readonly STEWARD_AUDIT_HMAC_KEY?: string;
  readonly STEWARD_AUDIT_HMAC_KEYS?: string;
  readonly STEWARD_AUDIT_HMAC_ACTIVE_KID?: string;
  readonly NODE_ENV?: string;
  readonly STEWARD_ALLOW_DEV_SECRETS?: string;
}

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

/**
 * The key block HMAC-SHA256 actually uses: keys longer than the block are
 * hashed, then zero-padded. Distinct byte strings with equal blocks (a key and
 * the same key plus trailing zero bytes, or a long key and its SHA-256) are the
 * same HMAC key.
 */
function hmacKeyBlock(key: Uint8Array): string {
  const k =
    key.length > HMAC_BLOCK_BYTES ? new Uint8Array(createHash("sha256").update(key).digest()) : key;
  const block = new Uint8Array(HMAC_BLOCK_BYTES);
  block.set(k);
  return Array.from(block, (b) => b.toString(16).padStart(2, "0")).join("");
}

let warnedDevFallback = false;
let cached: { source: string; ring: AuditHmacKeyring & { devFallback: boolean } } | null = null;

/**
 * Forget the memoized keyring so env changes take effect (tests only). Left
 * unguarded: it changes no security state, because the next call re-derives
 * and re-validates the keyring from the same environment.
 */
export function __resetAuditHmacKeyringCacheForTests(): void {
  cached = null;
  warnedDevFallback = false;
}

/**
 * Validate an audit HMAC configuration without touching process state. Unset
 * (undefined) and set-but-empty are distinct: an empty value is a config
 * error, never "absent". Throws AuditHmacConfigError; messages never include
 * key material.
 */
export function parseAuditHmacKeyring(
  env: AuditHmacEnv,
): AuditHmacKeyring & { devFallback: boolean } {
  const legacyEnv = env.STEWARD_AUDIT_HMAC_KEY;
  const keysEnv = env.STEWARD_AUDIT_HMAC_KEYS;
  const activeEnv = env.STEWARD_AUDIT_HMAC_ACTIVE_KID;
  for (const [name, value] of [
    ["STEWARD_AUDIT_HMAC_KEY", legacyEnv],
    ["STEWARD_AUDIT_HMAC_KEYS", keysEnv],
    ["STEWARD_AUDIT_HMAC_ACTIVE_KID", activeEnv],
  ] as const) {
    if (value !== undefined && value.trim() === "") {
      throw new AuditHmacConfigError(`${name} is set but empty; unset it or give it a value`);
    }
  }
  const production = env.NODE_ENV === "production";
  const keys = new Map<string, Uint8Array>();
  if (legacyEnv !== undefined) {
    keys.set(LEGACY_AUDIT_HMAC_KID, decodeKey("STEWARD_AUDIT_HMAC_KEY", legacyEnv));
  }

  if (keysEnv === undefined) {
    if (activeEnv !== undefined) {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_ACTIVE_KID requires STEWARD_AUDIT_HMAC_KEYS",
      );
    }
    if (keys.size > 0) {
      validateKeys(keys, production);
      return { activeKid: LEGACY_AUDIT_HMAC_KID, keys, devFallback: false };
    }
    if (production) {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_KEY is required in production. Generate with `openssl rand -hex 32`.",
      );
    }
    // Default-deny: the dev fallback needs the explicit STEWARD_ALLOW_DEV_SECRETS opt-in.
    if (env.STEWARD_ALLOW_DEV_SECRETS !== "true") {
      throw new AuditHmacConfigError(
        "STEWARD_AUDIT_HMAC_KEY is required. For local development only, set " +
          "STEWARD_ALLOW_DEV_SECRETS=true to use the insecure dev key.",
      );
    }
    keys.set(LEGACY_AUDIT_HMAC_KID, new TextEncoder().encode(DEV_KEY));
    return { activeKid: LEGACY_AUDIT_HMAC_KID, keys, devFallback: true };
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
  if (legacyEnv !== undefined) states.set(LEGACY_AUDIT_HMAC_KID, "verify");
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

  if (activeEnv === undefined) {
    throw new AuditHmacConfigError(
      "STEWARD_AUDIT_HMAC_ACTIVE_KID is required with STEWARD_AUDIT_HMAC_KEYS",
    );
  }
  if (activeEnv === LEGACY_AUDIT_HMAC_KID && legacyEnv !== undefined) {
    states.set(activeEnv, "active");
  }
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
  validateKeys(keys, production);
  return { activeKid: activeEnv, keys, devFallback: false };
}

/** Every configured key, on every path: no dev key in production, no two equal HMAC keys. */
function validateKeys(keys: ReadonlyMap<string, Uint8Array>, production: boolean): void {
  const devBlock = hmacKeyBlock(new TextEncoder().encode(DEV_KEY));
  const seen = new Map<string, string>();
  for (const [kid, key] of keys) {
    const block = hmacKeyBlock(key);
    if (production && block === devBlock) {
      throw new AuditHmacConfigError(`audit HMAC kid '${kid}' uses the dev key in production`);
    }
    const twin = seen.get(block);
    if (twin !== undefined) {
      throw new AuditHmacConfigError(
        `audit HMAC kids '${twin}' and '${kid}' share the same key material`,
      );
    }
    seen.set(block, kid);
  }
}

/** Resolve the configured keyring. Throws AuditHmacConfigError on any config error. */
export function getAuditHmacKeyring(): AuditHmacKeyring {
  const env: AuditHmacEnv = {
    STEWARD_AUDIT_HMAC_KEY: process.env.STEWARD_AUDIT_HMAC_KEY,
    STEWARD_AUDIT_HMAC_KEYS: process.env.STEWARD_AUDIT_HMAC_KEYS,
    STEWARD_AUDIT_HMAC_ACTIVE_KID: process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID,
    NODE_ENV: process.env.NODE_ENV,
    STEWARD_ALLOW_DEV_SECRETS: process.env.STEWARD_ALLOW_DEV_SECRETS,
  };
  // Unset and empty serialize differently (null vs ""), so they never share a cache entry.
  const source = JSON.stringify([
    env.STEWARD_AUDIT_HMAC_KEY ?? null,
    env.STEWARD_AUDIT_HMAC_KEYS ?? null,
    env.STEWARD_AUDIT_HMAC_ACTIVE_KID ?? null,
    env.NODE_ENV ?? null,
    env.STEWARD_ALLOW_DEV_SECRETS ?? null,
  ]);
  if (cached?.source === source) return cached.ring;
  const ring = parseAuditHmacKeyring(env);
  if (ring.devFallback && !warnedDevFallback) {
    warnedDevFallback = true;
    console.warn(
      "[audit] STEWARD_AUDIT_HMAC_KEY not set: using INSECURE dev fallback " +
        "(STEWARD_ALLOW_DEV_SECRETS=true). Audit chain is NOT tamper-evident. Never use in production.",
    );
  }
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

/**
 * Canonical JSON for keyed rows: keys sorted, no whitespace, ISO timestamps,
 * null for undefined. Objects are built with `Object.fromEntries`, so an own
 * `__proto__` key stays an own key (plain assignment would hit the inherited
 * setter and silently drop it from the MAC input).
 */
export function canonicalAuditJsonValue(value: unknown): unknown {
  if (value === undefined || value === null) return null;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((item) => canonicalAuditJsonValue(item));
  if (typeof value === "object") {
    const source = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(source)
        .sort()
        .map((key) => [key, canonicalAuditJsonValue(source[key])]),
    );
  }
  return value;
}

/**
 * The original canonicalization, kept byte-for-byte for NULL-kid (legacy) rows
 * so their stored MACs still verify. Assignment into `{}` drops an own
 * `__proto__` key; that gap is closed for new rows (all keyed, and the writer
 * strips reserved keys) but cannot be closed retroactively. See DRIFT.md.
 */
export function legacyCanonicalAuditJsonValue(value: unknown): unknown {
  if (value === undefined || value === null) return null;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((item) => legacyCanonicalAuditJsonValue(item));
  if (typeof value === "object") {
    const ordered: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      ordered[key] = legacyCanonicalAuditJsonValue((value as Record<string, unknown>)[key]);
    }
    return ordered;
  }
  return value;
}

/** Canonical MAC input body for a row: legacy rows keep the legacy encoding. */
export function canonicalAuditRowJson(fields: Record<string, unknown>, kid: string | null): string {
  return JSON.stringify(
    kid === null ? legacyCanonicalAuditJsonValue(fields) : canonicalAuditJsonValue(fields),
  );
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
  h.update(canonicalAuditRowJson(bound, kid));
  return new Uint8Array(h.digest());
}
