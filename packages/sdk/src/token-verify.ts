/**
 * Fail-closed server-side verification of Steward-issued JWTs.
 *
 * This is the integration boundary for self-hosted and institutional
 * deployments: an application server receives a Steward bearer token and must
 * decide, without calling back into Steward, whether the token was issued by
 * the expected Steward deployment, for the expected audience, for the expected
 * tenant, and is still within its validity window.
 *
 * Design rules (every one of them fails closed):
 *
 * - Exactly ONE algorithm is pinned per verifier: `HS256` (shared secret) or
 *   `RS256` (public keys from a static JWKS or a JWKS URL). The token header
 *   `alg` must equal the pinned value byte for byte. `none`, `HS256` presented
 *   to an RS256 verifier (algorithm confusion), `ES256`, `PS256`, and anything
 *   else are rejected before any key material is touched.
 * - Header-supplied key material (`jwk`, `jku`, `x5u`, `x5c`) is never used.
 *   Tokens carrying a `crit` header are rejected because no extensions are
 *   understood.
 * - `iss` and `aud` are compared by exact string equality. `exp` is required;
 *   `nbf` and `iat` are honored when present. Clock skew is bounded (default
 *   30 s, hard maximum 300 s).
 * - A tenant claim (`tenant_id`, or Steward's native `tenantId`) is required.
 *   If both are present they must agree. When the verifier is pinned to an
 *   expected tenant the claim must match it exactly.
 * - Missing or partial configuration throws at construction time. A JWKS fetch
 *   error, non-2xx response, malformed keyset, or unknown `kid` rejects the
 *   token. Cached keys are only used while fresh; there is no stale fallback.
 *
 * Only Web Crypto is used, so the helper runs unchanged in Node 20+, Bun,
 * Deno, and edge workers.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export type StewardJwtAlgorithm = "HS256" | "RS256";

export type StewardTokenErrorCode =
  | "config_invalid"
  | "malformed_token"
  | "unsupported_alg"
  | "unsupported_header"
  | "unknown_kid"
  | "jwks_unavailable"
  | "invalid_signature"
  | "invalid_issuer"
  | "invalid_audience"
  | "token_expired"
  | "token_not_yet_valid"
  | "missing_claim"
  | "invalid_claim"
  | "tenant_mismatch";

export class StewardTokenVerificationError extends Error {
  readonly code: StewardTokenErrorCode;
  constructor(code: StewardTokenErrorCode, message: string) {
    super(message);
    this.name = "StewardTokenVerificationError";
    this.code = code;
  }
}

/** A single public JSON Web Key as published at a Steward JWKS endpoint. */
export interface StewardJsonWebKey {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  key_ops?: string[];
  n?: string;
  e?: string;
  [key: string]: unknown;
}

export interface StewardJsonWebKeySet {
  keys: StewardJsonWebKey[];
}

interface StewardJwtVerifierBaseConfig {
  /** Exact expected `iss`. Required. */
  issuer: string;
  /** Exact expected `aud`. Required. */
  audience: string;
  /** When set, the token's tenant claim must equal this value exactly. */
  tenantId?: string;
  /** Allowed clock skew in seconds for `exp` / `nbf` / `iat`. Default 30, max 300. */
  clockSkewSeconds?: number;
  /**
   * Accept an array `aud` that contains the expected audience. Default false:
   * only a string `aud` (or a single-element array) equal to `audience` passes.
   */
  allowAudienceArray?: boolean;
  /** Override the clock (milliseconds since epoch). Intended for tests. */
  now?: () => number;
}

export interface StewardHs256VerifierConfig extends StewardJwtVerifierBaseConfig {
  algorithm: "HS256";
  /** Shared HMAC secret. At least 32 bytes. */
  secret: string | Uint8Array;
}

export interface StewardRs256VerifierConfig extends StewardJwtVerifierBaseConfig {
  algorithm: "RS256";
  /**
   * Static public keyset. May be combined with `jwksUrl`: the static keys stay
   * trusted alongside the fetched set, which is how a relying party keeps a
   * retiring (or pre-published next) key trusted during an overlapping
   * rotation window. A kid present in both sets must carry identical key
   * material or verification fails closed.
   */
  jwks?: StewardJsonWebKeySet;
  /** Remote JWKS endpoint. Must be https (plain http only on loopback). */
  jwksUrl?: string;
  /** How long a fetched keyset is trusted. Default 5 minutes, max 24 hours. */
  jwksCacheTtlMs?: number;
  /**
   * Minimum delay between refetches triggered by an unknown `kid`. Protects the
   * JWKS endpoint from token-driven amplification. Default 30 seconds.
   */
  jwksRefetchCooldownMs?: number;
  /** Timeout for one JWKS fetch. Default 5 seconds. */
  jwksTimeoutMs?: number;
  /** Custom fetch (for proxies or tests). Defaults to global fetch. */
  fetch?: typeof fetch;
}

export type StewardJwtVerifierConfig = StewardHs256VerifierConfig | StewardRs256VerifierConfig;

export interface StewardTokenClaims {
  iss: string;
  aud: string | string[];
  exp: number;
  sub?: string;
  iat?: number;
  nbf?: number;
  jti?: string;
  tenant_id?: string;
  tenantId?: string;
  [claim: string]: unknown;
}

export interface VerifiedStewardToken {
  /** The verified tenant (from `tenant_id` or `tenantId`). */
  tenantId: string;
  /** `sub` when present. */
  subject?: string;
  /** Key id that verified the token (RS256 only, when present). */
  keyId?: string;
  algorithm: StewardJwtAlgorithm;
  header: Record<string, unknown>;
  claims: StewardTokenClaims;
}

export type StewardTokenVerifyResult =
  | { ok: true; token: VerifiedStewardToken }
  | { ok: false; code: StewardTokenErrorCode; message: string };

export interface StewardJwtVerifier {
  readonly algorithm: StewardJwtAlgorithm;
  /** Verify a token. Throws {@link StewardTokenVerificationError} on any failure. */
  verify(token: string): Promise<VerifiedStewardToken>;
  /** Verify without throwing. */
  verifyResult(token: string): Promise<StewardTokenVerifyResult>;
}

const DEFAULT_CLOCK_SKEW_SECONDS = 30;
const MAX_CLOCK_SKEW_SECONDS = 300;
const DEFAULT_JWKS_TTL_MS = 5 * 60_000;
const MAX_JWKS_TTL_MS = 24 * 60 * 60_000;
const DEFAULT_REFETCH_COOLDOWN_MS = 30_000;
const DEFAULT_JWKS_TIMEOUT_MS = 5_000;
const MAX_TOKEN_LENGTH = 16 * 1024;
const MAX_JWKS_BYTES = 256 * 1024;
const MIN_HS256_SECRET_BYTES = 32;
const MIN_RSA_MODULUS_BITS = 2048;
const ALLOWED_TYP = new Set(["jwt", "at+jwt"]);
const FORBIDDEN_HEADER_KEYS = ["crit", "jwk", "jku", "x5u", "x5c", "b64"];
const BASE64URL = /^[A-Za-z0-9_-]+$/;

function fail(code: StewardTokenErrorCode, message: string): never {
  throw new StewardTokenVerificationError(code, message);
}

function base64UrlDecode(segment: string): Uint8Array {
  if (!segment || !BASE64URL.test(segment) || segment.length % 4 === 1) {
    fail("malformed_token", "token segment is not canonical base64url");
  }
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function decodeJsonSegment(segment: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(base64UrlDecode(segment)));
  } catch (error) {
    if (error instanceof StewardTokenVerificationError) throw error;
    fail("malformed_token", `token ${label} is not valid JSON`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    fail("malformed_token", `token ${label} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname === "::1" ||
    hostname.endsWith(".localhost")
  );
}

function nonEmptyTrimmed(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0 || value.trim() !== value) {
    fail("config_invalid", `${name} must be a non-empty string without surrounding whitespace`);
  }
  return value;
}

function boundedNumber(
  value: number | undefined,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) {
    fail("config_invalid", `${name} must be a number between ${min} and ${max}`);
  }
  return value;
}

function bytesToBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function rsaModulusBits(n: string): number {
  const bytes = base64UrlDecode(n);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i] ?? 0));
}

/** Keep only keys that are unambiguously RS256 signature-verification keys. */
function usableRsaKeys(set: unknown): StewardJsonWebKey[] {
  if (!set || typeof set !== "object" || !Array.isArray((set as { keys?: unknown }).keys)) {
    fail("jwks_unavailable", "JWKS document must be an object with a keys array");
  }
  const keys: StewardJsonWebKey[] = [];
  for (const raw of (set as { keys: unknown[] }).keys) {
    if (!raw || typeof raw !== "object") continue;
    const key = raw as StewardJsonWebKey;
    if (key.kty !== "RSA") continue;
    if (key.alg !== undefined && key.alg !== "RS256") continue;
    if (key.use !== undefined && key.use !== "sig") continue;
    if (
      key.key_ops !== undefined &&
      !(Array.isArray(key.key_ops) && key.key_ops.includes("verify"))
    )
      continue;
    if (typeof key.n !== "string" || typeof key.e !== "string") continue;
    // Private material must never be published; refuse such keysets outright.
    if ("d" in key || "p" in key || "q" in key) {
      fail("jwks_unavailable", "JWKS contains private key material");
    }
    try {
      if (rsaModulusBits(key.n) < MIN_RSA_MODULUS_BITS) continue;
    } catch {
      continue;
    }
    keys.push(key);
  }
  const kids = keys.map((key) => key.kid).filter((kid): kid is string => typeof kid === "string");
  if (new Set(kids).size !== kids.length) {
    fail("jwks_unavailable", "JWKS contains duplicate kid values");
  }
  return keys;
}

interface KeyCacheEntry {
  keys: StewardJsonWebKey[];
  fetchedAt: number;
}

class RemoteKeySource {
  private cache: KeyCacheEntry | null = null;
  private lastFetchAttempt = Number.NEGATIVE_INFINITY;
  private inflight: Promise<StewardJsonWebKey[]> | null = null;

  constructor(
    private readonly url: string,
    private readonly ttlMs: number,
    private readonly cooldownMs: number,
    private readonly timeoutMs: number,
    private readonly fetchImpl: typeof fetch,
    private readonly now: () => number,
  ) {}

  async keys(forceRefresh: boolean): Promise<StewardJsonWebKey[]> {
    const now = this.now();
    const fresh = this.cache && now - this.cache.fetchedAt < this.ttlMs;
    if (fresh && this.cache && !forceRefresh) return this.cache.keys;
    if (fresh && this.cache && forceRefresh && now - this.lastFetchAttempt < this.cooldownMs) {
      return this.cache.keys;
    }
    if (!this.inflight) {
      this.lastFetchAttempt = now;
      this.inflight = this.fetchKeys().finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  private async fetchKeys(): Promise<StewardJsonWebKey[]> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      let response: Response;
      try {
        response = await this.fetchImpl(this.url, {
          method: "GET",
          headers: { accept: "application/json" },
          redirect: "error",
          signal: controller.signal,
        });
      } catch {
        // No stale fallback: an unreachable keyset means no token verifies.
        this.cache = null;
        fail("jwks_unavailable", "JWKS fetch failed");
      }
      if (!response.ok) {
        this.cache = null;
        fail("jwks_unavailable", `JWKS fetch returned HTTP ${response.status}`);
      }
      const text = await response.text();
      if (text.length > MAX_JWKS_BYTES) {
        this.cache = null;
        fail("jwks_unavailable", "JWKS document is too large");
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        this.cache = null;
        fail("jwks_unavailable", "JWKS document is not valid JSON");
      }
      let keys: StewardJsonWebKey[];
      try {
        keys = usableRsaKeys(parsed);
      } catch (error) {
        this.cache = null;
        throw error;
      }
      if (keys.length === 0) {
        this.cache = null;
        fail("jwks_unavailable", "JWKS contains no usable RS256 keys");
      }
      this.cache = { keys, fetchedAt: this.now() };
      return keys;
    } finally {
      clearTimeout(timer);
    }
  }
}

function validateConfig(config: StewardJwtVerifierConfig): void {
  if (!config || typeof config !== "object") fail("config_invalid", "verifier config is required");
  if (config.algorithm !== "HS256" && config.algorithm !== "RS256") {
    fail("config_invalid", "algorithm must be pinned to HS256 or RS256");
  }
  nonEmptyTrimmed(config.issuer, "issuer");
  nonEmptyTrimmed(config.audience, "audience");
  if (config.tenantId !== undefined) nonEmptyTrimmed(config.tenantId, "tenantId");
  boundedNumber(
    config.clockSkewSeconds,
    "clockSkewSeconds",
    DEFAULT_CLOCK_SKEW_SECONDS,
    0,
    MAX_CLOCK_SKEW_SECONDS,
  );
  if (config.algorithm === "HS256") {
    const rsa = config as unknown as Partial<StewardRs256VerifierConfig>;
    if (rsa.jwks !== undefined || rsa.jwksUrl !== undefined) {
      fail("config_invalid", "HS256 verifiers must not be given a JWKS");
    }
    const secret =
      typeof config.secret === "string" ? encoder.encode(config.secret) : config.secret;
    if (!(secret instanceof Uint8Array) || secret.byteLength < MIN_HS256_SECRET_BYTES) {
      fail("config_invalid", `HS256 secret must be at least ${MIN_HS256_SECRET_BYTES} bytes`);
    }
    return;
  }
  const hasStatic = config.jwks !== undefined;
  const hasUrl = config.jwksUrl !== undefined;
  if ((config as unknown as { secret?: unknown }).secret !== undefined) {
    fail("config_invalid", "RS256 verifiers must not be given an HMAC secret");
  }
  if (!hasStatic && !hasUrl) {
    fail("config_invalid", "RS256 requires jwks, jwksUrl, or both");
  }
  if (hasUrl) {
    let url: URL;
    try {
      url = new URL(nonEmptyTrimmed(config.jwksUrl, "jwksUrl"));
    } catch (error) {
      if (error instanceof StewardTokenVerificationError) throw error;
      fail("config_invalid", "jwksUrl must be an absolute URL");
    }
    if (url.username || url.password) fail("config_invalid", "jwksUrl must not embed credentials");
    if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopbackHost(url.hostname))) {
      fail("config_invalid", "jwksUrl must use https (plain http is allowed only on loopback)");
    }
    boundedNumber(config.jwksCacheTtlMs, "jwksCacheTtlMs", DEFAULT_JWKS_TTL_MS, 0, MAX_JWKS_TTL_MS);
    boundedNumber(
      config.jwksRefetchCooldownMs,
      "jwksRefetchCooldownMs",
      DEFAULT_REFETCH_COOLDOWN_MS,
      0,
      MAX_JWKS_TTL_MS,
    );
    boundedNumber(config.jwksTimeoutMs, "jwksTimeoutMs", DEFAULT_JWKS_TIMEOUT_MS, 1, 60_000);
    if (!config.fetch && typeof fetch !== "function") {
      fail("config_invalid", "no fetch implementation available for jwksUrl");
    }
  }
  if (hasStatic) {
    let keys: StewardJsonWebKey[];
    try {
      keys = usableRsaKeys(config.jwks);
    } catch (error) {
      fail(
        "config_invalid",
        error instanceof Error ? `static jwks: ${error.message}` : "static jwks is invalid",
      );
    }
    if (keys.length === 0) fail("config_invalid", "static jwks contains no usable RS256 keys");
  }
}

function selectKey(keys: StewardJsonWebKey[], kid: string | undefined): StewardJsonWebKey | null {
  if (kid !== undefined) {
    const matches = keys.filter((key) => key.kid === kid);
    if (matches.length === 0) return null;
    const first = matches[0] as StewardJsonWebKey;
    // The same kid naming different key material is ambiguous: fail closed.
    if (matches.some((key) => key.n !== first.n || key.e !== first.e)) {
      fail("unknown_kid", "token kid maps to conflicting keys");
    }
    return first;
  }
  // Without a kid the choice is only unambiguous for a single-key set. During
  // rotation (two or more keys) tokens must carry a kid.
  return keys.length === 1 ? (keys[0] ?? null) : null;
}

function validateClaims(
  claims: Record<string, unknown>,
  config: StewardJwtVerifierConfig,
  nowSeconds: number,
  skew: number,
): { tenantId: string; subject?: string } {
  if (claims.iss === undefined) fail("missing_claim", "iss claim is required");
  if (typeof claims.iss !== "string" || claims.iss !== config.issuer) {
    fail("invalid_issuer", "iss does not match the expected issuer");
  }

  if (claims.aud === undefined) fail("missing_claim", "aud claim is required");
  const aud = claims.aud;
  let audienceOk = false;
  if (typeof aud === "string") {
    audienceOk = aud === config.audience;
  } else if (Array.isArray(aud) && aud.every((entry) => typeof entry === "string")) {
    audienceOk =
      aud.length === 1
        ? aud[0] === config.audience
        : config.allowAudienceArray === true && aud.includes(config.audience);
  }
  if (!audienceOk) fail("invalid_audience", "aud does not match the expected audience");

  if (claims.exp === undefined) fail("missing_claim", "exp claim is required");
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    fail("invalid_claim", "exp must be a numeric date");
  }
  if (nowSeconds - skew >= claims.exp) fail("token_expired", "token is expired");

  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf)) {
      fail("invalid_claim", "nbf must be a numeric date");
    }
    if (nowSeconds + skew < claims.nbf) fail("token_not_yet_valid", "token is not yet valid");
  }
  if (claims.iat !== undefined) {
    if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat)) {
      fail("invalid_claim", "iat must be a numeric date");
    }
    if (claims.iat > nowSeconds + skew) fail("invalid_claim", "iat is in the future");
  }
  if (claims.sub !== undefined && (typeof claims.sub !== "string" || claims.sub.length === 0)) {
    fail("invalid_claim", "sub must be a non-empty string");
  }

  const snake = claims.tenant_id;
  const camel = claims.tenantId;
  if (snake === undefined && camel === undefined) {
    fail("missing_claim", "tenant_id claim is required");
  }
  for (const value of [snake, camel]) {
    if (value !== undefined && (typeof value !== "string" || value.length === 0)) {
      fail("invalid_claim", "tenant_id must be a non-empty string");
    }
  }
  if (snake !== undefined && camel !== undefined && snake !== camel) {
    fail("invalid_claim", "tenant_id and tenantId claims disagree");
  }
  const tenantId = (snake ?? camel) as string;
  if (config.tenantId !== undefined && tenantId !== config.tenantId) {
    fail("tenant_mismatch", "token tenant does not match the expected tenant");
  }
  return { tenantId, subject: claims.sub as string | undefined };
}

/**
 * Build a reusable verifier. Configuration is validated eagerly: an invalid or
 * partial config throws `config_invalid` here rather than letting requests
 * through later.
 */
export function createStewardJwtVerifier(config: StewardJwtVerifierConfig): StewardJwtVerifier {
  validateConfig(config);
  const algorithm = config.algorithm;
  const skew = config.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  const now = config.now ?? (() => Date.now());

  let hmacKey: Promise<CryptoKey> | null = null;
  let remote: RemoteKeySource | null = null;
  let staticKeys: StewardJsonWebKey[] | null = null;
  const importedRsa = new Map<string, Promise<CryptoKey>>();

  if (config.algorithm === "HS256") {
    const secret =
      typeof config.secret === "string" ? encoder.encode(config.secret) : config.secret;
    hmacKey = crypto.subtle.importKey(
      "raw",
      bytesToBuffer(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
  } else {
    if (config.jwks) staticKeys = usableRsaKeys(config.jwks);
    if (config.jwksUrl) {
      remote = new RemoteKeySource(
        config.jwksUrl,
        config.jwksCacheTtlMs ?? DEFAULT_JWKS_TTL_MS,
        config.jwksRefetchCooldownMs ?? DEFAULT_REFETCH_COOLDOWN_MS,
        config.jwksTimeoutMs ?? DEFAULT_JWKS_TIMEOUT_MS,
        config.fetch ?? fetch,
        now,
      );
    }
  }

  function importRsa(key: StewardJsonWebKey): Promise<CryptoKey> {
    const cacheKey = `${key.kid ?? ""}|${key.n}|${key.e}`;
    let imported = importedRsa.get(cacheKey);
    if (!imported) {
      imported = crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: key.n, e: key.e, alg: "RS256", ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      imported.catch(() => importedRsa.delete(cacheKey));
      importedRsa.set(cacheKey, imported);
    }
    return imported;
  }

  async function resolveRsaKey(kid: string | undefined): Promise<StewardJsonWebKey> {
    const pinned = staticKeys ?? [];
    if (!remote) {
      const key = selectKey(pinned, kid);
      if (!key) fail("unknown_kid", "no matching key for token kid");
      return key;
    }
    let key = selectKey([...pinned, ...(await remote.keys(false))], kid);
    if (!key) {
      // Overlapping rotation: a newly published key may not be cached yet.
      key = selectKey([...pinned, ...(await remote.keys(true))], kid);
    }
    if (!key) fail("unknown_kid", "no matching key for token kid");
    return key;
  }

  async function verify(token: string): Promise<VerifiedStewardToken> {
    if (typeof token !== "string" || token.length === 0) {
      fail("malformed_token", "token is required");
    }
    if (token.length > MAX_TOKEN_LENGTH) fail("malformed_token", "token is too large");
    const parts = token.split(".");
    if (parts.length !== 3) fail("malformed_token", "token must have three segments");
    const [headerSegment, payloadSegment, signatureSegment] = parts as [string, string, string];

    const header = decodeJsonSegment(headerSegment, "header");
    if (header.alg !== algorithm) {
      fail("unsupported_alg", `token alg is not the pinned ${algorithm}`);
    }
    for (const forbidden of FORBIDDEN_HEADER_KEYS) {
      if (forbidden in header)
        fail("unsupported_header", `token header ${forbidden} is not allowed`);
    }
    if (
      header.typ !== undefined &&
      (typeof header.typ !== "string" || !ALLOWED_TYP.has(header.typ.toLowerCase()))
    ) {
      fail("unsupported_header", "token typ is not a JWT");
    }
    if (header.kid !== undefined && (typeof header.kid !== "string" || header.kid.length === 0)) {
      fail("unsupported_header", "token kid must be a non-empty string");
    }
    const kid = header.kid as string | undefined;

    const signature = base64UrlDecode(signatureSegment);
    const signingInput = encoder.encode(`${headerSegment}.${payloadSegment}`);

    let valid: boolean;
    let keyId: string | undefined;
    if (algorithm === "HS256") {
      valid = await crypto.subtle.verify(
        "HMAC",
        await (hmacKey as Promise<CryptoKey>),
        bytesToBuffer(signature),
        signingInput,
      );
    } else {
      const jwk = await resolveRsaKey(kid);
      keyId = jwk.kid;
      let cryptoKey: CryptoKey;
      try {
        cryptoKey = await importRsa(jwk);
      } catch {
        fail("jwks_unavailable", "JWKS key could not be imported");
      }
      valid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        cryptoKey,
        bytesToBuffer(signature),
        signingInput,
      );
    }
    if (!valid) fail("invalid_signature", "token signature is invalid");

    // Claims are only parsed after the signature verifies.
    const claims = decodeJsonSegment(payloadSegment, "payload");
    const nowSeconds = Math.floor(now() / 1000);
    const { tenantId, subject } = validateClaims(claims, config, nowSeconds, skew);
    return {
      tenantId,
      subject,
      keyId,
      algorithm,
      header,
      claims: claims as StewardTokenClaims,
    };
  }

  return {
    algorithm,
    verify,
    async verifyResult(token: string): Promise<StewardTokenVerifyResult> {
      try {
        return { ok: true, token: await verify(token) };
      } catch (error) {
        if (error instanceof StewardTokenVerificationError) {
          return { ok: false, code: error.code, message: error.message };
        }
        return { ok: false, code: "malformed_token", message: "token could not be verified" };
      }
    },
  };
}

/**
 * One-shot verification. Prefer {@link createStewardJwtVerifier} on hot paths
 * so imported keys and fetched JWKS are cached across requests.
 */
export async function verifyStewardToken(
  token: string,
  config: StewardJwtVerifierConfig,
): Promise<VerifiedStewardToken> {
  return createStewardJwtVerifier(config).verify(token);
}

/**
 * Pull a bearer token from an `Authorization` header value. Returns null for
 * anything that is not exactly `Bearer <token>`.
 */
export function extractBearerToken(authorization: string | null | undefined): string | null {
  if (typeof authorization !== "string") return null;
  const match = /^Bearer ([A-Za-z0-9_\-.]+)$/.exec(authorization);
  return match ? (match[1] ?? null) : null;
}
