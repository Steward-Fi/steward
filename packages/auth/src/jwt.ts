import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID, scryptSync } from "node:crypto";
import {
  calculateJwkThumbprint,
  exportJWK,
  importJWK,
  importPKCS8,
  importSPKI,
  type JWK,
  type JWTPayload,
  jwtVerify,
  SignJWT,
} from "jose";

export const JWT_ISSUER = "steward";
export const JWT_AUDIENCE = "steward-api";
const ACCESS_TOKEN_MINUTES = 15;
export const ACCESS_TOKEN_EXPIRY = `${ACCESS_TOKEN_MINUTES}m` as const;
export const ACCESS_TOKEN_EXPIRY_SECONDS = ACCESS_TOKEN_MINUTES * 60;
/** Stable default retained for API compatibility. Runtime overrides are read by getAgentTokenExpiry. */
export const AGENT_TOKEN_EXPIRY = "30d";
export const REFRESH_TOKEN_EXPIRY = "30d";
export const IDENTITY_TOKEN_EXPIRY = ACCESS_TOKEN_EXPIRY;
export const IDENTITY_TOKEN_EXPIRY_SECONDS = ACCESS_TOKEN_EXPIRY_SECONDS;
const OIDC_TOKEN_MINUTES = 15;
export const OIDC_TOKEN_EXPIRY = `${OIDC_TOKEN_MINUTES}m` as const;
export const OIDC_TOKEN_EXPIRY_SECONDS = OIDC_TOKEN_MINUTES * 60;

export type IdentityJwtAlgorithm = "RS256" | "ES256";

export interface StewardJwtPayload extends JWTPayload {
  tenantId?: string;
  address?: string;
  userId?: string;
  email?: string;
  agentId?: string;
  scope?: string;
  tokenType?: "access" | "agent" | "refresh";
  [key: string]: unknown;
}

export interface AccessTokenPayload extends StewardJwtPayload {
  address: string;
  tenantId: string;
}

export interface AgentTokenPayload extends StewardJwtPayload {
  agentId: string;
  tenantId: string;
  scope: "agent";
  /** Plural permissions list. Required for proxy access ("api:proxy"). */
  scopes?: string[];
}

export interface RefreshTokenPayload extends StewardJwtPayload {
  userId: string;
  tenantId: string;
  tokenType: "refresh";
}

export interface JwtSecretOptions {
  /** Defaults to process.env.NODE_ENV. */
  nodeEnv?: string;
  /** Defaults to console.warn. Pass null to silence warnings. */
  warn?: ((message: string) => void) | null;
  /** Explicit immutable environment used to construct request-scoped authority. */
  environment?: JwtRuntimeEnvironment;
}

export interface JwtRuntimeEnvironment {
  readonly NODE_ENV?: string;
  readonly STEWARD_JWT_SECRET?: string;
  readonly STEWARD_SESSION_SECRET?: string;
  readonly STEWARD_MASTER_PASSWORD?: string;
  readonly STEWARD_EMBEDDED?: string;
  readonly STEWARD_EMBEDDED_MODE?: string;
  readonly STEWARD_DB_MODE?: string;
  readonly DATABASE_URL?: string;
  readonly STEWARD_ALLOW_DEV_SECRETS?: string;
  readonly STEWARD_ALLOW_DEV_SECRET?: string;
  readonly AGENT_TOKEN_EXPIRY?: string;
  readonly STEWARD_IDENTITY_JWT_ALG?: string;
  readonly STEWARD_IDENTITY_JWT_PRIVATE_KEY?: string;
  readonly STEWARD_IDENTITY_JWT_KID?: string;
  readonly STEWARD_IDENTITY_JWT_ISSUER?: string;
  readonly STEWARD_IDENTITY_JWT_AUDIENCE?: string;
  /**
   * Retired identity signing PUBLIC keys that stay published in JWKS during an
   * overlapping key rotation. JSON array of PEM strings, `{ kid, pem }`
   * objects, or public JWKs; or a comma-separated list of SPKI PEMs.
   */
  readonly STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?: string;
  /** Typed signing keyring (JSON); replaces the four legacy key variables. */
  readonly STEWARD_IDENTITY_JWT_KEYRING?: string;
  readonly STEWARD_IDENTITY_JWT_GATE_TTL?: string;
  readonly STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL?: string;
  readonly APP_URL?: string;
}

/** Immutable symmetric and asymmetric JWT authority for one request. */
export interface JwtRuntimeAuthority {
  readonly nodeEnv: string | undefined;
  readonly jwtSecret: string;
  readonly agentTokenExpiry: string;
  readonly identityJwtAlgorithm: IdentityJwtAlgorithm;
  readonly identityJwtPrivateKey?: string;
  readonly identityJwtKid?: string;
  readonly identityJwtIssuer?: string;
  readonly identityJwtAudience: string;
  readonly identityJwtPreviousPublicKeys?: string;
  readonly identityJwtKeyring?: string;
  readonly identityJwtGateTtl?: string;
  readonly identityJwtMaxTokenTtl?: string;
  readonly appUrl?: string;
}

const jwtRuntimeAuthorityStorage = new AsyncLocalStorage<JwtRuntimeAuthority>();

export interface IdentityJwtConfig {
  alg: IdentityJwtAlgorithm;
  kid: string;
  issuer: string;
  audience: string;
}

export type IdentityRotationErrorCode =
  | "retirement_too_early"
  | "missing_predecessor"
  | "late_supersession";

export class IdentityJwtConfigurationError extends Error {
  constructor(
    message: string,
    readonly code?: IdentityRotationErrorCode,
  ) {
    super(message);
    this.name = "IdentityJwtConfigurationError";
  }
}

let warnedDeprecatedSessionSecret = false;
let warnedEmbeddedMasterFallback = false;
let warnedDevSecret = false;
let warnedShortSecret = false;

/**
 * Embedded-mode JWT secret derivation cache. Deriving via scrypt costs ~50ms,
 * and getJwtSecret() runs on every token sign/verify, so the derived key is
 * memoized per distinct source password.
 */
let embeddedJwtDerivation: { source: string; derived: string } | null = null;

/**
 * Derive the embedded-mode JWT signing secret from STEWARD_MASTER_PASSWORD.
 *
 * The raw master password is NEVER used as the JWT secret (SEC-013): every
 * issued HS256 JWT would otherwise be an unlimited fast offline brute-force
 * oracle against the same password that encrypts vault keys. Instead the JWT
 * secret is scrypt-derived with a domain-separation label (same idiom as the
 * vault's KeyStore domains), so the JWT key is cryptographically independent
 * from the vault root key and offline guesses cost a scrypt each.
 */
function deriveEmbeddedJwtSecret(masterPassword: string): string {
  if (embeddedJwtDerivation && embeddedJwtDerivation.source === masterPassword) {
    return embeddedJwtDerivation.derived;
  }
  const derived = (scryptSync(masterPassword, "steward-kdf:jwt-signing:v1", 32) as Buffer).toString(
    "hex",
  );
  embeddedJwtDerivation = { source: masterPassword, derived };
  return derived;
}

function isEmbeddedMode(environment: JwtRuntimeEnvironment = process.env): boolean {
  return (
    environment.STEWARD_EMBEDDED === "true" ||
    environment.STEWARD_EMBEDDED_MODE === "true" ||
    environment.STEWARD_DB_MODE === "pglite" ||
    environment.DATABASE_URL === "pglite://embedded"
  );
}

/**
 * Whether the insecure built-in "dev-secret" fallbacks may be used.
 *
 * Hardened opt-in: a dev-secret is only permitted when the deployment is NOT
 * production AND the operator has explicitly set STEWARD_ALLOW_DEV_SECRETS=true.
 * This prevents a staging/preview deploy that forgot NODE_ENV=production from
 * silently signing/verifying with a well-known, predictable secret.
 *
 * Exported so other packages (vault, webhooks, api key stores) can apply the
 * same consistent guard.
 */
export function isDevSecretAllowed(
  nodeEnv: string | undefined = process.env.NODE_ENV,
  environment: JwtRuntimeEnvironment = process.env,
): boolean {
  if (nodeEnv === "production") return false;
  // Canonical var is STEWARD_ALLOW_DEV_SECRETS; the singular
  // STEWARD_ALLOW_DEV_SECRET is accepted for backwards compatibility.
  return (
    environment.STEWARD_ALLOW_DEV_SECRETS === "true" ||
    environment.STEWARD_ALLOW_DEV_SECRET === "true"
  );
}

function warnOnce(kind: "session" | "master" | "dev", warn: ((message: string) => void) | null) {
  if (!warn) return;
  if (kind === "session") {
    if (warnedDeprecatedSessionSecret) return;
    warnedDeprecatedSessionSecret = true;
    warn(
      "⚠️ STEWARD_SESSION_SECRET is deprecated. Rename it to STEWARD_JWT_SECRET; it is used only as a backwards-compatibility fallback.",
    );
    return;
  }
  if (kind === "master") {
    if (warnedEmbeddedMasterFallback) return;
    warnedEmbeddedMasterFallback = true;
    warn(
      "⚠️ [EMBEDDED/DEV ONLY] Deriving the JWT secret from STEWARD_MASTER_PASSWORD via domain-separated scrypt. Set STEWARD_JWT_SECRET for server deployments.",
    );
    return;
  }
  if (warnedDevSecret) return;
  warnedDevSecret = true;
  warn(
    "⚠️ [DEV ONLY] Using insecure 'dev-secret' for JWT signing/verification. Set STEWARD_JWT_SECRET before production.",
  );
}

/**
 * Length policy for any CONFIGURED JWT secret (SEC-053): production hard-fails
 * below 32 characters; other environments still accept shorter values (tests
 * and local dev rely on them) but warn loudly once, so a staging/preview
 * deploy with a weak secret is visible in logs instead of silently issuing
 * brute-forceable tokens. The explicit dev-secret fallback is not routed here.
 */
export function checkJwtSecretStrength(
  secret: string,
  sourceName: string,
  options: { nodeEnv?: string; warn?: ((message: string) => void) | null } = {},
): void {
  if (secret.length >= 32) return;
  const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV;
  if (nodeEnv === "production") {
    throw new Error(
      `⛔ ${sourceName} must be at least 32 characters in production (canonical env var: STEWARD_JWT_SECRET).`,
    );
  }
  const warn = options.warn === undefined ? console.warn : options.warn;
  if (!warn || warnedShortSecret) return;
  warnedShortSecret = true;
  warn(
    `⚠️ ${sourceName} is shorter than 32 characters; HS256 tokens are cheap to brute-force offline. ` +
      "Use a long random secret anywhere outside local tests.",
  );
}

/**
 * Resolve Steward's canonical JWT secret.
 *
 * Canonical env var: STEWARD_JWT_SECRET.
 * Deprecated compatibility fallback: STEWARD_SESSION_SECRET.
 * In embedded/local dev mode only, STEWARD_MASTER_PASSWORD is accepted as
 * derivation input — never used verbatim (see deriveEmbeddedJwtSecret).
 */
export function getJwtSecret(options: JwtSecretOptions = {}): string {
  const requestAuthority = jwtRuntimeAuthorityStorage.getStore();
  if (!options.environment && requestAuthority) return requestAuthority.jwtSecret;

  const environment = options.environment ?? process.env;
  const nodeEnv = options.nodeEnv ?? environment.NODE_ENV;
  const warn = options.warn === undefined ? console.warn : options.warn;
  const jwtSecret = environment.STEWARD_JWT_SECRET;
  const sessionSecret = environment.STEWARD_SESSION_SECRET;

  let sourceName:
    | "STEWARD_JWT_SECRET"
    | "STEWARD_SESSION_SECRET"
    | "STEWARD_MASTER_PASSWORD"
    | "dev-secret";
  let secret: string | undefined;

  if (jwtSecret) {
    sourceName = "STEWARD_JWT_SECRET";
    secret = jwtSecret;
  } else if (sessionSecret) {
    sourceName = "STEWARD_SESSION_SECRET";
    secret = sessionSecret;
    warnOnce("session", warn);
  } else if (isEmbeddedMode(environment) && environment.STEWARD_MASTER_PASSWORD) {
    sourceName = "STEWARD_MASTER_PASSWORD";
    secret = deriveEmbeddedJwtSecret(environment.STEWARD_MASTER_PASSWORD);
    warnOnce("master", warn);
  } else {
    sourceName = "dev-secret";
  }

  if (nodeEnv === "production") {
    if (!secret) {
      throw new Error(
        "⛔ STEWARD_JWT_SECRET is required in production (minimum 32 characters). STEWARD_SESSION_SECRET is temporarily accepted for migration but deprecated.",
      );
    }
    checkJwtSecretStrength(secret, sourceName, { nodeEnv, warn });
  } else if (secret) {
    checkJwtSecretStrength(secret, sourceName, { nodeEnv, warn });
  }

  if (!secret) {
    if (!isDevSecretAllowed(nodeEnv, environment)) {
      throw new Error(
        "⛔ No JWT secret configured. Set STEWARD_JWT_SECRET, or for local development " +
          "explicitly opt in to the insecure dev fallback with STEWARD_ALLOW_DEV_SECRETS=true " +
          "(never set that in a shared or production environment).",
      );
    }
    warnOnce("dev", warn);
    return "dev-secret";
  }

  return secret;
}

export function getJwtSecretKey(options?: JwtSecretOptions): Uint8Array {
  return new TextEncoder().encode(getJwtSecret(options));
}

function normalizePrivateKeyInput(value: string): string {
  return value.trim().replace(/\\n/g, "\n");
}

function resolveIdentityJwtAlgorithm(value?: string): IdentityJwtAlgorithm {
  const alg = value?.trim() || "RS256";
  if (alg !== "RS256" && alg !== "ES256") {
    throw new Error("STEWARD_IDENTITY_JWT_ALG must be RS256 or ES256");
  }
  return alg;
}

function getIdentityJwtAlgorithm(): IdentityJwtAlgorithm {
  const authority = jwtRuntimeAuthorityStorage.getStore();
  return (
    authority?.identityJwtAlgorithm ??
    resolveIdentityJwtAlgorithm(process.env.STEWARD_IDENTITY_JWT_ALG)
  );
}

function getIdentityJwtPrivateKeyInput(): string | undefined {
  const authority = jwtRuntimeAuthorityStorage.getStore();
  if (authority) return authority.identityJwtPrivateKey;
  return process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY?.trim() || undefined;
}

export function isAsymmetricIdentityJwtConfigured(): boolean {
  return Boolean(
    getIdentityJwtPrivateKeyInput() ||
      identityInput("identityJwtKeyring", "STEWARD_IDENTITY_JWT_KEYRING"),
  );
}

function resolveIdentityJwtBase(requestOrigin?: string): string {
  const authority = jwtRuntimeAuthorityStorage.getStore();
  const nodeEnv = authority?.nodeEnv ?? process.env.NODE_ENV;
  const configured = authority
    ? authority.identityJwtIssuer || authority.appUrl
    : process.env.STEWARD_IDENTITY_JWT_ISSUER?.trim() || process.env.APP_URL?.trim();
  if (configured) {
    let url: URL;
    try {
      url = new URL(configured);
    } catch {
      throw new IdentityJwtConfigurationError("Identity JWT issuer base must be an absolute URL");
    }
    if (
      (url.protocol !== "https:" && (nodeEnv === "production" || url.protocol !== "http:")) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    ) {
      throw new IdentityJwtConfigurationError(
        "Identity JWT issuer base must be a canonical HTTPS URL",
      );
    }
    return url.toString().replace(/\/$/, "");
  }
  if (nodeEnv === "production") {
    throw new IdentityJwtConfigurationError(
      "STEWARD_IDENTITY_JWT_ISSUER or APP_URL is required for identity JWTs",
    );
  }
  return requestOrigin?.trim().replace(/\/$/, "") || JWT_ISSUER;
}

export function getIdentityJwtIssuer(requestOrigin?: string): string {
  return resolveIdentityJwtBase(requestOrigin);
}

/**
 * Resolve the externally visible identity-discovery base for the current
 * request. Worker requests use their immutable authority snapshot so an
 * overlapping invocation cannot substitute its process.env compatibility
 * mirror while this request is suspended.
 */
export function getIdentityDiscoveryBaseUrl(requestUrl: string): string {
  return resolveIdentityJwtBase(new URL(requestUrl).origin);
}

export function getIdentityJwtAudience(): string {
  return (
    jwtRuntimeAuthorityStorage.getStore()?.identityJwtAudience ??
    process.env.STEWARD_IDENTITY_JWT_AUDIENCE?.trim() ??
    JWT_AUDIENCE
  );
}

async function importIdentityPrivateKey(alg: IdentityJwtAlgorithm) {
  const input = getIdentityJwtPrivateKeyInput();
  if (!input) return null;

  const normalized = normalizePrivateKeyInput(input);
  if (normalized.startsWith("{")) {
    return importJWK(JSON.parse(normalized) as JWK, alg, { extractable: true });
  }

  return importPKCS8(normalized, alg, { extractable: true });
}

async function identityPublicJwk(alg: IdentityJwtAlgorithm): Promise<JWK | null> {
  const privateKey = await importIdentityPrivateKey(alg);
  if (!privateKey) return null;

  const publicJwk = await exportJWK(privateKey);
  publicJwk.alg = alg;
  publicJwk.use = "sig";
  const authority = jwtRuntimeAuthorityStorage.getStore();
  publicJwk.kid = authority
    ? authority.identityJwtKid || publicJwk.kid || (await calculateJwkThumbprint(publicJwk))
    : process.env.STEWARD_IDENTITY_JWT_KID?.trim() ||
      publicJwk.kid ||
      (await calculateJwkThumbprint(publicJwk));
  return stripPrivateJwkMembers(publicJwk);
}

/** Members that carry private or symmetric key material and must never be published. */
const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;
const MAX_PREVIOUS_IDENTITY_KEYS = 10;
const PREVIOUS_KEYS_ERROR =
  "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS must be a JSON array of public PEM/JWK keys or a comma-separated PEM list";

/** Return a copy of a JWK with every private/symmetric member removed (defensive). */
export function stripPrivateJwkMembers(jwk: JWK): JWK {
  const copy: Record<string, unknown> = { ...jwk };
  for (const member of PRIVATE_JWK_MEMBERS) delete copy[member];
  return copy as JWK;
}

type PreviousIdentityKeyEntry = { pem: string; kid?: string } | { jwk: JWK };

function getIdentityJwtPreviousPublicKeysInput(): string | undefined {
  const authority = jwtRuntimeAuthorityStorage.getStore();
  if (authority) return authority.identityJwtPreviousPublicKeys;
  return process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?.trim() || undefined;
}

function parsePreviousIdentityKeys(input: string): PreviousIdentityKeyEntry[] {
  const trimmed = input.trim();
  let entries: PreviousIdentityKeyEntry[];
  if (trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
    }
    if (!Array.isArray(parsed)) throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
    entries = parsed.map((entry): PreviousIdentityKeyEntry => {
      if (typeof entry === "string") return { pem: normalizePrivateKeyInput(entry) };
      if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const record = entry as Record<string, unknown>;
        if (typeof record.pem === "string") {
          const kid = typeof record.kid === "string" ? record.kid.trim() : "";
          return { pem: normalizePrivateKeyInput(record.pem), ...(kid ? { kid } : {}) };
        }
        if (typeof record.kty === "string") return { jwk: record as JWK };
      }
      throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
    });
  } else {
    entries = normalizePrivateKeyInput(trimmed)
      .split(",")
      .map((pem) => pem.trim())
      .filter(Boolean)
      .map((pem) => ({ pem }));
  }
  if (entries.length > MAX_PREVIOUS_IDENTITY_KEYS) {
    throw new IdentityJwtConfigurationError(
      `STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS supports at most ${MAX_PREVIOUS_IDENTITY_KEYS} keys`,
    );
  }
  return entries;
}

async function previousIdentityPublicJwk(entry: PreviousIdentityKeyEntry): Promise<JWK> {
  let jwk: JWK;
  if ("jwk" in entry) {
    if (entry.jwk.kty !== "RSA" && entry.jwk.kty !== "EC") {
      throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
    }
    jwk = stripPrivateJwkMembers(entry.jwk);
  } else {
    if (/PRIVATE KEY/.test(entry.pem)) {
      throw new IdentityJwtConfigurationError(
        "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS must contain public keys only",
      );
    }
    let imported: Awaited<ReturnType<typeof importSPKI>> | undefined;
    for (const candidate of ["RS256", "ES256"] as const) {
      try {
        imported = await importSPKI(entry.pem, candidate, { extractable: true });
        break;
      } catch {
        // Try the next supported algorithm family.
      }
    }
    if (!imported) throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
    jwk = stripPrivateJwkMembers(await exportJWK(imported));
    if (entry.kid) jwk.kid = entry.kid;
  }
  const expectedAlg: IdentityJwtAlgorithm = jwk.kty === "EC" ? "ES256" : "RS256";
  if (jwk.kty === "EC" && jwk.crv !== "P-256") {
    throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
  }
  if (jwk.alg !== undefined && jwk.alg !== expectedAlg) {
    throw new IdentityJwtConfigurationError(PREVIOUS_KEYS_ERROR);
  }
  jwk.alg = expectedAlg;
  jwk.use = "sig";
  if (typeof jwk.kid !== "string" || !jwk.kid) {
    // Deterministic RFC 7638 thumbprint kid for unlabeled retired keys.
    jwk.kid = await calculateJwkThumbprint(jwk);
  }
  return jwk;
}

/** Cache-Control max-age, in seconds, of the published identity JWKS and discovery documents. */
export const IDENTITY_JWKS_MAX_AGE_SECONDS = 300;
/** Longest JWKS cache the Steward SDK verifier accepts (its `jwksCacheTtlMs` upper bound). */
export const IDENTITY_JWKS_VERIFIER_MAX_CACHE_SECONDS = 24 * 60 * 60;
/** Default rotation gate: the slowest cache among the published max-age and the SDK verifier. */
export const DEFAULT_IDENTITY_JWT_GATE_TTL_SECONDS = Math.max(
  IDENTITY_JWKS_MAX_AGE_SECONDS,
  IDENTITY_JWKS_VERIFIER_MAX_CACHE_SECONDS,
);
/** Default cap on identity and OIDC token lifetimes (the current 15 minute lifetimes). */
export const DEFAULT_IDENTITY_TOKEN_MAX_TTL_SECONDS = Math.max(
  IDENTITY_TOKEN_EXPIRY_SECONDS,
  OIDC_TOKEN_EXPIRY_SECONDS,
);
const MAX_IDENTITY_JWT_GATE_TTL_SECONDS = 7 * 24 * 60 * 60;
const MAX_IDENTITY_TOKEN_TTL_CAP_SECONDS = 24 * 60 * 60;
const MAX_IDENTITY_KEYRING_KEYS = 10;
const KEYRING_FIELDS = new Set([
  "kid",
  "alg",
  "state",
  "privateKey",
  "publicJwk",
  "publishedAt",
  "activateNotBefore",
  "supersededAt",
  "retireNotBefore",
]);
const UTC_TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/;
const MIN_RSA_MODULUS_BITS = 2048;

type IdentityKeyState = "next" | "active" | "retiring";
type IdentitySigningKey = Awaited<ReturnType<typeof importPKCS8>>;

/** One identity key with its gate timestamps. Legacy env keys use open-ended bounds. */
interface IdentityKeyEntry {
  readonly kid: string;
  readonly alg: IdentityJwtAlgorithm;
  readonly state: IdentityKeyState;
  readonly publishedAtMs: number;
  readonly activateNotBeforeMs?: number;
  /** Retiring keys: the last instant the key could sign on any replica. */
  readonly supersededAtMs?: number;
  readonly retireNotBeforeMs?: number;
  readonly signingKey?: IdentitySigningKey;
  readonly publicJwk: JWK;
}

function identityInput(
  field: "identityJwtKeyring" | "identityJwtGateTtl" | "identityJwtMaxTokenTtl" | "identityJwtKid",
  name: string,
): string | undefined {
  const authority = jwtRuntimeAuthorityStorage.getStore();
  if (authority) return authority[field];
  return process.env[name]?.trim() || undefined;
}

function identityDurationSeconds(name: string, min: number, max: number, fallback: number) {
  const raw = identityInput(
    name.endsWith("GATE_TTL") ? "identityJwtGateTtl" : "identityJwtMaxTokenTtl",
    name,
  );
  if (raw === undefined) return fallback;
  const seconds = parseDurationSeconds(raw);
  if (seconds === null || !Number.isInteger(seconds) || seconds < min || seconds > max) {
    throw new IdentityJwtConfigurationError(
      `${name} must be a whole-second duration from ${min}s to ${max}s`,
    );
  }
  return seconds;
}

/** Seconds a key must be published before it signs and after its last token expires. */
export function getIdentityJwtGateTtlSeconds(): number {
  return identityDurationSeconds(
    "STEWARD_IDENTITY_JWT_GATE_TTL",
    IDENTITY_JWKS_MAX_AGE_SECONDS,
    MAX_IDENTITY_JWT_GATE_TTL_SECONDS,
    DEFAULT_IDENTITY_JWT_GATE_TTL_SECONDS,
  );
}

/** Longest lifetime `signIdentityJwtPayload` accepts. */
export function getIdentityTokenMaxTtlSeconds(): number {
  return identityDurationSeconds(
    "STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL",
    // Startup must admit the fixed lifetimes issued by both HTTP routes.
    DEFAULT_IDENTITY_TOKEN_MAX_TTL_SECONDS,
    MAX_IDENTITY_TOKEN_TTL_CAP_SECONDS,
    DEFAULT_IDENTITY_TOKEN_MAX_TTL_SECONDS,
  );
}

function keyringError(detail: string, code?: IdentityRotationErrorCode): never {
  throw new IdentityJwtConfigurationError(`STEWARD_IDENTITY_JWT_KEYRING: ${detail}`, code);
}

/** Strict RFC 3339 UTC: the parsed instant must round-trip to the same calendar fields. */
function keyringTimestamp(value: unknown, where: string): number {
  const match = typeof value === "string" ? UTC_TIMESTAMP.exec(value) : null;
  const fields = match ? match.slice(1, 7).map(Number) : [];
  const [year, month, day, hour, minute, second] = fields as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const ms = match
    ? Date.UTC(year, month - 1, day, hour, minute, second, Number((match[7] ?? "").padEnd(3, "0")))
    : Number.NaN;
  const date = new Date(ms);
  if (
    !Number.isFinite(ms) ||
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    keyringError(`${where} must be a valid RFC 3339 UTC timestamp`);
  }
  return ms;
}

function optionalTimestamp(value: unknown, where: string): number | undefined {
  return value === undefined ? undefined : keyringTimestamp(value, where);
}

function rsaModulusBits(n: unknown): number {
  const bytes = typeof n === "string" ? Buffer.from(n, "base64url") : Buffer.alloc(0);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  return i === bytes.length ? 0 : (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i] ?? 0));
}

/** Supplied JWK metadata must agree with the entry (jose imports by the entry alg alone). */
function checkJwkMetadata(jwk: JWK, kid: string, alg: IdentityJwtAlgorithm, where: string) {
  const kty = alg === "RS256" ? "RSA" : "EC";
  if (
    jwk.kty !== kty ||
    (alg === "ES256" && jwk.crv !== "P-256") ||
    (jwk.alg !== undefined && jwk.alg !== alg) ||
    (jwk.use !== undefined && jwk.use !== "sig") ||
    (jwk.kid !== undefined && jwk.kid !== kid)
  ) {
    keyringError(`${where} kty, crv, alg, use or kid disagrees with the entry`);
  }
}

/** The public JWK as published: key members plus kid, alg and use. */
function publishedJwk(key: JWK, kid: string, alg: IdentityJwtAlgorithm, at: string): JWK {
  if (key.kty === "RSA" && rsaModulusBits(key.n) < MIN_RSA_MODULUS_BITS) {
    keyringError(`${at} RSA keys must be at least ${MIN_RSA_MODULUS_BITS} bits`);
  }
  return { ...stripPrivateJwkMembers(key), kid, alg, use: "sig" };
}

async function parseKeyringEntry(raw: unknown, index: number): Promise<IdentityKeyEntry> {
  const at = `entry ${index}`;
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    keyringError(`${at} must be an object`);
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((field) => !KEYRING_FIELDS.has(field))) {
    keyringError(`${at} has an unknown field`);
  }
  const kid = typeof r.kid === "string" ? r.kid.trim() : "";
  if (!kid || kid.length > 128) keyringError(`${at} needs a kid of 1 to 128 characters`);
  if (r.alg !== "RS256" && r.alg !== "ES256") keyringError(`${at} alg must be RS256 or ES256`);
  const alg: IdentityJwtAlgorithm = r.alg;
  const state = r.state;
  if (state !== "next" && state !== "active" && state !== "retiring") {
    keyringError(`${at} state must be next, active or retiring`);
  }
  const publishedAtMs = keyringTimestamp(r.publishedAt, `${at} publishedAt`);
  const activateNotBeforeMs = optionalTimestamp(r.activateNotBefore, `${at} activateNotBefore`);
  const retireNotBeforeMs = optionalTimestamp(r.retireNotBefore, `${at} retireNotBefore`);
  const supersededAtMs = optionalTimestamp(r.supersededAt, `${at} supersededAt`);
  const material = state === "retiring" ? r.publicJwk : r.privateKey;
  const stray = state === "retiring" ? r.privateKey : r.publicJwk;
  if (stray !== undefined) {
    keyringError(
      `${at} ${state} keys take ${state === "retiring" ? "publicJwk" : "privateKey"} only`,
    );
  }
  if (
    (state === "retiring") !== (retireNotBeforeMs !== undefined) ||
    (state === "retiring") !== (supersededAtMs !== undefined)
  ) {
    keyringError(
      `${at} supersededAt and retireNotBefore are required on retiring keys and only there`,
    );
  }
  if (state === "retiring" && activateNotBeforeMs !== undefined) {
    keyringError(`${at} retiring keys take no activateNotBefore`);
  }
  if (state === "retiring") {
    const jwk = material as JWK;
    if (!jwk || typeof jwk !== "object" || Array.isArray(jwk))
      keyringError(`${at} needs publicJwk`);
    if (PRIVATE_JWK_MEMBERS.some((member) => member in jwk)) {
      keyringError(`${at} publicJwk carries private key members`);
    }
    checkJwkMetadata(jwk, kid, alg, `${at} publicJwk`);
    const key = await importJWK(jwk, alg, { extractable: true }).catch(() => null);
    if (!key || key instanceof Uint8Array || key.type !== "public") {
      keyringError(`${at} publicJwk is not a valid ${alg} public key`);
    }
    const publicJwk = publishedJwk(await exportJWK(key), kid, alg, at);
    return { kid, alg, state, publishedAtMs, supersededAtMs, retireNotBeforeMs, publicJwk };
  }
  let signingKey: IdentitySigningKey | null = null;
  if (typeof material === "string") {
    signingKey = await importPKCS8(normalizePrivateKeyInput(material), alg, {
      extractable: true,
    }).catch(() => null);
  } else if (material && typeof material === "object" && !Array.isArray(material)) {
    checkJwkMetadata(material as JWK, kid, alg, `${at} privateKey`);
    const key = await importJWK(material as JWK, alg, { extractable: true }).catch(() => null);
    signingKey = key && !(key instanceof Uint8Array) && key.type === "private" ? key : null;
  }
  if (!signingKey) keyringError(`${at} privateKey must be a PKCS8 PEM or private JWK for ${alg}`);
  const publicJwk = publishedJwk(await exportJWK(signingKey), kid, alg, at);
  return { kid, alg, state, publishedAtMs, activateNotBeforeMs, signingKey, publicJwk };
}

/** First instant a key may sign: a full gate TTL after publication, and not before activateNotBefore. */
function activationInstant(entry: IdentityKeyEntry, gateMs: number): number {
  return Math.max(
    entry.publishedAtMs + gateMs,
    entry.activateNotBeforeMs ?? Number.NEGATIVE_INFINITY,
  );
}

/**
 * Each superseded key is checked against its own demotion: it stays published
 * until supersededAt + max token TTL + gate TTL, so its last token expires and
 * the slowest cache drops it before removal. supersededAt is the last instant
 * the key could sign on any replica, so it cannot follow the active key's
 * activation. These checks are static and run once per configuration.
 */
function assertRetirementWindows(
  entries: readonly IdentityKeyEntry[],
  gateMs: number,
  maxTtlMs: number,
): void {
  const retiring = entries.filter((e) => e.state === "retiring");
  if (retiring.length === 0) return;
  const current = entries.find((e) => e.state === "active");
  if (current?.activateNotBeforeMs === undefined) {
    keyringError("the active key needs activateNotBefore while a key is retiring");
  }
  const handoff = activationInstant(current, gateMs);
  for (const e of retiring) {
    const supersededAt = e.supersededAtMs ?? Number.POSITIVE_INFINITY;
    if (supersededAt > handoff) {
      keyringError(
        `${e.kid} supersededAt is after the active key's activation`,
        "late_supersession",
      );
    }
    if ((e.retireNotBeforeMs ?? 0) < supersededAt + maxTtlMs + gateMs) {
      keyringError(
        `${e.kid} retireNotBefore must be at least its supersededAt + max token TTL + gate TTL`,
        "retirement_too_early",
      );
    }
  }
}

/**
 * While the handoff's own retirement floor (activation + max token TTL + gate
 * TTL) is ahead, a ring that lists retiring keys must keep at least one with
 * supersededAt equal to the active key's activation: the predecessor. After
 * that floor the predecessor may be cleaned up, also while older keys with
 * later deadlines remain. Evaluated against each clock sample, never cached,
 * so a process started before the floor cannot keep an omission verdict.
 * Several keys claiming the handoff are all retained. A ring with no retiring
 * keys is accepted as a first issuer: the validator cannot tell it apart from
 * omitted history, nor verify a claimed supersededAt, so the guarantee rests
 * on the operator listing accurate and complete history.
 */
function assertHandoffPredecessor(
  entries: readonly IdentityKeyEntry[],
  gateMs: number,
  maxTtlMs: number,
  nowMs: number,
): void {
  const retiring = entries.filter((e) => e.state === "retiring");
  const current = entries.find((e) => e.state === "active");
  if (retiring.length === 0 || current?.activateNotBeforeMs === undefined) return;
  const handoff = activationInstant(current, gateMs);
  if (nowMs >= handoff + maxTtlMs + gateMs) return;
  if (!retiring.some((e) => e.supersededAtMs === handoff)) {
    keyringError(
      "the active key's predecessor must stay retiring with supersededAt equal to the active key's activation until its retirement floor",
      "missing_predecessor",
    );
  }
}

type RetirementAdmissionMode = "enforce" | "skip" | "skip_predecessor";
let retirementAdmissionMode: RetirementAdmissionMode = "enforce";

/**
 * Replay mutant seam: disables retirement admission checks so the replay can
 * prove its probes detect each missing check. Allowed only when NODE_ENV is
 * exactly "test"; any other value, including unset, throws.
 */
export function setIdentityRetirementAdmissionForTests(mode: RetirementAdmissionMode): void {
  if (process.env.NODE_ENV !== "test") {
    throw new Error("identity retirement admission can only be changed when NODE_ENV is test");
  }
  retirementAdmissionMode = mode;
  identityKeyCache.clear();
}

async function parseIdentityKeyring(input: string, gateMs: number, maxTtlMs: number) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(input);
  } catch {
    keyringError("must be a JSON array of key entries");
  }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > MAX_IDENTITY_KEYRING_KEYS) {
    keyringError(`must be a JSON array of 1 to ${MAX_IDENTITY_KEYRING_KEYS} key entries`);
  }
  const entries: IdentityKeyEntry[] = [];
  for (const [index, raw] of parsed.entries()) entries.push(await parseKeyringEntry(raw, index));
  const thumbprints = await Promise.all(entries.map((e) => calculateJwkThumbprint(e.publicJwk)));
  if (new Set(entries.map((e) => e.kid)).size !== entries.length)
    keyringError("kids must be unique");
  if (new Set(thumbprints).size !== entries.length) keyringError("each key may appear only once");
  const active = entries.filter((e) => e.state === "active");
  if (active.length !== 1) keyringError("exactly one key must be active");
  // Several keys may be staged; only one may carry a scheduled handoff.
  if (entries.filter((e) => e.state === "next" && e.activateNotBeforeMs !== undefined).length > 1) {
    keyringError("at most one next key may set activateNotBefore");
  }
  if (retirementAdmissionMode !== "skip") assertRetirementWindows(entries, gateMs, maxTtlMs);
  return entries;
}

/** Today's variables: one active key and previous public keys published until removed. */
async function legacyIdentityEntries(): Promise<IdentityKeyEntry[]> {
  const entries: IdentityKeyEntry[] = [];
  const alg = getIdentityJwtAlgorithm();
  const signingKey = await importIdentityPrivateKey(alg);
  if (signingKey instanceof Uint8Array) {
    throw new IdentityJwtConfigurationError("STEWARD_IDENTITY_JWT_PRIVATE_KEY must be asymmetric");
  }
  const activeJwk = signingKey ? await identityPublicJwk(alg) : null;
  if (signingKey && activeJwk?.kid) {
    entries.push({
      kid: activeJwk.kid,
      alg,
      state: "active",
      publishedAtMs: Number.NEGATIVE_INFINITY,
      signingKey,
      publicJwk: activeJwk,
    });
  }
  const previousInput = getIdentityJwtPreviousPublicKeysInput();
  if (!previousInput) return entries;
  const seen = new Set(entries.map((e) => e.kid));
  for (const entry of parsePreviousIdentityKeys(previousInput)) {
    const jwk = await previousIdentityPublicJwk(entry);
    const kid = String(jwk.kid);
    if (seen.has(kid)) continue;
    seen.add(kid);
    entries.push({
      kid,
      alg: jwk.alg as IdentityJwtAlgorithm,
      state: "retiring",
      publishedAtMs: Number.NEGATIVE_INFINITY,
      retireNotBeforeMs: Number.POSITIVE_INFINITY,
      publicJwk: jwk,
    });
  }
  return entries;
}

const identityKeyCache = new Map<string, Promise<IdentityKeyEntry[]>>();

async function loadIdentityKeyEntries(gateMs: number, maxTtlMs: number) {
  const keyring = identityInput("identityJwtKeyring", "STEWARD_IDENTITY_JWT_KEYRING");
  const privateInput = getIdentityJwtPrivateKeyInput();
  const kid = identityInput("identityJwtKid", "STEWARD_IDENTITY_JWT_KID");
  const previous = getIdentityJwtPreviousPublicKeysInput();
  if (keyring && (privateInput || kid || previous)) {
    keyringError(
      "replaces STEWARD_IDENTITY_JWT_PRIVATE_KEY, _KID and _PREVIOUS_PUBLIC_KEYS; unset them",
    );
  }
  const cacheKey = JSON.stringify(
    keyring
      ? ["keyring", keyring, gateMs, maxTtlMs]
      : ["legacy", getIdentityJwtAlgorithm(), privateInput, kid, previous],
  );
  let pending = identityKeyCache.get(cacheKey);
  if (!pending) {
    if (identityKeyCache.size >= 8) identityKeyCache.clear();
    pending = keyring ? parseIdentityKeyring(keyring, gateMs, maxTtlMs) : legacyIdentityEntries();
    identityKeyCache.set(cacheKey, pending);
    pending.catch(() => identityKeyCache.delete(cacheKey));
  }
  return pending;
}

async function loadIdentityKeys() {
  const gateMs = getIdentityJwtGateTtlSeconds() * 1000;
  const maxTtlMs = getIdentityTokenMaxTtlSeconds() * 1000;
  const entries = await loadIdentityKeyEntries(gateMs, maxTtlMs);
  return { entries, gateMs, maxTtlMs };
}

/**
 * Select the published keys and the one signer at `nowMs`, synchronously, so
 * callers that sign use the same clock sample for selection and iat/exp:
 * - the one `next` key with activateNotBefore signs once its activation
 *   instant has passed, and then takes precedence over the `active` key (the
 *   later handoff wins), so for one configuration and one clock sample
 *   exactly one key can sign;
 * - otherwise the `active` key signs once its activation instant has passed;
 * - `next` and `active` keys are always published; a `retiring` key is
 *   published until retireNotBefore and removed automatically afterwards.
 * The guarantee is per configuration and per clock: replicas with skewed
 * clocks can disagree near an instant by the skew, a clock rollback or an
 * older configuration republishes or reactivates keys (there is no persistent
 * monotonic retirement record), and nothing enforces a single signer across
 * replicas. Any configuration that cannot be published throws on load.
 */
function selectIdentityKeys(
  loaded: { entries: readonly IdentityKeyEntry[]; gateMs: number; maxTtlMs: number },
  nowMs: number,
) {
  const { entries, gateMs, maxTtlMs } = loaded;
  if (retirementAdmissionMode === "enforce") {
    assertHandoffPredecessor(entries, gateMs, maxTtlMs, nowMs);
  }
  const ready = (e: IdentityKeyEntry) => nowMs >= activationInstant(e, gateMs);
  const signer =
    entries.find((e) => e.state === "next" && e.activateNotBeforeMs !== undefined && ready(e)) ??
    entries.find((e) => e.state === "active" && ready(e));
  const published = entries.filter(
    (e) => e !== signer && (e.state !== "retiring" || nowMs < (e.retireNotBeforeMs ?? 0)),
  );
  return { signer, published: signer ? [signer, ...published] : published };
}

/** Load, then take the clock sample after every await. */
async function resolveIdentityKeys(nowMs?: number) {
  const loaded = await loadIdentityKeys();
  return selectIdentityKeys(loaded, nowMs ?? Date.now());
}

/**
 * Publish every key a verifier may meet: the signer first, then the staged,
 * superseded and retiring keys still inside their windows.
 */
export async function getIdentityJwks(): Promise<{ keys: JWK[] }> {
  const { published } = await resolveIdentityKeys();
  return { keys: published.map((e) => stripPrivateJwkMembers(e.publicJwk)) };
}

function eligibleSigner(selected: ReturnType<typeof selectIdentityKeys>) {
  const { signer } = selected;
  if (!signer?.signingKey) {
    throw new IdentityJwtConfigurationError(
      "No identity signing key is eligible: the active key's publishedAt + gate TTL or activateNotBefore is still ahead",
    );
  }
  return { ...signer, signingKey: signer.signingKey };
}

async function requireIdentitySigner(nowMs?: number) {
  return eligibleSigner(await resolveIdentityKeys(nowMs));
}

export async function getIdentityJwtConfig(
  requestOrigin?: string,
): Promise<IdentityJwtConfig | null> {
  if (!isAsymmetricIdentityJwtConfigured()) return null;
  const { alg, kid } = await requireIdentitySigner();
  return {
    alg,
    kid,
    issuer: getIdentityJwtIssuer(requestOrigin),
    audience: getIdentityJwtAudience(),
  };
}

/**
 * Startup check for the identity keys: a keyring or previous-keys list that
 * discovery cannot publish stops the service before it serves a request. A
 * valid keyring whose active key is still inside its gate starts, publishes,
 * and refuses to sign until the gate opens.
 */
export async function validateIdentityJwtEnv(nowMs: number = Date.now()): Promise<void> {
  await resolveIdentityKeys(nowMs);
}

/** Validate JWT env at service startup; throws clear errors for invalid production config. */
export function validateJwtSecretEnv(options?: JwtSecretOptions): void {
  getJwtSecret(options);
  if (options?.environment) {
    validateAgentTokenExpiryEnv(options.environment.AGENT_TOKEN_EXPIRY ?? AGENT_TOKEN_EXPIRY);
    return;
  }
  validateAgentTokenExpiryEnv();
}

// Matches the relative-duration grammar jose accepts in setExpirationTime,
// restricted to positive forward durations ("30d", "12h", "15 minutes").
const DURATION_PATTERN =
  /^(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)$/i;

const DURATION_UNIT_SECONDS: Record<string, number> = {
  s: 1,
  sec: 1,
  secs: 1,
  second: 1,
  seconds: 1,
  m: 60,
  min: 60,
  mins: 60,
  minute: 60,
  minutes: 60,
  h: 3600,
  hr: 3600,
  hrs: 3600,
  hour: 3600,
  hours: 3600,
  d: 86400,
  day: 86400,
  days: 86400,
  w: 604800,
  week: 604800,
  weeks: 604800,
  y: 31557600,
  yr: 31557600,
  yrs: 31557600,
  year: 31557600,
  years: 31557600,
};

/** Hard upper bound for AGENT_TOKEN_EXPIRY: one year. */
export const AGENT_TOKEN_EXPIRY_MAX_SECONDS = DURATION_UNIT_SECONDS.y;

/**
 * Parse a relative duration string ("30m", "12h", "5 days") into seconds.
 * Returns null when the value is not a positive forward duration in the
 * grammar jose accepts for setExpirationTime.
 */
export function parseDurationSeconds(value: string): number | null {
  const match = DURATION_PATTERN.exec(value.trim());
  const seconds = match
    ? Number.parseFloat(match[1]) * (DURATION_UNIT_SECONDS[match[2].toLowerCase()] ?? Number.NaN)
    : Number.NaN;
  return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
}

/**
 * Validate AGENT_TOKEN_EXPIRY format and bound at startup (SEC-134). A bad
 * value otherwise surfaces as a 500 at token-signing time, and an unbounded
 * value mints effectively-permanent agent tokens.
 *
 * The default resolves an immutable request authority when present, then falls
 * back to process.env for Bun/Node entry points. It never uses a module-init
 * environment capture.
 */
export function validateAgentTokenExpiryEnv(value?: string): void {
  const resolved =
    value ??
    jwtRuntimeAuthorityStorage.getStore()?.agentTokenExpiry ??
    process.env.AGENT_TOKEN_EXPIRY ??
    AGENT_TOKEN_EXPIRY;
  const seconds = parseDurationSeconds(resolved);
  if (seconds === null) {
    throw new Error(
      `⛔ AGENT_TOKEN_EXPIRY "${resolved}" is not a valid positive duration (examples: "30m", "12h", "30d").`,
    );
  }
  if (seconds > AGENT_TOKEN_EXPIRY_MAX_SECONDS) {
    throw new Error(
      `⛔ AGENT_TOKEN_EXPIRY "${resolved}" exceeds the one-year maximum; agent tokens must not be effectively permanent.`,
    );
  }
}

/** Resolve and validate an explicit, request-scoped, or process default agent-token TTL. */
export function getAgentTokenExpiry(value?: string): string {
  const normalized = (
    value ??
    jwtRuntimeAuthorityStorage.getStore()?.agentTokenExpiry ??
    process.env.AGENT_TOKEN_EXPIRY ??
    AGENT_TOKEN_EXPIRY
  ).trim();
  validateAgentTokenExpiryEnv(normalized);
  return normalized;
}

/**
 * Resolve and validate one immutable JWT authority before a Worker request can
 * yield. The returned snapshot never consults process.env again.
 */
export function createJwtRuntimeAuthority(
  environment: JwtRuntimeEnvironment,
  options: Pick<JwtSecretOptions, "warn"> = {},
): Readonly<JwtRuntimeAuthority> {
  const jwtSecret = getJwtSecret({
    environment,
    nodeEnv: environment.NODE_ENV,
    warn: options.warn,
  });
  const agentTokenExpiry = getAgentTokenExpiry(
    environment.AGENT_TOKEN_EXPIRY ?? AGENT_TOKEN_EXPIRY,
  );
  const identityJwtAlgorithm = resolveIdentityJwtAlgorithm(environment.STEWARD_IDENTITY_JWT_ALG);
  const identityJwtPrivateKey = environment.STEWARD_IDENTITY_JWT_PRIVATE_KEY?.trim() || undefined;
  const identityJwtKid = environment.STEWARD_IDENTITY_JWT_KID?.trim() || undefined;
  const identityJwtIssuer =
    environment.STEWARD_IDENTITY_JWT_ISSUER?.trim().replace(/\/$/, "") || undefined;
  const identityJwtAudience = environment.STEWARD_IDENTITY_JWT_AUDIENCE?.trim() || JWT_AUDIENCE;
  const identityJwtPreviousPublicKeys =
    environment.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?.trim() || undefined;
  const identityJwtKeyring = environment.STEWARD_IDENTITY_JWT_KEYRING?.trim() || undefined;
  const identityJwtGateTtl = environment.STEWARD_IDENTITY_JWT_GATE_TTL?.trim() || undefined;
  const identityJwtMaxTokenTtl =
    environment.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL?.trim() || undefined;
  const appUrl = environment.APP_URL?.trim().replace(/\/$/, "") || undefined;
  return Object.freeze({
    nodeEnv: environment.NODE_ENV,
    jwtSecret,
    agentTokenExpiry,
    identityJwtAlgorithm,
    identityJwtPrivateKey,
    identityJwtKid,
    identityJwtIssuer,
    identityJwtAudience,
    identityJwtPreviousPublicKeys,
    identityJwtKeyring,
    identityJwtGateTtl,
    identityJwtMaxTokenTtl,
    appUrl,
  });
}

/** Bind one immutable JWT authority to all asynchronous work spawned by a request. */
export function withJwtRuntimeAuthority<T>(
  authority: Readonly<JwtRuntimeAuthority>,
  callback: () => T,
): T {
  const immutableAuthority = Object.freeze({
    nodeEnv: authority.nodeEnv,
    jwtSecret: authority.jwtSecret,
    agentTokenExpiry: authority.agentTokenExpiry,
    identityJwtAlgorithm: authority.identityJwtAlgorithm,
    identityJwtPrivateKey: authority.identityJwtPrivateKey,
    identityJwtKid: authority.identityJwtKid,
    identityJwtIssuer: authority.identityJwtIssuer,
    identityJwtAudience: authority.identityJwtAudience,
    identityJwtPreviousPublicKeys: authority.identityJwtPreviousPublicKeys,
    identityJwtKeyring: authority.identityJwtKeyring,
    identityJwtGateTtl: authority.identityJwtGateTtl,
    identityJwtMaxTokenTtl: authority.identityJwtMaxTokenTtl,
    appUrl: authority.appUrl,
  });
  return jwtRuntimeAuthorityStorage.run(immutableAuthority, callback);
}

function jwtTimestamps(expiresIn: string) {
  // jose reads the clock separately for implicit iat and relative exp. Anchor
  // forward TTLs to one second, preserving jose's rounding and its handling
  // of other explicit formats (for example, "-1s" for an expired token).
  const issuedAt = Math.floor(Date.now() / 1000);
  const seconds = expiresIn === expiresIn.trim() ? parseDurationSeconds(expiresIn) : null;
  return {
    issuedAt,
    expiration: seconds === null ? expiresIn : issuedAt + Math.round(seconds),
  };
}

export async function signJwtPayload(
  payload: JWTPayload,
  expiresIn: string,
  secretKey: Uint8Array = getJwtSecretKey(),
  issuer: string = JWT_ISSUER,
  audience: string = JWT_AUDIENCE,
): Promise<string> {
  // Always assign a jti so tokens can be individually revoked via the
  // revocation store. Callers may pre-set payload.jti to override.
  const jti = (typeof payload.jti === "string" && payload.jti) || randomUUID();
  const { issuedAt, expiration } = jwtTimestamps(expiresIn);
  return new SignJWT({ ...payload, jti })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuedAt(issuedAt)
    .setIssuer(issuer)
    .setAudience(audience)
    .setJti(jti)
    .setExpirationTime(expiration)
    .sign(secretKey);
}

export async function signIdentityJwtPayload(
  payload: JWTPayload,
  expiresIn: string = IDENTITY_TOKEN_EXPIRY,
  issuer: string = getIdentityJwtIssuer(),
  audience: string = getIdentityJwtAudience(),
): Promise<string> {
  if (!isAsymmetricIdentityJwtConfigured()) {
    throw new Error("Identity JWT private key is not configured");
  }
  // Same issuer-base validation as discovery (production needs an explicit base).
  getIdentityJwtIssuer(issuer);
  // Fail closed above the cap, in whole seconds: rotation windows are sized from it.
  const maxTtl = getIdentityTokenMaxTtlSeconds();
  const seconds = expiresIn === expiresIn.trim() ? parseDurationSeconds(expiresIn) : null;
  if (seconds === null || !Number.isInteger(seconds) || seconds > maxTtl) {
    throw new IdentityJwtConfigurationError(
      `Identity token lifetime must be a whole number of seconds from 1s to ${maxTtl}s`,
    );
  }
  // Resolves the whole published set first: an unpublishable keyset never signs.
  const loaded = await loadIdentityKeys();
  // One clock sample, taken after the last await, picks the signer and stamps iat/exp.
  const nowMs = Date.now();
  const signer = eligibleSigner(selectIdentityKeys(loaded, nowMs));
  const issuedAt = Math.floor(nowMs / 1000);
  const expiration = issuedAt + seconds;

  const jti = (typeof payload.jti === "string" && payload.jti) || randomUUID();
  return new SignJWT({ ...payload, jti })
    .setProtectedHeader({ alg: signer.alg, kid: signer.kid })
    .setIssuedAt(issuedAt)
    .setIssuer(issuer)
    .setAudience(audience)
    .setJti(jti)
    .setExpirationTime(expiration)
    .sign(signer.signingKey);
}

export async function verifyJwtPayload(
  token: string,
  secretKey: Uint8Array = getJwtSecretKey(),
  issuer: string = JWT_ISSUER,
  audience: string = JWT_AUDIENCE,
): Promise<JWTPayload> {
  const { payload } = await jwtVerify(token, secretKey, {
    issuer,
    audience,
    algorithms: ["HS256"],
  });
  return payload;
}

export async function signAccessToken(
  payload: AccessTokenPayload,
  expiresIn: string = ACCESS_TOKEN_EXPIRY,
): Promise<string> {
  const subject = typeof payload.userId === "string" ? payload.userId.trim() : "";
  return signJwtPayload(subject ? { ...payload, sub: subject } : payload, expiresIn);
}

export async function signAgentToken(
  payload: Omit<AgentTokenPayload, "scope"> & { scope?: "agent"; scopes?: string[] },
  expiresIn: string = getAgentTokenExpiry(),
): Promise<string> {
  const merged: Record<string, unknown> = { ...payload, scope: "agent" };
  if (Array.isArray(payload.scopes)) merged.scopes = payload.scopes;
  return signJwtPayload(merged, expiresIn);
}

export async function signRefreshToken(
  payload: RefreshTokenPayload,
  expiresIn: string = REFRESH_TOKEN_EXPIRY,
): Promise<string> {
  return signJwtPayload(payload, expiresIn);
}

export async function verifyToken(token: string): Promise<StewardJwtPayload> {
  return (await verifyJwtPayload(token)) as StewardJwtPayload;
}
