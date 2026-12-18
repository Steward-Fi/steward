/**
 * `steward doctor --institutional`: static production self-hosting invariants.
 *
 * Every check here runs against configuration only (no network), so operators
 * can gate a deploy before the API is started. Each check fails closed: an
 * absent, malformed, or ambiguous value is a failure, never a pass.
 *
 * Output never contains secret values. Secret checks report only presence,
 * byte length, and which rule failed (see describeSecret).
 */

import { AUDIT_HMAC_ENV_KEYS, auditKeyReused, otherSecretForms } from "./audit-hmac";
import { describeSecret } from "./format";

export type InstitutionalCheck = {
  name: string;
  ok: boolean;
  detail: string;
  /** Passing check that still deserves operator attention. */
  warning?: boolean;
};

type Env = Record<string, string | undefined>;

const MIN_MASTER_KEY_BYTES = 32;
const MIN_JWT_SECRET_BYTES = 32;
const MIN_ENTROPY_BITS_PER_CHAR = 3.0;
const MIN_DISTINCT_CHARS = 12;

/** Substrings that mark a value as a template placeholder or a well-known weak secret. */
const PLACEHOLDER_MARKERS = [
  "changeme",
  "change-me",
  "change_me",
  "replace",
  "placeholder",
  "example",
  "default",
  "password",
  "secret",
  "insecure",
  "dev-only",
  "devonly",
  "notforprod",
  "not-for-prod",
  "todo",
  "xxxxxxxx",
  "your-",
  "your_",
  "<",
  "${",
];

/**
 * Hostnames of public, rate-limited, unauthenticated RPC endpoints. These are
 * fine for development but must not carry institutional signing or balance
 * traffic: they are shared, unaudited, and can rate-limit or censor without
 * notice.
 */
const PUBLIC_RPC_HOST_MARKERS = [
  "mainnet.base.org",
  "sepolia.base.org",
  "publicnode.com",
  "llamarpc.com",
  "cloudflare-eth.com",
  "rpc.ankr.com",
  "1rpc.io",
  "drpc.org",
  "api.mainnet-beta.solana.com",
  "api.devnet.solana.com",
  "api.testnet.solana.com",
  "rpc.sepolia.org",
  "eth.merkle.io",
  "polygon-rpc.com",
  "bsc-dataseed",
  "arb1.arbitrum.io",
  "mainnet.optimism.io",
];

const PINNED_JWT_ALGORITHMS = new Set(["HS256", "RS256"]);

function truthy(value: string | undefined): boolean {
  if (!value) return false;
  return ["1", "true", "yes", "on"].includes(value.trim().toLowerCase());
}

/** Shannon entropy in bits per character. */
export function shannonBitsPerChar(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const length = [...value].length;
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/**
 * Judge a high-value secret without revealing it. Returns the list of failed
 * rules (empty when the secret is acceptable).
 */
export function weakSecretReasons(value: string | undefined, minBytes: number): string[] {
  if (!value) return ["missing"];
  const reasons: string[] = [];
  const bytes = Buffer.byteLength(value, "utf8");
  if (bytes < minBytes) reasons.push(`shorter than ${minBytes} bytes`);
  const lower = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker))) {
    reasons.push("contains a placeholder or well-known weak marker");
  }
  const distinct = new Set(value).size;
  if (distinct < MIN_DISTINCT_CHARS)
    reasons.push(`fewer than ${MIN_DISTINCT_CHARS} distinct characters`);
  if (shannonBitsPerChar(value) < MIN_ENTROPY_BITS_PER_CHAR) {
    reasons.push(`entropy below ${MIN_ENTROPY_BITS_PER_CHAR} bits/char`);
  }
  if (/^(.{1,8})\1+$/.test(value)) reasons.push("is a short repeating pattern");
  return reasons;
}

function secretCheck(
  name: string,
  value: string | undefined,
  minBytes: number,
): InstitutionalCheck {
  const reasons = weakSecretReasons(value, minBytes);
  return {
    name,
    ok: reasons.length === 0,
    detail:
      reasons.length === 0
        ? `${describeSecret(value)}; length and entropy ok`
        : `${describeSecret(value)}; ${reasons.join(", ")}`,
  };
}

function splitList(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname.endsWith(".localhost")
  );
}

/** Validate one explicit browser origin: https scheme, host only, no wildcard. */
function originProblem(origin: string): string | null {
  if (origin.includes("*")) return "wildcard origin";
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return "not an absolute origin";
  }
  if (url.origin !== origin) return "must be a bare origin (scheme://host[:port], no path)";
  if (url.protocol !== "https:") return "must use https";
  if (isLoopbackHost(url.hostname)) return "loopback origin";
  return null;
}

function urlHost(value: string): string | null {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isPublicRpc(value: string): boolean {
  const host = urlHost(value);
  return host !== null && PUBLIC_RPC_HOST_MARKERS.some((marker) => host.includes(marker));
}

function checkProduction(env: Env): InstitutionalCheck[] {
  const devFlags = [
    "STEWARD_ALLOW_DEV_SECRETS",
    "STEWARD_ALLOW_DEV_SECRET",
    "STEWARD_PROXY_DEV_MODE",
    "STEWARD_EMBEDDED",
    "STEWARD_EMBEDDED_MODE",
  ].filter((key) => truthy(env[key]));
  return [
    {
      name: "institutional:node-env",
      ok: env.NODE_ENV === "production",
      detail: `NODE_ENV must be exactly "production" (got ${
        env.NODE_ENV === undefined ? "unset" : JSON.stringify(env.NODE_ENV)
      })`,
    },
    {
      name: "institutional:no-dev-overrides",
      ok: devFlags.length === 0,
      detail:
        devFlags.length === 0
          ? "no development or embedded overrides enabled"
          : `development overrides enabled: ${devFlags.join(", ")}`,
    },
  ];
}

function checkDatabase(env: Env): InstitutionalCheck[] {
  const url = env.DATABASE_URL ?? "";
  let scheme = "";
  let host = "";
  try {
    const parsed = new URL(url);
    scheme = parsed.protocol;
    host = parsed.hostname;
  } catch {
    // handled below
  }
  const postgres = scheme === "postgres:" || scheme === "postgresql:";
  const pglite =
    (env.STEWARD_DB_MODE ?? "").trim().toLowerCase() === "pglite" ||
    truthy(env.STEWARD_PGLITE_MEMORY) ||
    Boolean(env.STEWARD_PGLITE_PATH);
  const memoryStores = [
    "STEWARD_ALLOW_MEMORY_AUTH_STORES",
    "STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY",
    "STEWARD_ALLOW_MEMORY_TRADING_RATE_LIMITS",
  ].filter((key) => truthy(env[key]));
  const sslMode = (() => {
    try {
      return new URL(url).searchParams.get("sslmode");
    } catch {
      return null;
    }
  })();
  const insecureDbAck = truthy(env.STEWARD_ALLOW_INSECURE_DB);
  return [
    {
      name: "institutional:postgres",
      ok: postgres && Boolean(host),
      detail: postgres
        ? `DATABASE_URL is a postgres URL (host ${host ? "set" : "missing"})`
        : "DATABASE_URL must be a postgres:// or postgresql:// URL",
    },
    {
      name: "institutional:no-pglite",
      ok: !pglite,
      detail: pglite
        ? "PGlite is configured (STEWARD_DB_MODE=pglite, STEWARD_PGLITE_MEMORY, or STEWARD_PGLITE_PATH); institutional deployments require Postgres"
        : "PGlite disabled",
    },
    {
      name: "institutional:no-memory-stores",
      ok: memoryStores.length === 0,
      detail:
        memoryStores.length === 0
          ? "no process-local auth/trading stores acknowledged"
          : `process-local stores acknowledged: ${memoryStores.join(", ")}`,
    },
    {
      name: "institutional:database-tls",
      ok: true,
      warning: !(sslMode === "verify-full" || sslMode === "verify-ca") && !insecureDbAck,
      detail:
        sslMode === "verify-full" || sslMode === "verify-ca"
          ? `DATABASE_URL sslmode=${sslMode}`
          : insecureDbAck
            ? "plaintext DB transport acknowledged (STEWARD_ALLOW_INSECURE_DB); keep Postgres on an isolated network"
            : "consider sslmode=verify-full for any Postgres reachable off-host",
    },
  ];
}

function checkSecrets(env: Env): InstitutionalCheck[] {
  const checks = [
    secretCheck(
      "institutional:master-key-strength",
      env.STEWARD_MASTER_PASSWORD,
      MIN_MASTER_KEY_BYTES,
    ),
    secretCheck("institutional:jwt-secret-strength", env.STEWARD_JWT_SECRET, MIN_JWT_SECRET_BYTES),
  ];
  const distinct =
    Boolean(env.STEWARD_MASTER_PASSWORD) &&
    env.STEWARD_MASTER_PASSWORD !== env.STEWARD_JWT_SECRET &&
    !auditKeyReused(env, otherSecretForms(env, ["master"])) &&
    env.STEWARD_MASTER_PASSWORD !== env.STEWARD_EXECUTION_AUTH_SECRET;
  checks.push({
    name: "institutional:master-key-distinct",
    ok: distinct,
    detail: distinct
      ? "master key is not reused as another secret"
      : "STEWARD_MASTER_PASSWORD must be set and must not equal the JWT, audit HMAC, or execution-auth secret",
  });
  // Every configured audit HMAC key (legacy and keyring) must be its own root,
  // compared as configured strings and as effective key bytes. The JWT form
  // includes the deprecated STEWARD_SESSION_SECRET fallback; this profile also
  // fails without the canonical STEWARD_JWT_SECRET (jwt-secret-strength).
  const auditIsolated = !auditKeyReused(env, otherSecretForms(env, ["jwt", "execution"]));
  checks.push({
    name: "institutional:audit-hmac-distinct",
    ok: auditIsolated,
    detail: auditIsolated
      ? "audit HMAC keys are not reused as another secret"
      : "no audit HMAC key may equal the JWT or execution-auth secret, as a string or as key bytes",
  });
  return checks;
}

function checkCors(env: Env): InstitutionalCheck[] {
  const passkeyOrigins = splitList(env.PASSKEY_ALLOWED_ORIGINS);
  const declared = passkeyOrigins.length > 0 ? passkeyOrigins : splitList(env.PASSKEY_ORIGIN);
  const proxyOrigins = splitList(env.STEWARD_PROXY_CORS_ORIGINS);
  const problems: string[] = [];
  if (declared.length === 0)
    problems.push("PASSKEY_ALLOWED_ORIGINS (or PASSKEY_ORIGIN) is not set");
  for (const origin of declared) {
    const problem = originProblem(origin);
    if (problem) problems.push(`browser origin #${declared.indexOf(origin) + 1}: ${problem}`);
  }
  for (const origin of proxyOrigins) {
    const problem = originProblem(origin);
    if (problem)
      problems.push(`proxy CORS origin #${proxyOrigins.indexOf(origin) + 1}: ${problem}`);
  }
  if (!env.APP_URL) {
    problems.push("APP_URL is not set");
  } else {
    let appOrigin: string | null = null;
    try {
      appOrigin = new URL(env.APP_URL).origin;
    } catch {
      problems.push("APP_URL is not an absolute URL");
    }
    const appProblem = appOrigin ? originProblem(appOrigin) : null;
    if (appProblem) problems.push(`APP_URL: ${appProblem}`);
  }
  return [
    {
      name: "institutional:explicit-origins",
      ok: problems.length === 0,
      detail:
        problems.length === 0
          ? `${declared.length} explicit browser origin(s), ${proxyOrigins.length} proxy CORS origin(s), no wildcard`
          : problems.join("; "),
    },
  ];
}

// Bind the file + process snapshot rather than mutating process.env. Import
// the leaf only for rotation checks; it has no database or network clients.
export async function checkIdentityRotation(
  env: Env,
  loadValidator = () => import("../../auth/src/jwt"),
): Promise<InstitutionalCheck[]> {
  const raw = env.STEWARD_IDENTITY_JWT_KEYRING?.trim();
  const name = "institutional:identity-keyring";
  const fail = (detail: string) => [{ name, ok: false, detail }];
  if (
    raw === undefined &&
    !env.STEWARD_IDENTITY_JWT_PRIVATE_KEY?.trim() &&
    !env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?.trim() &&
    !env.STEWARD_IDENTITY_JWT_GATE_TTL &&
    !env.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL
  )
    return [];
  if (raw === "") return fail("STEWARD_IDENTITY_JWT_KEYRING cannot be empty");
  if (
    raw &&
    [
      env.STEWARD_IDENTITY_JWT_ALG,
      env.STEWARD_IDENTITY_JWT_PRIVATE_KEY,
      env.STEWARD_IDENTITY_JWT_KID,
      env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS,
    ].some((value) => value?.trim())
  ) {
    return fail(
      "Unset legacy identity ALG, PRIVATE_KEY, KID and PREVIOUS_PUBLIC_KEYS with a keyring",
    );
  }
  // Never forward an exception: a kid, parser snippet or library error can
  // contain arbitrary user input. Report the rule, not the offending data.
  let jwt: Awaited<ReturnType<typeof loadValidator>>;
  try {
    jwt = await loadValidator();
  } catch {
    return fail("Cannot load the identity validator; run doctor from a Steward checkout");
  }
  let problem = "Invalid JWT authority or identity rotation configuration";
  try {
    const authority = jwt.createJwtRuntimeAuthority(env, { warn: null });
    return await jwt.withJwtRuntimeAuthority(authority, async () => {
      problem = `Invalid identity gate TTL (minimum ${jwt.IDENTITY_JWKS_MAX_AGE_SECONDS}s)`;
      const gateMs = jwt.getIdentityJwtGateTtlSeconds() * 1000;
      problem = `Invalid identity maximum token TTL (minimum ${jwt.DEFAULT_IDENTITY_TOKEN_MAX_TTL_SECONDS}s)`;
      jwt.getIdentityTokenMaxTtlSeconds();
      if (!raw) {
        problem = "Invalid legacy identity private key, previous public keys or issuer";
        await jwt.validateIdentityJwtEnv();
        const signer = await jwt.getIdentityJwtConfig();
        if (!signer && env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?.trim()) {
          return [
            {
              name,
              ok: true,
              warning: true,
              detail:
                "Legacy previous keys configured without an identity signer; verify this is an intentional drain",
            },
          ];
        }
        return [
          {
            name,
            ok: true,
            detail: signer
              ? "Legacy identity keys valid; signer eligible"
              : "Identity rotation TTLs valid",
          },
        ];
      }
      problem =
        "Invalid keyring: check schema, key material, publishedAt, exactly one active and at most one scheduled next";
      const now = Date.now();
      await jwt.validateIdentityJwtEnv(now);
      // Only inspect fields after the real parser has checked every entry.
      const entries: {
        state: string;
        alg: string;
        publishedAt: string;
        activateNotBefore?: string;
      }[] = JSON.parse(raw);
      if (entries.some((entry) => entry.state !== "retiring" && entry.alg !== "RS256")) {
        return fail("Institutional RS256 pin requires RS256 active and next keys");
      }
      problem = "No eligible identity signer: check the activation gate and issuer";
      await jwt.getIdentityJwtConfig();
      let waiting = false;
      for (const entry of entries) {
        if (entry.state !== "next") continue;
        const readyAt = Date.parse(entry.publishedAt) + gateMs;
        if (entry.activateNotBefore && Date.parse(entry.activateNotBefore) < readyAt) {
          return fail("Next activateNotBefore precedes publishedAt + gate TTL");
        }
        if (now < readyAt) waiting = true;
      }
      return waiting
        ? [
            {
              name,
              ok: true,
              warning: true,
              detail: "Next key inside publication gate; wait a full gate TTL before activation",
            },
          ]
        : [{ name, ok: true, detail: "Identity keyring and overlap valid; signer eligible" }];
    });
  } catch (error) {
    if (error instanceof jwt.IdentityJwtConfigurationError) {
      switch (error.code) {
        case "retirement_too_early":
          return fail("Retirement too early: require supersededAt + max token TTL + gate TTL");
        case "missing_predecessor":
          return fail("Missing retiring predecessor at the handoff before its retirement floor");
        case "late_supersession":
          return fail("Retiring supersededAt cannot follow active activation");
      }
    }
    return fail(problem);
  }
}

async function checkJwt(env: Env): Promise<InstitutionalCheck[]> {
  const declared = (env.STEWARD_INSTITUTIONAL_JWT_ALG ?? "").trim();
  const identityAlg = (env.STEWARD_IDENTITY_JWT_ALG ?? "").trim();
  const issuer = (env.STEWARD_IDENTITY_JWT_ISSUER ?? "").trim();
  const audience = (env.STEWARD_IDENTITY_JWT_AUDIENCE ?? "").trim();
  const hasPrivateKey = Boolean(env.STEWARD_IDENTITY_JWT_PRIVATE_KEY?.trim());
  const hasKid = Boolean(env.STEWARD_IDENTITY_JWT_KID?.trim());

  let issuerOk = false;
  let issuerDetail = "STEWARD_IDENTITY_JWT_ISSUER is not set";
  if (issuer) {
    try {
      const url = new URL(issuer);
      issuerOk = url.protocol === "https:" && !url.search && !url.hash && !url.username;
      issuerDetail = issuerOk
        ? "issuer is an absolute https URL"
        : "issuer must be an https URL without query, fragment, or credentials";
    } catch {
      issuerDetail = "issuer must be an absolute https URL";
    }
  }

  const audienceOk = audience.length > 0 && !audience.includes("*") && !audience.includes(",");
  const checks: InstitutionalCheck[] = [
    { name: "institutional:jwt-issuer", ok: issuerOk, detail: issuerDetail },
    {
      name: "institutional:jwt-audience",
      ok: audienceOk,
      detail: audienceOk
        ? "explicit single audience configured"
        : "STEWARD_IDENTITY_JWT_AUDIENCE must be one explicit value (no wildcard, no list)",
    },
  ];

  let algOk = false;
  let algDetail: string;
  if (!PINNED_JWT_ALGORITHMS.has(declared)) {
    algDetail = "STEWARD_INSTITUTIONAL_JWT_ALG must pin HS256 or RS256";
  } else if (env.STEWARD_IDENTITY_JWT_KEYRING !== undefined) {
    algOk = declared === "RS256";
    algDetail = algOk
      ? "RS256 pinned; keyring checked separately"
      : "Identity keyring requires the institutional RS256 pin";
  } else if (declared === "RS256") {
    const problems: string[] = [];
    if (identityAlg !== "RS256") problems.push("STEWARD_IDENTITY_JWT_ALG must be RS256");
    if (!hasPrivateKey) problems.push("STEWARD_IDENTITY_JWT_PRIVATE_KEY is not set");
    if (!hasKid) problems.push("STEWARD_IDENTITY_JWT_KID is not set (required for rotation)");
    algOk = problems.length === 0;
    algDetail = algOk
      ? "RS256 pinned; relying parties verify via the tenant JWKS endpoint"
      : problems.join("; ");
  } else {
    const problems: string[] = [];
    if (identityAlg && identityAlg !== "RS256") {
      problems.push("STEWARD_IDENTITY_JWT_ALG is outside the pinned HS256/RS256 set");
    }
    if (weakSecretReasons(env.STEWARD_JWT_SECRET, MIN_JWT_SECRET_BYTES).length > 0) {
      problems.push("HS256 requires a strong STEWARD_JWT_SECRET");
    }
    algOk = problems.length === 0;
    algDetail = algOk
      ? "HS256 pinned; relying parties share STEWARD_JWT_SECRET over a secure channel"
      : problems.join("; ");
  }
  checks.push({ name: "institutional:jwt-algorithm", ok: algOk, detail: algDetail });
  checks.push(...(await checkIdentityRotation(env)));
  return checks;
}

function checkRedis(env: Env): InstitutionalCheck[] {
  const rawReplicas = env.STEWARD_REPLICA_COUNT?.trim();
  const replicas = rawReplicas ? Number(rawReplicas) : Number.NaN;
  const replicasKnown = Number.isSafeInteger(replicas) && replicas >= 1;
  const redisUrl = env.REDIS_URL?.trim() ?? "";
  let redisScheme = "";
  try {
    redisScheme = new URL(redisUrl).protocol;
  } catch {
    // handled below
  }
  const redisConfigured = redisScheme === "redis:" || redisScheme === "rediss:";
  const redisTls = redisScheme === "rediss:";
  const singleInstanceAcks = [
    "STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT",
    "STEWARD_AGENT_TRADER_ACKNOWLEDGE_SINGLE_INSTANCE_REPLAY",
    "STEWARD_ALLOW_MEMORY_TRADING_RATE_LIMITS",
  ].filter((key) => truthy(env[key]));

  const checks: InstitutionalCheck[] = [
    {
      name: "institutional:replica-count",
      ok: replicasKnown,
      detail: replicasKnown
        ? `STEWARD_REPLICA_COUNT=${replicas}`
        : "STEWARD_REPLICA_COUNT must declare the planned API replica count (integer >= 1)",
    },
  ];

  // Unknown replica count is treated as multi-replica (fail closed).
  const multi = !replicasKnown || replicas > 1;
  const problems: string[] = [];
  if (multi) {
    if (!redisConfigured)
      problems.push("multi-replica deployments require REDIS_URL (redis:// or rediss://)");
    if (singleInstanceAcks.length > 0) {
      problems.push(
        `single-instance acknowledgements are unsafe with replicas: ${singleInstanceAcks.join(", ")}`,
      );
    }
  } else if (
    !redisConfigured &&
    !truthy(env.STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT)
  ) {
    problems.push(
      "set REDIS_URL, or explicitly acknowledge the single instance with STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT=true",
    );
  }
  if (redisConfigured && !redisTls && !truthy(env.STEWARD_ALLOW_INSECURE_REDIS)) {
    problems.push(
      "plaintext redis:// requires rediss:// or an explicit STEWARD_ALLOW_INSECURE_REDIS acknowledgement",
    );
  }
  checks.push({
    name: "institutional:distributed-rate-limit",
    ok: problems.length === 0,
    detail:
      problems.length === 0
        ? redisConfigured
          ? `Redis-backed limits (${redisTls ? "TLS" : "plaintext on isolated network, acknowledged"})`
          : "single instance acknowledged; limits are process-local"
        : problems.join("; "),
  });
  return checks;
}

/**
 * Mirrors `revocationRequiresRedis` in packages/auth/src/revocation.ts, which
 * the API and proxy use to refuse to boot without a shared revocation store.
 * Kept local because the CLI has no workspace dependencies; doctor.test.ts
 * pins the two together.
 */
export function revocationRequiresRedisFor(env: Env): boolean {
  const mode = env.NODE_ENV;
  return (
    env.STEWARD_RUNTIME === "workers" ||
    !(
      mode === "development" ||
      mode === "test" ||
      (!mode && env.STEWARD_EMBEDDED === "true" && env.STEWARD_DB_MODE === "pglite")
    )
  );
}

function checkTokenRevocation(env: Env): InstitutionalCheck[] {
  const name = "institutional:token-revocation-store";
  if (!revocationRequiresRedisFor(env)) {
    return [{ name, ok: true, detail: "process-local revocation allowed in this posture" }];
  }
  // Same binding selection as the API: REDIS_DRIVER=upstash ignores REDIS_URL.
  const upstash = env.REDIS_DRIVER?.trim().toLowerCase() === "upstash";
  let configured: boolean;
  if (upstash) {
    configured =
      Boolean((env.KV_REST_API_URL || env.UPSTASH_REDIS_REST_URL)?.trim()) &&
      Boolean((env.KV_REST_API_TOKEN || env.UPSTASH_REDIS_REST_TOKEN)?.trim());
  } else {
    let scheme = "";
    try {
      scheme = new URL(env.REDIS_URL?.trim() ?? "").protocol;
    } catch {
      // handled below
    }
    configured = scheme === "redis:" || scheme === "rediss:";
  }
  if (configured) {
    return [
      { name, ok: true, detail: `shared token revocation via ${upstash ? "Upstash" : "Redis"}` },
    ];
  }
  const ack = truthy(env.STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT)
    ? "; STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT covers rate limiting only, not token revocation"
    : "";
  return [
    {
      name,
      ok: false,
      detail: `token revocation requires shared Redis at every replica count: set REDIS_URL (redis:// or rediss://) or REDIS_DRIVER=upstash with KV_REST_API_URL and KV_REST_API_TOKEN; the API refuses to start without it${ack}`,
    },
  ];
}

function checkRpc(env: Env): InstitutionalCheck[] {
  const rpcKeys = Object.keys(env)
    .filter(
      (key) =>
        key === "RPC_URL" ||
        key === "SOLANA_RPC_URL" ||
        /^STEWARD_EVM_RPC_URL_\d+$/.test(key) ||
        /^SIWE_RPC_\d+$/.test(key),
    )
    .filter((key) => Boolean(env[key]?.trim()))
    .sort();
  const checks: InstitutionalCheck[] = [];
  const primary = env.RPC_URL?.trim();
  const problems: string[] = [];
  if (!primary) problems.push("RPC_URL is not set (no implicit public fallback is acceptable)");
  for (const key of rpcKeys) {
    const value = env[key]?.trim() ?? "";
    let url: URL | null = null;
    try {
      url = new URL(value);
    } catch {
      problems.push(`${key} is not an absolute URL`);
      continue;
    }
    if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopbackHost(url.hostname))) {
      problems.push(`${key} must use https`);
    }
  }
  checks.push({
    name: "institutional:explicit-rpc",
    ok: problems.length === 0,
    detail:
      problems.length === 0
        ? `${rpcKeys.length} explicit RPC endpoint(s) configured`
        : problems.join("; "),
  });
  const publicKeys = rpcKeys.filter((key) => isPublicRpc(env[key] ?? ""));
  const failOnPublic = truthy(env.STEWARD_INSTITUTIONAL_REJECT_PUBLIC_RPC);
  checks.push({
    name: "institutional:private-rpc",
    ok: publicKeys.length === 0 || !failOnPublic,
    warning: publicKeys.length > 0 && !failOnPublic,
    detail:
      publicKeys.length === 0
        ? "no known public shared RPC endpoints"
        : `public shared RPC endpoint(s) in ${publicKeys.join(", ")}; use a dedicated provider or self-hosted node`,
  });
  return checks;
}

/** Every institutional invariant, in a stable order. */
export async function institutionalChecks(env: Env): Promise<InstitutionalCheck[]> {
  return [
    ...checkProduction(env),
    ...checkDatabase(env),
    ...checkSecrets(env),
    ...checkCors(env),
    ...(await checkJwt(env)),
    ...checkRedis(env),
    ...checkTokenRevocation(env),
    ...checkRpc(env),
  ];
}

/** Env keys read by the institutional profile (tests scrub these). */
export const INSTITUTIONAL_ENV_KEYS = [
  "NODE_ENV",
  "DATABASE_URL",
  "STEWARD_DB_MODE",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_PGLITE_PATH",
  "STEWARD_ALLOW_MEMORY_AUTH_STORES",
  "STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY",
  "STEWARD_ALLOW_MEMORY_TRADING_RATE_LIMITS",
  "STEWARD_ALLOW_INSECURE_DB",
  "STEWARD_ALLOW_DEV_SECRETS",
  "STEWARD_ALLOW_DEV_SECRET",
  "STEWARD_PROXY_DEV_MODE",
  "STEWARD_EMBEDDED",
  "STEWARD_EMBEDDED_MODE",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_SESSION_SECRET",
  ...AUDIT_HMAC_ENV_KEYS,
  "STEWARD_EXECUTION_AUTH_SECRET",
  "PASSKEY_ALLOWED_ORIGINS",
  "PASSKEY_ORIGIN",
  "STEWARD_PROXY_CORS_ORIGINS",
  "APP_URL",
  "STEWARD_INSTITUTIONAL_JWT_ALG",
  "STEWARD_IDENTITY_JWT_ALG",
  "STEWARD_IDENTITY_JWT_ISSUER",
  "STEWARD_IDENTITY_JWT_AUDIENCE",
  "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
  "STEWARD_IDENTITY_JWT_KID",
  "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS",
  "STEWARD_IDENTITY_JWT_KEYRING",
  "STEWARD_IDENTITY_JWT_GATE_TTL",
  "STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL",
  "STEWARD_REPLICA_COUNT",
  "REDIS_URL",
  "REDIS_DRIVER",
  "KV_REST_API_URL",
  "KV_REST_API_TOKEN",
  "UPSTASH_REDIS_REST_URL",
  "UPSTASH_REDIS_REST_TOKEN",
  "STEWARD_RUNTIME",
  "STEWARD_ALLOW_INSECURE_REDIS",
  "STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT",
  "STEWARD_AGENT_TRADER_ACKNOWLEDGE_SINGLE_INSTANCE_REPLAY",
  "RPC_URL",
  "SOLANA_RPC_URL",
  "STEWARD_INSTITUTIONAL_REJECT_PUBLIC_RPC",
] as const;
