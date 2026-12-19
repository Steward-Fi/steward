/**
 * Cloudflare Workers entry point for the Steward API.
 *
 * The Hono app itself is built in `./app.ts` and is runtime-agnostic. This
 * file is the thin Workers shim that:
 *
 *   - Forwards the `fetch` event to the Hono app.
 *   - Surfaces `env` to per-request middleware via `app.fetch(request, env, ctx)`
 *     (Hono passes them through as `c.env` and `c.executionCtx`).
 *   - Does NOT call `setInterval` (rate-limit GC, nonce GC) — TTLs handle expiry.
 *   - Does NOT call `runMigrations()` — migrations are run out-of-band via
 *     `drizzle-kit migrate` against the Neon URL (see `packages/db/CLOUDFLARE.md`).
 *   - Does NOT register `process.on(SIGINT|SIGTERM)` — Workers are stateless.
 *   - Does NOT have any top-level `await` that hits the network at module init.
 *
 * Global rate limiting on this entry is provided by the shared Redis-backed
 * sliding-window limiter that app.ts mounts for every runtime (SEC-068, see
 * middleware/global-rate-limit.ts).
 *
 * Required bindings (set via `wrangler secret put` or `vars` in wrangler.toml):
 *   - DATABASE_URL                  Neon HTTP connection string
 *   - DATABASE_DRIVER=neon-websocket Selects the request-owned transaction-capable driver
 *   - REDIS_DRIVER=upstash          Selects the Upstash REST adapter
 *   - KV_REST_API_URL               Upstash REST endpoint
 *   - KV_REST_API_TOKEN             Upstash REST token
 *   - SKIP_MIGRATIONS=1             Migrations run via wrangler-driven CI script
 *   - NODE_ENV=production           Enables production validation in every deploy environment
 *   - STEWARD_JWT_SECRET            Canonical HS256 JWT signing secret
 *   - STEWARD_MASTER_PASSWORD       Vault keystore master password
 *   - STEWARD_KDF_SALT              Per-deployment vault KDF salt
 *   - STEWARD_AUDIT_HMAC_KEY        Tamper-evident audit-chain HMAC root
 *   - RESEND_API_KEY                Magic-link email provider
 *   - GOOGLE/DISCORD/GITHUB/TWITTER OAuth client IDs + secrets
 *   - PASSKEY_RP_ID, PASSKEY_ORIGIN, PASSKEY_RP_NAME
 *
 * Optional client-IP trust bindings (auth rate limiting):
 *   - STEWARD_TRUSTED_PROXY_HOPS    Trusted proxies appending to x-forwarded-for
 *   - STEWARD_TRUST_CLOUDFLARE      "true" only when ingress is locked to
 *                                   Cloudflare; trusts cf-connecting-ip
 *   - STEWARD_AUTH_RATE_LIMIT_OUTAGE_VALVE_MAX
 *                                   Bounded auth admissions/min/isolate while a
 *                                   configured Redis is unreachable
 */

// Import the dependency-light JWT module directly. Importing the auth barrel
// here would evaluate Worker-sensitive auth modules before bindings are
// hydrated into process.env.
import {
  createJwtRuntimeAuthority,
  type JwtRuntimeEnvironment,
  validateIdentityJwtEnv,
  validateJwtSecretEnv,
  withJwtRuntimeAuthority,
} from "@stwd/auth/jwt";
import {
  type assertRlsDeploymentSafety,
  createDbForRequest,
  createNeonTransactionDbForRequest,
  getDb,
  type NeonTransactionDbHandle,
  withRequestDatabase,
} from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { runtimeEnvironmentValue, withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { initRedis } from "./middleware/redis";
import { createRlsReadinessGate, decideRlsReadiness } from "./rls-readiness";
import { createWorkerCatalogCheck } from "./rls-signals";

export interface Env {
  DATABASE_URL: string;
  DATABASE_DRIVER?: string;
  NODE_ENV?: string;
  STEWARD_ENV?: string;
  STEWARD_APP_DATABASE_ROLE?: string;
  STEWARD_BOOTSTRAP_DATABASE_ROLE?: string;
  STEWARD_MIGRATION_DATABASE_ROLE?: string;
  STEWARD_PLATFORM_DATABASE_URL?: string;
  STEWARD_PLATFORM_DATABASE_ROLE?: string;
  STEWARD_ALLOW_INSECURE_DB?: string;
  STEWARD_ALLOW_UNVERIFIED_DB_TLS?: string;
  REDIS_DRIVER?: string;
  KV_REST_API_URL?: string;
  KV_REST_API_TOKEN?: string;
  SKIP_MIGRATIONS?: string;
  STEWARD_JWT_SECRET?: string;
  /** Deprecated compatibility fallback for existing Worker deployments. */
  STEWARD_SESSION_SECRET?: string;
  STEWARD_MASTER_PASSWORD?: string;
  /** Break-glass local/test override. Never configure on a production Worker. */
  STEWARD_ALLOW_INSECURE_WEBHOOK_URLS?: string;
  /** Break-glass local/test override. Never configure on a production Worker. */
  STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS?: string;
  STEWARD_KDF_SALT?: string;
  STEWARD_KMS_PROVIDER?: string;
  STEWARD_KMS_KEY_ID?: string;
  STEWARD_AWS_KMS_KEY_ARN?: string;
  STEWARD_AWS_REGION?: string;
  AWS_REGION?: string;
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;
  AWS_SESSION_TOKEN?: string;
  STEWARD_PKCS11_MODULE?: string;
  STEWARD_PKCS11_PIN?: string;
  STEWARD_PKCS11_KEY_LABEL?: string;
  STEWARD_EXTERNAL_CUSTODY_PROVIDER?: string;
  STEWARD_EXTERNAL_CUSTODY_AWS_REGION?: string;
  STEWARD_EXTERNAL_CUSTODY_AWS_MAX_GAS_LIMIT?: string;
  STEWARD_EXTERNAL_CUSTODY_AWS_MAX_GAS_PRICE_WEI?: string;
  STEWARD_EXTERNAL_CUSTODY_AWS_MAX_TOTAL_FEE_WEI?: string;
  STEWARD_ACK_LOCAL_CUSTODY?: string;
  RPC_URL?: string;
  CHAIN_ID?: string;
  STEWARD_SOLANA_PRIORITY_FEES?: string;
  STEWARD_VAULT_RPC_ALLOWLIST?: string;
  STEWARD_ALLOW_KEY_EXPORT?: string;
  STEWARD_ALLOW_PRIVATE_KEY_EXPORT?: string;
  STEWARD_ALLOW_VAULT_PRIVATE_KEY_EXPORT?: string;
  STEWARD_ALLOW_USER_PRIVATE_KEY_EXPORT?: string;
  STEWARD_ALLOW_UNSAFE_MESSAGE_SIGNING?: string;
  STEWARD_ALLOW_VAULT_UNSAFE_MESSAGE_SIGNING?: string;
  STEWARD_ALLOW_USER_UNSAFE_MESSAGE_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_TYPED_DATA_SIGNING?: string;
  STEWARD_ALLOW_VAULT_UNSAFE_TYPED_DATA_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_RAW_SIGNING?: string;
  STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_CONTRACT_CALL_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_USER_OPERATION_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_AUTHORIZATION_SIGNING?: string;
  STEWARD_ALLOW_UNSAFE_SOLANA_BLIND_SIGNING?: string;
  STEWARD_ALLOW_PRIVATE_KEY_IMPORT?: string;
  STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT?: string;
  STEWARD_ALLOW_USER_PRIVATE_KEY_IMPORT?: string;
  STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION?: string;
  STEWARD_MAX_BITCOIN_PSBT_FEE_SATS?: string;
  STEWARD_MAX_MONERO_FEE_PICONERO?: string;
  POLYMARKET_CLOB_API_URL?: string;
  STEWARD_PM_TEST_CREDS?: string;
  STEWARD_ALLOW_LEGACY_KEYSTORE_DECRYPT_FALLBACK?: string;
  STEWARD_SECRET_VAULT_LEGACY_ROOT_FALLBACK?: string;
  STEWARD_ALLOW_BROAD_SECRET_ROUTES?: string;
  STEWARD_ALLOW_COOKIE_INJECTION?: string;
  STEWARD_SECRET_ROUTE_ALLOWED_HOSTS?: string;
  STEWARD_MONERO_WALLET_RPC_URL?: string;
  STEWARD_MONERO_WALLET_RPC_LOGIN?: string;
  STEWARD_MONERO_DAEMON_URL?: string;
  STEWARD_MONERO_NETWORK?: string;
  STEWARD_WEBHOOK_SECRET_ENCRYPTION_KEY?: string;
  STEWARD_WEBHOOK_SECRET_KDF_SALT?: string;
  STEWARD_EMBEDDED?: string;
  STEWARD_EMBEDDED_MODE?: string;
  STEWARD_DB_MODE?: string;
  STEWARD_ALLOW_DEV_SECRETS?: string;
  STEWARD_ALLOW_DEV_SECRET?: string;
  AGENT_TOKEN_EXPIRY?: string;
  STEWARD_IDENTITY_JWT_ALG?: string;
  STEWARD_IDENTITY_JWT_PRIVATE_KEY?: string;
  STEWARD_IDENTITY_JWT_KID?: string;
  STEWARD_IDENTITY_JWT_ISSUER?: string;
  STEWARD_IDENTITY_JWT_AUDIENCE?: string;
  STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS?: string;
  STEWARD_IDENTITY_JWT_KEYRING?: string;
  STEWARD_IDENTITY_JWT_GATE_TTL?: string;
  STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL?: string;
  STEWARD_OIDC_CLIENTS?: string;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;
  STEWARD_EMAIL_CODE_SECRET?: string;
  APP_URL?: string;
  EMAIL_AUTH_REDIRECT_BASE_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GOOGLE_PROVIDER_CLIENT_ID?: string;
  GOOGLE_PROVIDER_CLIENT_SECRET?: string;
  DISCORD_CLIENT_ID?: string;
  DISCORD_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  TWITTER_CLIENT_ID?: string;
  TWITTER_CLIENT_SECRET?: string;
  X_CLIENT_ID?: string;
  X_CLIENT_SECRET?: string;
  PASSKEY_RP_ID?: string;
  PASSKEY_ORIGIN?: string;
  PASSKEY_RP_NAME?: string;
  STEWARD_TRUSTED_PROXY_HOPS?: string;
  STEWARD_TRUST_CLOUDFLARE?: string;
  STEWARD_AUTH_RATE_LIMIT_OUTAGE_VALVE_MAX?: string;
  [key: string]: unknown;
}

type WorkerDatabaseHandleFactory = (env: {
  DATABASE_URL?: string;
  DATABASE_DRIVER?: string;
  NODE_ENV?: string;
  STEWARD_ALLOW_INSECURE_DB?: string;
  STEWARD_ALLOW_UNVERIFIED_DB_TLS?: string;
}) => NeonTransactionDbHandle;
type WorkerHttpDatabaseFactory = (env: {
  DATABASE_URL?: string;
  DATABASE_DRIVER?: string;
}) => ReturnType<typeof getDb>;

/**
 * Run one Worker unit of work with its request-owned database handle.
 *
 * neon-websocket is the shipped driver: its handle is bound to the
 * async request so every legacy getDb() call resolves the same Drizzle object,
 * then close() is awaited on success and failure. No handle is cached on the
 * isolate.
 */
export async function withWorkerRequestDatabase<T>(
  env: Env,
  callback: () => Promise<T>,
  options?: {
    createHandle?: WorkerDatabaseHandleFactory;
    createHttpDb?: WorkerHttpDatabaseFactory;
    waitUntil?: (promise: Promise<unknown>) => void;
  },
): Promise<T> {
  const driver = env.DATABASE_DRIVER?.trim().toLowerCase();
  if (driver !== "neon-http" && driver !== "neon-websocket") {
    throw new Error(
      "WORKER_DATABASE_DRIVER_UNSUPPORTED: DATABASE_DRIVER must be neon-http or neon-websocket",
    );
  }
  if (driver === "neon-http") {
    if (env.NODE_ENV !== "development" && env.NODE_ENV !== "test") {
      throw new Error(
        "WORKER_DATABASE_DRIVER_NOT_TRANSACTIONAL: Workers require neon-websocket unless NODE_ENV is explicitly development or test",
      );
    }
    const db = (options?.createHttpDb ?? createDbForRequest)(env);
    return withRequestDatabase(
      db as unknown as ReturnType<typeof getDb>,
      callback,
      options?.waitUntil ? { deferCleanup: options.waitUntil } : undefined,
    );
  }
  const handle = (options?.createHandle ?? createNeonTransactionDbForRequest)(env);
  const noCallbackError = Symbol("no-callback-error");
  let callbackError: unknown | typeof noCallbackError = noCallbackError;
  let result: T | undefined;
  let closeDeferred = false;
  let deferredClose: Promise<void> | null = null;
  try {
    result = await withRequestDatabase(
      handle.db as unknown as ReturnType<typeof getDb>,
      callback,
      options?.waitUntil
        ? {
            deferCleanup(cleanup) {
              deferredClose = cleanup.then(async () => {
                try {
                  await handle.close();
                } catch {
                  throw new Error("WORKER_DATABASE_CLOSE_FAILED");
                }
              });
              options.waitUntil?.(deferredClose);
              closeDeferred = true;
            },
          }
        : undefined,
    );
  } catch (error) {
    callbackError = error;
  }
  if (!closeDeferred) {
    try {
      // `waitUntil` may throw after the close promise has already been
      // created. Await that exact promise so the handle closes once and its
      // rejection is observed instead of racing a second close.
      if (deferredClose) await deferredClose;
      else await handle.close();
    } catch {
      if (callbackError === noCallbackError) throw new Error("WORKER_DATABASE_CLOSE_FAILED");
    }
  }
  if (callbackError !== noCallbackError) throw callbackError;
  return result as T;
}

type WorkerLeaseSweepResult = {
  unknown: number;
  revoked: number;
  attention: number;
  expired: number;
  remaining?: boolean;
};

/**
 * Run one autonomous, globally-scoped recovery pass from a Worker Cron Trigger.
 * Cloudflare cron has a one-minute minimum cadence, so this is recovery for
 * pre-existing leases, not the Bun scheduler's <=15-second authority guarantee.
 * New Worker issuance still runs tenant recovery synchronously before issuing.
 */
export async function runWorkerUpstreamCredentialLeaseSweep(
  env: Env,
  options?: {
    capabilitiesEnabled?: boolean;
    sweep?: () => Promise<WorkerLeaseSweepResult>;
  },
): Promise<WorkerLeaseSweepResult | null> {
  hydrateProcessEnv(env);
  const capabilitiesEnabled =
    options?.capabilitiesEnabled ??
    (await import("./plugin-config")).resolveEnabledPlugins().has("capabilities");
  if (!capabilitiesEnabled || process.env.STEWARD_UPSTREAM_LEASE_SWEEPER === "false") return null;
  const sweep =
    options?.sweep ??
    (await import("./services/upstream-credential-lease-scheduler"))
      .runUpstreamCredentialLeaseSweep;
  return sweep();
}

export async function runWorkerGoogleCredentialLifecycleSweep(
  env: Env,
  options?: { sweep?: () => Promise<unknown> },
): Promise<unknown | null> {
  hydrateProcessEnv(env);
  if (
    process.env.STEWARD_GOOGLE_LIFECYCLE_SWEEPER === "false" ||
    !env.GOOGLE_PROVIDER_CLIENT_ID ||
    !env.GOOGLE_PROVIDER_CLIENT_SECRET
  ) {
    return null;
  }
  const sweep =
    options?.sweep ??
    (await import("./services/provider-google-lifecycle-scheduler"))
      .runGoogleCredentialLifecycleRecoverySweep;
  return sweep();
}

export async function runWorkerXCredentialLifecycleSweep(
  env: Env,
  options?: { sweep?: () => Promise<unknown> },
): Promise<unknown | null> {
  hydrateProcessEnv(env);
  if (
    process.env.STEWARD_X_LIFECYCLE_SWEEPER === "false" ||
    !env.X_CLIENT_ID ||
    !env.X_CLIENT_SECRET ||
    !env.STEWARD_MASTER_PASSWORD
  ) {
    return null;
  }
  const sweep =
    options?.sweep ??
    (await import("./services/provider-x-lifecycle-scheduler"))
      .runXCredentialLifecycleRecoverySweep;
  return sweep();
}

export async function runWorkerProviderActionRecoverySweep(
  env: Env,
  options?: {
    sweep?: () => Promise<{
      auditsDelivered: number;
      reservationsReconciled: number;
      failures: Array<{ error: unknown }>;
    }>;
  },
): Promise<unknown | null> {
  hydrateProcessEnv(env);
  if (runtimeEnvironmentValue("STEWARD_PROVIDER_RESERVATION_SWEEPER") === "false") return null;
  const sweep =
    options?.sweep ??
    (await import("./services/provider-reservation-reconciliation-scheduler"))
      .runProviderActionRecoverySweep;
  const result = await sweep();
  if (result.failures.length > 0) {
    throw new Error(
      `provider action recovery completed with ${result.failures.length} failed tenant domain(s)`,
    );
  }
  return result;
}

export async function runWorkerTenantDeletionRevocationSweep(
  env: Env,
  options?: { sweep?: () => Promise<unknown> },
): Promise<unknown | null> {
  hydrateProcessEnv(env);
  if (runtimeEnvironmentValue("STEWARD_TENANT_DELETION_REVOCATION_SWEEPER") === "false") {
    return null;
  }
  const sweep =
    options?.sweep ??
    (await import("./services/tenant-deletion-revocation-scheduler"))
      .runTenantDeletionRevocationSweep;
  return sweep();
}

/**
 * Pull Worker `env` bindings into `globalThis.process.env` so any code that
 * reads `process.env.X` at request time (e.g. JWT secret, RPC URL) can find it.
 *
 * Workers expose `nodejs_compat`'s `process.env` as an empty object on cold
 * boot — bindings come in via the `fetch` handler's `env` argument instead.
 * This runs on EVERY request (SEC-148): Workers may reuse isolates across
 * different deployments (and therefore different binding sets), and rotated
 * bindings/secrets must take effect without waiting for an isolate recycle.
 * Keys we hydrated that disappear from a later binding set are deleted again
 * so stale values cannot linger. Module-init-time readers still see only the
 * first binding set an isolate ever served (imports are cached per isolate) —
 * that is inherent to the module registry and unchanged by this.
 *
 * Known trade-off (accepted, SEC-148): string bindings — including secrets —
 * are copied onto the global `process.env`, because the entire codebase reads
 * configuration through `process.env`. Moving every reader onto per-request
 * binding access is out of scope; per-request hydration at least keeps the
 * values current and bounded to the current binding set.
 */
const hydratedEnvKeys = new Set<string>();

export function hydrateProcessEnv(env: Env): void {
  const target = (globalThis as any).process?.env;
  if (!target) return;

  const present = new Set<string>();
  for (const key of Object.keys(env)) {
    if (key === "STEWARD_RUNTIME") continue;
    const value = env[key];
    if (typeof value === "string") {
      target[key] = value;
      present.add(key);
    }
  }
  for (const key of hydratedEnvKeys) {
    if (!present.has(key)) delete target[key];
  }
  hydratedEnvKeys.clear();
  for (const key of present) hydratedEnvKeys.add(key);
  target.STEWARD_RUNTIME = "workers";
}

let workerInit: Promise<void> | null = null;
const workerRlsGate = createRlsReadinessGate({ maxAuthorities: 8 });

let checkWorkerCatalog = createWorkerCatalogCheck();

/**
 * Test-only reset. `now` pins the catalog failure TTL clock for a test.
 * Refused, leaving the live gate untouched, unless NODE_ENV is exactly "test".
 */
export function __resetWorkerRlsReadinessForTests(now: () => number = Date.now): void {
  if (process.env.NODE_ENV !== "test") throw new Error("Worker RLS readiness reset is test-only");
  checkWorkerCatalog = createWorkerCatalogCheck(now);
  workerRlsGate.reset();
}

/**
 * Per-authority RLS readiness for this isolate (see rls-readiness.ts). Workers
 * never install the embedded PGlite override, so PGlite bindings in an
 * enforced env are refused rather than skipped.
 */
export async function ensureWorkerRlsReady(
  env: Env,
  assertReady?: typeof assertRlsDeploymentSafety,
): Promise<void> {
  const bindings = env as unknown as Record<string, string | undefined>;
  await workerRlsGate.ensure(bindings, {
    pgliteOverride: false,
    db: getDb,
    migrationReadinessMode: "drizzle",
    assertReady: assertReady ?? checkWorkerCatalog(bindings),
  });
}

export async function runWorkerRlsGuardedTask<T>(
  env: Env,
  task: () => Promise<T>,
  assertReady?: typeof assertRlsDeploymentSafety,
): Promise<T> {
  await ensureWorkerRlsReady(env, assertReady);
  return task();
}

function workerJwtEnvironment(env: Env): Readonly<JwtRuntimeEnvironment> {
  return Object.freeze({
    // Workers are internet-facing deployments even when operators omit the
    // conventional Node-only NODE_ENV binding. Never inherit development
    // fallbacks from that omission.
    NODE_ENV: env.NODE_ENV?.trim() || "production",
    STEWARD_JWT_SECRET: env.STEWARD_JWT_SECRET,
    STEWARD_SESSION_SECRET: env.STEWARD_SESSION_SECRET,
    STEWARD_MASTER_PASSWORD: env.STEWARD_MASTER_PASSWORD,
    STEWARD_EMBEDDED: env.STEWARD_EMBEDDED,
    STEWARD_EMBEDDED_MODE: env.STEWARD_EMBEDDED_MODE,
    STEWARD_DB_MODE: env.STEWARD_DB_MODE,
    DATABASE_URL: env.DATABASE_URL,
    STEWARD_ALLOW_DEV_SECRETS: env.STEWARD_ALLOW_DEV_SECRETS,
    STEWARD_ALLOW_DEV_SECRET: env.STEWARD_ALLOW_DEV_SECRET,
    AGENT_TOKEN_EXPIRY: env.AGENT_TOKEN_EXPIRY,
    STEWARD_IDENTITY_JWT_ALG: env.STEWARD_IDENTITY_JWT_ALG,
    STEWARD_IDENTITY_JWT_PRIVATE_KEY: env.STEWARD_IDENTITY_JWT_PRIVATE_KEY,
    STEWARD_IDENTITY_JWT_KID: env.STEWARD_IDENTITY_JWT_KID,
    STEWARD_IDENTITY_JWT_ISSUER: env.STEWARD_IDENTITY_JWT_ISSUER,
    STEWARD_IDENTITY_JWT_AUDIENCE: env.STEWARD_IDENTITY_JWT_AUDIENCE,
    STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS: env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS,
    STEWARD_IDENTITY_JWT_KEYRING: env.STEWARD_IDENTITY_JWT_KEYRING,
    STEWARD_IDENTITY_JWT_GATE_TTL: env.STEWARD_IDENTITY_JWT_GATE_TTL,
    STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: env.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL,
    APP_URL: env.APP_URL,
  });
}

/**
 * Bind authentication-critical Worker configuration before any request code
 * can yield. Downstream JWT signing and verification resolve this immutable
 * authority rather than the isolate-wide process.env compatibility mirror.
 */
export function withWorkerJwtAuthority<T>(env: Env, callback: () => T): T {
  const authority = createJwtRuntimeAuthority(workerJwtEnvironment(env));
  return withJwtRuntimeAuthority(authority, callback);
}

/** Bind the complete immutable Worker environment before custody resolution. */
export function withWorkerRuntimeAuthority<T>(env: Env, callback: () => T): T {
  return withRuntimeEnvironment({ ...env, STEWARD_RUNTIME: "workers" }, callback);
}

function validateWorkerSecurityEnv(): void {
  // The request authority was resolved synchronously from this invocation's
  // bindings. This validation never consults the process.env compatibility
  // mirror, even after another request hydrates a different binding set.
  validateJwtSecretEnv();
}

export async function assertWorkerMigrationReadiness(
  pluginMigrationSources?: import("./migration-readiness").EnabledPluginMigrationSource[],
): Promise<void> {
  const { readMigrationReadiness } = await import("./migration-readiness");
  const enabledSources =
    pluginMigrationSources ?? (await import("./compose")).getComposedPluginMigrationSources();
  const migrationReadiness = await readMigrationReadiness({
    db: getDb(),
    migrationsRan: true,
    pluginMigrationSources: await enabledSources,
    pglite: false,
  });
  if (
    !migrationReadiness.database.ok ||
    !migrationReadiness.migrations.ok ||
    !migrationReadiness.pluginMigrations.ok
  ) {
    throw new Error("WORKER_MIGRATION_READINESS_FAILED");
  }
}

export function assertWorkerRedisReady(redisOk: boolean): void {
  if (!redisOk) {
    throw new Error("Durable Redis is required on Workers");
  }
}

async function initializeWorker(env: Env): Promise<void> {
  // Workers bindings are only available inside fetch(). Hydrate process.env
  // before importing app modules that read required env at module init.
  hydrateProcessEnv(env);
  // SEC-134: the Bun entry (index.ts) runs validateJwtSecretEnv() at startup;
  // run the same validation on the Workers boot path so a bad/missing JWT
  // secret or malformed AGENT_TOKEN_EXPIRY fails closed at cold start instead
  // of surfacing at first token sign/verify.
  validateWorkerSecurityEnv();
  // An identity keyring discovery cannot publish must stop the isolate, not just the JWKS route.
  await validateIdentityJwtEnv();
  // Same gate and cache as the per-request guard, so a cold start runs the
  // catalog check once per authority.
  await ensureWorkerRlsReady(env);
  await assertWorkerMigrationReadiness();
  const redisOk = await initRedis(env);
  assertWorkerRedisReady(redisOk);
  // Auth stores (passkey challenges, magic-link tokens, SIWE/SIWS nonces)
  // must be initialized too — without this they stay on the lazy memory
  // backend and one-time state is lost across isolates / cold starts.
  const { trackAuditEvent } = await import("./services/audit");
  const { isHstsEnabled } = await import("./middleware/security-headers");
  const dbUrl = (env.DATABASE_URL || "").toLowerCase();
  // Best-effort boot telemetry (a one-time observability breadcrumb of the
  // TLS/HSTS posture at cold start) — NOT a security mutation or a tamper-
  // evident control event, and there is no client action to deny. A write
  // failure here must not abort worker init. Security/compliance events use
  // awaited writeAuditEvent.
  // Await even this best-effort breadcrumb before releasing a request-owned
  // WebSocket handle. trackAuditEvent absorbs/logs its own failure, so boot
  // still proceeds without leaving background DB work on a closed handle.
  await trackAuditEvent({
    tenantId: "system",
    actorType: "system",
    action: "system.tls.config",
    metadata: {
      dbTlsEnforced:
        dbUrl.includes("sslmode=require") ||
        dbUrl.includes("sslmode=verify-ca") ||
        dbUrl.includes("sslmode=verify-full"),
      hstsEnabled: isHstsEnabled(),
      insecureDbAllowed: env.STEWARD_ALLOW_INSECURE_DB === "true",
      runtime: "workers",
    },
  });
  const { assertAuthStoresAreSafe, initAuthStores } = await import("./routes/auth");
  // usePostgres=false: Workers deployments do not run migrations on startup
  // (SKIP_MIGRATIONS=1 in wrangler.toml) so auth_kv_store may not exist;
  // Redis is the canonical store on Workers.
  await initAuthStores(false);
  assertAuthStoresAreSafe();
  const { getAuthStoreSources } = await import("./routes/auth");
  const { importSession } = getAuthStoreSources();
  if (importSession === "memory") {
    console.warn(
      "[steward:workers] encrypted import sessions are using memory storage; configure Redis for durable one-time import sessions across isolates",
    );
  }
}

async function ensureWorkerInit(
  env: Env,
  initialize: (env: Env) => Promise<void> = initializeWorker,
): Promise<void> {
  if (workerInit) return workerInit;
  const attempt = initialize(env);
  workerInit = attempt;
  try {
    await attempt;
  } catch (error) {
    // A transient missing/down binding must fail this invocation closed, but
    // must not poison the isolate forever. Keep concurrent callers on the same
    // attempt and clear only if no newer test/runtime authority replaced it.
    if (workerInit === attempt) workerInit = null;
    throw error;
  }
}

// Compose the deployable app once per isolate: lean core + this repo's opt-in
// plugins (trading). cached so we don't re-register plugins on every request.
// composeApp() dynamically imports the trading plugin so the lean core graph
// never statically references the trading stack.
let composedApp: Awaited<ReturnType<typeof import("./compose").composeApp>> | null = null;

export function __setWorkerInitForTests(value: Promise<void> | null): void {
  workerInit = value;
}

export function __ensureWorkerInitForTests(initialize: () => Promise<void>): Promise<void> {
  return ensureWorkerInit({ DATABASE_URL: "test://worker-init" }, initialize);
}

async function getComposedApp() {
  if (composedApp) return composedApp;
  const { composeApp } = await import("./compose");
  composedApp = await composeApp();
  return composedApp;
}

// Check configuration before the DB factory (which itself requires a URL),
// then check the catalog inside request database scope. Never classify an
// application, Redis or migration exception as an RLS failure.
async function workerRlsFailed(env: Env, phase: "config" | "catalog"): Promise<boolean> {
  try {
    if (phase === "config") {
      decideRlsReadiness(env as unknown as Record<string, string | undefined>, {
        pgliteOverride: false,
      });
    } else {
      await ensureWorkerRlsReady(env);
    }
    return false;
  } catch (error) {
    const diagnostic = redactedThrownDiagnostics(error);
    console.error("[steward:workers] RLS readiness failed", diagnostic);
    return true;
  }
}

function rlsUnavailable(): Response {
  return Response.json(
    { error: "Service unavailable", code: "RLS_NOT_READY" },
    {
      status: 503,
      headers: { "Retry-After": "5", "Cache-Control": "no-store" },
    },
  );
}

export default {
  async fetch(request: Request, env: Env, ctx: unknown): Promise<Response> {
    return withWorkerRuntimeAuthority(env, async () => {
      // Keep the legacy bridge for modules not yet migrated to request-local
      // configuration. Security-sensitive OIDC settings use the immutable
      // snapshot above and cannot be replaced by an overlapping request.
      return withWorkerJwtAuthority(env, async () => {
        hydrateProcessEnv(env);
        validateWorkerSecurityEnv();
        const executionCtx = ctx as { waitUntil?: (promise: Promise<unknown>) => void };
        const waitUntil =
          typeof executionCtx?.waitUntil === "function"
            ? executionCtx.waitUntil.bind(executionCtx)
            : undefined;
        if (await workerRlsFailed(env, "config")) return rlsUnavailable();
        return withWorkerRequestDatabase(
          env,
          async () => {
            if (await workerRlsFailed(env, "catalog")) return rlsUnavailable();
            // Redis authority is request-generation scoped. Rebind before every
            // invocation so rotated/removed bindings cannot inherit the first
            // isolate request's client through workerInit.
            assertWorkerRedisReady(await initRedis(env));
            await ensureWorkerInit(env);
            const app = await getComposedApp();
            return app.fetch(request, env, ctx as never);
          },
          waitUntil ? { waitUntil } : undefined,
        );
      });
    });
  },
  async scheduled(
    _controller: unknown,
    env: Env,
    ctx: { waitUntil(promise: Promise<unknown>): void },
  ) {
    withWorkerRuntimeAuthority(env, () => {
      return withWorkerJwtAuthority(env, () => {
        hydrateProcessEnv(env);
        validateWorkerSecurityEnv();
        const scheduledWork = (async () => {
          if (await workerRlsFailed(env, "config")) return;
          const ready = await withWorkerRequestDatabase(env, async () => {
            if (await workerRlsFailed(env, "catalog")) return false;
            assertWorkerRedisReady(await initRedis(env));
            await ensureWorkerInit(env);
            return true;
          });
          if (!ready) return;
          const sweepResults = await Promise.allSettled([
            withWorkerRequestDatabase(env, () => runWorkerProviderActionRecoverySweep(env)),
            withWorkerRequestDatabase(env, () => runWorkerUpstreamCredentialLeaseSweep(env)),
            withWorkerRequestDatabase(env, () => runWorkerGoogleCredentialLifecycleSweep(env)),
            withWorkerRequestDatabase(env, () => runWorkerXCredentialLifecycleSweep(env)),
            withWorkerRequestDatabase(env, () => runWorkerTenantDeletionRevocationSweep(env)),
          ]);
          const failedSweep = sweepResults.find(
            (result): result is PromiseRejectedResult => result.status === "rejected",
          );
          if (failedSweep) throw failedSweep.reason;
        })();
        ctx.waitUntil(scheduledWork);
      });
    });
  },
};
