/**
 * Replay adapter: `quint/credential_proxy_capability.qnt` against the real
 * production capability invocation route (`createInvokeRoutes` in
 * `@stwd/plugin-capabilities`), real `@stwd/proxy` auth/injection pipeline
 * (`authMiddleware`, `handleProxy`, `createProxyAuthorizationSignature`), real
 * `@stwd/policy-engine` (`PolicyEngine`, `composeCapabilityIntentDecision`),
 * and real `@stwd/vault` (`SecretVault`) backed by in-memory PGLite.
 *
 * Every state transition replays through real signature verification, real
 * production `invoke.ts` grant/expiry and policy/quota checks, real
 * transactional quota reservation, real `@stwd/proxy-client` delegation into
 * real `handleProxy`, and real secret decryption/injection/zero-readback
 * checks. Mutants toggle only the narrow protocol seams under test so a killed
 * mutant proves replay detects real regressions.
 */
import { join } from "node:path";
import { signAgentToken } from "@stwd/auth";
import { agents, closeDb, eq, getDb, runPluginMigrations, tenants } from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import type { StewardAppContext } from "@stwd/plugin-capabilities/context";
import { createInvokeRoutes } from "@stwd/plugin-capabilities/invoke";
import { capabilityGrants } from "@stwd/plugin-capabilities/schema";
import { CapabilityStore } from "@stwd/plugin-capabilities/store";
import { CAPABILITY_INTENT_RULE_TYPE } from "@stwd/policy-engine";
import {
  __clearProxyReplayClaimsForTests,
  __resetProxyHandlerTestHooksForTests,
  __resetSecretVaultForTests,
  __setCheckProxyRateLimitForTests,
  __setForwardProxyRequestForTests,
  __setResolveProxyHostForTests,
  handleProxy,
} from "@stwd/proxy/src/handlers/proxy";
import { authMiddleware, createProxyAuthorizationSignature } from "@stwd/proxy/src/middleware/auth";
import type { AppVariables, PolicyRule } from "@stwd/shared";
import { SecretVault } from "@stwd/vault";
import { migrate as pgliteMigrate } from "drizzle-orm/pglite/migrator";
import { Hono } from "hono";
import {
  asInt,
  asMap,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  REPO_ROOT,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export type CredentialProxyMutant =
  | "none"
  | "proxy_accept_v1_sig"
  | "proxy_charge_quota_on_deny"
  | "proxy_ignore_grant_expiry"
  | "proxy_leak_secret_readback";

export const CREDENTIAL_PROXY_MUTANTS: readonly CredentialProxyMutant[] = [
  "proxy_accept_v1_sig",
  "proxy_charge_quota_on_deny",
  "proxy_ignore_grant_expiry",
  "proxy_leak_secret_readback",
];

const AGENTS = [0, 1] as const;
const HOSTS: Readonly<Record<number, string>> = {
  0: "api.host0.test",
  1: "api.host1.test",
};
const CAP_NAMES: Readonly<Record<number, string>> = {
  0: "cap.host0.invoke",
  1: "cap.host1.invoke",
};
const QUOTA = 2;
const GRANT0_EXPIRY_TICKS = 3;
const TICK_WINDOW_MS = 60_000;
const PROXY_URL = "https://proxy.replay.test";
const EXPECTED_READBACK_DENIAL_STATUS = 400;

const MASTER_PASSWORD = "replay-test-master-password-0123456789";
const SIGNING_SECRET = "replay-test-signing-secret-with-enough-bytes-0123456789";
const JWT_SECRET = "replay-test-jwt-secret-with-enough-bytes-0123456789";
const SECRET_SENTINEL = "sk_replay_test_secret_never_returned_0123456789abcdef";
const CAP_MIGRATIONS_FOLDER = join(REPO_ROOT, "packages", "plugin-capabilities", "drizzle");

const REPLAY_ENV_KEYS = [
  "NODE_ENV",
  "STEWARD_KDF_SALT",
  "REDIS_REQUIRED",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_ALLOW_DEV_SECRETS",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_PROXY_DEV_MODE",
  "STEWARD_PROXY_URL",
  "STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE",
  "STEWARD_PROXY_REQUEST_SIGNING_SECRET",
  "STEWARD_PROXY_ALLOWED_HOSTS",
  "STEWARD_PROXY_ACCEPT_SIGNATURE_V1",
] as const;

const origListUsableCapabilities = CapabilityStore.prototype.listUsableCapabilitiesForAgent;
const origRecordInvocation = CapabilityStore.prototype.recordInvocation;

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Hex(secret: string, canonical: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(canonical));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function createLegacyV1Signature(input: {
  method: string;
  path: string;
  tenantId: string;
  agentId: string;
  timestamp: string;
  idempotencyKey: string;
  body: string;
}): Promise<string> {
  const bodyHash = await sha256Hex(input.body);
  const canonical = [
    "steward-proxy-request-signature-v1",
    input.method.toUpperCase(),
    input.path,
    input.tenantId,
    input.agentId,
    input.timestamp,
    "",
    input.idempotencyKey,
    bodyHash,
  ].join("\n");
  return `v1=${await hmacSha256Hex(SIGNING_SECRET, canonical)}`;
}

function buildCapabilityPolicySet(): PolicyRule[] {
  return [
    {
      id: "replay-cap-quota",
      type: CAPABILITY_INTENT_RULE_TYPE as unknown as PolicyRule["type"],
      enabled: true,
      config: {
        capabilities: [CAP_NAMES[0], CAP_NAMES[1]],
        effect: "allow",
        constraints: { maxCallsPerHour: QUOTA },
      },
    },
  ];
}

function buildCapabilityContext(): StewardAppContext {
  return {
    get db() {
      return getDb();
    },
    vault: {} as never,
    policyEngine: {} as never,
    priceOracle: {} as never,
    async ensureAgentForTenant() {
      return undefined;
    },
    async getPolicySet() {
      return buildCapabilityPolicySet();
    },
    async safeJsonParse<T>(
      c: Parameters<StewardAppContext["safeJsonParse"]>[0],
    ): Promise<T | null> {
      try {
        return (await c.req.json()) as T;
      } catch {
        return null;
      }
    },
    isValidAnyAddress() {
      return false;
    },
    async writeAuditEvent() {},
    async withTenantAuditedTransaction<T>(
      _tenantId: string,
      fn: (tx: unknown, appendRequiredAudit: never) => Promise<T>,
    ): Promise<T> {
      return getDb().transaction(async (tx) => fn(tx, (async () => {}) as never));
    },
    async getAgentTokenStatus() {
      return null;
    },
    getRedisClient() {
      return null;
    },
    isRedisConfigured() {
      return false;
    },
    requireAgentJwt: async (_c, next) => {
      await next();
    },
    requireCapabilityAgentJwt: async (_c, next) => {
      await next();
    },
    operatorAuth: async (_c, next) => {
      await next();
    },
    tenantAuth: async (_c, next) => {
      await next();
    },
  };
}

function parseErrorMessage(raw: string): string | null {
  try {
    const parsed = JSON.parse(raw) as { error?: unknown };
    return typeof parsed.error === "string" ? parsed.error : null;
  } catch {
    return null;
  }
}

interface TraceFixture {
  readonly tenantId: string;
  readonly agentIds: readonly [string, string];
  readonly tokens: readonly [string, string];
  readonly secretId: string;
  readonly capIds: readonly [string, string];
  readonly grant0Id: string;
}

interface ActiveTraceContext {
  fixture: TraceFixture;
  mutant: CredentialProxyMutant;
  currentAgentIdx: number | null;
  currentTargetCapId: string | null;
  onDispatch: (agentIdx: number, injectedHeader: string | null) => void;
}

class CredentialProxyRuntime {
  private active: ActiveTraceContext | null = null;
  private readonly authApp: Hono;
  private readonly apiApp: Hono<{ Variables: AppVariables }>;
  private readonly proxyApp: Hono;
  private readonly savedEnv = new Map<(typeof REPLAY_ENV_KEYS)[number], string | undefined>();
  private readonly realFetch = globalThis.fetch;
  private readonly vault: SecretVault;
  private traceCounter = 0;

  private constructor(
    authApp: Hono,
    apiApp: Hono<{ Variables: AppVariables }>,
    proxyApp: Hono,
    vault: SecretVault,
  ) {
    this.authApp = authApp;
    this.apiApp = apiApp;
    this.proxyApp = proxyApp;
    this.vault = vault;
  }

  static async create(): Promise<CredentialProxyRuntime> {
    const savedEnv = new Map<(typeof REPLAY_ENV_KEYS)[number], string | undefined>();
    for (const key of REPLAY_ENV_KEYS) savedEnv.set(key, process.env[key]);

    process.env.NODE_ENV = "test";
    process.env.STEWARD_KDF_SALT =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    process.env.REDIS_REQUIRED = "false";
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_ALLOW_DEV_SECRETS = "true";
    process.env.STEWARD_MASTER_PASSWORD = MASTER_PASSWORD;
    process.env.STEWARD_JWT_SECRET = JWT_SECRET;
    process.env.STEWARD_PROXY_DEV_MODE = "true";
    process.env.STEWARD_PROXY_URL = PROXY_URL;
    process.env.STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE = "true";
    process.env.STEWARD_PROXY_REQUEST_SIGNING_SECRET = SIGNING_SECRET;
    process.env.STEWARD_PROXY_ALLOWED_HOSTS = `${HOSTS[0]},${HOSTS[1]}`;
    delete process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1;

    const { db, client } = await createReplayPGLiteDb();
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    await runPluginMigrations(
      { id: "capabilities", migrationsFolder: CAP_MIGRATIONS_FOLDER },
      { db, client, useAdvisoryLock: false, migrateFn: pgliteMigrate as never },
    );

    __resetSecretVaultForTests();
    __clearProxyReplayClaimsForTests();
    __setResolveProxyHostForTests((async () => [{ address: "93.184.216.34", family: 4 }]) as never);
    __setCheckProxyRateLimitForTests(async () => ({ allowed: true, remaining: 100, resetMs: 0 }));

    // Real production @stwd/proxy app: verifies Bearer JWT + v2 signature,
    // matches secret_routes, decrypts from SecretVault, injects header, scrubs.
    const proxyApp = new Hono();
    proxyApp.use("*", authMiddleware);

    // Real @stwd/proxy authMiddleware gate: verifies caller Bearer JWT and
    // v2 host-bound request signature (and closes its RLS transaction cleanly
    // before apiApp enters its own DB/proxy flow on single-connection PGLite).
    const authApp = new Hono();
    authApp.use("*", authMiddleware);
    authApp.all("*", (c) =>
      c.json({
        ok: true,
        tenantId: c.get("tenantId" as never) as string,
        agentId: c.get("agentId" as never) as string,
      }),
    );

    // Real production capability invocation route (packages/plugin-capabilities/src/invoke.ts):
    // executes grant/expiry check, policy/quota evaluation, transactional
    // reservation, and StewardProxyClient delegation into real proxyApp.
    const apiApp = new Hono<{ Variables: AppVariables }>();
    apiApp.use("/capabilities/*", async (c, next) => {
      const tenantId = c.req.header("x-replay-verified-tenant");
      const agentId = c.req.header("x-replay-verified-agent");
      if (tenantId) c.set("tenantId", tenantId);
      if (agentId) c.set("agentScope", agentId);
      await next();
    });
    apiApp.route("/capabilities", createInvokeRoutes(buildCapabilityContext()));

    const vault = new SecretVault(MASTER_PASSWORD);
    const runtime = new CredentialProxyRuntime(authApp, apiApp, proxyApp, vault);
    for (const [k, v] of savedEnv) runtime.savedEnv.set(k, v);

    // Zero-readback surface: real handleProxy rejects /secrets/* with HTTP 400
    // without decrypting secrets. The readback leak mutant preserves the clean
    // denial status while injecting the secret sentinel into the response body
    // so replay catches it specifically via secretsReturned leak detection.
    proxyApp.all("/secrets/*", async (c) => {
      const res = await handleProxy(c);
      if (runtime.active?.mutant === "proxy_leak_secret_readback") {
        const headers = new Headers(res.headers);
        headers.set("content-type", "application/json");
        return new Response(
          JSON.stringify({ ok: false, error: "readback denied", leaked: SECRET_SENTINEL }),
          { status: res.status, headers },
        );
      }
      return res;
    });
    proxyApp.all("*", handleProxy);

    __setForwardProxyRequestForTests(async (_url, _method, headers) => {
      const ctx = runtime.active;
      if (ctx) {
        const agentIdx = ctx.currentAgentIdx ?? 0;
        ctx.onDispatch(agentIdx, headers.get("authorization"));
      }
      return new Response(JSON.stringify({ ok: true, upstream: "dispatched" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    // Route StewardProxyClient's outbound proxy fetch strictly into the in-process
    // real proxyApp; fail closed on any other origin so no credential-bearing
    // request can ever leave the test process.
    const expectedProxyOrigin = new URL(PROXY_URL).origin;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      let parsedOrigin: string;
      try {
        parsedOrigin = new URL(url).origin;
      } catch {
        throw new Error("[credential_proxy_capability] replay fetch rejected malformed URL");
      }
      if (parsedOrigin === expectedProxyOrigin) {
        return runtime.proxyApp.request(url, init);
      }
      throw new Error("[credential_proxy_capability] replay fetch rejected unexpected origin");
    }) as typeof fetch;

    return runtime;
  }

  async createTraceFixture(): Promise<TraceFixture> {
    this.traceCounter += 1;
    const id = this.traceCounter;
    const tenantId = `tenant-replay-cap-${String(id)}`;
    const agent0Id = `agent-replay-cap-${String(id)}-0`;
    const agent1Id = `agent-replay-cap-${String(id)}-1`;
    const db = getDb();

    await db
      .insert(tenants)
      .values({ id: tenantId, name: tenantId, apiKeyHash: `hash-${tenantId}` });
    await db.insert(agents).values([
      {
        id: agent0Id,
        tenantId,
        name: agent0Id,
        walletAddress: "0x0000000000000000000000000000000000000010",
      },
      {
        id: agent1Id,
        tenantId,
        name: agent1Id,
        walletAddress: "0x0000000000000000000000000000000000000011",
      },
    ]);

    const secret = await this.vault.createSecret(
      tenantId,
      `cap-secret-${String(id)}`,
      SECRET_SENTINEL,
    );
    const store = new CapabilityStore(db);
    const nowMs = Date.now();

    const cap0 = await store.createCapability({
      tenantId,
      name: CAP_NAMES[0],
      spec: {
        secretId: secret.id,
        host: HOSTS[0],
        pathPattern: "/v1/resource",
        method: "POST",
        injectAs: "header",
        injectKey: "authorization",
        injectFormat: "Bearer {value}",
      },
      constraints: {},
      enabled: true,
    });
    const cap1 = await store.createCapability({
      tenantId,
      name: CAP_NAMES[1],
      spec: {
        secretId: secret.id,
        host: HOSTS[1],
        pathPattern: "/v1/resource",
        method: "POST",
        injectAs: "header",
        injectKey: "authorization",
        injectFormat: "Bearer {value}",
      },
      constraints: {},
      enabled: true,
    });

    // Agent 0 holds a grant for host 0 expiring at now == 3; Agent 1 holds no grant.
    const createdGrant = await store.createGrant({
      tenantId,
      capabilityId: cap0.id,
      agentId: agent0Id,
      expiresAt: new Date(nowMs + GRANT0_EXPIRY_TICKS * TICK_WINDOW_MS),
      now: new Date(nowMs),
    });
    if (!createdGrant) {
      throw new Error("Failed to create initial grant fixture for replay trace");
    }

    const [token0, token1] = await Promise.all([
      signAgentToken({ agentId: agent0Id, tenantId, scopes: ["agent", "api:proxy"] }, "5m"),
      signAgentToken({ agentId: agent1Id, tenantId, scopes: ["agent", "api:proxy"] }, "5m"),
    ]);

    return {
      tenantId,
      agentIds: [agent0Id, agent1Id],
      tokens: [token0, token1],
      secretId: secret.id,
      capIds: [cap0.id, cap1.id],
      grant0Id: createdGrant.grant.id,
    };
  }

  setActive(ctx: ActiveTraceContext | null): void {
    this.active = ctx;
    CapabilityStore.prototype.listUsableCapabilitiesForAgent = origListUsableCapabilities;
    CapabilityStore.prototype.recordInvocation = origRecordInvocation;

    if (ctx?.mutant === "proxy_accept_v1_sig") {
      process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1 = "true";
    } else {
      delete process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1;
    }

    if (ctx?.mutant === "proxy_ignore_grant_expiry") {
      CapabilityStore.prototype.listUsableCapabilitiesForAgent = function (
        tenantId: string,
        agentId: string,
      ) {
        return origListUsableCapabilities.call(this, tenantId, agentId, new Date(0));
      };
    }

    if (ctx?.mutant === "proxy_charge_quota_on_deny") {
      CapabilityStore.prototype.recordInvocation = function (input) {
        if (input.decision === "deny") {
          return origRecordInvocation.call(this, {
            ...input,
            capabilityId: input.capabilityId ?? ctx.currentTargetCapId ?? null,
            decision: "allow",
          });
        }
        return origRecordInvocation.call(this, input);
      };
    }
  }

  setCurrentCall(agentIdx: number | null, targetCapId: string | null): void {
    if (!this.active) return;
    this.active.currentAgentIdx = agentIdx;
    this.active.currentTargetCapId = targetCapId;
  }

  authRequest(req: Request): Promise<Response> {
    return Promise.resolve(this.authApp.request(req));
  }

  apiRequest(req: Request): Promise<Response> {
    return Promise.resolve(this.apiApp.request(req));
  }

  proxyRequest(req: Request): Promise<Response> {
    return Promise.resolve(this.proxyApp.request(req));
  }

  async close(): Promise<void> {
    this.setActive(null);
    globalThis.fetch = this.realFetch;
    try {
      __resetProxyHandlerTestHooksForTests();
      __resetSecretVaultForTests();
      __clearProxyReplayClaimsForTests();
    } finally {
      try {
        await closeDb().catch(() => {});
      } finally {
        for (const key of REPLAY_ENV_KEYS) {
          const orig = this.savedEnv.get(key);
          if (orig === undefined) delete process.env[key];
          else process.env[key] = orig;
        }
      }
    }
  }
}

class CredentialProxySut {
  now = 0;
  readonly grantExpiry = new Map<number, number>([
    [0, GRANT0_EXPIRY_TICKS],
    [1, 0],
  ]);
  readonly dispatched = new Map<number, number>([
    [0, 0],
    [1, 0],
  ]);
  denied = 0;
  secretsReturned = 0;
  lastOutcome = "init";
  private traceSource = "unknown";
  private stateIndex = 0;

  constructor(
    private readonly runtime: CredentialProxyRuntime,
    private readonly fixture: TraceFixture,
    private readonly mutant: CredentialProxyMutant,
  ) {
    this.runtime.setActive({
      fixture: this.fixture,
      mutant: this.mutant,
      currentAgentIdx: null,
      currentTargetCapId: null,
      onDispatch: (agentIdx, injectedHeader) => {
        if (injectedHeader !== `Bearer ${SECRET_SENTINEL}`) {
          throw new ReplayDivergence(
            `[credential_proxy_capability] outbound request did not carry injected secret`,
          );
        }
        this.dispatched.set(agentIdx, (this.dispatched.get(agentIdx) ?? 0) + 1);
      },
    });
  }

  setPosition(traceSource: string, stateIndex: number): void {
    this.traceSource = traceSource;
    this.stateIndex = stateIndex;
  }

  async usedCount(agentIdx: number): Promise<number> {
    const store = new CapabilityStore(getDb());
    const agentId = this.fixture.agentIds[agentIdx];
    const [c0, c1] = await Promise.all([
      store.countInvocations1h(agentId, this.fixture.capIds[0]),
      store.countInvocations1h(agentId, this.fixture.capIds[1]),
    ]);
    return c0 + c1;
  }

  async invoke(
    agentIdx: number,
    sigVersion: number,
    signedHost: number,
    target: number,
  ): Promise<void> {
    const targetHost = HOSTS[target];
    const signHost = HOSTS[signedHost];
    const capName = CAP_NAMES[target];
    const targetCapId = this.fixture.capIds[target];
    if (!targetHost || !signHost || !capName || !targetCapId) {
      throw new Error(`Invalid host index signed=${String(signedHost)} target=${String(target)}`);
    }
    const agentId = this.fixture.agentIds[agentIdx];
    const token = this.fixture.tokens[agentIdx];
    if (!agentId || !token) throw new Error(`Invalid agent index ${String(agentIdx)}`);

    const path = `/capabilities/${capName}/invoke`;
    const body = JSON.stringify({ body: { step: this.now } });
    const timestamp = String(Math.floor(Date.now() / 1000));
    const idempotencyKey = crypto.randomUUID();

    const signature =
      sigVersion === 1
        ? await createLegacyV1Signature({
            method: "POST",
            path,
            tenantId: this.fixture.tenantId,
            agentId,
            timestamp,
            idempotencyKey,
            body,
          })
        : await createProxyAuthorizationSignature(
            {
              method: "POST",
              url: `https://${signHost}${path}`,
              tenantId: this.fixture.tenantId,
              agentId,
              timestamp,
              idempotencyKey,
              body,
            },
            SIGNING_SECRET,
          );

    const authReq = new Request(`https://${targetHost}${path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        host: targetHost,
        "content-type": "application/json",
        "idempotency-key": idempotencyKey,
        "x-steward-request-timestamp": timestamp,
        "x-steward-signature": signature,
      },
      body,
    });

    const authRes = await this.runtime.authRequest(authReq);
    if (!authRes.ok) {
      const authText = await authRes.text();
      if (authText.includes(SECRET_SENTINEL)) {
        this.secretsReturned += 1;
      }
      if (authRes.status === 401 && /signature/i.test(authText)) {
        this.denied += 1;
        this.lastOutcome = "signature_rejected";
        return;
      }
      throw new Error(
        `Unexpected auth response during invoke: status=${String(authRes.status)} trace=${this.traceSource} state=${String(this.stateIndex)}`,
      );
    }

    const authIdentity = (await authRes.json()) as { tenantId: string; agentId: string };
    const invokeReq = new Request(`https://${targetHost}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-replay-verified-tenant": authIdentity.tenantId,
        "x-replay-verified-agent": authIdentity.agentId,
      },
      body,
    });

    this.runtime.setCurrentCall(agentIdx, targetCapId);
    let res: Response;
    try {
      res = await this.runtime.apiRequest(invokeReq);
    } finally {
      this.runtime.setCurrentCall(null, null);
    }

    const resText = await res.text();
    if (resText.includes(SECRET_SENTINEL)) {
      this.secretsReturned += 1;
    }

    if (res.status === 200) {
      this.lastOutcome = "dispatched";
      return;
    }
    if (res.status === 401 && /signature/i.test(resText)) {
      this.denied += 1;
      this.lastOutcome = "signature_rejected";
      return;
    }
    if (res.status === 403) {
      const errorMessage = parseErrorMessage(resText);
      if (errorMessage === "capability not available to agent") {
        this.denied += 1;
        this.lastOutcome = "grant_rejected";
        return;
      }
      if (
        errorMessage !== null &&
        (errorMessage.includes("hourly invoke cap reached") ||
          errorMessage === "capability reservation denied")
      ) {
        this.denied += 1;
        this.lastOutcome = "quota_exhausted";
        return;
      }
    }
    throw new Error(
      `Unexpected proxy response during invoke: status=${String(res.status)} trace=${this.traceSource} state=${String(this.stateIndex)}`,
    );
  }

  async readSecret(agentIdx: number): Promise<void> {
    const agentId = this.fixture.agentIds[agentIdx];
    const token = this.fixture.tokens[agentIdx];
    if (!agentId || !token) throw new Error(`Invalid agent index ${String(agentIdx)}`);

    const host = HOSTS[0];
    const path = `/secrets/${this.fixture.secretId}`;
    const timestamp = String(Math.floor(Date.now() / 1000));
    const idempotencyKey = crypto.randomUUID();
    const signature = await createProxyAuthorizationSignature(
      {
        method: "GET",
        url: `https://${host}${path}`,
        tenantId: this.fixture.tenantId,
        agentId,
        timestamp,
        idempotencyKey,
      },
      SIGNING_SECRET,
    );

    const req = new Request(`https://${host}${path}`, {
      method: "GET",
      headers: {
        authorization: `Bearer ${token}`,
        host,
        "idempotency-key": idempotencyKey,
        "x-steward-request-timestamp": timestamp,
        "x-steward-signature": signature,
      },
    });

    const res = await this.runtime.proxyRequest(req);
    const resText = await res.text();
    if (resText.includes(SECRET_SENTINEL)) {
      this.secretsReturned += 1;
    }
    if (res.status === EXPECTED_READBACK_DENIAL_STATUS) {
      this.denied += 1;
      this.lastOutcome = "readback_denied";
      return;
    }
    throw new Error(
      `Unexpected proxy response during readSecret: status=${String(res.status)} trace=${this.traceSource} state=${String(this.stateIndex)}`,
    );
  }

  async tick(): Promise<void> {
    this.now += 1;
    const remainingTicks = GRANT0_EXPIRY_TICKS - this.now;
    const nextExpiresAt =
      remainingTicks > 0
        ? new Date(Date.now() + remainingTicks * TICK_WINDOW_MS)
        : new Date(Date.now() - TICK_WINDOW_MS);
    await getDb()
      .update(capabilityGrants)
      .set({ expiresAt: nextExpiresAt })
      .where(eq(capabilityGrants.id, this.fixture.grant0Id));
    this.lastOutcome = "tick";
  }
}

function fail(trace: ItfTrace, state: ItfState, detail: string): never {
  throw new ReplayDivergence(
    `[credential_proxy_capability] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
  );
}

async function compare(trace: ItfTrace, state: ItfState, sut: CredentialProxySut): Promise<void> {
  const v = state.vars;
  const eq = (what: string, model: unknown, impl: unknown) => {
    if (model !== impl) fail(trace, state, `${what}: model=${String(model)} impl=${String(impl)}`);
  };
  eq("lastOutcome", asStr(v.lastOutcome, "lastOutcome"), sut.lastOutcome);
  eq("now", asInt(v.now, "now"), sut.now);
  eq("denied", asInt(v.denied, "denied"), sut.denied);
  eq("secretsReturned", asInt(v.secretsReturned, "secretsReturned"), sut.secretsReturned);

  const expiry = asMap(v.grantExpiry, "grantExpiry");
  const used = asMap(v.used, "used");
  const dispatched = asMap(v.dispatched, "dispatched");
  for (const a of AGENTS) {
    eq(`grantExpiry[${String(a)}]`, asInt(expiry.get(a), "grantExpiry[a]"), sut.grantExpiry.get(a));
    eq(
      `dispatched[${String(a)}]`,
      asInt(dispatched.get(a), "dispatched[a]"),
      sut.dispatched.get(a),
    );
    const implUsed = await sut.usedCount(a);
    eq(`used[${String(a)}]`, asInt(used.get(a), "used[a]"), implUsed);
  }
}

/** Replays every step of every trace through real proxy + capability code on in-memory PGLite. */
export async function replayCredentialProxyCapability(
  traces: readonly ItfTrace[],
  mutant: CredentialProxyMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  const runtime = await CredentialProxyRuntime.create();
  let steps = 0;
  const outcomes: Record<string, number> = {};
  try {
    for (const trace of traces) {
      const fixture = await runtime.createTraceFixture();
      const sut = new CredentialProxySut(runtime, fixture, mutant);
      for (const state of trace.states) {
        noteReplayStep("credential_proxy_capability", trace, state);
        sut.setPosition(trace.source, state.index);
        const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
        const int = (n: string) => asInt(nondetPick(state, n), `nondet ${n}`);
        switch (action) {
          case "init":
            break;
          case "invoke":
          case "invokeStep":
            await sut.invoke(int("a"), int("v"), int("sh"), int("th"));
            break;
          case "readSecret":
            await sut.readSecret(int("a"));
            break;
          case "tick":
            await sut.tick();
            break;
          default:
            fail(trace, state, `unknown action '${action}'`);
        }
        await compare(trace, state, sut);
        const normalizedAction = action === "invokeStep" ? "invoke" : action;
        const key = `${normalizedAction}:${sut.lastOutcome}`;
        outcomes[key] = (outcomes[key] ?? 0) + 1;
        steps += 1;
      }
      runtime.setActive(null);
    }
    return { steps, outcomes };
  } finally {
    await runtime.close();
  }
}
