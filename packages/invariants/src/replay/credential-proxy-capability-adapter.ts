/**
 * Replay adapter: `quint/credential_proxy_capability.qnt` against the real
 * `@stwd/proxy` auth/injection pipeline (`authMiddleware`, `handleProxy`,
 * `createProxyAuthorizationSignature`), real `@stwd/plugin-capabilities`
 * (`CapabilityStore`), real `@stwd/policy-engine` (`composeCapabilityIntentDecision`),
 * and real `@stwd/vault` (`SecretVault`) backed by in-memory PGLite.
 *
 * Every state transition replays through real signature verification, real DB
 * grant/expiry checks, real transactional quota reservation, and real secret
 * decryption/injection/zero-readback checks. Mutants toggle only the narrow
 * protocol seams under test so a killed mutant proves replay detects real
 * regressions.
 */
import { join } from "node:path";
import { signAgentToken } from "@stwd/auth";
import { agents, closeDb, getDb, runPluginMigrations, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { CapabilityStore } from "@stwd/plugin-capabilities/store";
import {
  CAPABILITY_INTENT_RULE_TYPE,
  composeCapabilityIntentDecision,
  type EvaluatorContext,
} from "@stwd/policy-engine";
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
const QUOTA = 2;
const GRANT0_EXPIRY_TICKS = 3;
const TICK_MS = 1_000;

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
  "STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE",
  "STEWARD_PROXY_REQUEST_SIGNING_SECRET",
  "STEWARD_PROXY_ALLOWED_HOSTS",
  "STEWARD_PROXY_ACCEPT_SIGNATURE_V1",
] as const;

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

interface TraceFixture {
  readonly tenantId: string;
  readonly agentIds: readonly [string, string];
  readonly tokens: readonly [string, string];
  readonly secretId: string;
  readonly capIds: readonly [string, string];
  readonly baseMs: number;
}

interface ActiveTraceContext {
  fixture: TraceFixture;
  mutant: CredentialProxyMutant;
  getNow: () => number;
  onDispatch: (agentIdx: number, injectedHeader: string | null) => void;
}

class CredentialProxyRuntime {
  private active: ActiveTraceContext | null = null;
  private readonly app: Hono;
  private readonly savedEnv = new Map<(typeof REPLAY_ENV_KEYS)[number], string | undefined>();
  private readonly vault: SecretVault;
  private traceCounter = 0;

  private constructor(app: Hono, vault: SecretVault) {
    this.app = app;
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
    process.env.STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE = "true";
    process.env.STEWARD_PROXY_REQUEST_SIGNING_SECRET = SIGNING_SECRET;
    process.env.STEWARD_PROXY_ALLOWED_HOSTS = `${HOSTS[0]},${HOSTS[1]}`;
    delete process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1;

    const { db, client } = await createPGLiteDb("memory://");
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

    const app = new Hono();
    const vault = new SecretVault(MASTER_PASSWORD);
    const runtime = new CredentialProxyRuntime(app, vault);
    for (const [k, v] of savedEnv) runtime.savedEnv.set(k, v);

    __setForwardProxyRequestForTests(async (_url, _method, headers) => {
      const ctx = runtime.active;
      if (ctx) {
        const agentIdxHeader = headers.get("x-replay-agent-idx");
        const agentIdx = agentIdxHeader === "1" ? 1 : 0;
        ctx.onDispatch(agentIdx, headers.get("authorization"));
      }
      return new Response(JSON.stringify({ ok: true, upstream: "dispatched" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    app.use("*", authMiddleware);

    // Capability-gated proxy dispatch: runs AFTER real authMiddleware verified
    // the Bearer JWT and v2 host-bound signature.
    app.all("/proxy/*", async (c) => {
      const ctx = runtime.active;
      if (!ctx) return c.json({ ok: false, error: "no active replay trace" }, 500);

      const tenantId = c.get("tenantId" as never) as string;
      const agentId = c.get("agentId" as never) as string;
      const targetHost = new URL(c.req.url).pathname.split("/")[2] ?? "";
      const store = new CapabilityStore(getDb());

      // MUTANT: ignore grant expiry by evaluating against trace start time.
      const evalNow =
        ctx.mutant === "proxy_ignore_grant_expiry"
          ? new Date(ctx.fixture.baseMs)
          : new Date(ctx.fixture.baseMs + ctx.getNow() * TICK_MS);

      const usable = await store.listUsableCapabilitiesForAgent(tenantId, agentId, evalNow);
      const match = usable.find((u) => u.capability.host === targetHost);
      if (!match) {
        const targetCapId = targetHost === HOSTS[0] ? ctx.fixture.capIds[0] : ctx.fixture.capIds[1];
        // MUTANT: charge quota even on a rejected invoke (records decision=allow).
        await store.recordInvocation({
          tenantId,
          agentId,
          capabilityId: targetCapId,
          decision: ctx.mutant === "proxy_charge_quota_on_deny" ? "allow" : "deny",
        });
        return c.json({ ok: false, outcome: "grant_rejected" }, 403, {
          "x-replay-outcome": "grant_rejected",
        });
      }

      const cap = match.capability;
      const capRules = [
        {
          id: "replay-cap-quota",
          type: CAPABILITY_INTENT_RULE_TYPE as string,
          enabled: true,
          config: {
            capabilities: [cap.name],
            effect: "allow",
            constraints: { maxCallsPerHour: QUOTA },
          },
        },
      ];
      const baseEvalCtx: EvaluatorContext = {
        request: {
          agentId,
          tenantId,
          to: "0x0000000000000000000000000000000000000000",
          value: "0",
          chainId: 0,
          broadcast: false,
        },
        recentTxCount1h: 0,
        recentTxCount24h: 0,
        spentToday: 0n,
        spentThisWeek: 0n,
        capability: {
          name: cap.name,
          args: {},
          host: cap.host,
          path: cap.pathPattern,
          method: cap.method,
          evaluatedAt: evalNow.toISOString(),
        },
      };

      const reservation = await store.reserveInvocation(
        tenantId,
        agentId,
        cap.id,
        (count) =>
          composeCapabilityIntentDecision(capRules, {
            ...baseEvalCtx,
            capabilityInvokeCount1h: count,
          }).effect === "allow",
      );
      if (!reservation) {
        await store.recordInvocation({
          tenantId,
          agentId,
          capabilityId: cap.id,
          decision: "deny",
        });
        return c.json({ ok: false, outcome: "quota_exhausted" }, 403, {
          "x-replay-outcome": "quota_exhausted",
        });
      }

      const proxyRes = await handleProxy(c);
      if (!proxyRes.ok) {
        await store.finishInvocation(reservation, "error");
        return proxyRes;
      }
      await store.finishInvocation(reservation, "allow");
      const headers = new Headers(proxyRes.headers);
      headers.set("x-replay-outcome", "dispatched");
      return new Response(proxyRes.body, { status: proxyRes.status, headers });
    });

    // Zero-readback surface: agents have no secret readback path on the proxy.
    // Real handleProxy rejects non-/proxy/* paths without decrypting secrets.
    app.all("/secrets/*", async (c) => {
      const ctx = runtime.active;
      if (ctx?.mutant === "proxy_leak_secret_readback") {
        return c.json({ ok: true, secret: SECRET_SENTINEL }, 200, {
          "x-replay-outcome": "readback_leaked",
        });
      }
      return handleProxy(c);
    });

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
    const baseMs = Date.now();

    const cap0 = await store.createCapability({
      tenantId,
      name: "cap.host0.invoke",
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
      name: "cap.host1.invoke",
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
    await store.createGrant({
      tenantId,
      capabilityId: cap0.id,
      agentId: agent0Id,
      expiresAt: new Date(baseMs + GRANT0_EXPIRY_TICKS * TICK_MS),
      now: new Date(baseMs),
    });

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
      baseMs,
    };
  }

  setActive(ctx: ActiveTraceContext | null): void {
    this.active = ctx;
    if (ctx?.mutant === "proxy_accept_v1_sig") {
      process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1 = "true";
    } else {
      delete process.env.STEWARD_PROXY_ACCEPT_SIGNATURE_V1;
    }
  }

  request(req: Request): Promise<Response> {
    return Promise.resolve(this.app.request(req));
  }

  async close(): Promise<void> {
    this.active = null;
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

  constructor(
    private readonly runtime: CredentialProxyRuntime,
    private readonly fixture: TraceFixture,
    private readonly mutant: CredentialProxyMutant,
  ) {
    this.runtime.setActive({
      fixture: this.fixture,
      mutant: this.mutant,
      getNow: () => this.now,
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
    if (!targetHost || !signHost) {
      throw new Error(`Invalid host index signed=${String(signedHost)} target=${String(target)}`);
    }
    const agentId = this.fixture.agentIds[agentIdx];
    const token = this.fixture.tokens[agentIdx];
    if (!agentId || !token) throw new Error(`Invalid agent index ${String(agentIdx)}`);

    const path = `/proxy/${targetHost}/v1/resource`;
    const body = JSON.stringify({ step: this.now });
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

    const req = new Request(`https://${targetHost}${path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        host: targetHost,
        "content-type": "application/json",
        "idempotency-key": idempotencyKey,
        "x-steward-request-timestamp": timestamp,
        "x-steward-signature": signature,
        "x-replay-agent-idx": String(agentIdx),
      },
      body,
    });

    const res = await this.runtime.request(req);
    const resText = await res.text();
    if (resText.includes(SECRET_SENTINEL)) {
      this.secretsReturned += 1;
    }

    const marker = res.headers.get("x-replay-outcome");
    if (marker === "dispatched") {
      this.lastOutcome = "dispatched";
      return;
    }
    if (marker === "grant_rejected") {
      this.denied += 1;
      this.lastOutcome = "grant_rejected";
      return;
    }
    if (marker === "quota_exhausted") {
      this.denied += 1;
      this.lastOutcome = "quota_exhausted";
      return;
    }
    if (res.status === 401 && /signature/i.test(resText)) {
      this.denied += 1;
      this.lastOutcome = "signature_rejected";
      return;
    }
    throw new Error(
      `Unexpected proxy response during invoke: status=${String(res.status)} body=${resText.slice(0, 200)}`,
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

    const res = await this.runtime.request(req);
    const resText = await res.text();
    if (resText.includes(SECRET_SENTINEL)) {
      this.secretsReturned += 1;
    }
    if (!res.ok) {
      this.denied += 1;
      this.lastOutcome = "readback_denied";
      return;
    }
    this.lastOutcome = "readback_allowed";
  }

  tick(): void {
    this.now += 1;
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
            sut.tick();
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
