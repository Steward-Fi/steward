/**
 * invoke-e2e.test.ts - the FULL arc, end to end, in-process:
 *
 *   agent -> invoke route -> policy default-deny -> @stwd/proxy-client ->
 *   REAL @stwd/proxy (auth + route-match + decrypt + inject + scrub) -> stub upstream
 *
 * we DO NOT hit real GitHub. the proxy's outbound forwarder is replaced via the
 * shipped `__setForwardProxyRequestForTests` hook (same pattern as the #149
 * proxy-client e2e), so we assert:
 *   1. an ALLOWED invoke forwards to the proxy with the seeded PAT injected as the
 *      upstream Authorization header, and the PAT is NEVER visible to the agent
 *      caller (the agent only ever sent the invoke body; the plugin minted the
 *      api:proxy token server-side; the credential lives only on the OUTBOUND
 *      proxy->upstream request). an invocation row (decision=allow) is recorded.
 *   2. a wrong argEquals value => 403 (never forwards).
 *   3. an ungranted capability => 403.
 *   4. a require-approval capability => 202 + queued (invocation decision=approval).
 *   5. maxCallsPerHour=1 => the second invoke is denied.
 *
 * the invoke route builds its own StewardProxyClient using globalThis.fetch; we
 * override globalThis.fetch for the test to dispatch the proxy URL into the
 * in-process proxy Hono app (so the ENTIRE shipping client + proxy codepath runs,
 * only the network is stubbed).
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it, setDefaultTimeout } from "bun:test";
import type { LookupAddress, LookupAllOptions, LookupOneOptions, LookupOptions } from "node:dns";
import { fileURLToPath } from "node:url";
import { agents, closeDb, eq, getDb, runPluginMigrations, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import type { AppVariables, PolicyRule } from "@stwd/shared";
import { SecretVault } from "@stwd/vault";
import { migrate as pgliteMigrate } from "drizzle-orm/pglite/migrator";
import { Hono } from "hono";
import type { StewardAppContext } from "../context";
import { createInvokeRoutes } from "../invoke";
import { capabilityInvocations } from "../schema";
import { CapabilityStore } from "../store";

setDefaultTimeout(30000);

const MASTER_PASSWORD = "cap-invoke-e2e-master-password";
const SIGNING_SECRET = "cap-invoke-e2e-signing-secret-with-enough-bytes";
const FAKE_PAT = "ghp_test_e2e_do_not_use_0123456789abcdef";
const FAKE_OPENAI_KEY = "sk-test-openai-e2e-do-not-use-0123456789abcdef";
const STEWARD_TOKEN_SENTINEL = "steward-agent-token-sentinel-never-upstream";
const PROXY_URL = "https://proxy.cap-e2e.test";
const MIGRATIONS_FOLDER = fileURLToPath(new URL("../../drizzle", import.meta.url));
const TEST_ENV_KEYS = [
  "NODE_ENV",
  "STEWARD_KDF_SALT",
  "REDIS_REQUIRED",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE",
  "STEWARD_PROXY_REQUEST_SIGNING_SECRET",
  "STEWARD_PROXY_ALLOWED_HOSTS",
  "STEWARD_PROXY_DEV_MODE",
  "STEWARD_PROXY_URL",
] as const;
const originalEnv = new Map<(typeof TEST_ENV_KEYS)[number], string | undefined>();

let authMiddleware: typeof import("@stwd/proxy/src/middleware/auth")["authMiddleware"];
let handleProxy: typeof import("@stwd/proxy/src/handlers/proxy")["handleProxy"];
let setForwardProxyRequestForTests: typeof import("@stwd/proxy/src/handlers/proxy")["__setForwardProxyRequestForTests"];
let setResolveProxyHostForTests: typeof import("@stwd/proxy/src/handlers/proxy")["__setResolveProxyHostForTests"];
let setCheckProxyRateLimitForTests: typeof import("@stwd/proxy/src/handlers/proxy")["__setCheckProxyRateLimitForTests"];
let resetProxyHandlerTestHooksForTests: typeof import("@stwd/proxy/src/handlers/proxy")["__resetProxyHandlerTestHooksForTests"];

interface ForwardedCapture {
  url: string;
  method: string;
  headers: Headers;
  bodyText: string | null;
}
let lastForwarded: ForwardedCapture | null = null;
let proxyApp: Hono | null = null;
let proxyRateLimitChecks = 0;
const realFetch = globalThis.fetch;

// the policy set the injected getPolicySet returns for the current test.
let currentPolicySet: PolicyRule[] = [];

function capRule(
  id: string,
  effect: "allow" | "deny" | "require-approval",
  constraints?: Record<string, unknown>,
  capabilities: string[] = ["github.pr.comment"],
): PolicyRule {
  return {
    id,
    type: "capability-intent" as unknown as PolicyRule["type"],
    enabled: true,
    config: {
      capabilities,
      effect,
      ...(constraints ? { constraints } : {}),
    },
  };
}

function publicLookupFixture(host: string, options: LookupAllOptions): Promise<LookupAddress[]>;
function publicLookupFixture(
  host: string,
  options?: number | LookupOneOptions,
): Promise<LookupAddress>;
function publicLookupFixture(
  host: string,
  options: LookupOptions,
): Promise<LookupAddress | LookupAddress[]>;
async function publicLookupFixture(_host: string, options?: number | LookupOptions) {
  const record = { address: "93.184.216.34", family: 4 };
  return typeof options === "object" && options.all ? [record] : record;
}

beforeAll(async () => {
  for (const key of TEST_ENV_KEYS) originalEnv.set(key, process.env[key]);
  process.env.NODE_ENV = "test";
  process.env.STEWARD_KDF_SALT = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  process.env.REDIS_REQUIRED = "false";
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = MASTER_PASSWORD;
  process.env.STEWARD_JWT_SECRET = "cap-invoke-e2e-jwt-secret-with-enough-bytes-0123456789";
  // This hermetic in-process fixture deliberately uses the explicit dev-only
  // replay/rate stores. Production still requires shared Redis and fails closed.
  process.env.STEWARD_PROXY_DEV_MODE = "true";
  process.env.STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE = "true";
  process.env.STEWARD_PROXY_REQUEST_SIGNING_SECRET = SIGNING_SECRET;
  process.env.STEWARD_PROXY_ALLOWED_HOSTS = "api.github.com,api.openai.com";
  process.env.STEWARD_PROXY_DEV_MODE = "true";
  // the invoke route reads these to build its proxy client (fail-closed if absent).
  process.env.STEWARD_PROXY_URL = PROXY_URL;

  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  // apply the plugin's own migrations (capabilities + grants + invocations).
  await runPluginMigrations(
    { id: "capabilities", migrationsFolder: MIGRATIONS_FOLDER },
    { db, client, useAdvisoryLock: false, migrateFn: pgliteMigrate as never },
  );

  ({ authMiddleware } = await import("@stwd/proxy/src/middleware/auth"));
  ({
    handleProxy,
    __setForwardProxyRequestForTests: setForwardProxyRequestForTests,
    __setResolveProxyHostForTests: setResolveProxyHostForTests,
    __setCheckProxyRateLimitForTests: setCheckProxyRateLimitForTests,
    __resetProxyHandlerTestHooksForTests: resetProxyHandlerTestHooksForTests,
  } = await import("@stwd/proxy/src/handlers/proxy"));

  // deterministic public ip so route-match -> decrypt -> inject -> forward runs
  // with no external network (mirrors the #149 e2e).
  setResolveProxyHostForTests(publicLookupFixture);
  setCheckProxyRateLimitForTests(async () => {
    proxyRateLimitChecks += 1;
    return { allowed: true, remaining: 1, resetMs: 0 };
  });
  setForwardProxyRequestForTests(async (url, method, headers, body) => {
    const bodyText = body ? await new Response(body).text() : null;
    lastForwarded = { url: url.toString(), method, headers, bodyText };
    if (url.hostname === "api.openai.com") {
      return new Response(
        JSON.stringify({
          id: "chatcmpl-test",
          object: "chat.completion",
          choices: [
            { index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ id: 12345, body: "ok" }), {
      status: 201,
      headers: { "content-type": "application/json" },
    });
  });

  // real proxy app, in-process.
  proxyApp = new Hono();
  proxyApp.use("*", authMiddleware);
  proxyApp.all("*", handleProxy);

  // override globalThis.fetch: route the proxy URL into the in-process proxy app;
  // everything else uses the real fetch.
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.startsWith(PROXY_URL) && proxyApp) {
      return proxyApp.request(url, init as RequestInit);
    }
    return realFetch(input as RequestInfo, init);
  }) as typeof fetch;
});

afterAll(async () => {
  globalThis.fetch = realFetch;
  try {
    resetProxyHandlerTestHooksForTests?.();
  } finally {
    try {
      await closeDb().catch(() => {});
    } finally {
      for (const key of TEST_ENV_KEYS) {
        const original = originalEnv.get(key);
        if (original === undefined) delete process.env[key];
        else process.env[key] = original;
      }
      originalEnv.clear();
    }
  }
});

let tenantId: string;
let agentId: string;

async function seedTenantAgent(): Promise<void> {
  tenantId = `tenant-cap-e2e-${crypto.randomUUID()}`;
  agentId = `agent-cap-e2e-${crypto.randomUUID()}`;
  await getDb()
    .insert(tenants)
    .values({ id: tenantId, name: tenantId, apiKeyHash: `hash-${tenantId}` });
  await getDb()
    .insert(agents)
    .values({ id: agentId, tenantId, name: agentId, walletAddress: `0x${"2".repeat(40)}` });
}

/** create the secret (real, encrypts the PAT), the capability, and the grant. */
async function seedCapability(): Promise<string> {
  const vault = new SecretVault(MASTER_PASSWORD);
  const secret = await vault.createSecret(tenantId, "gh-pat", FAKE_PAT);
  const store = new CapabilityStore(getDb());
  const cap = await store.createCapability({
    tenantId,
    name: "github.pr.comment",
    spec: {
      secretId: secret.id,
      host: "api.github.com",
      pathPattern: "/repos/acme/app/issues/1/comments",
      method: "POST",
      injectAs: "header",
      injectKey: "authorization",
      injectFormat: "Bearer {value}",
    },
    constraints: {},
    enabled: true,
  });
  await store.createGrant({ tenantId, capabilityId: cap.id, agentId, expiresAt: null });
  return cap.id;
}

function buildCtx(): StewardAppContext {
  return {
    db: getDb(),
    vault: {} as never,
    policyEngine: {} as never,
    priceOracle: {} as never,
    async ensureAgentForTenant() {
      return undefined;
    },
    async getPolicySet() {
      return currentPolicySet;
    },
    async safeJsonParse<T>(c: { req: { json(): Promise<unknown> } }): Promise<T | null> {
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
    async getAgentTokenStatus() {
      return null;
    },
    getRedisClient() {
      return null;
    },
    async requireAgentJwt() {},
    async requireCapabilityAgentJwt() {},
    async operatorAuth() {},
    async tenantAuth() {},
  } as unknown as StewardAppContext;
}

/** the invoke app (test mw stamps the agent-token context). */
function buildInvokeApp(auth = true): Hono<{ Variables: AppVariables }> {
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    if (auth) {
      c.set("tenantId", tenantId);
      c.set("agentScope", agentId);
      c.set("authType", "agent-token" as never);
    }
    await next();
  });
  app.route("/capabilities", createInvokeRoutes(buildCtx()));
  return app;
}

async function seedOpenAIChatCapability(opts?: { grant?: boolean }): Promise<string> {
  const vault = new SecretVault(MASTER_PASSWORD);
  const secret = await vault.createSecret(tenantId, "openai-key", FAKE_OPENAI_KEY);
  const store = new CapabilityStore(getDb());
  const cap = await store.createCapability({
    tenantId,
    name: "openai.chat",
    spec: {
      secretId: secret.id,
      host: "api.openai.com",
      pathPattern: "/v1/chat/completions",
      method: "POST",
      injectAs: "header",
      injectKey: "authorization",
      injectFormat: "Bearer {value}",
    },
    constraints: {},
    enabled: true,
  });
  if (opts?.grant !== false) {
    await store.createGrant({ tenantId, capabilityId: cap.id, agentId, expiresAt: null });
  }
  return cap.id;
}

async function agentInvocations(capabilityId: string) {
  const rows = await getDb()
    .select()
    .from(capabilityInvocations)
    .where(eq(capabilityInvocations.agentId, agentId));
  return rows.filter((r: { capabilityId: string | null }) => r.capabilityId === capabilityId);
}

beforeEach(async () => {
  await seedTenantAgent();
  currentPolicySet = [];
  lastForwarded = null;
  proxyRateLimitChecks = 0;
});

describe("invoke e2e: full arc through the real proxy", () => {
  it("allowed invoke forwards with the PAT injected, never visible to the agent, records allow", async () => {
    const capId = await seedCapability();
    currentPolicySet = [capRule("r1", "allow", { argEquals: { repo: "acme/app" } })];
    const app = buildInvokeApp();

    const res = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ args: { repo: "acme/app" }, body: { body: "LGTM" } }),
    });

    // upstream 201 passed through.
    expect(res.status).toBe(201);
    const passthrough = await res.text();
    // the passthrough body never contains the PAT.
    expect(passthrough).not.toContain(FAKE_PAT);

    // the proxy forwarded to the real upstream URL with the PAT injected.
    expect(lastForwarded).not.toBeNull();
    expect(lastForwarded?.url).toBe("https://api.github.com/repos/acme/app/issues/1/comments");
    expect(lastForwarded?.headers.get("authorization")).toBe(`Bearer ${FAKE_PAT}`);

    // the agent-facing request/response never carried the PAT.
    const rows = await agentInvocations(capId);
    expect(rows.length).toBe(1);
    expect(rows[0].decision).toBe("allow");
  });

  it("wrong argEquals => 403, never forwards", async () => {
    await seedCapability();
    currentPolicySet = [capRule("r1", "allow", { argEquals: { repo: "acme/app" } })];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ args: { repo: "evil/app" }, body: { body: "x" } }),
    });
    expect(res.status).toBe(403);
    expect(lastForwarded).toBeNull();
    // the internal gate marker must never leak on the envelope route either.
    expect(res.headers.get("x-steward-cap-gate")).toBeNull();
  });

  // ROUND-2 P0 (full arc): a GOVERNING capability-intent rule whose evaluation
  // throws an unprintable value (throwing toString/valueOf/Symbol.toPrimitive)
  // used to escape the composer's catch as a raw exception => HTTP 500. End to
  // end it must fail closed: 403, NEVER a 500, and NEVER forward to the proxy
  // (no credential injection on a gate failure).
  it("P0: governing rule throws an UNPRINTABLE value => 403 (NOT 500), never forwards", async () => {
    await seedCapability();
    const hostile = {
      toString() {
        throw new Error("toString throws");
      },
      valueOf() {
        throw new Error("valueOf throws");
      },
      [Symbol.toPrimitive]() {
        throw new Error("toPrimitive throws");
      },
    };
    const hostileConfig: Record<string, unknown> = {
      capabilities: ["github.pr.comment"],
      effect: "allow",
    };
    Object.defineProperty(hostileConfig, "constraints", {
      enumerable: true,
      configurable: true,
      get() {
        throw hostile;
      },
    });
    currentPolicySet = [
      {
        id: "hostile-throw-e2e",
        type: "capability-intent" as unknown as PolicyRule["type"],
        enabled: true,
        config: hostileConfig as unknown as Record<string, unknown>,
      },
    ];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(403);
    expect(res.status).not.toBe(500);
    // fail-closed: the credential must never have been injected/forwarded.
    expect(lastForwarded).toBeNull();
  });

  it("ungranted capability => 403", async () => {
    // seed a capability but NO grant for this agent.
    const vault = new SecretVault(MASTER_PASSWORD);
    const secret = await vault.createSecret(tenantId, "gh-pat2", FAKE_PAT);
    const store = new CapabilityStore(getDb());
    await store.createCapability({
      tenantId,
      name: "github.pr.comment",
      spec: {
        secretId: secret.id,
        host: "api.github.com",
        pathPattern: "/repos/acme/app/issues/1/comments",
        method: "POST",
        injectAs: "header",
        injectKey: "authorization",
        injectFormat: "Bearer {value}",
      },
      constraints: {},
      enabled: true,
    });
    currentPolicySet = [capRule("r1", "allow")];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(403);
    expect(lastForwarded).toBeNull();
  });

  it("require-approval capability => 202 + queued", async () => {
    const capId = await seedCapability();
    currentPolicySet = [capRule("r1", "require-approval")];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(202);
    const body = (await res.json()) as {
      ok: boolean;
      data: { approvalId: string; status: string };
    };
    expect(body.data.status).toBe("pending");
    const rows = await agentInvocations(capId);
    expect(rows.length).toBe(1);
    expect(rows[0].decision).toBe("approval");
    expect(lastForwarded).toBeNull();
  });

  it("reserves exactly two dispatch slots for six concurrent fixture calls", async () => {
    const capabilityId = await seedCapability();
    const store = new CapabilityStore(getDb());
    for (const decision of ["deny", "approval"] as const) {
      await store.recordInvocation({ tenantId, agentId, capabilityId, decision });
    }
    currentPolicySet = [capRule("r1", "allow", { maxCallsPerHour: 2 })];
    const app = buildInvokeApp();
    const results = await Promise.all(
      Array.from({ length: 6 }, () =>
        app.request("/capabilities/github.pr.comment/invoke", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        }),
      ),
    );
    expect(results.filter((r) => r.status === 201)).toHaveLength(2);
    expect(results.filter((r) => r.status === 403)).toHaveLength(4);
    expect(proxyRateLimitChecks).toBe(2);
  });

  it("counts unfinished reservations, releases a denied reservation, and charges dispatched errors", async () => {
    const capabilityId = await seedCapability();
    const store = new CapabilityStore(getDb());
    const reserve = () =>
      store.reserveInvocation(tenantId, agentId, capabilityId, (count) => count < 1);
    const reservations = await Promise.all([reserve(), reserve(), reserve()]);
    const active = reservations.filter((id): id is string => id !== null);
    expect(active).toHaveLength(1);
    await store.finishInvocation(active[0], "deny");
    const next = await reserve();
    expect(next).not.toBeNull();
    await store.finishInvocation(next!, "dispatch_error");
    expect(await reserve()).toBeNull();
  });

  it("maxCallsPerHour=1 => second invoke denied", async () => {
    const capId = await seedCapability();
    currentPolicySet = [capRule("r1", "allow", { maxCallsPerHour: 1 })];
    const app = buildInvokeApp();

    const first = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ body: { body: "one" } }),
    });
    // first invoke: count 0 < 1 => forwards (upstream 201).
    expect(first.status).toBe(201);
    expect(proxyRateLimitChecks).toBe(1);

    const second = await app.request("/capabilities/github.pr.comment/invoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ body: { body: "two" } }),
    });
    // second invoke: count 1 >= 1 => rate constraint denies the allow => 403.
    expect(second.status).toBe(403);
    expect(proxyRateLimitChecks).toBe(1);

    const rows = await agentInvocations(capId);
    expect(rows.filter((r) => r.decision === "allow").length).toBe(1);
    expect(rows.filter((r) => r.decision === "deny").length).toBe(1);
  });
});

describe("OpenAI-compatible capability adapter", () => {
  it("chat completions forwards via proxy and returns upstream JSON directly", async () => {
    const capId = await seedOpenAIChatCapability();
    currentPolicySet = [capRule("r-openai", "allow", undefined, ["openai.chat"])];
    const app = buildInvokeApp();

    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${STEWARD_TOKEN_SENTINEL}`,
      },
      body: JSON.stringify({
        model: "gpt-test",
        messages: [{ role: "user", content: "ping" }],
      }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as { id: string; object: string; ok?: boolean };
    expect(body.id).toBe("chatcmpl-test");
    expect(body.object).toBe("chat.completion");
    expect(body.ok).toBeUndefined();

    expect(lastForwarded).not.toBeNull();
    expect(lastForwarded?.url).toBe("https://api.openai.com/v1/chat/completions");
    expect(lastForwarded?.method).toBe("POST");
    expect(lastForwarded?.headers.get("authorization")).toBe(`Bearer ${FAKE_OPENAI_KEY}`);
    expect(lastForwarded?.headers.get("authorization")).not.toContain(STEWARD_TOKEN_SENTINEL);
    expect(lastForwarded?.bodyText).toContain("gpt-test");

    const rows = await agentInvocations(capId);
    expect(rows.length).toBe(1);
    expect(rows[0].decision).toBe("allow");
  });

  it("argEquals on model gates the adapter: matching model allowed, other model denied", async () => {
    const capId = await seedOpenAIChatCapability();
    currentPolicySet = [
      capRule("r-openai", "allow", { argEquals: { model: "gpt-allowed" } }, ["openai.chat"]),
    ];
    const app = buildInvokeApp();

    const okRes = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-allowed", messages: [{ role: "user", content: "hi" }] }),
    });
    expect(okRes.status).toBe(200);

    const denyRes = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-forbidden", messages: [{ role: "user", content: "hi" }] }),
    });
    expect(denyRes.status).toBe(403);
    const denyBody = (await denyRes.json()) as { error?: { type?: string } };
    expect(denyBody.error?.type).toBe("permission_error");

    const rows = await agentInvocations(capId);
    expect(rows.filter((r) => r.decision === "allow").length).toBe(1);
    expect(rows.filter((r) => r.decision === "deny").length).toBe(1);
  });

  it("stream:true is rejected at the adapter with an OpenAI-error (proxy blocks streaming after credential injection)", async () => {
    const capId = await seedOpenAIChatCapability();
    currentPolicySet = [capRule("r-openai", "allow", undefined, ["openai.chat"])];
    const app = buildInvokeApp();

    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${STEWARD_TOKEN_SENTINEL}`,
      },
      body: JSON.stringify({
        model: "gpt-test",
        stream: true,
        messages: [{ role: "user", content: "ping" }],
      }),
    });

    // The credential-injection proxy fails closed on streaming responses; the
    // adapter rejects stream:true up front with a clean, SDK-parseable error and
    // never forwards.
    expect(res.status).toBe(400);
    const body = (await res.json()) as {
      error?: { message?: string; type?: string };
      ok?: boolean;
    };
    expect(body.ok).toBeUndefined();
    expect(body.error?.type).toBe("invalid_request_error");
    expect(body.error?.message).toContain("streaming");
    expect(lastForwarded).toBeNull();

    // no invocation recorded: the guard runs before the policy/proxy path.
    const rows = await agentInvocations(capId);
    expect(rows.length).toBe(0);
  });

  it("missing grant => 403 and no proxy forward", async () => {
    await seedOpenAIChatCapability({ grant: false });
    currentPolicySet = [capRule("r-openai", "allow", undefined, ["openai.chat"])];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [] }),
    });
    expect(res.status).toBe(403);
    expect(lastForwarded).toBeNull();
  });

  it("no matching allow => 403 default-deny in OpenAI-error shape", async () => {
    await seedOpenAIChatCapability();
    currentPolicySet = [];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [] }),
    });
    expect(res.status).toBe(403);
    expect(lastForwarded).toBeNull();
    // OpenAI-SDK-parseable error shape (not the Steward {ok:false} wrapper).
    const body = (await res.json()) as {
      error?: { message?: string; type?: string };
      ok?: boolean;
    };
    expect(body.ok).toBeUndefined();
    expect(typeof body.error?.message).toBe("string");
    expect(body.error?.type).toBe("permission_error");
    // the internal gate marker must not leak to the client.
    expect(res.headers.get("x-steward-cap-gate")).toBeNull();
  });

  it("unauthenticated adapter request => 401 in OpenAI-error shape", async () => {
    await seedOpenAIChatCapability();
    currentPolicySet = [capRule("r-openai", "allow", undefined, ["openai.chat"])];
    const app = buildInvokeApp(false);
    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [] }),
    });
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error?: { message?: string; type?: string } };
    expect(typeof body.error?.message).toBe("string");
    expect(body.error?.type).toBe("invalid_request_error");
    expect(lastForwarded).toBeNull();
  });

  it("require-approval => 202 and no proxy forward", async () => {
    const capId = await seedOpenAIChatCapability();
    currentPolicySet = [capRule("r-openai", "require-approval", undefined, ["openai.chat"])];
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [] }),
    });
    expect(res.status).toBe(202);
    expect(lastForwarded).toBeNull();
    const rows = await agentInvocations(capId);
    expect(rows.length).toBe(1);
    expect(rows[0].decision).toBe("approval");
  });

  it("maxCallsPerHour=1 denies the second adapter request", async () => {
    const capId = await seedOpenAIChatCapability();
    currentPolicySet = [capRule("r-openai", "allow", { maxCallsPerHour: 1 }, ["openai.chat"])];
    const app = buildInvokeApp();

    const first = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [{ role: "user", content: "one" }] }),
    });
    expect(first.status).toBe(200);
    expect(proxyRateLimitChecks).toBe(1);

    const second = await app.request("/capabilities/openai.chat/openai/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-test", messages: [{ role: "user", content: "two" }] }),
    });
    expect(second.status).toBe(403);
    expect(proxyRateLimitChecks).toBe(1);

    const rows = await agentInvocations(capId);
    expect(rows.filter((r) => r.decision === "allow").length).toBe(1);
    expect(rows.filter((r) => r.decision === "deny").length).toBe(1);
  });

  it("models list requires agent auth + active grant and does not use proxy env or secret", async () => {
    await seedOpenAIChatCapability();
    const originalProxyUrl = process.env.STEWARD_PROXY_URL;
    delete process.env.STEWARD_PROXY_URL;
    try {
      const authed = buildInvokeApp();
      const res = await authed.request("/capabilities/openai.chat/openai/v1/models", {
        method: "GET",
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ object: "list", data: [] });
      expect(lastForwarded).toBeNull();

      const unauthed = buildInvokeApp(false);
      const noAuth = await unauthed.request("/capabilities/openai.chat/openai/v1/models", {
        method: "GET",
      });
      expect(noAuth.status).toBe(401);
    } finally {
      process.env.STEWARD_PROXY_URL = originalProxyUrl;
    }
  });

  it("models list fails closed without an active grant", async () => {
    await seedOpenAIChatCapability({ grant: false });
    const app = buildInvokeApp();
    const res = await app.request("/capabilities/openai.chat/openai/v1/models", { method: "GET" });
    expect(res.status).toBe(403);
  });
});
