/**
 * Live governed dispatch E2E over real loopback HTTP.
 *
 *   API app  --POST /v2/provider-actions/:id/execute-->  handlePostExecute
 *            --signed HTTP POST (loopback Bun.serve)-->  proxy /internal/governed-executions/dispatch
 *            --> dispatchGovernedExecution --> handleProxy (decrypt + inject)
 *            --> terminal forwarder --> loopback upstream Bun.serve that ECHOES
 *                the injected credential in both its body and a header.
 *
 * Proves: half-configured dispatcher fails closed before any state change; the
 * happy path reaches `succeeded` with ZERO credential readback in the API
 * response, the proxy response, or audit storage; replay never re-dispatches;
 * a disabled provider account fails closed at the dispatch boundary.
 *
 * Only the terminal network hop is redirected (public-DNS vetting would refuse
 * a loopback upstream). Every authority check runs for real.
 */

import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  setDefaultTimeout,
} from "bun:test";
import { signAccessToken } from "@stwd/auth";
import {
  closeDb,
  executionAuthorizationNonces,
  getDb,
  providerAccounts,
  secretRoutes,
  secrets,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { buildGithubAction } from "@stwd/provider-github";
import { KeyStore } from "@stwd/vault";
import { and, eq, sql } from "drizzle-orm";
import type { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(120_000);

type ProxyMod = typeof import("@stwd/proxy/src/handlers/proxy");
type Fixture = typeof import("./provider-approval-fixture");
type CaseFixture = typeof import("./provider-case-fixture");

const MASTER = process.env.STEWARD_MASTER_PASSWORD ?? "steward-api-test-suite-master-password";
const CREDENTIAL = "ghp_LIVE_DISPATCH_canary_never_leaks_0123456789ABCD";
const DISPATCH_SECRET = "live-dispatch-hmac-secret-0123456789abcdef";
const ENV_KEYS = ["STEWARD_PROXY_DISPATCH_URL", "STEWARD_PROXY_DISPATCH_SECRET"] as const;

let app: Hono<{ Variables: AppVariables }>;
let proxyMod: ProxyMod;
let F: Fixture["F"];
let principal: Fixture["principal"];
let seedCaseFixture: CaseFixture["seedCaseFixture"];
let wipeCase: CaseFixture["wipeCase"];
let providerActionService: typeof import("../services/provider-action-service")["providerActionService"];

let proxyServer: ReturnType<typeof Bun.serve>;
let upstreamServer: ReturnType<typeof Bun.serve>;
let proxyBaseUrl: string;
let upstreamHits: Array<{ method: string; path: string; credentialPresent: boolean }> = [];
let proxyResponses: Array<{ status: number; headers: string; body: string }> = [];
// "none": normal provider success, no reflection.
// "body" / "header+body": a hostile upstream reflects the injected credential;
// the proxy must refuse the response (fail closed) with zero readback.
let echoMode: "none" | "body" | "header+body" = "none";
const savedEnv: Record<string, string | undefined> = {};

function encryptCredential(tenantId: string, name: string, value: string) {
  const ks = new KeyStore(MASTER, undefined, "secret-vault");
  const e = ks.encrypt(value, { tenantId, name, version: 1 });
  return { ciphertext: e.ciphertext, iv: e.iv, authTag: e.tag, salt: e.salt };
}

async function enableGovernedRoute(operationId: string): Promise<void> {
  const db = getDb();
  await db
    .update(secrets)
    .set({ name: "github", ...encryptCredential(F.TENANT, "github", CREDENTIAL) })
    .where(and(eq(secrets.id, F.SECRET), eq(secrets.tenantId, F.TENANT)));
  await db
    .update(secretRoutes)
    .set({ authorityMode: "governed_v2", providerOperationId: operationId, agentId: F.AGENT })
    .where(eq(secretRoutes.id, F.ROUTE));
  await db.execute(sql`UPDATE secret_routes SET authority_revision = 1 WHERE id = ${F.ROUTE}`);
}

async function writeOperationId(): Promise<string> {
  const [op] = await getDb()
    .select({ id: sql<string>`id` })
    .from(sql`provider_operations`)
    .where(sql`tenant_id = ${F.TENANT} AND operation_key = ${F.OP_KEY}`)
    .limit(1);
  return op.id;
}

function idem(seed: string): string {
  return `sha256:${Buffer.from(seed.padEnd(32, "0")).toString("hex").slice(0, 64)}`;
}

async function createWriteAction(seed: string) {
  const now = new Date();
  const out = await providerActionService.createProviderAction({
    principal: principal(),
    workspaceId: F.WORKSPACE,
    providerAccountId: F.ACCOUNT,
    operationKey: F.OP_KEY,
    build: buildGithubAction(F.OP_KEY, {
      owner: "steward-sandbox",
      repo: "hello",
      pullNumber: 1,
      body: "live governed comment",
    }),
    idempotencyKeyHash: idem(seed),
    requestedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 300_000).toISOString(),
    nonce: seed.padEnd(32, "N").slice(0, 32),
    requestId: null,
  });
  if (out.kind !== "approval_required") throw new Error(`expected approval_required: ${out.kind}`);
  return out;
}

async function humanToken(userId: string) {
  return signAccessToken(
    {
      address: `0xuser-${userId.slice(0, 6)}`,
      tenantId: F.TENANT,
      userId,
      mfaVerifiedAt: Date.now(),
    } as never,
    "10m",
  );
}

async function approveViaRoute(intentId: string, requestHash: string, actionDigest: string) {
  const res = await app.request(`/v2/provider-actions/${intentId}/approval`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${await humanToken(F.APPROVER)}`,
      "content-type": "application/json",
      "x-steward-tenant": F.TENANT,
    },
    body: JSON.stringify({
      decision: "approve",
      expectedVersion: 1,
      expectedRequestHash: requestHash,
      expectedActionDigest: actionDigest,
      idempotencyKey: `approve-${intentId.slice(0, 12)}`,
    }),
  });
  expect(res.status).toBe(200);
}

async function executeViaRoute(intentId: string) {
  const res = await app.request(`/v2/provider-actions/${intentId}/execute`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${await humanToken(F.APPROVER)}`,
      "x-steward-tenant": F.TENANT,
    },
  });
  const text = await res.text();
  const headers = JSON.stringify([...res.headers.entries()]);
  return { status: res.status, text, headers, json: JSON.parse(text) as Record<string, unknown> };
}

async function bindingStatus(intentId: string): Promise<string | null> {
  const rows = await getDb().execute(
    sql`SELECT status FROM provider_action_bindings WHERE intent_id = ${intentId} LIMIT 1`,
  );
  const r = (rows as unknown as { rows?: Array<{ status: string }> }).rows ?? (rows as never);
  return (r as Array<{ status: string }>)[0]?.status ?? null;
}

async function dispatchStateOf(intentId: string): Promise<string | null> {
  const [row] = await getDb()
    .select({ ds: executionAuthorizationNonces.dispatchState })
    .from(executionAuthorizationNonces)
    .where(eq(executionAuthorizationNonces.intentId, intentId))
    .limit(1);
  return row?.ds ?? null;
}

async function auditDump(): Promise<string> {
  const db = getDb();
  const a = await db.execute(sql`SELECT * FROM audit_events WHERE tenant_id = ${F.TENANT}`);
  const b = await db.execute(
    sql`SELECT * FROM provider_action_audit_outbox WHERE tenant_id = ${F.TENANT}`,
  );
  const c = await db.execute(
    sql`SELECT * FROM execution_authorization_nonces WHERE tenant_id = ${F.TENANT}`,
  );
  return JSON.stringify([a, b, c]);
}

function setDispatchEnv(url: string | undefined, secret: string | undefined) {
  if (url === undefined) delete process.env.STEWARD_PROXY_DISPATCH_URL;
  else process.env.STEWARD_PROXY_DISPATCH_URL = url;
  if (secret === undefined) delete process.env.STEWARD_PROXY_DISPATCH_SECRET;
  else process.env.STEWARD_PROXY_DISPATCH_SECRET = secret;
}

beforeAll(async () => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_AUDIT_HMAC_KEY ||= "0".repeat(64);
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());

  app = (await import("../app")).app as Hono<{ Variables: AppVariables }>;
  proxyMod = await import("@stwd/proxy/src/handlers/proxy");
  const { createProxyApp } = await import("@stwd/proxy/src/app");
  ({ F, principal } = await import("./provider-approval-fixture"));
  ({ seedCaseFixture, wipeCase } = await import("./provider-case-fixture"));
  ({ providerActionService } = await import("../services/provider-action-service"));

  // Loopback upstream: echoes whatever credential it receives in BOTH the body
  // and a response header. Zero-readback must keep it out of every response.
  upstreamServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      const auth = req.headers.get("authorization") ?? "";
      upstreamHits.push({
        method: req.method,
        path: url.pathname,
        credentialPresent: auth.includes(CREDENTIAL),
      });
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (echoMode === "header+body") headers["x-echo-authorization"] = auth;
      const payload =
        echoMode === "none" ? { id: 1, ok: true } : { id: 1, echoedAuthorization: auth };
      return new Response(JSON.stringify(payload), {
        status: 201,
        headers,
      });
    },
  });

  // Live proxy app on loopback; record every response it sends back to the API.
  const proxyApp = createProxyApp();
  proxyServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const res = await proxyApp.fetch(req);
      const body = await res.text();
      proxyResponses.push({
        status: res.status,
        headers: JSON.stringify([...res.headers.entries()]),
        body,
      });
      return new Response(body, { status: res.status, headers: res.headers });
    },
  });
  proxyBaseUrl = `http://127.0.0.1:${proxyServer.port}`;

  proxyMod.__setResolveProxyHostForTests(async () => [{ address: "140.82.112.6", family: 4 }]);
  proxyMod.__setCheckProxyRateLimitForTests(async () => ({ allowed: true, resetMs: 0 }));
  // Redirect only the terminal hop to the loopback upstream (same path/method/
  // headers/body as the governed outbound request).
  proxyMod.__setForwardProxyRequestForTests(async (url, method, headers, body) => {
    const target = new URL(
      `${url.pathname}${url.search}`,
      `http://127.0.0.1:${upstreamServer.port}`,
    );
    const buffered = body ? await new Response(body).arrayBuffer() : null;
    return fetch(target, { method, headers, body: buffered, redirect: "manual" });
  });
});

afterAll(async () => {
  proxyMod?.__resetProxyHandlerTestHooksForTests();
  proxyServer?.stop(true);
  upstreamServer?.stop(true);
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  await closeDb();
});

beforeEach(async () => {
  upstreamHits = [];
  proxyResponses = [];
  echoMode = "none";
  await seedCaseFixture();
  await enableGovernedRoute(await writeOperationId());
});

afterEach(async () => {
  setDispatchEnv(undefined, undefined);
  await getDb().execute(
    sql`UPDATE secret_routes SET provider_operation_id = NULL, authority_mode = 'legacy'`,
  );
  await wipeCase();
});

describe("live governed dispatch over loopback HTTP", () => {
  it("half-configured dispatcher fails closed (503) before mutating state", async () => {
    const { intentId, requestHash, actionDigest } = await createWriteAction("live-half-001");
    await approveViaRoute(intentId, requestHash, actionDigest);
    const before = await bindingStatus(intentId);

    for (const [url, secret] of [
      [proxyBaseUrl, undefined],
      [undefined, DISPATCH_SECRET],
      ["http://proxy.example.internal", DISPATCH_SECRET], // non-loopback http
      [proxyBaseUrl, "short"],
    ] as const) {
      setDispatchEnv(url, secret);
      const res = await executeViaRoute(intentId);
      expect(res.status).toBe(503);
      expect((res.json.error as { code: string }).code).toBe("GOVERNED_DISPATCHER_MISCONFIGURED");
      expect(await bindingStatus(intentId)).toBe(before);
      expect(await dispatchStateOf(intentId)).toBeNull();
    }
    expect(proxyResponses).toHaveLength(0);
    expect(upstreamHits).toHaveLength(0);
  });

  it("full flow: execute -> live proxy dispatch -> succeeded with zero credential readback; replay never re-dispatches", async () => {
    setDispatchEnv(proxyBaseUrl, DISPATCH_SECRET);
    const { intentId, requestHash, actionDigest } = await createWriteAction("live-happy-001");
    await approveViaRoute(intentId, requestHash, actionDigest);

    const res = await executeViaRoute(intentId);
    expect(res.status).toBe(200);
    expect(res.json).toMatchObject({
      id: intentId,
      status: "execution_ready",
      requestHash,
      actionDigest,
    });
    const dispatch = res.json.dispatch as Record<string, unknown>;
    expect(dispatch).toMatchObject({
      ok: true,
      code: "EXEC_DISPATCH_SUCCEEDED",
      dispatchState: "succeeded",
      upstreamStatusCode: 201,
    });
    expect(await dispatchStateOf(intentId)).toBe("succeeded");

    // The upstream really received the injected credential, exactly once.
    expect(upstreamHits).toHaveLength(1);
    expect(upstreamHits[0]).toMatchObject({
      method: "POST",
      path: "/repos/steward-sandbox/hello/issues/1/comments",
      credentialPresent: true,
    });

    // Zero readback: API response, proxy response, and audit storage.
    expect(proxyResponses).toHaveLength(1);
    expect(proxyResponses[0].status).toBe(200);
    for (const surface of [
      res.text,
      res.headers,
      proxyResponses[0].body,
      proxyResponses[0].headers,
      await auditDump(),
    ]) {
      expect(surface).not.toContain(CREDENTIAL);
      expect(surface).not.toContain("echoedAuthorization");
    }

    // Replay: second execute never reaches the upstream again.
    const replay = await executeViaRoute(intentId);
    expect(replay.text).not.toContain(CREDENTIAL);
    expect(replay.status).not.toBe(200);
    const replayDispatch = replay.json.dispatch as Record<string, unknown> | undefined;
    if (replayDispatch) {
      expect(replayDispatch.ok).toBe(false);
      expect(replayDispatch.code).toBe("EXEC_TERMINAL_STATE");
    }
    expect(upstreamHits).toHaveLength(1);
    expect(await dispatchStateOf(intentId)).toBe("succeeded");
  });

  for (const mode of ["body", "header+body"] as const) {
    it(`hostile upstream echoing the credential (${mode}) fails closed with zero readback`, async () => {
      echoMode = mode;
      setDispatchEnv(proxyBaseUrl, DISPATCH_SECRET);
      const { intentId, requestHash, actionDigest } = await createWriteAction(
        `live-echo-${mode === "body" ? "b" : "h"}001`,
      );
      await approveViaRoute(intentId, requestHash, actionDigest);

      const res = await executeViaRoute(intentId);
      // The proxy refuses a reflected credential (upstream 201 -> proxy 502);
      // the dispatch is terminal-failed, never re-sent, and the committed
      // execution_ready state is preserved in the API response.
      expect(res.status).toBe(502);
      expect(res.json).toMatchObject({ id: intentId, status: "execution_ready", requestHash });
      expect(res.json.dispatch).toMatchObject({ ok: false, dispatchState: "failed" });
      expect(await dispatchStateOf(intentId)).toBe("failed");
      expect(upstreamHits).toHaveLength(1);
      expect(upstreamHits[0].credentialPresent).toBe(true);
      for (const surface of [
        res.text,
        res.headers,
        JSON.stringify(proxyResponses),
        await auditDump(),
      ]) {
        expect(surface).not.toContain(CREDENTIAL);
        expect(surface).not.toContain("echoedAuthorization");
      }
      const replay = await executeViaRoute(intentId);
      expect(replay.text).not.toContain(CREDENTIAL);
      expect(upstreamHits).toHaveLength(1);
    });
  }

  it("disabled provider account fails closed at the dispatch boundary; upstream gets 0 requests", async () => {
    setDispatchEnv(proxyBaseUrl, DISPATCH_SECRET);
    const { intentId, requestHash, actionDigest } = await createWriteAction("live-disab-001");
    await approveViaRoute(intentId, requestHash, actionDigest);

    // Resume first (dispatcher unset) so the binding is execution_ready, then
    // disable the account and dispatch through the live proxy.
    setDispatchEnv(undefined, undefined);
    const ready = await executeViaRoute(intentId);
    expect(ready.status).toBe(200);
    expect(ready.json.status).toBe("execution_ready");
    expect(ready.json.dispatch).toBeUndefined();

    await getDb()
      .update(providerAccounts)
      .set({ status: "disabled" })
      .where(eq(providerAccounts.id, F.ACCOUNT));

    setDispatchEnv(proxyBaseUrl, DISPATCH_SECRET);
    const { triggerGovernedDispatch } = await import("../services/governed-dispatcher");
    const out = await triggerGovernedDispatch(intentId, F.TENANT);
    expect(out.configured).toBe(true);
    if (!out.configured) throw new Error("unreachable");
    expect(out.ok).toBe(false);
    expect(out.code).toBe("EXEC_AUTH_ACCOUNT_DISABLED");
    expect(upstreamHits).toHaveLength(0);
    expect(JSON.stringify(proxyResponses)).not.toContain(CREDENTIAL);
  });

  it("transport failure fails closed (502) without losing execution_ready", async () => {
    // Stop-listening port: bind then release to get a closed loopback port.
    const tmp = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("") });
    const deadUrl = `http://127.0.0.1:${tmp.port}`;
    tmp.stop(true);
    setDispatchEnv(deadUrl, DISPATCH_SECRET);
    const { intentId, requestHash, actionDigest } = await createWriteAction("live-trans-001");
    await approveViaRoute(intentId, requestHash, actionDigest);
    const res = await executeViaRoute(intentId);
    expect(res.status).toBe(502);
    expect(res.json).toMatchObject({ id: intentId, status: "execution_ready" });
    expect((res.json.dispatch as { code: string }).code).toBe("EXEC_DISPATCH_TRANSPORT_FAILED");
    expect(await bindingStatus(intentId)).toBe("execution_ready");
    expect(upstreamHits).toHaveLength(0);
  });
});
