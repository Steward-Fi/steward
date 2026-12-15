/**
 * Private governed dispatch endpoint: HMAC authentication, strict body shape,
 * and zero-readback response projection. The real dispatcher is swapped for a
 * recorder through the module's test seam; no DB is needed.
 */
import { afterAll, afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  GOVERNED_DISPATCH_SIGNATURE_HEADER,
  GOVERNED_DISPATCH_TIMESTAMP_HEADER,
  signGovernedDispatchRequest,
} from "@stwd/shared";
import { SignJWT } from "jose";
import { createProxyApp } from "../app";
import { __setGovernedDispatcherForTests } from "../handlers/governed-dispatch-route";
import type { GovernedDispatchResult } from "../handlers/governed-execution";

const SECRET = "dispatch-test-secret-0123456789abcdef-XYZ";
const URL_PATH = "http://proxy.local/internal/governed-executions/dispatch";
const ORIGINAL_SECRET = process.env.STEWARD_PROXY_DISPATCH_SECRET;

let calls: Array<{ intentId: string; tenantId: string }> = [];
let nextResult: GovernedDispatchResult;

function body(obj: unknown = { intentId: "intent-1", tenantId: "tenant-1" }) {
  return typeof obj === "string" ? obj : JSON.stringify(obj);
}

function signedRequest(raw: string, opts: { ts?: number; secret?: string } = {}) {
  const { timestamp, signature } = signGovernedDispatchRequest(opts.secret ?? SECRET, raw, opts.ts);
  return new Request(URL_PATH, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      [GOVERNED_DISPATCH_TIMESTAMP_HEADER]: timestamp,
      [GOVERNED_DISPATCH_SIGNATURE_HEADER]: signature,
    },
    body: raw,
  });
}

async function agentJwt() {
  const secret = new TextEncoder().encode(process.env.STEWARD_JWT_SECRET || "dev-secret");
  return new SignJWT({
    agentId: "agent-1",
    tenantId: "tenant-1",
    scope: "agent",
    scopes: ["agent", "proxy"],
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setIssuer("steward")
    .setAudience("steward-api")
    .setJti(crypto.randomUUID())
    .setExpirationTime("1h")
    .sign(secret);
}

async function codeOf(res: Response): Promise<string> {
  return ((await res.json()) as { code: string }).code;
}

beforeEach(() => {
  process.env.STEWARD_PROXY_DISPATCH_SECRET = SECRET;
  calls = [];
  nextResult = {
    ok: true,
    code: "EXEC_DISPATCH_SUCCEEDED",
    httpStatus: 200,
    intentId: "intent-1",
    executionId: "exec-1",
    dispatchState: "succeeded",
    upstreamStatusCode: 201,
  };
  __setGovernedDispatcherForTests(async (intentId, tenantId) => {
    calls.push({ intentId, tenantId });
    // Extra fields a buggy dispatcher might leak must be projected away.
    return {
      ...nextResult,
      upstreamBody: "LEAK",
      headers: { authorization: "LEAK" },
    } as never;
  });
});

afterEach(() => {
  __setGovernedDispatcherForTests(null);
});

afterAll(() => {
  if (ORIGINAL_SECRET === undefined) delete process.env.STEWARD_PROXY_DISPATCH_SECRET;
  else process.env.STEWARD_PROXY_DISPATCH_SECRET = ORIGINAL_SECRET;
});

describe("POST /internal/governed-executions/dispatch", () => {
  test("unconfigured secret -> 503 DISPATCH_AUTH_NOT_CONFIGURED", async () => {
    delete process.env.STEWARD_PROXY_DISPATCH_SECRET;
    const res = await createProxyApp().fetch(signedRequest(body()));
    expect(res.status).toBe(503);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await codeOf(res)).toBe("DISPATCH_AUTH_NOT_CONFIGURED");
    expect(calls).toHaveLength(0);
  });

  test("short secret -> 503 DISPATCH_AUTH_NOT_CONFIGURED", async () => {
    process.env.STEWARD_PROXY_DISPATCH_SECRET = "too-short";
    const res = await createProxyApp().fetch(signedRequest(body()));
    expect(res.status).toBe(503);
    expect(await codeOf(res)).toBe("DISPATCH_AUTH_NOT_CONFIGURED");
    expect(calls).toHaveLength(0);
  });

  test("missing signature -> 401 DISPATCH_AUTH_INVALID", async () => {
    const res = await createProxyApp().fetch(
      new Request(URL_PATH, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: body(),
      }),
    );
    expect(res.status).toBe(401);
    expect(await codeOf(res)).toBe("DISPATCH_AUTH_INVALID");
    expect(calls).toHaveLength(0);
  });

  test("bad signature (wrong secret) -> 401", async () => {
    const res = await createProxyApp().fetch(
      signedRequest(body(), { secret: "another-secret-0123456789abcdef-0000" }),
    );
    expect(res.status).toBe(401);
    expect(await codeOf(res)).toBe("DISPATCH_AUTH_INVALID");
    expect(calls).toHaveLength(0);
  });

  test("tampered body -> 401", async () => {
    const { timestamp, signature } = signGovernedDispatchRequest(SECRET, body());
    const res = await createProxyApp().fetch(
      new Request(URL_PATH, {
        method: "POST",
        headers: {
          [GOVERNED_DISPATCH_TIMESTAMP_HEADER]: timestamp,
          [GOVERNED_DISPATCH_SIGNATURE_HEADER]: signature,
        },
        body: body({ intentId: "intent-2", tenantId: "tenant-1" }),
      }),
    );
    expect(res.status).toBe(401);
    expect(calls).toHaveLength(0);
  });

  test("expired (>60s) and future timestamps -> 401", async () => {
    const now = Math.floor(Date.now() / 1000);
    for (const ts of [now - 61, now + 61]) {
      const res = await createProxyApp().fetch(signedRequest(body(), { ts }));
      expect(res.status).toBe(401);
      expect(await codeOf(res)).toBe("DISPATCH_AUTH_INVALID");
    }
    expect(calls).toHaveLength(0);
  });

  test("agent JWT without dispatch HMAC never reaches the dispatcher", async () => {
    const token = await agentJwt();
    const res = await createProxyApp().fetch(
      new Request(URL_PATH, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: body(),
      }),
    );
    expect(res.status).toBe(401);
    expect(await codeOf(res)).toBe("DISPATCH_AUTH_INVALID");
    expect(calls).toHaveLength(0);
  });

  test("unknown top-level field -> 400 DISPATCH_REQUEST_INVALID", async () => {
    const res = await createProxyApp().fetch(
      signedRequest(body({ intentId: "i", tenantId: "t", upstreamUrl: "https://evil.example" })),
    );
    expect(res.status).toBe(400);
    expect(await codeOf(res)).toBe("DISPATCH_REQUEST_INVALID");
    expect(calls).toHaveLength(0);
  });

  test("malformed / wrong-typed / duplicate-key JSON -> 400", async () => {
    for (const raw of [
      "{not json",
      "[]",
      '{"intentId":"i"}',
      '{"intentId":"","tenantId":"t"}',
      '{"intentId":1,"tenantId":"t"}',
      '{"intentId":"i","tenantId":"t","intentId":"j"}',
    ]) {
      const res = await createProxyApp().fetch(signedRequest(raw));
      expect(res.status).toBe(400);
      expect(await codeOf(res)).toBe("DISPATCH_REQUEST_INVALID");
    }
    expect(calls).toHaveLength(0);
  });

  test("oversized body -> 413 before dispatch", async () => {
    const res = await createProxyApp().fetch(
      signedRequest(body({ intentId: "i".repeat(20_000), tenantId: "t" })),
    );
    expect(res.status).toBe(413);
    expect(calls).toHaveLength(0);
  });

  test("valid signed request calls the dispatcher and returns only the zero-readback summary", async () => {
    const res = await createProxyApp().fetch(signedRequest(body()));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const json = (await res.json()) as Record<string, unknown>;
    expect(calls).toEqual([{ intentId: "intent-1", tenantId: "tenant-1" }]);
    expect(Object.keys(json).sort()).toEqual(
      ["code", "dispatchState", "executionId", "intentId", "ok", "upstreamStatusCode"].sort(),
    );
    expect(json).toMatchObject({
      ok: true,
      code: "EXEC_DISPATCH_SUCCEEDED",
      dispatchState: "succeeded",
    });
    expect(JSON.stringify(json)).not.toContain("LEAK");
  });

  test("dispatcher denial maps to its httpStatus", async () => {
    nextResult = {
      ok: false,
      code: "EXEC_AUTH_ACCOUNT_DISABLED",
      httpStatus: 409,
      intentId: "intent-1",
    };
    const res = await createProxyApp().fetch(signedRequest(body()));
    expect(res.status).toBe(409);
    expect(await codeOf(res)).toBe("EXEC_AUTH_ACCOUNT_DISABLED");
  });

  test("dispatcher throw -> 500 without detail", async () => {
    __setGovernedDispatcherForTests(async () => {
      throw new Error("db exploded with secret=abc");
    });
    const res = await createProxyApp().fetch(signedRequest(body()));
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain("secret=abc");
  });
});
