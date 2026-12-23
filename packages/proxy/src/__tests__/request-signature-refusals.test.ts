/** Freshness and binding refusals for signed proxy requests. */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { signAgentToken } from "@stwd/auth";
import { agents, closeDb, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { Hono } from "hono";
import { PROXY_SCOPE } from "../config";
import { authMiddleware, createProxyAuthorizationSignature } from "../middleware/auth";

setDefaultTimeout(60_000);

const TENANT = "proxy-signature-tenant";
const AGENT = "proxy-signature-agent";
const SIBLING = "proxy-signature-sibling";
const SECRET = "proxy-signature-signing-secret";
const URL_ = "https://proxy.example.test/openai/v1/chat";
const ENV = {
  STEWARD_PGLITE_MEMORY: "true",
  STEWARD_JWT_SECRET: "proxy-signature-jwt-secret-with-enough-bytes",
  STEWARD_PROXY_REQUIRE_REQUEST_SIGNATURE: "true",
  STEWARD_PROXY_REQUEST_SIGNING_SECRET: SECRET,
};
const savedEnv = new Map(Object.keys(ENV).map((name) => [name, process.env[name]]));

let app: Hono;

beforeAll(async () => {
  Object.assign(process.env, ENV);
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  await getDb().insert(tenants).values({ id: TENANT, name: TENANT, apiKeyHash: "hash" });
  for (const id of [AGENT, SIBLING]) {
    await getDb()
      .insert(agents)
      .values({ id, tenantId: TENANT, name: id, walletAddress: `0x${"1".repeat(40)}` });
  }
  app = new Hono();
  app.use("*", authMiddleware);
  app.post("*", (c) => c.json({ ok: true }));
});

afterAll(async () => {
  await closeDb();
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const seconds = (offset = 0) => String(Math.floor(Date.now() / 1000) + offset);

type Signed = {
  timestamp?: string;
  expiresAt?: string;
  idempotencyKey?: string;
  body?: string;
  agentId?: string;
  secret?: string;
};

/** Sign `signed`, then send it with `sent` applied on top. */
async function send(
  signed: Signed,
  sent: { body?: string; url?: string; idempotencyKey?: string } = {},
) {
  const { agentId = AGENT, secret = SECRET, body = "{}", ...rest } = signed;
  const signature = await createProxyAuthorizationSignature(
    { method: "POST", url: URL_, tenantId: TENANT, agentId, body, ...rest },
    secret,
  );
  const token = await signAgentToken(
    { agentId: AGENT, tenantId: TENANT, scopes: ["agent", PROXY_SCOPE] },
    "1h",
  );
  const idempotencyKey = sent.idempotencyKey ?? signed.idempotencyKey;
  const res = await app.request(sent.url ?? URL_, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "x-steward-signature": signature,
      ...(signed.timestamp ? { "x-steward-request-timestamp": signed.timestamp } : {}),
      ...(signed.expiresAt ? { "x-steward-request-expires-at": signed.expiresAt } : {}),
      ...(idempotencyKey ? { "idempotency-key": idempotencyKey } : {}),
    },
    body: sent.body ?? body,
  });
  const json = (await res.json()) as { error?: string };
  return { status: res.status, error: json.error };
}

describe("signed proxy requests", () => {
  it("accepts a fresh timestamp or a near expiry", async () => {
    expect((await send({ timestamp: seconds() })).status).toBe(200);
    expect((await send({ expiresAt: seconds(60) })).status).toBe(200);
  });

  it("refuses a valid signature outside its time window", async () => {
    const stale: Signed[] = [
      {},
      { timestamp: seconds(-3600) },
      { timestamp: seconds(3600) },
      { timestamp: "not-a-number" },
      { expiresAt: seconds(-1) },
      { expiresAt: seconds(24 * 3600) },
    ];
    for (const window of stale) {
      expect({ window, ...(await send(window)) }).toEqual({
        window,
        status: 400,
        error: "Signed proxy requests require a fresh timestamp or expiry header",
      });
    }
  });

  it("refuses a request that differs from the one that was signed", async () => {
    const signed = { timestamp: seconds(), idempotencyKey: "key-1" };
    expect((await send(signed)).status).toBe(200);
    const changed = [
      await send(signed, { body: '{"amount":2}' }),
      await send(signed, { url: `${URL_}?extra=1` }),
      await send(signed, { idempotencyKey: "key-2" }),
      await send({ ...signed, agentId: SIBLING }),
      await send({ ...signed, secret: "another-secret" }),
    ];
    for (const result of changed) {
      expect(result).toEqual({ status: 401, error: "Invalid proxy request signature" });
    }
  });
});
