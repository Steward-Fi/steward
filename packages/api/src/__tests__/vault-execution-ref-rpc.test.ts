/**
 * Real-route coverage for agent-scoped execution references and explicit
 * per-chain RPC configuration on the vault routes.
 *
 * Drives the REAL `POST /vault/:agentId/sign`, `GET /vault/:agentId/actions/
 * by-ref/:ref` and `POST /vault/:agentId/rpc` handlers against an in-memory
 * PGlite database. The only replaced seams are the raw signer (no key material
 * or network in unit tests) and the recipient eth_getCode lookup; policy
 * evaluation, execution authorization, persistence and tenant scoping are real.
 *
 * Proves:
 *   1. executionRef is persisted on the transaction row and is unique per agent
 *      (reuse is refused with 409, the same ref on another agent is allowed),
 *   2. an Idempotency-Key replay cannot be re-pointed at a different ref,
 *   3. by-ref lookups are confined to the caller's tenant and to the agent in
 *      the path (cross-tenant, cross-agent and wrong-scope agent tokens all 404),
 *   4. a chain that requires an explicit RPC endpoint fails closed with 503
 *      before policy, authorization minting, row writes, signing or decrypt,
 *   5. RPC endpoint values (host, path key, query key, credentials) never reach
 *      a response body.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout, spyOn } from "bun:test";
import {
  agents,
  closeDb,
  executionAuthorizationNonces,
  getDb,
  policies,
  tenants,
  transactions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { KeyStore, type RpcRequest, type RpcResponse, type SignRequest } from "@stwd/vault";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";
import { getConfiguredVault } from "../services/vault-factory";

setDefaultTimeout(60000);

const RUN = Date.now();
const TENANT_A = `xref-tenant-a-${RUN}`;
const TENANT_B = `xref-tenant-b-${RUN}`;
const AGENT_A1 = `xref-agent-a1-${RUN}`;
const AGENT_A2 = `xref-agent-a2-${RUN}`;
const AGENT_B1 = `xref-agent-b1-${RUN}`;
const OWNER_A = "00000000-0000-4000-8000-00000000a001";
const OWNER_B = "00000000-0000-4000-8000-00000000b001";
const RECIPIENT = "0x1234567890123456789012345678901234567890";

const SECRET_HOST = "rpc-provider-secret.invalid";
const SECRET_PATH_KEY = "PathKeyS3cr3t0123456789";
const SECRET_QUERY_KEY = "QueryKeyS3cr3t987654";
const SECRET_PASSWORD = "UserPassS3cr3t";
const EXPLICIT_RPC = `https://${SECRET_HOST}/v2/${SECRET_PATH_KEY}?apikey=${SECRET_QUERY_KEY}`;
const INSECURE_RPC = `http://ops:${SECRET_PASSWORD}@${SECRET_HOST}/v2/${SECRET_PATH_KEY}`;
const SECRET_FRAGMENTS = [
  SECRET_HOST,
  SECRET_PATH_KEY,
  SECRET_QUERY_KEY,
  SECRET_PASSWORD,
  EXPLICIT_RPC,
];

const MUTATED_ENV = [
  "REDIS_URL",
  "REDIS_REQUIRED",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_EXECUTION_AUTH_SECRET",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS",
  "STEWARD_EVM_RPC_URL_8453",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

type Principal =
  | { kind: "owner"; tenantId: string; userId: string }
  | { kind: "agent"; tenantId: string; agentId: string; scopes?: string[] };

async function makeApp(principal: Principal) {
  const { vaultRoutes } = await import("../routes/vault");
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    c.set("tenantId", principal.tenantId);
    if (principal.kind === "owner") {
      c.set("authType", "session-jwt");
      c.set("tenantRole", "owner");
      c.set("userId", principal.userId);
      c.set("sessionMfaVerifiedAt", Date.now());
    } else {
      c.set("authType", "agent-token");
      c.set("agentScope", principal.agentId);
      c.set("agentScopes", principal.scopes ?? ["agent"]);
    }
    await next();
  });
  app.route("/vault", vaultRoutes);
  return app;
}

type JsonBody = {
  ok: boolean;
  error?: string;
  data?: Record<string, unknown> & { txId?: string; status?: string; executionRef?: string };
};

async function readBody(res: Response): Promise<{ text: string; body: JsonBody }> {
  const text = await res.text();
  return { text, body: JSON.parse(text) as JsonBody };
}

function expectNoSecrets(text: string) {
  for (const fragment of SECRET_FRAGMENTS) expect(text).not.toContain(fragment);
}

// Replaceable seams, installed once through the context vault proxy so the
// override stays bound to this suite's database handle.
let signImpl: (request: SignRequest) => Promise<string>;
let rpcImpl: (request: RpcRequest) => Promise<RpcResponse>;
let signCalls = 0;
const getCodeOk = async (): Promise<RpcResponse> =>
  ({ jsonrpc: "2.0", id: 1, result: "0x" }) as RpcResponse;

async function seedAgent(id: string, tenantId: string, suffix: string) {
  await getDb()
    .insert(agents)
    .values({ id, tenantId, name: id, walletAddress: `0x${suffix.padStart(40, "0")}` });
  await getDb()
    .insert(policies)
    .values({
      id: `${id}-approved`,
      agentId: id,
      type: "approved-addresses",
      enabled: true,
      config: { addresses: [RECIPIENT], mode: "whitelist" },
    });
}

function sign(
  app: Awaited<ReturnType<typeof makeApp>>,
  agentId: string,
  body: Record<string, unknown>,
  idempotencyKey?: string,
) {
  return app.request(`/vault/${agentId}/sign`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {}),
    },
    body: JSON.stringify({
      to: RECIPIENT,
      value: "1000",
      chainId: 8453,
      broadcast: false,
      ...body,
    }),
  });
}

function byRef(app: Awaited<ReturnType<typeof makeApp>>, agentId: string, ref: string) {
  return app.request(`/vault/${agentId}/actions/by-ref/${encodeURIComponent(ref)}`);
}

async function txRowsForRef(agentId: string, ref: string) {
  return getDb()
    .select({ id: transactions.id, status: transactions.status })
    .from(transactions)
    .where(and(eq(transactions.agentId, agentId), eq(transactions.executionRef, ref)));
}

describe("vault executionRef + explicit chain RPC (real routes)", () => {
  let ownerA: Awaited<ReturnType<typeof makeApp>>;
  let ownerB: Awaited<ReturnType<typeof makeApp>>;

  beforeAll(async () => {
    delete process.env.REDIS_URL;
    delete process.env.REDIS_REQUIRED;
    delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
    delete process.env.STEWARD_EVM_RPC_URL_8453;
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "xref-rpc-master-password";
    process.env.STEWARD_JWT_SECRET = "xref-rpc-jwt-secret-with-enough-entropy-0123456789";
    process.env.STEWARD_EXECUTION_AUTH_SECRET = "xref-rpc-execution-auth-secret-0123456789abcdef";
    process.env.STEWARD_AUDIT_HMAC_KEY ??=
      "xref-rpc-test-audit-hmac-key-0123456789abcdef0123456789";

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    await getDb()
      .insert(tenants)
      .values([
        { id: TENANT_A, name: "Ref Tenant A", apiKeyHash: `hash-${TENANT_A}` },
        { id: TENANT_B, name: "Ref Tenant B", apiKeyHash: `hash-${TENANT_B}` },
      ]);
    await seedAgent(AGENT_A1, TENANT_A, "a1");
    await seedAgent(AGENT_A2, TENANT_A, "a2");
    await seedAgent(AGENT_B1, TENANT_B, "b1");

    const { vault } = await import("../services/context");
    signImpl = async () => `0x02${"ab".repeat(60)}`;
    rpcImpl = getCodeOk;
    (vault as unknown as { signTransaction: unknown }).signTransaction = async (
      request: SignRequest,
    ) => {
      signCalls += 1;
      return signImpl(request);
    };
    (vault as unknown as { rpcPassthrough: unknown }).rpcPassthrough = (request: RpcRequest) =>
      rpcImpl(request);

    ownerA = await makeApp({ kind: "owner", tenantId: TENANT_A, userId: OWNER_A });
    ownerB = await makeApp({ kind: "owner", tenantId: TENANT_B, userId: OWNER_B });
  });

  afterAll(async () => {
    await closeDb();
    for (const [name, value] of originalEnv) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  describe("executionRef persistence and conflicts", () => {
    it("persists the ref on the transaction row and returns it by ref", async () => {
      const res = await sign(ownerA, AGENT_A1, { executionRef: "order-1001" }, "idem-1001");
      const { body } = await readBody(res);
      expect(res.status).toBe(200);
      expect(body.ok).toBe(true);
      const txId = body.data?.txId;
      expect(typeof txId).toBe("string");

      const rows = await txRowsForRef(AGENT_A1, "order-1001");
      expect(rows).toHaveLength(1);
      expect(rows[0]?.id).toBe(txId as string);
      expect(rows[0]?.status).toBe("signed");

      const lookup = await byRef(ownerA, AGENT_A1, "order-1001");
      const found = await readBody(lookup);
      expect(lookup.status).toBe(200);
      expect(found.body.data).toMatchObject({
        txId,
        executionRef: "order-1001",
        status: "signed",
      });
    });

    it("refuses reuse of a ref for a new action before signing", async () => {
      const before = signCalls;
      const res = await sign(
        ownerA,
        AGENT_A1,
        { executionRef: "order-1001", value: "2000" },
        "idem-other",
      );
      const { body } = await readBody(res);
      expect(res.status).toBe(409);
      expect(body.error).toBe("executionRef already used for another action");
      expect(signCalls).toBe(before);
      expect(await txRowsForRef(AGENT_A1, "order-1001")).toHaveLength(1);
    });

    it("refuses reuse of a ref without any Idempotency-Key", async () => {
      const before = signCalls;
      const res = await sign(ownerA, AGENT_A1, { executionRef: "order-1001" });
      expect(res.status).toBe(409);
      expect((await readBody(res)).body.error).toBe("executionRef already used for another action");
      expect(signCalls).toBe(before);
    });

    it("an Idempotency-Key replay of the same request is not treated as reuse", async () => {
      const original = (await txRowsForRef(AGENT_A1, "order-1001"))[0]?.id;
      const before = signCalls;
      const res = await sign(ownerA, AGENT_A1, { executionRef: "order-1001" }, "idem-1001");
      const { body } = await readBody(res);
      expect(body.error).not.toBe("executionRef already used for another action");
      expect(body.data?.txId).toBe(original);
      expect(signCalls).toBe(before);
      expect(await txRowsForRef(AGENT_A1, "order-1001")).toHaveLength(1);
    });

    it("an Idempotency-Key replay cannot be re-pointed at a different ref", async () => {
      const before = signCalls;
      const res = await sign(ownerA, AGENT_A1, { executionRef: "order-1002" }, "idem-1001");
      const { body } = await readBody(res);
      expect(res.status).toBe(409);
      expect(body.error).toBe("Idempotency-Key reference mismatch");
      expect(signCalls).toBe(before);
      expect(await txRowsForRef(AGENT_A1, "order-1002")).toHaveLength(0);
    });

    it("the same ref is independent per agent and per tenant", async () => {
      const a2 = await sign(ownerA, AGENT_A2, { executionRef: "order-1001" }, "idem-a2");
      expect(a2.status).toBe(200);
      const b1 = await sign(ownerB, AGENT_B1, { executionRef: "order-1001" }, "idem-b1");
      expect(b1.status).toBe(200);
      const a2Tx = (await readBody(a2)).body.data?.txId;
      const b1Tx = (await readBody(b1)).body.data?.txId;

      const a1Tx = (await txRowsForRef(AGENT_A1, "order-1001"))[0]?.id;
      expect(new Set([a1Tx, a2Tx, b1Tx]).size).toBe(3);
      expect((await readBody(await byRef(ownerA, AGENT_A2, "order-1001"))).body.data?.txId).toBe(
        a2Tx,
      );
      expect((await readBody(await byRef(ownerB, AGENT_B1, "order-1001"))).body.data?.txId).toBe(
        b1Tx,
      );
    });

    it("rejects malformed refs on sign and lookup", async () => {
      for (const ref of ["", "-leading", "has space", "x".repeat(129), "semi;colon"]) {
        const res = await sign(ownerA, AGENT_A1, { executionRef: ref }, `idem-bad-${ref.length}`);
        expect(res.status).toBe(400);
        expect((await readBody(res)).body.error).toBe("Invalid executionRef");
      }
      const res = await byRef(ownerA, AGENT_A1, "has space");
      expect(res.status).toBe(400);
    });
  });

  describe("by-ref tenant and agent isolation", () => {
    beforeAll(async () => {
      const res = await sign(ownerA, AGENT_A1, { executionRef: "iso-only-a1" }, "idem-iso");
      expect(res.status).toBe(200);
    });

    it("cross-tenant owner cannot read another tenant's agent ref", async () => {
      const res = await byRef(ownerB, AGENT_A1, "iso-only-a1");
      const { body } = await readBody(res);
      expect(res.status).toBe(404);
      expect(body).toEqual({ ok: false, error: "Wallet action not found" });
    });

    it("same-tenant lookup through a different agent path is denied", async () => {
      const res = await byRef(ownerA, AGENT_A2, "iso-only-a1");
      expect(res.status).toBe(404);
      expect((await readBody(res)).body.error).toBe("Wallet action not found");
    });

    it("an agent token scoped to another agent gets the same 404", async () => {
      const a2Token = await makeApp({ kind: "agent", tenantId: TENANT_A, agentId: AGENT_A2 });
      const res = await byRef(a2Token, AGENT_A1, "iso-only-a1");
      expect(res.status).toBe(404);
      expect((await readBody(res)).body.error).toBe("Wallet action not found");
    });

    it("an agent token without the agent scope gets the same 404", async () => {
      const unscoped = await makeApp({
        kind: "agent",
        tenantId: TENANT_A,
        agentId: AGENT_A1,
        scopes: ["read"],
      });
      const res = await byRef(unscoped, AGENT_A1, "iso-only-a1");
      expect(res.status).toBe(404);
    });

    it("a forged tenant on an agent token cannot cross tenants", async () => {
      const forged = await makeApp({ kind: "agent", tenantId: TENANT_B, agentId: AGENT_A1 });
      const res = await byRef(forged, AGENT_A1, "iso-only-a1");
      expect(res.status).toBe(404);
    });

    it("the agent's own token reads its ref", async () => {
      const own = await makeApp({ kind: "agent", tenantId: TENANT_A, agentId: AGENT_A1 });
      const res = await byRef(own, AGENT_A1, "iso-only-a1");
      expect(res.status).toBe(200);
      expect((await readBody(res)).body.data?.executionRef).toBe("iso-only-a1");
    });

    it("an unknown ref is a plain 404", async () => {
      const res = await byRef(ownerA, AGENT_A1, "never-used");
      expect(res.status).toBe(404);
    });
  });

  describe("explicit chain RPC preflight", () => {
    async function authorizationCount(agentId: string) {
      return (
        await getDb()
          .select({ id: executionAuthorizationNonces.id })
          .from(executionAuthorizationNonces)
          .where(eq(executionAuthorizationNonces.agentId, agentId))
      ).length;
    }

    async function txCount(agentId: string) {
      return (
        await getDb()
          .select({ id: transactions.id })
          .from(transactions)
          .where(eq(transactions.agentId, agentId))
      ).length;
    }

    async function expectFailClosed(ref: string) {
      const decryptSpy = spyOn(KeyStore.prototype, "decrypt");
      let rpcCalls = 0;
      rpcImpl = async () => {
        rpcCalls += 1;
        return getCodeOk();
      };
      const signBefore = signCalls;
      const authBefore = await authorizationCount(AGENT_A2);
      const txBefore = await txCount(AGENT_A2);
      try {
        const res = await sign(ownerA, AGENT_A2, { executionRef: ref }, `idem-${ref}`);
        const { text, body } = await readBody(res);
        expect(res.status).toBe(503);
        expect(body).toEqual({ ok: false, error: "RPC endpoint not configured for chainId 8453" });
        expectNoSecrets(text);
        expect(text).not.toContain("STEWARD_EVM_RPC_URL");
        expect(signCalls).toBe(signBefore);
        expect(rpcCalls).toBe(0);
        expect(decryptSpy).not.toHaveBeenCalled();
        expect(await authorizationCount(AGENT_A2)).toBe(authBefore);
        expect(await txCount(AGENT_A2)).toBe(txBefore);
        expect(await txRowsForRef(AGENT_A2, ref)).toHaveLength(0);
      } finally {
        decryptSpy.mockRestore();
        rpcImpl = getCodeOk;
      }
    }

    it("missing explicit endpoint for a required chain: 503 before any state change", async () => {
      process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS = "8453";
      delete process.env.STEWARD_EVM_RPC_URL_8453;
      try {
        await expectFailClosed("rpc-missing-1");
      } finally {
        delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
      }
    });

    it("non-https explicit endpoint for a required chain: 503, credentials not echoed", async () => {
      process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS = "8453";
      process.env.STEWARD_EVM_RPC_URL_8453 = INSECURE_RPC;
      try {
        await expectFailClosed("rpc-insecure-1");
      } finally {
        delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
        delete process.env.STEWARD_EVM_RPC_URL_8453;
      }
    });

    it("a malformed required-chain list fails closed for every EVM chain", async () => {
      process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS = "8453,base";
      delete process.env.STEWARD_EVM_RPC_URL_8453;
      try {
        await expectFailClosed("rpc-malformed-1");
      } finally {
        delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
      }
    });

    it("the identical request succeeds once the explicit endpoint is configured", async () => {
      process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS = "8453";
      process.env.STEWARD_EVM_RPC_URL_8453 = EXPLICIT_RPC;
      try {
        expect(getConfiguredVault().configuredRpcUrls()).toContain(EXPLICIT_RPC);
        const res = await sign(
          ownerA,
          AGENT_A2,
          { executionRef: "rpc-missing-1" },
          "idem-rpc-missing-1",
        );
        const { text } = await readBody(res);
        expect(res.status).toBe(200);
        expectNoSecrets(text);
        expect(await txRowsForRef(AGENT_A2, "rpc-missing-1")).toHaveLength(1);
      } finally {
        delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
        delete process.env.STEWARD_EVM_RPC_URL_8453;
      }
    });

    it("RPC passthrough on a required chain returns 503 without contacting any endpoint", async () => {
      process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS = "8453";
      delete process.env.STEWARD_EVM_RPC_URL_8453;
      rpcImpl = (request) => getConfiguredVault().rpcPassthrough(request);
      const fetchSpy = spyOn(globalThis, "fetch");
      try {
        const res = await ownerA.request(`/vault/${AGENT_A1}/rpc`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ method: "eth_blockNumber", params: [], chainId: 8453 }),
        });
        const { body } = await readBody(res);
        expect(res.status).toBe(503);
        expect(body.error).toBe("RPC endpoint not configured for chainId 8453");
        expect(fetchSpy).not.toHaveBeenCalled();
      } finally {
        fetchSpy.mockRestore();
        rpcImpl = getCodeOk;
        delete process.env.STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS;
      }
    });
  });

  describe("RPC endpoint redaction in public errors", () => {
    function passthrough(app: Awaited<ReturnType<typeof makeApp>>) {
      return app.request(`/vault/${AGENT_A1}/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ method: "eth_blockNumber", params: [], chainId: 8453 }),
      });
    }

    it("transport errors naming the configured endpoint are redacted", async () => {
      process.env.STEWARD_EVM_RPC_URL_8453 = EXPLICIT_RPC;
      rpcImpl = (request) => getConfiguredVault().rpcPassthrough(request);
      const fetchSpy = spyOn(globalThis, "fetch").mockImplementation((async (input: unknown) => {
        const target = String(input);
        throw new Error(`request to ${target} failed: getaddrinfo ENOTFOUND ${SECRET_HOST}`, {
          cause: new Error(`connect ECONNREFUSED ${target}`),
        });
      }) as unknown as typeof fetch);
      try {
        const res = await passthrough(ownerA);
        const { text, body } = await readBody(res);
        expect(fetchSpy).toHaveBeenCalledTimes(1);
        expect(res.status).toBe(400);
        expect(body.ok).toBe(false);
        expect(body.error).toContain("[redacted-rpc-endpoint]");
        expectNoSecrets(text);
      } finally {
        fetchSpy.mockRestore();
        rpcImpl = getCodeOk;
        delete process.env.STEWARD_EVM_RPC_URL_8453;
      }
    });

    it("an unredacted error thrown by the vault is still redacted at the route boundary", async () => {
      process.env.STEWARD_EVM_RPC_URL_8453 = EXPLICIT_RPC;
      rpcImpl = async () => {
        throw new Error(
          `upstream said no for ${EXPLICIT_RPC} (key ${SECRET_PATH_KEY}, token ${SECRET_QUERY_KEY})`,
        );
      };
      try {
        const res = await passthrough(ownerA);
        const { text, body } = await readBody(res);
        expect(res.status).toBe(400);
        expect(body.error).toContain("[redacted-rpc-endpoint]");
        expectNoSecrets(text);
      } finally {
        rpcImpl = getCodeOk;
        delete process.env.STEWARD_EVM_RPC_URL_8453;
      }
    });

    it("unconfigured URLs in RPC errors are stripped by pattern", async () => {
      rpcImpl = async () => {
        throw new Error("fetch failed for https://other-provider.invalid/v3/abcdef0123456789");
      };
      try {
        const res = await passthrough(ownerA);
        const { text } = await readBody(res);
        expect(res.status).toBe(400);
        expect(text).not.toContain("other-provider.invalid");
        expect(text).not.toContain("abcdef0123456789");
      } finally {
        rpcImpl = getCodeOk;
      }
    });

    it("sanitizePublicError maps the not-configured error to its fixed public text", async () => {
      const { sanitizePublicError, redactPublicRpcText } = await import("../services/public-error");
      const { ChainRpcNotConfiguredError } = await import("@stwd/vault");
      const err = new ChainRpcNotConfiguredError(8453, "insecure");
      expect(sanitizePublicError(err)).toBe("RPC endpoint not configured for chainId 8453");
      expect(sanitizePublicError(new Error(`boom ${EXPLICIT_RPC}`))).toBe("Internal server error");
      const redacted = redactPublicRpcText(
        `a ${EXPLICIT_RPC} b ${encodeURIComponent(EXPLICIT_RPC)} c ${SECRET_PATH_KEY}`,
        [EXPLICIT_RPC],
      );
      expectNoSecrets(redacted);
    });
  });
});
