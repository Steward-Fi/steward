import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  auditEvents,
  getDb,
  safeAccounts,
  safeProposals,
  tenants,
} from "@stwd/db";
import type { SafeReadClient } from "@stwd/vault";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { encodeFunctionData, getAddress, type Hex, parseAbi } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { fromJSONSchema } from "zod";
import { getOpenApiSpec } from "../openapi";
import type { AppVariables } from "../services/context";

import {
  cleanupAgentBehaviorTestDatabase,
  setupAgentBehaviorTestDatabase,
} from "./agent-behavior-test-database";

type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

// Inline `#/components/schemas/*` references so the operation schema stands alone.
function resolveRefs(node: JsonValue, schemas: Record<string, JsonValue>): JsonValue {
  if (Array.isArray(node)) return node.map((item) => resolveRefs(item, schemas));
  if (node === null || typeof node !== "object") return node;
  const ref = node.$ref;
  if (typeof ref === "string") {
    const name = ref.replace("#/components/schemas/", "");
    const target = schemas[name];
    if (target === undefined) throw new Error(`unresolved OpenAPI ref ${ref}`);
    return resolveRefs(target, schemas);
  }
  return Object.fromEntries(
    Object.entries(node).map(([key, value]) => [key, resolveRefs(value, schemas)]),
  );
}

function safe200Schema(path: string) {
  const spec = JSON.parse(JSON.stringify(getOpenApiSpec())) as {
    paths: Record<string, { post: { responses: Record<string, JsonValue> } }>;
    components: { schemas: Record<string, JsonValue> };
  };
  const response = spec.paths[path].post.responses["200"] as {
    content: { "application/json": { schema: JsonValue } };
  };
  const schema = resolveRefs(response.content["application/json"].schema, spec.components.schemas);
  return fromJSONSchema(schema as Parameters<typeof fromJSONSchema>[0]);
}

function expectMatchesOpenApi(path: string, body: unknown) {
  const result = safe200Schema(path).safeParse(body);
  expect(result.error?.issues ?? []).toEqual([]);
}

const SUFFIX = crypto.randomUUID().slice(0, 8);
const TENANT_A = `safe-tenant-a-${SUFFIX}`;
const TENANT_B = `safe-tenant-b-${SUFFIX}`;
const USER_A = crypto.randomUUID();
const USER_B = crypto.randomUUID();
const CHAIN_ID = 8453;
const SAFE_ADDRESS = getAddress("0x1111111111111111111111111111111111111411");
const TARGET_ADDRESS = getAddress("0x2222222222222222222222222222222222222222");
const ERC20_ADDRESS = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

const stewardOwner = privateKeyToAccount(
  "0x1111111111111111111111111111111111111111111111111111111111111111",
);
const hardwareOwner = privateKeyToAccount(
  "0x2222222222222222222222222222222222222222222222222222222222222222",
);
const recoveryOwner = privateKeyToAccount(
  "0x3333333333333333333333333333333333333333333333333333333333333333",
);
const rogueSigner = privateKeyToAccount(
  "0x4444444444444444444444444444444444444444444444444444444444444444",
);

const ERC20_ABI = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);

const MUTATED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

interface MockSafeState {
  chainId: number;
  version: string;
  owners: string[];
  threshold: number;
  nonce: bigint;
  rpcOffline: boolean;
}

let mockState: MockSafeState;
let safeRoutesModule: typeof import("../routes/safe");

function makeMockReadClient(): SafeReadClient {
  return {
    async getChainId() {
      if (mockState.rpcOffline) throw new Error("rpc unavailable");
      return mockState.chainId;
    },
    async readContract(args) {
      if (mockState.rpcOffline) throw new Error("rpc unavailable");
      switch (args.functionName) {
        case "getOwners":
          return mockState.owners;
        case "getThreshold":
          return BigInt(mockState.threshold);
        case "nonce":
          return mockState.nonce;
        case "VERSION":
          return mockState.version;
        default:
          throw new Error(`unexpected readContract: ${args.functionName}`);
      }
    },
  };
}

function makeApp(opts: {
  tenantId: string;
  userId?: string;
  authMode: "owner-mfa" | "owner-no-mfa" | "api-key" | "member" | "stale";
}) {
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    c.set("tenantId", opts.tenantId);
    if (opts.authMode === "api-key") {
      c.set("authType", "api-key");
    } else {
      c.set("authType", "session-jwt");
      c.set("tenantRole", opts.authMode === "member" ? "member" : "owner");
      c.set("userId", opts.userId ?? USER_A);
      if (opts.authMode === "stale") {
        c.set("sessionMfaVerifiedAt", Date.now() - 600_000);
      } else if (opts.authMode !== "owner-no-mfa") {
        c.set("sessionMfaVerifiedAt", Date.now());
      }
    }
    await next();
  });
  app.route("/safe", safeRoutesModule.safeRoutes);
  app.onError((_error, c) => c.json({ ok: false, error: "Internal server error" }, 500));
  return app;
}

beforeAll(async () => {
  process.env.STEWARD_MASTER_PASSWORD = "safe-routes-test-master-password";
  process.env.STEWARD_AUDIT_HMAC_KEY = "safe-routes-test-audit-hmac-key-with-enough-entropy";
  __resetAuditHmacKeyCacheForTests();
  await setupAgentBehaviorTestDatabase();

  safeRoutesModule = await import("../routes/safe");
  const db = getDb();
  await db
    .insert(tenants)
    .values([
      { id: TENANT_A, name: "Safe Tenant A", apiKeyHash: `hash-a-${SUFFIX}` },
      { id: TENANT_B, name: "Safe Tenant B", apiKeyHash: `hash-b-${SUFFIX}` },
    ])
    .onConflictDoNothing();
});

beforeEach(async () => {
  mockState = {
    chainId: CHAIN_ID,
    version: "1.4.1",
    owners: [stewardOwner.address, hardwareOwner.address, recoveryOwner.address],
    threshold: 2,
    nonce: 7n,
    rpcOffline: false,
  };
  safeRoutesModule.setSafeReadClientFactoryForTests((chainId) =>
    chainId === CHAIN_ID ? makeMockReadClient() : null,
  );
  const db = getDb();
  await db.delete(safeProposals).where(eq(safeProposals.tenantId, TENANT_A));
  await db.delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT_A));
  await db.delete(safeProposals).where(eq(safeProposals.tenantId, TENANT_B));
  await db.delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT_B));
});

afterAll(async () => {
  safeRoutesModule.setSafeReadClientFactoryForTests(null);
  const db = getDb();
  await db.delete(safeProposals).where(eq(safeProposals.tenantId, TENANT_A));
  await db.delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT_A));
  await db.delete(safeProposals).where(eq(safeProposals.tenantId, TENANT_B));
  await db.delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT_B));
  await cleanupAgentBehaviorTestDatabase(TENANT_A);
  await cleanupAgentBehaviorTestDatabase(TENANT_B);
  for (const name of MUTATED_ENV) {
    const prev = originalEnv.get(name);
    if (prev === undefined) delete process.env[name];
    else process.env[name] = prev;
  }
});

async function registerHybridSafe(
  app: ReturnType<typeof makeApp>,
  policyConfig?: Record<string, unknown>,
) {
  const res = await app.request("/safe/accounts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chainId: CHAIN_ID,
      safeAddress: SAFE_ADDRESS,
      signerRoles: [
        {
          address: stewardOwner.address,
          custody: "steward",
          signerKind: "kms",
          roles: ["operator"],
          physicalSignerId: "steward-kms-1",
          label: "Steward Policy Co-Signer",
        },
        {
          address: hardwareOwner.address,
          custody: "external",
          signerKind: "hardware",
          roles: ["treasury-officer"],
          physicalSignerId: "officer-ledger-1",
          label: "Treasury Officer Hardware",
        },
        {
          address: recoveryOwner.address,
          custody: "external",
          signerKind: "hardware",
          roles: ["recovery"],
          physicalSignerId: "cold-recovery-1",
          label: "Cold Recovery Key",
        },
      ],
      policyConfig: policyConfig ?? {
        allowDelegateCall: false,
        signerIndependence: {
          minExternalSigners: 1,
          disjointRoles: [["operator", "treasury-officer"]],
          requireDistinctPhysicalSigners: true,
        },
      },
    }),
  });
  return { res, body: (await res.json()) as { ok: boolean; data?: any; error?: string } };
}

describe("Safe multisig orchestrator API routes (/safe/*)", () => {
  test("requires owner session + recent MFA for mutations and enforces signer independence", async () => {
    const appNoMfa = makeApp({ tenantId: TENANT_A, authMode: "owner-no-mfa" });
    const noMfa = await appNoMfa.request("/safe/accounts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chainId: CHAIN_ID, safeAddress: SAFE_ADDRESS }),
    });
    expect(noMfa.status).toBe(403);

    const appApiKey = makeApp({ tenantId: TENANT_A, authMode: "api-key" });
    const apiKeyRes = await appApiKey.request("/safe/accounts");
    expect(apiKeyRes.status).toBe(403);

    const appA = makeApp({ tenantId: TENANT_A, authMode: "owner-mfa" });
    const badIndep = await appA.request("/safe/accounts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chainId: CHAIN_ID,
        safeAddress: SAFE_ADDRESS,
        signerRoles: [
          {
            address: stewardOwner.address,
            custody: "steward",
            signerKind: "kms",
            roles: ["operator", "treasury-officer"],
          },
        ],
        policyConfig: {
          signerIndependence: {
            disjointRoles: [["operator", "treasury-officer"]],
          },
        },
      }),
    });
    expect(badIndep.status).toBe(422);
    const badBody = (await badIndep.json()) as { ok: boolean; data?: { violations: unknown[] } };
    expect(badBody.ok).toBe(false);
    expect(badBody.data?.violations?.length).toBeGreaterThan(0);
  });

  test("full hybrid 2-of-3 lifecycle: register -> propose -> Steward + hardware EIP-712 signatures -> packed execTransaction payload", async () => {
    const appA = makeApp({ tenantId: TENANT_A, userId: USER_A, authMode: "owner-mfa" });
    const appB = makeApp({ tenantId: TENANT_B, userId: USER_B, authMode: "owner-mfa" });

    const { res: regRes, body: reg } = await registerHybridSafe(appA);
    expect(regRes.status).toBe(201);
    expect(reg.ok).toBe(true);
    expect(reg.data.version).toBe("1.4.1");
    expect(reg.data.threshold).toBe(2);
    expect(reg.data.owners).toHaveLength(3);
    const accountId = reg.data.id as string;

    // Cross-tenant isolation: Tenant B cannot read Tenant A's Safe
    const crossTenantGet = await appB.request(`/safe/accounts/${accountId}`);
    expect(crossTenantGet.status).toBe(404);

    // Propose an ERC-20 transfer (operation 0)
    const transferData = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: "transfer",
      args: [TARGET_ADDRESS, 2_500_000n],
    });
    const propRes = await appA.request(`/safe/accounts/${accountId}/proposals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        to: ERC20_ADDRESS,
        value: "0",
        data: transferData,
        operation: 0,
        nonce: "7",
      }),
    });
    expect(propRes.status).toBe(201);
    const prop = (await propRes.json()) as { ok: boolean; data: any };
    expect(prop.ok).toBe(true);
    expect(prop.data.status).toBe("pending");
    expect(prop.data.decodedSummary.kind).toBe("erc20-transfer");
    expect(prop.data.typedData.primaryType).toBe("SafeTx");
    const proposalId = prop.data.id as string;
    const typedData = prop.data.typedData;

    // Delegatecall is rejected when policyConfig.allowDelegateCall is false
    const delegateRes = await appA.request(`/safe/accounts/${accountId}/proposals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        to: TARGET_ADDRESS,
        value: "0",
        data: "0x",
        operation: 1,
        nonce: "8",
      }),
    });
    expect(delegateRes.status).toBe(422);

    const signSafeTx = (account: typeof stewardOwner) =>
      account.signTypedData({
        domain: {
          chainId: Number(typedData.domain.chainId),
          verifyingContract: typedData.domain.verifyingContract as Hex,
        },
        types: typedData.types,
        primaryType: "SafeTx",
        message: {
          ...typedData.message,
          value: BigInt(typedData.message.value),
          safeTxGas: BigInt(typedData.message.safeTxGas),
          baseGas: BigInt(typedData.message.baseGas),
          gasPrice: BigInt(typedData.message.gasPrice),
          nonce: BigInt(typedData.message.nonce),
        },
      });

    // Reject custody source spoofing (presenting steward owner as external)
    const sigSteward = await signSafeTx(stewardOwner);
    const spoofRes = await appA.request(`/safe/proposals/${proposalId}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: stewardOwner.address,
        kind: "eip712",
        signature: sigSteward,
        source: "external",
        signerKind: "hardware",
      }),
    });
    expect(spoofRes.status).toBe(422);

    // Reject non-owner signature
    const rogueSig = await signSafeTx(rogueSigner);
    const rogueRes = await appA.request(`/safe/proposals/${proposalId}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: rogueSigner.address,
        kind: "eip712",
        signature: rogueSig,
        source: "external",
        signerKind: "hardware",
      }),
    });
    expect(rogueRes.status).toBe(400);

    // 1st valid signature: Steward KMS co-signer (stays pending because threshold=2 and minExternalSigners=1)
    const add1 = await appA.request(`/safe/proposals/${proposalId}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: stewardOwner.address,
        kind: "eip712",
        signature: sigSteward,
        source: "steward",
        signerKind: "kms",
      }),
    });
    expect(add1.status).toBe(200);
    const add1Json = (await add1.json()) as { ok: boolean; data: any };
    expect(add1Json.data.status).toBe("pending");
    expect(add1Json.data.readiness.ready).toBe(false);

    // Duplicate signature from same owner fails with 409
    const dup = await appA.request(`/safe/proposals/${proposalId}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: stewardOwner.address,
        kind: "eip712",
        signature: sigSteward,
        source: "steward",
        signerKind: "kms",
      }),
    });
    expect(dup.status).toBe(409);

    // 2nd valid signature: External hardware co-signer -> quorum + signer independence + live preflight => ready
    const sigHardware = await signSafeTx(hardwareOwner);
    const add2 = await appA.request(`/safe/proposals/${proposalId}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: hardwareOwner.address,
        kind: "eip712",
        signature: sigHardware,
        source: "external",
        signerKind: "hardware",
      }),
    });
    expect(add2.status).toBe(200);
    const add2Json = (await add2.json()) as { ok: boolean; data: any };
    expect(add2Json.data.status).toBe("ready");
    expect(add2Json.data.readiness.ready).toBe(true);

    // Fetch packed execution payload
    const execRes = await appA.request(`/safe/proposals/${proposalId}/execution-payload`, {
      method: "POST",
    });
    expect(execRes.status).toBe(200);
    const execJson = (await execRes.json()) as { ok: boolean; data: any };
    expect(execJson.data.to).toBe(SAFE_ADDRESS);
    expect(execJson.data.safeTxHash).toBe(prop.data.safeTxHash);
    expect(execJson.data.signers).toHaveLength(2);
    expect(execJson.data.signers[0].toLowerCase() < execJson.data.signers[1].toLowerCase()).toBe(
      true,
    );
    expect(execJson.data.data).toMatch(/^0x6a761202/);

    // On-chain nonce advance -> execution-payload fails closed with 409
    mockState.nonce = 8n;
    const staleExec = await appA.request(`/safe/proposals/${proposalId}/execution-payload`, {
      method: "POST",
    });
    expect(staleExec.status).toBe(409);

    // RPC offline -> execution-payload fails closed with 503
    mockState.rpcOffline = true;
    const offlineExec = await appA.request(`/safe/proposals/${proposalId}/execution-payload`, {
      method: "POST",
    });
    expect(offlineExec.status).toBe(503);
  });

  test("refreshing after on-chain owner drift rejects open proposals and cancel transitions cleanly", async () => {
    const appA = makeApp({ tenantId: TENANT_A, userId: USER_A, authMode: "owner-mfa" });
    const { body: reg } = await registerHybridSafe(appA);
    const accountId = reg.data.id as string;

    const p1Res = await appA.request(`/safe/accounts/${accountId}/proposals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: TARGET_ADDRESS, value: "1000", data: "0x", nonce: "7" }),
    });
    const p1 = (await p1Res.json()) as { data: { id: string } };

    // Cancel p1
    const cancelRes = await appA.request(`/safe/proposals/${p1.data.id}/cancel`, {
      method: "POST",
    });
    expect(cancelRes.status).toBe(200);
    const cancelled = (await cancelRes.json()) as { data: { status: string } };
    expect(cancelled.data.status).toBe("cancelled");

    // Create p2, then simulate on-chain threshold drift and refresh -> p2 becomes rejected
    const p2Res = await appA.request(`/safe/accounts/${accountId}/proposals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: TARGET_ADDRESS, value: "2000", data: "0x", nonce: "7" }),
    });
    const p2 = (await p2Res.json()) as { data: { id: string } };

    mockState.threshold = 3;
    const refreshRes = await appA.request(`/safe/accounts/${accountId}/refresh`, {
      method: "POST",
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = (await refreshRes.json()) as {
      data: { changed: boolean; threshold: number };
    };
    expect(refreshed.data.changed).toBe(true);
    expect(refreshed.data.threshold).toBe(3);

    const p2Get = await appA.request(`/safe/proposals/${p2.data.id}`);
    const p2After = (await p2Get.json()) as { data: { status: string } };
    expect(p2After.data.status).toBe("rejected");
  });
});

describe("Safe proposal readiness re-check", () => {
  async function setup() {
    const app = makeApp({ tenantId: TENANT_A, authMode: "owner-mfa" });
    const { body } = await registerHybridSafe(app);
    const created = await app.request(`/safe/accounts/${body.data.id}/proposals`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: TARGET_ADDRESS, value: "1000", data: "0x", nonce: "7" }),
    });
    expect(created.status).toBe(201);
    const { data } = (await created.json()) as { data: { id: string; safeTxHash: Hex } };
    const path = `/safe/proposals/${data.id}`;
    const post = (suffix: string) => app.request(`${path}/${suffix}`, { method: "POST" });
    async function sign(owner: typeof stewardOwner) {
      const managed = owner === stewardOwner;
      const response = await app.request(`${path}/signatures`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          owner: owner.address,
          kind: "eip712",
          signature: await owner.sign({ hash: data.safeTxHash }),
          source: managed ? "steward" : "external",
          signerKind: managed ? "kms" : "hardware",
        }),
      });
      expect(response.status).toBe(200);
      return response.json();
    }
    return { id: data.id, path, post, sign };
  }

  test("recovers all stored signatures after the last preflight fails, without a second ready audit", async () => {
    mockState.threshold = 3;
    const { id, post, sign } = await setup();
    await sign(stewardOwner);
    await sign(hardwareOwner);
    mockState.rpcOffline = true;
    const pending = {
      data: { status: "pending", readiness: { ready: false, reason: "rpc_unavailable" } },
    };
    expect(await sign(recoveryOwner)).toMatchObject(pending);
    const offline = await post("readiness");
    expect(offline.status).toBe(200);
    expect(await offline.json()).toMatchObject(pending);
    const [stored] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
    expect(stored.status).toBe("pending");
    expect(stored.signatures).toHaveLength(3);
    mockState.rpcOffline = false;
    const recovered = await post("readiness");
    expect(recovered.status).toBe(200);
    const ready = await recovered.text();
    expect(JSON.parse(ready)).toMatchObject({
      data: { id, status: "ready", readiness: { ready: true } },
    });
    expect((await post("execution-payload")).status).toBe(200);
    mockState.rpcOffline = true;
    const repeated = await post("readiness");
    expect(repeated.status).toBe(200);
    expect(await repeated.text()).toBe(ready);
    expect((await post("execution-payload")).status).toBe(503);
    const events = await getDb().select().from(auditEvents).where(eq(auditEvents.resourceId, id));
    expect(events.filter((e) => e.action === "safe_proposal.ready")).toHaveLength(1);
  });

  for (const change of ["cancel", "append"] as const) {
    test(`does not promote stale approvals across a concurrent ${change}`, async () => {
      const { id, post, sign } = await setup();
      await sign(stewardOwner);
      mockState.rpcOffline = true;
      await sign(hardwareOwner);
      mockState.rpcOffline = false;
      // Interleave a second request after the snapshot read but before the promotion lock.
      safeRoutesModule.setSafeReadClientFactoryForTests(() => ({
        ...makeMockReadClient(),
        async getChainId() {
          safeRoutesModule.setSafeReadClientFactoryForTests(() => null);
          if (change === "cancel") expect((await post("cancel")).status).toBe(200);
          else await sign(recoveryOwner);
          return CHAIN_ID;
        },
      }));
      expect((await post("readiness")).status).toBe(409);
      const [row] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
      expect(row.status).toBe(change === "cancel" ? "cancelled" : "pending");
      expect(row.signatures).toHaveLength(change === "cancel" ? 2 : 3);
    });
  }

  test("a submission never promotes a concurrent append it did not evaluate", async () => {
    const { id, path, post, sign } = await setup();
    await sign(stewardOwner);
    const app = makeApp({ tenantId: TENANT_A, authMode: "owner-mfa" });
    const [data] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
    let racer: unknown;
    // The hardware submission appends, then its live check runs a racing
    // submission that reuses the managed signer's device before it promotes.
    safeRoutesModule.setSafeReadClientFactoryForTests(() => ({
      ...makeMockReadClient(),
      async getChainId() {
        safeRoutesModule.setSafeReadClientFactoryForTests(() => makeMockReadClient());
        const res = await app.request(`${path}/signatures`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            owner: recoveryOwner.address,
            kind: "eip712",
            signature: await recoveryOwner.sign({ hash: data.safeTxHash as Hex }),
            source: "external",
            signerKind: "hardware",
            physicalSignerId: "steward-kms-1",
          }),
        });
        racer = await res.json();
        return CHAIN_ID;
      },
    }));
    expect(await sign(hardwareOwner)).toMatchObject({
      data: { id, status: "pending", readiness: { ready: false, reason: "signatures_changed" } },
    });
    expect(racer).toMatchObject({
      data: { status: "pending", readiness: { ready: false, reason: "signer_independence" } },
    });
    const [row] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
    expect(row.status).toBe("pending");
    expect(row.signatures).toHaveLength(3);
    const events = await getDb().select().from(auditEvents).where(eq(auditEvents.resourceId, id));
    expect(events.filter((e) => e.action === "safe_proposal.ready")).toHaveLength(0);
    expect(await (await post("readiness")).json()).toMatchObject({
      data: { status: "pending", readiness: { ready: false, reason: "signer_independence" } },
    });
  });

  for (const preflight of ["healthy", "offline"] as const) {
    test(`a concurrent signature promotes once while the re-check RPC is ${preflight}`, async () => {
      const { id, post, sign } = await setup();
      await sign(stewardOwner);
      mockState.rpcOffline = true;
      await sign(hardwareOwner);
      mockState.rpcOffline = false;
      let appended: unknown;
      safeRoutesModule.setSafeReadClientFactoryForTests(() => ({
        ...makeMockReadClient(),
        async getChainId() {
          // Let the appender complete its own healthy preflight before this one returns.
          safeRoutesModule.setSafeReadClientFactoryForTests(() => makeMockReadClient());
          appended = await sign(recoveryOwner);
          if (preflight === "offline") throw new Error("rpc unavailable");
          return CHAIN_ID;
        },
      }));
      const recheck = await post("readiness");
      expect(recheck.status).toBe(200);
      const ready = { data: { id, status: "ready", readiness: { ready: true } } };
      expect(appended).toMatchObject(ready);
      const result = await recheck.json();
      if (preflight === "healthy") {
        expect(result).toMatchObject(ready);
      } else {
        expect(result).toMatchObject({
          data: { id, status: "pending", readiness: { ready: false, reason: "rpc_unavailable" } },
        });
      }
      const [row] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
      expect(row.status).toBe("ready");
      expect(row.signatures).toHaveLength(3);
      const events = await getDb().select().from(auditEvents).where(eq(auditEvents.resourceId, id));
      expect(events.filter((e) => e.action === "safe_proposal.ready")).toHaveLength(1);
    });
  }

  test("a submission whose live check fails after a concurrent promotion returns its own pending snapshot and reason", async () => {
    const { id, sign } = await setup();
    await sign(stewardOwner);
    let appended: unknown;
    // The hardware submission appends and reaches quorum. During its live check
    // a racing submission appends, passes its own check and promotes. Then this
    // submission's chain read fails.
    safeRoutesModule.setSafeReadClientFactoryForTests(() => ({
      ...makeMockReadClient(),
      async getChainId() {
        safeRoutesModule.setSafeReadClientFactoryForTests(() => makeMockReadClient());
        appended = await sign(recoveryOwner);
        throw new Error("rpc unavailable");
      },
    }));
    const submitted = (await sign(hardwareOwner)) as {
      data: { signatures: { owner: string }[] };
    };
    expect(appended).toMatchObject({ data: { id, status: "ready", readiness: { ready: true } } });
    // Not the current row: the snapshot this request committed, with only its own append.
    expect(submitted).toMatchObject({
      data: { id, status: "pending", readiness: { ready: false, reason: "rpc_unavailable" } },
    });
    expect(submitted.data.signatures.map((s) => s.owner.toLowerCase())).toEqual([
      stewardOwner.address.toLowerCase(),
      hardwareOwner.address.toLowerCase(),
    ]);
    const [row] = await getDb().select().from(safeProposals).where(eq(safeProposals.id, id));
    expect(row.status).toBe("ready");
    expect(row.signatures).toHaveLength(3);
    const events = await getDb().select().from(auditEvents).where(eq(auditEvents.resourceId, id));
    expect(events.filter((e) => e.action === "safe_proposal.ready")).toHaveLength(1);
  });

  test("signature and readiness bodies match the OpenAPI schema, including violations", async () => {
    const signaturesPath = "/safe/proposals/{proposalId}/signatures";
    const readinessPath = "/safe/proposals/{proposalId}/readiness";
    const { path, post, sign } = await setup();
    // Below threshold: ready=false with no reason.
    const below = await sign(stewardOwner);
    expectMatchesOpenApi(signaturesPath, below);
    // A second owner presenting the Steward signer's physical id breaks independence.
    const shared = await (
      await makeApp({ tenantId: TENANT_A, authMode: "owner-mfa" }).request(`${path}/signatures`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          owner: hardwareOwner.address,
          kind: "eip712",
          signature: await hardwareOwner.sign({
            hash: (below as { data: { safeTxHash: Hex } }).data.safeTxHash,
          }),
          source: "external",
          signerKind: "hardware",
          physicalSignerId: "steward-kms-1",
        }),
      })
    ).json();
    const blocked = {
      data: {
        status: "pending",
        readiness: {
          ready: false,
          reason: "signer_independence",
          violations: [
            {
              code: "duplicate_physical_signer",
              message: "the same physical signer approved through two owner addresses",
              subjects: [stewardOwner.address, hardwareOwner.address],
            },
          ],
        },
      },
    };
    expectMatchesOpenApi(signaturesPath, shared);
    expect(shared).toMatchObject(blocked);
    const recheck = await post("readiness");
    expect(recheck.status).toBe(200);
    const recheckBody = await recheck.json();
    expectMatchesOpenApi(readinessPath, recheckBody);
    expect(recheckBody).toMatchObject(blocked);

    // The schema must reject what the runtime never returns.
    const { readiness, ...withoutReadiness } = (
      recheckBody as { data: { readiness: Record<string, unknown> } & Record<string, unknown> }
    ).data;
    const malformed = [
      { ok: true, data: withoutReadiness },
      { ok: true, data: { ...withoutReadiness, readiness: { ...readiness, violations: [{}] } } },
      {
        ok: true,
        data: { ...withoutReadiness, readiness: { ready: false, violations: [{ code: "x" }] } },
      },
    ];
    for (const routePath of [signaturesPath, readinessPath]) {
      for (const body of malformed) {
        expect(safe200Schema(routePath).safeParse(body).success).toBe(false);
      }
    }
  });

  test("preflight failure and ready bodies match the OpenAPI readiness schema", async () => {
    const readinessPath = "/safe/proposals/{proposalId}/readiness";
    const { post, sign } = await setup();
    await sign(stewardOwner);
    mockState.rpcOffline = true;
    expectMatchesOpenApi("/safe/proposals/{proposalId}/signatures", await sign(hardwareOwner));
    const offline = await (await post("readiness")).json();
    expect(offline).toMatchObject({
      data: { readiness: { ready: false, reason: "rpc_unavailable" } },
    });
    expectMatchesOpenApi(readinessPath, offline);
    mockState.rpcOffline = false;
    const ready = await (await post("readiness")).json();
    expect(ready).toMatchObject({ data: { status: "ready", readiness: { ready: true } } });
    expectMatchesOpenApi(readinessPath, ready);
  });

  test("requires an authorized tenant session, quorum and an open proposal", async () => {
    const { path, post, sign } = await setup();
    for (const authMode of ["member", "api-key", "stale"] as const) {
      const denied = makeApp({ tenantId: TENANT_A, authMode });
      expect((await denied.request(`${path}/readiness`, { method: "POST" })).status).toBe(403);
    }
    const foreign = makeApp({ tenantId: TENANT_B, userId: USER_B, authMode: "owner-mfa" });
    expect((await foreign.request(`${path}/readiness`, { method: "POST" })).status).toBe(404);
    await sign(stewardOwner);
    const below = await post("readiness");
    expect(below.status).toBe(200);
    expect(await below.json()).toMatchObject({
      data: { status: "pending", readiness: { ready: false } },
    });
    expect((await post("cancel")).status).toBe(200);
    expect((await post("readiness")).status).toBe(409);
  });
});
