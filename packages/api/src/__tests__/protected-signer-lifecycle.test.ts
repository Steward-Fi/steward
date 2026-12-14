import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import { signAccessToken } from "@stwd/auth";
import {
  agents,
  agentWallets,
  approvalQueue,
  auditEvents,
  encryptedChainKeys,
  encryptedKeys,
  executionAuthorizationNonces,
  getDb,
  policies,
  runMigrations,
  tenants,
  transactions,
  users,
  userTenants,
} from "@stwd/db";
import { GovernedVault, Vault } from "@stwd/vault";
import { and, eq, inArray, sql } from "drizzle-orm";
import {
  cleanupAgentBehaviorTestDatabase,
  setupAgentBehaviorTestDatabase,
  USING_REAL_POSTGRES,
} from "./agent-behavior-test-database";
import {
  clearAgentAccounting,
  connectConfiguredRedis,
  disconnectConfiguredRedis,
  expectAccountingRecordedOnce,
  readAgentAccounting,
  redisConfiguredForRun,
} from "./configured-redis-accounting";

const unique = crypto.randomUUID();
const TEST_TENANT = `test-protected-${unique}`;
const OFFICER_1_ID = crypto.randomUUID();
const OFFICER_2_ID = crypto.randomUUID();
const OFFICER_3_ID = crypto.randomUUID();
const NON_OFFICER_ADMIN_ID = crypto.randomUUID();

// Mixed case with a valid EIP-55 checksum: the real-PG branch signs for real,
// and viem refuses a mixed-case address whose checksum does not match.
const PINNED_ADMIN_BASE = "0xabCDeF0123456789AbcdEf0123456789aBCDEF01";
const WRONG_ADMIN_ADDR = "0x9999999999999999999999999999999999999999";

let app: { request: (input: string | Request, init?: RequestInit) => Promise<Response> };
let officer1Token: string;
let officer2Token: string;
let officer3Token: string;
let nonOfficerAdminToken: string;
let protectedAgentId: string;
let queuedTxId: string;
let queuedReviewDigest: string;
let restoreRpc: (() => void) | undefined;
let restoreGovernedSign: (() => void) | undefined;
let governedSignCalls = 0;

async function makeAdminToken(userId: string, address: string): Promise<string> {
  return signAccessToken({
    address,
    userId,
    tenantId: TEST_TENANT,
    mfaVerifiedAt: Date.now(),
  } as never);
}

function authedHeaders(token: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    "X-Steward-Tenant": TEST_TENANT,
    "Content-Type": "application/json",
    ...extra,
  };
}

beforeAll(async () => {
  await setupAgentBehaviorTestDatabase();
  if (USING_REAL_POSTGRES) {
    await runMigrations();
  }

  process.env.STEWARD_MASTER_PASSWORD ||= "test-master-password-protected-signer";
  process.env.STEWARD_JWT_SECRET ||= "test-jwt-secret-protected-signer-32bytes-minimum";
  process.env.STEWARD_AUDIT_HMAC_KEY ||=
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  process.env.STEWARD_EXECUTION_AUTH_SECRET ||= "1".repeat(64);

  const [{ Hono }, contextModule, { agentRoutes }, { approvalRoutes }, { vaultRoutes }] =
    await Promise.all([
      import("hono"),
      import("../services/context"),
      import("../routes/agents"),
      import("../routes/approvals"),
      import("../routes/vault"),
    ]);

  const { tenantAuth } = contextModule;
  // Integration configures REDIS_URL. Connect it as the server does at
  // startup; otherwise every accounting completion fails closed.
  await connectConfiguredRedis();

  const rpcSpy = spyOn(Vault.prototype, "rpcPassthrough").mockResolvedValue({
    jsonrpc: "2.0",
    id: 1,
    result: "0x",
  } as Awaited<ReturnType<Vault["rpcPassthrough"]>>);
  restoreRpc = () => rpcSpy.mockRestore();

  const sign = GovernedVault.prototype.signTransactionAuthorized;
  const governedSignSpy = spyOn(
    GovernedVault.prototype,
    "signTransactionAuthorized",
  ).mockImplementation(async function (this: GovernedVault, ...args) {
    governedSignCalls += 1;
    return sign.apply(this, args);
  });
  restoreGovernedSign = () => governedSignSpy.mockRestore();

  const testApp = new Hono();
  testApp.use("/agents", (c, next) => tenantAuth(c, next));
  testApp.use("/agents/*", (c, next) => tenantAuth(c, next));
  testApp.use("/vault/*", (c, next) => tenantAuth(c, next));
  testApp.use("/approvals", (c, next) => tenantAuth(c, next));
  testApp.use("/approvals/*", (c, next) => tenantAuth(c, next));
  testApp.route("/agents", agentRoutes);
  testApp.route("/vault", vaultRoutes);
  testApp.route("/approvals", approvalRoutes);
  app = testApp;

  const db = getDb();
  await db.insert(tenants).values({
    id: TEST_TENANT,
    name: "Protected Signer Test Tenant",
    apiKeyHash: `unused-${unique}`,
  });

  await db.insert(users).values([
    {
      id: OFFICER_1_ID,
      email: `officer1-${unique}@example.com`,
      walletAddress: "0x0000000000000000000000000000000000000101",
    },
    {
      id: OFFICER_2_ID,
      email: `officer2-${unique}@example.com`,
      walletAddress: "0x0000000000000000000000000000000000000102",
    },
    {
      id: OFFICER_3_ID,
      email: `officer3-${unique}@example.com`,
      walletAddress: "0x0000000000000000000000000000000000000103",
    },
    {
      id: NON_OFFICER_ADMIN_ID,
      email: `non-officer-${unique}@example.com`,
      walletAddress: "0x0000000000000000000000000000000000000104",
    },
  ]);

  await db.insert(userTenants).values([
    { userId: OFFICER_1_ID, tenantId: TEST_TENANT, role: "admin" },
    { userId: OFFICER_2_ID, tenantId: TEST_TENANT, role: "admin" },
    { userId: OFFICER_3_ID, tenantId: TEST_TENANT, role: "admin" },
    { userId: NON_OFFICER_ADMIN_ID, tenantId: TEST_TENANT, role: "admin" },
  ]);

  officer1Token = await makeAdminToken(OFFICER_1_ID, "0x0000000000000000000000000000000000000101");
  officer2Token = await makeAdminToken(OFFICER_2_ID, "0x0000000000000000000000000000000000000102");
  officer3Token = await makeAdminToken(OFFICER_3_ID, "0x0000000000000000000000000000000000000103");
  nonOfficerAdminToken = await makeAdminToken(
    NON_OFFICER_ADMIN_ID,
    "0x0000000000000000000000000000000000000104",
  );
});

afterAll(async () => {
  restoreGovernedSign?.();
  restoreRpc?.();
  const db = getDb();
  if (protectedAgentId) await clearAgentAccounting(protectedAgentId);
  if (redisConfiguredForRun()) await disconnectConfiguredRedis();
  if (protectedAgentId) {
    await db.delete(approvalQueue).where(eq(approvalQueue.agentId, protectedAgentId));
    await db.delete(transactions).where(eq(transactions.agentId, protectedAgentId));
  }
  await cleanupAgentBehaviorTestDatabase(TEST_TENANT);
  if (USING_REAL_POSTGRES) {
    await db
      .delete(users)
      .where(inArray(users.id, [OFFICER_1_ID, OFFICER_2_ID, OFFICER_3_ID, NON_OFFICER_ADMIN_ID]));
  }
});

describe("Protected Signer API lifecycle", () => {
  it("rejects protected fields on generic POST /agents and invalid configs on POST /agents/protected", async () => {
    const genericRes = await app.request("/agents", {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({ name: "Sneaky Agent", isProtected: true }),
    });
    expect(genericRes.status).toBe(400);

    const invalidRes = await app.request("/agents/protected", {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({
        name: "Invalid Protected",
        pinnedAdminByChain: { "8453": PINNED_ADMIN_BASE },
        officerUserIds: [OFFICER_1_ID],
        requiredApprovals: 2,
      }),
    });
    expect(invalidRes.status).toBe(400);
    const invalidJson = (await invalidRes.json()) as { ok: boolean; code?: string };
    expect(invalidJson.ok).toBe(false);
    expect(invalidJson.code).toBe("PROTECTED_CONFIG_INVALID");
  });

  it("rejects reserved principal names and uuid-shaped ids on POST /agents/protected", async () => {
    for (const id of ["api-key", "API-KEY", "system", "Platform", "user", crypto.randomUUID()]) {
      const res = await app.request("/agents/protected", {
        method: "POST",
        headers: authedHeaders(officer1Token),
        body: JSON.stringify({
          id,
          name: "Reserved Protected",
          pinnedAdminByChain: { "8453": PINNED_ADMIN_BASE },
          officerUserIds: [OFFICER_1_ID, OFFICER_2_ID],
          requiredApprovals: 2,
        }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { ok: boolean; code?: string };
      expect(body).toMatchObject({ ok: false, code: "AGENT_ID_RESERVED" });
      const persisted = await getDb()
        .select({ id: agents.id })
        .from(agents)
        .where(eq(agents.id, id));
      expect(persisted).toEqual([]);
    }
  });

  it("rolls back agent, keys, posture and policies when the completion audit fails (#966)", async () => {
    const db = getDb();
    const suffix = crypto.randomUUID();
    const id = `audit-fail-${suffix}`;
    const trigger = sql.identifier(`fail_completion_${suffix.replaceAll("-", "")}`);
    // Fail only the completion audit row; the committed authorization audit
    // and every other insert still succeed.
    await db.execute(
      sql`CREATE FUNCTION ${trigger}() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''injected completion audit failure''; END'`,
    );
    try {
      await db.execute(sql`CREATE TRIGGER ${trigger} BEFORE INSERT ON audit_events
        FOR EACH ROW WHEN (NEW.action = 'agent.protected.create' AND NEW.resource_id = ${sql.raw(`'${id}'`)}) EXECUTE FUNCTION ${trigger}()`);
      const res = await app.request("/agents/protected", {
        method: "POST",
        headers: authedHeaders(officer1Token),
        body: JSON.stringify({
          id,
          name: "Audit failure",
          pinnedAdminByChain: { "8453": PINNED_ADMIN_BASE },
          officerUserIds: [OFFICER_1_ID, OFFICER_2_ID],
          requiredApprovals: 2,
        }),
      });
      expect(res.status).toBe(400);
      expect(await db.select({ id: agents.id }).from(agents).where(eq(agents.id, id))).toHaveLength(
        0,
      );
      for (const table of [encryptedKeys, encryptedChainKeys, agentWallets, policies] as const) {
        expect(
          await db.select({ agentId: table.agentId }).from(table).where(eq(table.agentId, id)),
        ).toHaveLength(0);
      }
      const events = await db
        .select({ action: auditEvents.action })
        .from(auditEvents)
        .where(and(eq(auditEvents.tenantId, TEST_TENANT), eq(auditEvents.resourceId, id)));
      expect(events).toEqual([{ action: "agent.protected.create.authorized" }]);
    } finally {
      await db.execute(sql`DROP TRIGGER IF EXISTS ${trigger} ON audit_events`);
      await db.execute(sql`DROP FUNCTION ${trigger}()`);
    }
  });

  it("fails creation and removes the pending agent and keys when no row gains protection", async () => {
    const db = getDb();
    const id = `skipped-${unique}`;
    const trigger = sql.identifier(`skip_protection_${unique.replaceAll("-", "")}`);
    // A row trigger returning NULL makes UPDATE ... RETURNING report zero rows
    // without removing the ordinary agent or any of its key material.
    await db.execute(
      sql`CREATE FUNCTION ${trigger}() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`,
    );
    try {
      await db.execute(sql`CREATE TRIGGER ${trigger} BEFORE UPDATE OF is_protected ON agents
        FOR EACH ROW WHEN (NEW.is_protected AND OLD.id = ${sql.raw(`'${id}'`)}) EXECUTE FUNCTION ${trigger}()`);
      const res = await app.request("/agents/protected", {
        method: "POST",
        headers: authedHeaders(officer1Token),
        body: JSON.stringify({
          id,
          name: "Skipped protection",
          pinnedAdminByChain: { "8453": PINNED_ADMIN_BASE },
          officerUserIds: [OFFICER_1_ID, OFFICER_2_ID],
          requiredApprovals: 2,
        }),
      });
      expect(res.status).toBe(400);
      expect((await res.json()) as { ok: boolean }).toMatchObject({ ok: false });
      expect(await db.select({ id: agents.id }).from(agents).where(eq(agents.id, id))).toHaveLength(
        0,
      );
      for (const table of [encryptedKeys, encryptedChainKeys, agentWallets, policies] as const) {
        expect(
          await db.select({ agentId: table.agentId }).from(table).where(eq(table.agentId, id)),
        ).toHaveLength(0);
      }
      const events = await db
        .select({ action: auditEvents.action })
        .from(auditEvents)
        .where(and(eq(auditEvents.tenantId, TEST_TENANT), eq(auditEvents.resourceId, id)));
      expect(events).toEqual([{ action: "agent.protected.create.authorized" }]);
    } finally {
      await db.execute(sql`DROP TRIGGER IF EXISTS ${trigger} ON agents`);
      await db.execute(sql`DROP FUNCTION ${trigger}()`);
    }
  });

  it("creates a 2-of-3 protected signer via POST /agents/protected and exposes posture on GET", async () => {
    const createRes = await app.request("/agents/protected", {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({
        name: "Treasury Admin Signer",
        pinnedAdminByChain: { "8453": PINNED_ADMIN_BASE },
        officerUserIds: [OFFICER_1_ID, OFFICER_2_ID, OFFICER_3_ID],
        requiredApprovals: 2,
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      ok: boolean;
      data: {
        id: string;
        isProtected: boolean;
        protectedConfig: {
          pinnedAdminByChain: Record<string, string>;
          officerUserIds: string[];
          requiredApprovals: number;
          reviewDigestPolicy: string;
        };
      };
    };
    expect(created.ok).toBe(true);
    expect(created.data.isProtected).toBe(true);
    expect(created.data.protectedConfig.pinnedAdminByChain["8453"]).toBe(
      PINNED_ADMIN_BASE.toLowerCase(),
    );
    expect(created.data.protectedConfig.requiredApprovals).toBe(2);
    protectedAgentId = created.data.id;

    const getRes = await app.request(`/agents/${protectedAgentId}`, {
      method: "GET",
      headers: authedHeaders(officer1Token),
    });
    expect(getRes.status).toBe(200);
    const fetched = (await getRes.json()) as { ok: boolean; data: { isProtected?: boolean } };
    expect(fetched.data.isProtected).toBe(true);
  });

  it("refuses non-transaction signing at the vault boundary for the protected row", async () => {
    const raw = new Vault({ masterPassword: process.env.STEWARD_MASTER_PASSWORD! });
    await expect(raw.signMessage(TEST_TENANT, protectedAgentId, "test")).rejects.toThrow(
      "PROTECTED_AGENT_IMMUTABLE",
    );
    await expect(
      raw.signRawHash(TEST_TENANT, protectedAgentId, `0x${"00".repeat(32)}`),
    ).rejects.toThrow("PROTECTED_AGENT_IMMUTABLE");
    await expect(
      raw.signTypedData({
        tenantId: TEST_TENANT,
        agentId: protectedAgentId,
        domain: {},
        types: {},
        primaryType: "Message",
        value: {},
      }),
    ).rejects.toThrow("PROTECTED_AGENT_IMMUTABLE");
  });

  it("blocks destructive and privilege-altering mutations with 403 PROTECTED_AGENT_IMMUTABLE", async () => {
    const deleteRes = await app.request(`/agents/${protectedAgentId}`, {
      method: "DELETE",
      headers: authedHeaders(officer1Token),
    });
    expect(deleteRes.status).toBe(403);
    expect(((await deleteRes.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");

    const policyRes = await app.request(`/agents/${protectedAgentId}/policies`, {
      method: "PUT",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify([]),
    });
    expect(policyRes.status).toBe(403);
    expect(((await policyRes.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");

    const tokenRes = await app.request(`/agents/${protectedAgentId}/token`, {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({ expiresIn: "1h" }),
    });
    expect(tokenRes.status).toBe(403);
    expect(((await tokenRes.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");

    const signerRes = await app.request(`/agents/${protectedAgentId}/signers`, {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({ name: "Extra Signer" }),
    });
    expect(signerRes.status).toBe(403);
    expect(((await signerRes.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");

    const quorumRes = await app.request(`/agents/${protectedAgentId}/key-quorums`, {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({ name: "Extra Quorum", threshold: 1 }),
    });
    expect(quorumRes.status).toBe(403);
    expect(((await quorumRes.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");
  });

  it("refuses an admin rule write on the locked protected row when the route precheck is stale (#966)", async () => {
    const db = getDb();
    // Simulate protection landing between the unlocked route precheck and the
    // canonical lock: the precheck passes, the locked-row check must refuse.
    const guardModule = await import("../middleware/protected-agent");
    const precheck = spyOn(guardModule, "rejectIfProtectedAgent").mockResolvedValue(null);
    const beforePolicies = await db
      .select({ id: policies.id })
      .from(policies)
      .where(eq(policies.agentId, protectedAgentId));
    const ruleId = `locked-refusal-${unique}`;
    try {
      const res = await app.request(`/agents/${protectedAgentId}/policies/rules`, {
        method: "POST",
        headers: authedHeaders(officer1Token),
        body: JSON.stringify({
          id: ruleId,
          type: "allowed-chains",
          enabled: true,
          config: { chains: ["eip155:8453"] },
        }),
      });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");
    } finally {
      precheck.mockRestore();
    }
    expect(
      await db
        .select({ id: policies.id })
        .from(policies)
        .where(eq(policies.agentId, protectedAgentId)),
    ).toEqual(beforePolicies);
    // Rule audits use the server-generated RULE id as resourceId and carry
    // the agent in metadata, so select by that pair rather than by agent id.
    // The refused attempt keeps its authorization evidence (which proves the
    // query matches rule audits at all) and has no completion event.
    const ruleAudits = (
      await db
        .select({
          action: auditEvents.action,
          resourceType: auditEvents.resourceType,
          resourceId: auditEvents.resourceId,
          metadata: auditEvents.metadata,
        })
        .from(auditEvents)
        .where(
          and(eq(auditEvents.tenantId, TEST_TENANT), eq(auditEvents.resourceType, "policy_rule")),
        )
    ).filter((row) => (row.metadata as { agentId?: string } | null)?.agentId === protectedAgentId);
    expect(ruleAudits.map((row) => row.action)).toEqual(["agent.policy_rule.create.authorized"]);
    const attemptedRuleId = ruleAudits[0]?.resourceId;
    expect(attemptedRuleId).toBeTruthy();
    expect(attemptedRuleId).not.toBe(protectedAgentId);
    expect(
      await db
        .select({ id: auditEvents.id })
        .from(auditEvents)
        .where(
          and(
            eq(auditEvents.tenantId, TEST_TENANT),
            eq(auditEvents.resourceId, attemptedRuleId as string),
            eq(auditEvents.action, "agent.policy_rule.create"),
          ),
        ),
    ).toHaveLength(0);
  });

  it("rejects unpinned chains and mismatched admin targets on POST /vault/:agentId/sign", async () => {
    const unpinnedRes = await app.request(`/vault/${protectedAgentId}/sign`, {
      method: "POST",
      headers: authedHeaders(officer1Token, { "Idempotency-Key": `unpinned-${unique}` }),
      body: JSON.stringify({
        chainId: 1,
        to: PINNED_ADMIN_BASE,
        value: "0",
        data: "0x12345678",
      }),
    });
    expect(unpinnedRes.status).toBe(403);
    expect(((await unpinnedRes.json()) as { code?: string }).code).toBe("PROTECTED_CHAIN_UNPINNED");

    const mismatchRes = await app.request(`/vault/${protectedAgentId}/sign`, {
      method: "POST",
      headers: authedHeaders(officer1Token, { "Idempotency-Key": `mismatch-${unique}` }),
      body: JSON.stringify({
        chainId: 8453,
        to: WRONG_ADMIN_ADDR,
        value: "0",
        data: "0x12345678",
      }),
    });
    expect(mismatchRes.status).toBe(403);
    expect(((await mismatchRes.json()) as { code?: string }).code).toBe("PROTECTED_ADMIN_MISMATCH");
    expect(governedSignCalls).toBe(0);
  });

  it("queues pinned admin calldata calls with a bound reviewDigest and never auto-signs", async () => {
    const signRes = await app.request(`/vault/${protectedAgentId}/sign`, {
      method: "POST",
      headers: authedHeaders(officer1Token, { "Idempotency-Key": `pinned-call-${unique}` }),
      body: JSON.stringify({
        chainId: 8453,
        to: PINNED_ADMIN_BASE,
        value: "0",
        data: "0xa9059cbb0000000000000000000000001111111111111111111111111111111111111111",
        broadcast: false,
        nonce: 0,
      }),
    });
    expect(signRes.status).toBe(202);
    const body = (await signRes.json()) as {
      ok: boolean;
      data: {
        txId: string;
        status: string;
        reviewDigest: string;
        requiredApprovals: number;
        approvalsRecorded: number;
      };
    };
    expect(body.ok).toBe(false);
    expect(body.data.status).toBe("pending_approval");
    expect(body.data.reviewDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(body.data.requiredApprovals).toBe(2);
    expect(body.data.approvalsRecorded).toBe(0);
    expect(governedSignCalls).toBe(0);

    queuedTxId = body.data.txId;
    queuedReviewDigest = body.data.reviewDigest;

    // Verify reviewDigest is exposed on GET /approvals
    const listRes = await app.request("/approvals?status=pending", {
      method: "GET",
      headers: authedHeaders(officer2Token),
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      ok: boolean;
      data: Array<{ txId: string; reviewDigest?: string; isProtected?: boolean }>;
    };
    const match = listBody.data.find((row) => row.txId === queuedTxId);
    expect(match?.reviewDigest).toBe(queuedReviewDigest);
    expect(match?.isProtected).toBe(true);
  });

  it("enforces officer eligibility, SoD, digest binding, duplicate rejection, and 2-of-3 threshold execution", async () => {
    // 1. Ineligible admin rejected
    const ineligibleRes = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(nonOfficerAdminToken),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(ineligibleRes.status).toBe(403);
    expect(((await ineligibleRes.json()) as { code?: string }).code).toBe("OFFICER_NOT_ELIGIBLE");

    // 2. Proposer self-approval rejected (officer1 proposed the tx)
    const selfRes = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer1Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(selfRes.status).toBe(403);
    expect(((await selfRes.json()) as { code?: string }).code).toBe(
      "OFFICER_SELF_APPROVAL_FORBIDDEN",
    );

    // 3. Wrong review digest rejected
    const badDigestRes = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer2Token),
      body: JSON.stringify({ reviewDigest: `sha256:${"0".repeat(64)}` }),
    });
    expect(badDigestRes.status).toBe(409);
    expect(((await badDigestRes.json()) as { code?: string }).code).toBe("REVIEW_DIGEST_MISMATCH");

    // 4. First distinct eligible officer vote records approval without executing
    const vote1Res = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer2Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(vote1Res.status).toBe(200);
    const vote1 = (await vote1Res.json()) as {
      ok: boolean;
      data: { status: string; approvalsRecorded: number; remaining: number };
    };
    expect(vote1.ok).toBe(true);
    expect(vote1.data.status).toBe("pending");
    expect(vote1.data.approvalsRecorded).toBe(1);
    expect(vote1.data.remaining).toBe(1);
    expect(governedSignCalls).toBe(0);

    // 5. Duplicate vote from same officer rejected
    const dupRes = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer2Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(dupRes.status).toBe(409);
    expect(((await dupRes.json()) as { code?: string }).code).toBe("OFFICER_DUPLICATE_APPROVAL");
    expect(governedSignCalls).toBe(0);

    // 6. Second distinct eligible officer meets 2-of-3 threshold and executes once
    const originalFetch = globalThis.fetch;
    if (USING_REAL_POSTGRES)
      globalThis.fetch = (async (_input, init) => {
        const rpc = JSON.parse(String(init?.body));
        if (rpc.method !== "eth_gasPrice") throw new Error("Unexpected RPC method");
        return Response.json({ jsonrpc: "2.0", id: rpc.id, result: "0x1" });
      }) as typeof fetch;
    const vote2Res = await app
      .request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
        method: "POST",
        headers: authedHeaders(officer3Token),
        body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
      })
      .finally(() => {
        globalThis.fetch = originalFetch;
      });
    if (!USING_REAL_POSTGRES) {
      expect(vote2Res.status).toBe(503);
      expect(await vote2Res.json()).toMatchObject({
        ok: false,
        code: "PROTECTED_COMMIT_BOUNDARY_UNAVAILABLE",
      });
      const [row] = await getDb()
        .select()
        .from(approvalQueue)
        .where(eq(approvalQueue.txId, queuedTxId));
      expect(row?.status).toBe("pending");
      expect(row?.consumedAt).toBeNull();
      expect(row?.officerApprovals.map((vote) => vote.userId)).toEqual([OFFICER_2_ID]);
      expect(governedSignCalls).toBe(0);
      return;
    }
    expect(vote2Res.status).toBe(200);
    const vote2 = (await vote2Res.json()) as {
      ok: boolean;
      data: { signedTx?: string; txHash?: string };
    };
    expect(vote2.ok).toBe(true);
    expect(vote2.data.signedTx).toMatch(/^0x[0-9a-f]+$/i);
    const [signed] = await getDb()
      .select()
      .from(transactions)
      .where(eq(transactions.id, queuedTxId));
    expect(signed?.status).toBe("signed");
    expect(signed?.signedArtifactEvidence).toBeTruthy();
    expect(governedSignCalls).toBe(1);

    // 7. Replay after approval fails closed (409) without double execution
    const replayRes = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer3Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(replayRes.status).toBe(409);
    expect(governedSignCalls).toBe(1);
  });
  it("requires fresh submission for an approved but unconsumed protected proposal", async () => {
    const db = getDb();
    await db
      .update(approvalQueue)
      .set({ status: "approved", consumedAt: null })
      .where(eq(approvalQueue.txId, queuedTxId));
    const before = governedSignCalls;
    const res = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer3Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: "PROTECTED_FRESH_SUBMISSION_REQUIRED" });
    expect(governedSignCalls).toBe(before);
  });
  it("refuses cleanup and resubmission of an unresolved consumed proposal", async () => {
    const db = getDb();
    const [queue] = await db
      .update(approvalQueue)
      .set({
        status: "approved",
        consumedAt: new Date(),
        consumedBy: "steward-protected-signer",
        resolvedByType: "user",
        resolvedById: OFFICER_3_ID,
      })
      .where(eq(approvalQueue.txId, queuedTxId))
      .returning({ id: approvalQueue.id });
    await db
      .update(transactions)
      .set({ status: "outcome_unknown" })
      .where(eq(transactions.id, queuedTxId));
    // Seed already-recorded evidence, not an embedded execution. A bare
    // consumed marker has no permission to publish a result or mint a permit.
    const [proposal] = await db.select().from(transactions).where(eq(transactions.id, queuedTxId));
    const existing = await db
      .select({ id: executionAuthorizationNonces.id })
      .from(executionAuthorizationNonces)
      .where(eq(executionAuthorizationNonces.approvalId, queue!.id));
    if (!existing.length) {
      const { mintExecutionAuthorization, consumeExecutionAuthorization } = await import(
        "../services/execution-authorization"
      );
      const input = {
        tenantId: TEST_TENANT,
        agentId: protectedAgentId,
        capability: "wallet.sign_transaction" as const,
        backend: "local-vault" as const,
        payloadDigest: proposal!.executionPayloadDigest!,
      };
      const auth = await mintExecutionAuthorization({
        ...input,
        requestId: crypto.randomUUID(),
        approvalId: queue!.id,
        policyRevisionHash: proposal!.executionPolicyRevisionHash!,
      });
      await consumeExecutionAuthorization(auth, input);
    }
    const before = governedSignCalls;
    const repeat = await app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer2Token),
      body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
    });
    expect(repeat.status).toBe(409);
    expect(await repeat.json()).toMatchObject({ code: "outcome_unknown" });
    const [row] = await db.select().from(transactions).where(eq(transactions.id, queuedTxId));
    const retry = await app.request(`/vault/${protectedAgentId}/sign`, {
      method: "POST",
      headers: authedHeaders(officer1Token, { "Idempotency-Key": crypto.randomUUID() }),
      body: JSON.stringify({
        to: row!.toAddress,
        value: row!.value,
        data: row!.data,
        chainId: row!.chainId,
        broadcast: false,
        nonce: 0,
      }),
    });
    expect(retry.status).toBe(409);
    expect(await retry.json()).toMatchObject({ code: "PROTECTED_RECONCILIATION_REQUIRED" });
    const rejection = await app.request(`/vault/${protectedAgentId}/reject/${queuedTxId}`, {
      method: "POST",
      headers: authedHeaders(officer2Token),
    });
    expect(rejection.status).toBe(409);
    expect(governedSignCalls).toBe(before);
  });
  it("repairs a reconciled claim's pending accounting once on retry without signing again", async () => {
    // Continues from the consumed outcome_unknown claim above. The receipt
    // poller promotes it on an exact-hash success receipt and settles the
    // reservation, but signedAt stays null and the staged accounting effect
    // is still pending (worker died before finishAccounting, or a stale
    // write reverted it).
    const db = getDb();
    const hash = `0x${"cd".repeat(32)}`;
    const [before] = await db.select().from(transactions).where(eq(transactions.id, queuedTxId));
    const [queueBefore] = await db
      .select()
      .from(approvalQueue)
      .where(eq(approvalQueue.txId, queuedTxId));
    const payload = before!.actionPayload as Record<string, unknown>;
    const staged = {
      ...payload,
      protectedSpendReservation: { queueId: queueBefore!.id, amount: "0", chainId: 8453 },
      recoveryEffectsType: "non_solana_vault_accounting",
      recoveryEffectsVersion: 1,
      recoveryEffectsState: "pending",
      recoveryEffectsEventId: `vault:${queuedTxId}`,
      recoveryEffectsOccurredAt: new Date().toISOString(),
      recoveryEffectsSpendContract: "broadcast_or_outcome_unknown",
      recoveryEffectsRecordSpend: true,
    };
    const nonces = async () =>
      (
        await db
          .select({ id: executionAuthorizationNonces.id })
          .from(executionAuthorizationNonces)
          .where(eq(executionAuthorizationNonces.approvalId, queueBefore!.id))
      ).length;
    const nonceCount = await nonces();
    const retry = () =>
      app.request(`/vault/${protectedAgentId}/approve/${queuedTxId}`, {
        method: "POST",
        headers: authedHeaders(officer2Token),
        body: JSON.stringify({ reviewDigest: queuedReviewDigest }),
      });
    const signs = governedSignCalls;

    // Without verified chain evidence a null signedAt stays a conflict.
    await db
      .update(transactions)
      .set({
        status: "confirmed",
        txHash: hash,
        signedAt: null,
        actionPayload: {
          ...staged,
          protectedSpendReservation: { ...staged.protectedSpendReservation, state: "held" },
        },
      })
      .where(eq(transactions.id, queuedTxId));
    expect((await retry()).status).toBe(409);

    for (const status of ["confirmed", "broadcast"] as const) {
      // A receipt recorded without the hash it was verified for, or for a
      // different hash, is not a verified outcome for this row.
      for (const receiptHash of [undefined, `0x${"ef".repeat(32)}`, hash]) {
        await db
          .update(transactions)
          .set({
            status,
            txHash: hash,
            signedAt: null,
            actionPayload: {
              ...staged,
              protectedSpendReservation: { ...staged.protectedSpendReservation, state: "settled" },
              lifecyclePolling: {
                receiptStatus: "success",
                blockNumber: "100",
                ...(receiptHash ? { receiptHash } : {}),
              },
            },
          })
          .where(eq(transactions.id, queuedTxId));
        if (receiptHash !== hash) expect((await retry()).status).toBe(409);
      }
      if (status === "confirmed" && redisConfiguredForRun()) {
        // Pinned fail-closed contract (vault-accounting-effects): Redis is
        // configured for the process but its API client is not connected,
        // as when a process never ran the startup connect. The verified
        // outcome stays recorded, but the request is not settled: 503 with
        // accounting still pending, nothing written to Redis, no signing and
        // no new permit. Only the API binding is dropped; the configuration
        // and every other Redis consumer are untouched. Runs without a
        // configured Redis have no such state to reach.
        const { isRedisAvailable, isRedisConfigured, shutdownRedis } = await import(
          "../middleware/redis"
        );
        await shutdownRedis();
        let unavailable: Response;
        try {
          expect({ configured: isRedisConfigured(), available: isRedisAvailable() }).toEqual({
            configured: true,
            available: false,
          });
          unavailable = await retry();
        } finally {
          await connectConfiguredRedis();
        }
        expect(unavailable.status).toBe(503);
        expect(unavailable.headers.get("Retry-After")).toBe("1");
        expect(await unavailable.json()).toMatchObject({
          ok: false,
          data: { txId: queuedTxId, status: "confirmed", accounting: "pending" },
        });
        const [pending] = await db
          .select()
          .from(transactions)
          .where(eq(transactions.id, queuedTxId));
        const pendingPayload = pending!.actionPayload as Record<string, unknown>;
        expect(pendingPayload.recoveryEffectsState).toBe("pending");
        expect(pendingPayload.recoveryEffectsToken).toBeUndefined();
        expect(pendingPayload.recoveryEffectsCompletedAt).toBeUndefined();
        expect(await readAgentAccounting(protectedAgentId, queuedTxId)).toEqual({
          aggregationRecorded: false,
          spendRecorded: false,
          txCount: 0,
          spendUnits: 0,
        });
        expect(governedSignCalls).toBe(signs);
        expect(await nonces()).toBe(nonceCount);
      }
      const first = await retry();
      expect(first.status).toBe(200);
      expect(await first.json()).toMatchObject({
        ok: true,
        data: { txId: queuedTxId, txHash: hash },
      });
      const [repaired] = await db
        .select()
        .from(transactions)
        .where(eq(transactions.id, queuedTxId));
      const repairedPayload = repaired!.actionPayload as Record<string, unknown>;
      expect(repairedPayload.recoveryEffectsState).toBe("complete");
      const completedAt = repairedPayload.recoveryEffectsCompletedAt;
      expect(completedAt).toEqual(expect.any(String));
      // Idempotent: a second retry reads the recorded hash, writes nothing.
      const second = await retry();
      expect(second.status).toBe(200);
      const [again] = await db.select().from(transactions).where(eq(transactions.id, queuedTxId));
      expect((again!.actionPayload as Record<string, unknown>).recoveryEffectsCompletedAt).toBe(
        completedAt,
      );
      expect(again!.signedAt).toBeNull();
      expect(again!.status).toBe(status);
      // A zero-value proposal aggregates but has no USD debit. The second
      // status pass re-stages the same event id, which Redis deduplicates.
      await expectAccountingRecordedOnce(protectedAgentId, queuedTxId, { spend: false });
    }
    const [queueAfter] = await db
      .select()
      .from(approvalQueue)
      .where(eq(approvalQueue.txId, queuedTxId));
    expect(queueAfter!.consumedAt?.getTime()).toBe(queueBefore!.consumedAt?.getTime());
    expect(queueAfter!.status).toBe("approved");
    expect(await nonces()).toBe(nonceCount);
    expect(governedSignCalls).toBe(signs);
  });
});
