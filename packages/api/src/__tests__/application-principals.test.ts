import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import crypto from "node:crypto";
import { signAccessToken } from "@stwd/auth";
import {
  agents,
  applicationPrincipals,
  applicationProposals,
  getDb,
  policies,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { GovernedVault } from "@stwd/vault";
import { inArray } from "drizzle-orm";
import {
  setupAgentBehaviorTestDatabase,
  USING_REAL_POSTGRES,
} from "./agent-behavior-test-database";

let app: typeof import("../app").app;
let vault: typeof import("../services/context").vault;
let closeDb: typeof import("@stwd/db").closeDb;
let generateApplicationPrincipalKey: typeof import("../middleware/application-principal").generateApplicationPrincipalKey;
let parseApplicationPrincipalKey: typeof import("../middleware/application-principal").parseApplicationPrincipalKey;
let restoreGovernedSign: (() => void) | null = null;
let governedSignCalls = 0;

const TENANT_A = `app-principal-a-${crypto.randomUUID().slice(0, 8)}`;
const TENANT_B = `app-principal-b-${crypto.randomUUID().slice(0, 8)}`;
const ADMIN_A_ID = crypto.randomUUID();
const MEMBER_A_ID = crypto.randomUUID();
const ADMIN_B_ID = crypto.randomUUID();

let adminAToken = "";
let adminAStaleMfaToken = "";
let memberAToken = "";
let adminBToken = "";

const AGENT_A1 = `agt_app_a1_${crypto.randomUUID().slice(0, 8)}`;
const AGENT_A2 = `agt_app_a2_${crypto.randomUUID().slice(0, 8)}`;
const AGENT_B1 = `agt_app_b1_${crypto.randomUUID().slice(0, 8)}`;
const RECIPIENT = "0x1111111111111111111111111111111111111111";

beforeAll(async () => {
  process.env.STEWARD_MASTER_PASSWORD ||= "test-master-password-app-principals";
  process.env.STEWARD_JWT_SECRET ||= "test-jwt-secret-app-principals-32bytes-minimum";
  process.env.STEWARD_AUDIT_HMAC_KEY ||=
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
  process.env.STEWARD_EXECUTION_AUTH_SECRET ||= "2".repeat(64);
  process.env.STEWARD_SESSION_COOKIE_SECURE = "false";

  await setupAgentBehaviorTestDatabase();
  const dbMod = await import("@stwd/db");
  closeDb = dbMod.closeDb;

  const appMod = await import("../app");
  app = appMod.app;
  const ctxMod = await import("../services/context");
  vault = ctxMod.vault;
  const middlewareMod = await import("../middleware/application-principal");
  generateApplicationPrincipalKey = middlewareMod.generateApplicationPrincipalKey;
  parseApplicationPrincipalKey = middlewareMod.parseApplicationPrincipalKey;

  const originalSign = GovernedVault.prototype.signTransactionAuthorized;
  GovernedVault.prototype.signTransactionAuthorized = async function (request, options) {
    governedSignCalls += 1;
    // Consume the single-use authorization just like the real GovernedVault does.
    const self = this as unknown as {
      verifyAuthorization?: (auth: unknown, expected: unknown) => Promise<void>;
    };
    if (typeof self.verifyAuthorization === "function") {
      await self.verifyAuthorization(options.executionAuthorization, {
        tenantId: request.tenantId,
        agentId: request.agentId,
        capability: "wallet.sign_transaction",
        payloadDigest: options.executionPayloadDigest,
        backend: options.executionAuthorization.backend,
      });
    }
    return `0x${"ab".repeat(32)}`;
  };
  restoreGovernedSign = () => {
    GovernedVault.prototype.signTransactionAuthorized = originalSign;
  };

  const db = getDb();
  await db.insert(tenants).values([
    { id: TENANT_A, name: "App Principal Tenant A", apiKeyHash: "hash-tenant-a" },
    { id: TENANT_B, name: "App Principal Tenant B", apiKeyHash: "hash-tenant-b" },
  ]);

  await db.insert(users).values([
    {
      id: ADMIN_A_ID,
      email: "admin-a@example.com",
      emailVerified: true,
      walletAddress: "0x0000000000000000000000000000000000000a01",
    },
    {
      id: MEMBER_A_ID,
      email: "member-a@example.com",
      emailVerified: true,
      walletAddress: "0x0000000000000000000000000000000000000a02",
    },
    {
      id: ADMIN_B_ID,
      email: "admin-b@example.com",
      emailVerified: true,
      walletAddress: "0x0000000000000000000000000000000000000b01",
    },
  ]);

  await db.insert(userTenants).values([
    { userId: ADMIN_A_ID, tenantId: TENANT_A, role: "owner" },
    { userId: MEMBER_A_ID, tenantId: TENANT_A, role: "member" },
    { userId: ADMIN_B_ID, tenantId: TENANT_B, role: "owner" },
  ]);

  await vault.createAgent(TENANT_A, AGENT_A1, "Agent A1");
  await vault.createAgent(TENANT_A, AGENT_A2, "Agent A2");
  await vault.createAgent(TENANT_B, AGENT_B1, "Agent B1");

  await db.insert(policies).values({
    id: `pol_${crypto.randomUUID().slice(0, 12)}`,
    agentId: AGENT_A1,
    type: "auto-approve-threshold",
    enabled: true,
    config: { threshold: "0" },
  });

  const now = Date.now();
  adminAToken = await signAccessToken({
    address: "0x0000000000000000000000000000000000000a01",
    tenantId: TENANT_A,
    userId: ADMIN_A_ID,
    mfaVerifiedAt: now,
  } as never);
  adminAStaleMfaToken = await signAccessToken({
    address: "0x0000000000000000000000000000000000000a01",
    tenantId: TENANT_A,
    userId: ADMIN_A_ID,
    mfaVerifiedAt: now - 30 * 60_000,
  } as never);
  memberAToken = await signAccessToken({
    address: "0x0000000000000000000000000000000000000a02",
    tenantId: TENANT_A,
    userId: MEMBER_A_ID,
    mfaVerifiedAt: now,
  } as never);
  adminBToken = await signAccessToken({
    address: "0x0000000000000000000000000000000000000b01",
    tenantId: TENANT_B,
    userId: ADMIN_B_ID,
    mfaVerifiedAt: now,
  } as never);
});

afterAll(async () => {
  restoreGovernedSign?.();
  const db = getDb();
  await db
    .delete(applicationProposals)
    .where(inArray(applicationProposals.tenantId, [TENANT_A, TENANT_B]));
  await db
    .delete(applicationPrincipals)
    .where(inArray(applicationPrincipals.tenantId, [TENANT_A, TENANT_B]));
  await db.delete(policies).where(inArray(policies.agentId, [AGENT_A1, AGENT_A2, AGENT_B1]));
  await db.delete(agents).where(inArray(agents.id, [AGENT_A1, AGENT_A2, AGENT_B1]));
  await db.delete(userTenants).where(inArray(userTenants.tenantId, [TENANT_A, TENANT_B]));
  await db.delete(users).where(inArray(users.id, [ADMIN_A_ID, MEMBER_A_ID, ADMIN_B_ID]));
  await db.delete(tenants).where(inArray(tenants.id, [TENANT_A, TENANT_B]));
  if (!USING_REAL_POSTGRES) {
    await closeDb();
  }
});

function bearer(token: string, extra?: Record<string, string>) {
  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    ...(extra ?? {}),
  };
}

describe("application principal key parsing", () => {
  it("generates and parses canonical apk_ keys and rejects malformed/tampered keys", () => {
    const { rawKey, keyHash } = generateApplicationPrincipalKey(
      "tenant-123",
      "apr_01234567-89ab-cdef-0123-456789abcdef",
    );
    expect(rawKey.startsWith("apk_")).toBe(true);
    expect(keyHash).toMatch(/^[0-9a-f]{64}$/);

    const parsed = parseApplicationPrincipalKey(rawKey);
    expect(parsed).not.toBeNull();
    expect(parsed?.tenantId).toBe("tenant-123");
    expect(parsed?.principalId).toBe("apr_01234567-89ab-cdef-0123-456789abcdef");

    expect(parseApplicationPrincipalKey("stwd_not_an_app_key")).toBeNull();
    expect(parseApplicationPrincipalKey("apk_bad")).toBeNull();
    expect(parseApplicationPrincipalKey(`${rawKey}00`)).toBeNull();
  });
});

describe("Application Principals & Proposal Boundary", () => {
  let principalA1Id = "";
  let principalA1Key = "";
  let principalA2Key = "";
  let principalB1Key = "";
  let proposalA1Id = "";
  let proposalA1Digest = "";

  it("enforces human admin + recent MFA for principal creation and hides keyHash on list", async () => {
    const memberRes = await app.request("/application-principals", {
      method: "POST",
      headers: bearer(memberAToken),
      body: JSON.stringify({
        name: "Unauthorized Member Principal",
        allowedAgentIds: [AGENT_A1],
        allowedChainIds: [8453],
      }),
    });
    expect(memberRes.status).toBe(403);

    const staleMfaRes = await app.request("/application-principals", {
      method: "POST",
      headers: bearer(adminAStaleMfaToken),
      body: JSON.stringify({
        name: "Stale MFA Principal",
        allowedAgentIds: [AGENT_A1],
        allowedChainIds: [8453],
      }),
    });
    expect(staleMfaRes.status).toBe(403);

    const createA1 = await app.request("/application-principals", {
      method: "POST",
      headers: bearer(adminAToken),
      body: JSON.stringify({
        name: "Order Router A1",
        allowedAgentIds: [AGENT_A1],
        allowedChainIds: [8453],
      }),
    });
    expect(createA1.status).toBe(201);
    const bodyA1 = (await createA1.json()) as {
      ok: boolean;
      data: { principal: { id: string; status: string }; apiKey: string };
    };
    expect(bodyA1.ok).toBe(true);
    expect(bodyA1.data.apiKey.startsWith("apk_")).toBe(true);
    principalA1Id = bodyA1.data.principal.id;
    principalA1Key = bodyA1.data.apiKey;

    const createA2 = await app.request("/application-principals", {
      method: "POST",
      headers: bearer(adminAToken),
      body: JSON.stringify({
        name: "Secondary Router A2",
        allowedAgentIds: [AGENT_A1, AGENT_A2],
        allowedChainIds: [8453],
      }),
    });
    expect(createA2.status).toBe(201);
    principalA2Key = ((await createA2.json()) as { data: { apiKey: string } }).data.apiKey;

    const createB1 = await app.request("/application-principals", {
      method: "POST",
      headers: bearer(adminBToken),
      body: JSON.stringify({
        name: "Tenant B Router",
        allowedAgentIds: [AGENT_B1],
        allowedChainIds: [8453],
      }),
    });
    expect(createB1.status).toBe(201);
    principalB1Key = ((await createB1.json()) as { data: { apiKey: string } }).data.apiKey;

    const listRes = await app.request("/application-principals", {
      method: "GET",
      headers: bearer(adminAToken),
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      ok: boolean;
      data: { principals: Array<Record<string, unknown>> };
    };
    expect(listBody.data.principals.length).toBeGreaterThanOrEqual(2);
    for (const p of listBody.data.principals) {
      expect(p.keyHash).toBeUndefined();
      expect(p.apiKey).toBeUndefined();
    }
  });

  it("blocks apk_ credentials from reaching vault, agents, approvals, and admin surfaces", async () => {
    const blockedPaths = [
      { method: "GET", path: "/agents" },
      { method: "POST", path: `/vault/${AGENT_A1}/sign` },
      { method: "GET", path: "/approvals" },
      { method: "GET", path: "/application-principals" },
      { method: "GET", path: "/policies" },
    ];

    for (const check of blockedPaths) {
      const res = await app.request(check.path, {
        method: check.method,
        headers: bearer(principalA1Key),
        ...(check.method === "POST" ? { body: JSON.stringify({ to: RECIPIENT, value: "0" }) } : {}),
      });
      expect(res.status).toBe(403);
    }

    // Non-apk session JWT cannot authenticate to /application/*
    const jwtOnAppRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(adminAToken),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "0",
        idempotencyKey: "jwt-should-fail",
      }),
    });
    expect(jwtOnAppRes.status).toBe(401);

    // Mismatched tenant header fails closed with 403
    const mismatchTenantRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "X-Steward-Tenant": TENANT_B }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "0",
        idempotencyKey: "mismatch-tenant",
      }),
    });
    expect(mismatchTenantRes.status).toBe(403);
  });

  it("enforces agent/chain allowlists, durable idempotency, conflict 409, and non-enumerating exact reads", async () => {
    // Disallowed agent -> 403
    const badAgentRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-bad-agent" }),
      body: JSON.stringify({
        agentId: AGENT_A2,
        chainId: 8453,
        to: RECIPIENT,
        value: "0",
      }),
    });
    expect(badAgentRes.status).toBe(403);

    // Disallowed chain -> 403
    const badChainRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-bad-chain" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 1,
        to: RECIPIENT,
        value: "0",
      }),
    });
    expect(badChainRes.status).toBe(403);

    // Valid submit -> 201
    const submitRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-order-1" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "1000",
        data: "0xdeadbeef",
      }),
    });
    expect(submitRes.status).toBe(201);
    const submitBody = (await submitRes.json()) as {
      ok: boolean;
      data: {
        proposal: { id: string; status: string; proposalDigest: string };
        idempotentReplay: boolean;
      };
    };
    expect(submitBody.ok).toBe(true);
    expect(submitBody.data.idempotentReplay).toBe(false);
    expect(submitBody.data.proposal.status).toBe("pending");
    expect(submitBody.data.proposal.proposalDigest.startsWith("sha256:")).toBe(true);
    proposalA1Id = submitBody.data.proposal.id;
    proposalA1Digest = submitBody.data.proposal.proposalDigest;

    // Idempotent replay with identical payload -> 200 same proposal ID
    const replayRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-order-1" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT.toUpperCase().replace("0X", "0x"),
        value: "1000",
        data: "0xDEADBEEF",
      }),
    });
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as {
      data: { proposal: { id: string }; idempotentReplay: boolean };
    };
    expect(replayBody.data.proposal.id).toBe(proposalA1Id);
    expect(replayBody.data.idempotentReplay).toBe(true);

    // Idempotency key conflict with mutated payload -> 409
    const conflictRes = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-order-1" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "2000",
        data: "0xdeadbeef",
      }),
    });
    expect(conflictRes.status).toBe(409);

    // Exact read by owning principal -> 200
    const ownReadRes = await app.request(`/application/proposals/${proposalA1Id}`, {
      method: "GET",
      headers: bearer(principalA1Key),
    });
    expect(ownReadRes.status).toBe(200);

    // Non-enumerating: collection list is not exposed (404)
    const listAttemptRes = await app.request("/application/proposals", {
      method: "GET",
      headers: bearer(principalA1Key),
    });
    expect(listAttemptRes.status).toBe(404);

    // Non-enumerating: another principal in SAME tenant gets 404
    const siblingReadRes = await app.request(`/application/proposals/${proposalA1Id}`, {
      method: "GET",
      headers: bearer(principalA2Key),
    });
    expect(siblingReadRes.status).toBe(404);

    // Non-enumerating: principal in OTHER tenant gets 404
    const crossTenantReadRes = await app.request(`/application/proposals/${proposalA1Id}`, {
      method: "GET",
      headers: bearer(principalB1Key),
    });
    expect(crossTenantReadRes.status).toBe(404);
  });

  it("enforces MFA-gated approval and replay-safe governed execution", async () => {
    // Cannot execute pending proposal before approval
    const execPendingRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/execute`,
      {
        method: "POST",
        headers: bearer(adminAToken),
        body: JSON.stringify({ broadcast: false }),
      },
    );
    expect(execPendingRes.status).toBe(409);

    // Stale MFA cannot approve
    const staleApproveRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/approve`,
      {
        method: "POST",
        headers: bearer(adminAStaleMfaToken),
      },
    );
    expect(staleApproveRes.status).toBe(403);

    // Approve with fresh MFA -> 200 approved
    const approveRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/approve`,
      {
        method: "POST",
        headers: bearer(adminAToken),
      },
    );
    expect(approveRes.status).toBe(200);
    const approveBody = (await approveRes.json()) as {
      data: { proposal: { status: string; approvedBy: string } };
    };
    expect(approveBody.data.proposal.status).toBe("approved");
    expect(approveBody.data.proposal.approvedBy).toBe(ADMIN_A_ID);

    // Wrong digest fails closed with 409 and does NOT consume approval
    const wrongDigestRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/execute`,
      {
        method: "POST",
        headers: bearer(adminAToken),
        body: JSON.stringify({ broadcast: false, proposalDigest: "sha256:wrong" }),
      },
    );
    expect(wrongDigestRes.status).toBe(409);
    expect(governedSignCalls).toBe(0);

    // Stale MFA cannot execute
    const staleExecRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/execute`,
      {
        method: "POST",
        headers: bearer(adminAStaleMfaToken),
        body: JSON.stringify({ broadcast: false, proposalDigest: proposalA1Digest }),
      },
    );
    expect(staleExecRes.status).toBe(403);

    // Execute with fresh MFA + matching digest -> 200 executed once
    const execRes = await app.request(`/application-principals/proposals/${proposalA1Id}/execute`, {
      method: "POST",
      headers: bearer(adminAToken),
      body: JSON.stringify({ broadcast: false, proposalDigest: proposalA1Digest }),
    });
    expect(execRes.status).toBe(200);
    const execBody = (await execRes.json()) as {
      ok: boolean;
      data: { proposal: { status: string; executionTxHash: string }; signedTx: string };
    };
    expect(execBody.ok).toBe(true);
    expect(execBody.data.proposal.status).toBe("executed");
    expect(execBody.data.signedTx).toBe(`0x${"ab".repeat(32)}`);
    expect(governedSignCalls).toBe(1);

    // Replay execution -> 409 PROPOSAL_ALREADY_EXECUTED (no second signing!)
    const replayExecRes = await app.request(
      `/application-principals/proposals/${proposalA1Id}/execute`,
      {
        method: "POST",
        headers: bearer(adminAToken),
        body: JSON.stringify({ broadcast: false, proposalDigest: proposalA1Digest }),
      },
    );
    expect(replayExecRes.status).toBe(409);
    expect(governedSignCalls).toBe(1);

    // Owning principal can read updated executed status
    const afterReadRes = await app.request(`/application/proposals/${proposalA1Id}`, {
      method: "GET",
      headers: bearer(principalA1Key),
    });
    expect(afterReadRes.status).toBe(200);
    const afterBody = (await afterReadRes.json()) as {
      data: { proposal: { status: string; executionTxHash: string } };
    };
    expect(afterBody.data.proposal.status).toBe("executed");
    expect(afterBody.data.proposal.executionTxHash).toBe(`0x${"ab".repeat(32)}`);
  });

  it("revokes principals fail-closed and blocks executing proposals from revoked principals", async () => {
    // Submit + approve a second proposal before revoking principalA1
    const submit2 = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-order-2" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "500",
      }),
    });
    expect(submit2.status).toBe(201);
    const proposal2Id = ((await submit2.json()) as { data: { proposal: { id: string } } }).data
      .proposal.id;

    const approve2 = await app.request(`/application-principals/proposals/${proposal2Id}/approve`, {
      method: "POST",
      headers: bearer(adminAToken),
    });
    expect(approve2.status).toBe(200);

    // Revoke principalA1
    const revokeRes = await app.request(`/application-principals/${principalA1Id}`, {
      method: "DELETE",
      headers: bearer(adminAToken),
    });
    expect(revokeRes.status).toBe(200);

    // Revoked key can no longer submit or read proposals (401)
    const afterRevokeSubmit = await app.request("/application/proposals", {
      method: "POST",
      headers: bearer(principalA1Key, { "Idempotency-Key": "idem-after-revoke" }),
      body: JSON.stringify({
        agentId: AGENT_A1,
        chainId: 8453,
        to: RECIPIENT,
        value: "1",
      }),
    });
    expect(afterRevokeSubmit.status).toBe(401);

    // Previously approved proposal from revoked principal fails closed on execute (409)
    const execRevokedRes = await app.request(
      `/application-principals/proposals/${proposal2Id}/execute`,
      {
        method: "POST",
        headers: bearer(adminAToken),
        body: JSON.stringify({ broadcast: false }),
      },
    );
    expect(execRevokedRes.status).toBe(409);
    expect(governedSignCalls).toBe(1);
  });
});
