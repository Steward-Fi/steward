/**
 * Who may change an agent's signers, quorums, policy rules and freeze state, and
 * who may read its vault data. Requests go through the real `tenantAuth`, with
 * real tokens, into the real routers.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { generateApiKey, signAccessToken, signAgentToken } from "@stwd/auth";
import {
  agentKeyQuorums,
  agentSigners,
  agents,
  closeDb,
  getDb,
  policies,
  tenants,
  users,
  userTenants,
  vaultSigningFreezes,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(60_000);

const TENANT = "agent-authz-a";
const OTHER_TENANT = "agent-authz-b";
const AGENT = "agent-authz-target";
const SIBLING = "agent-authz-sibling";
const RULE_ID = "agent-authz-rule";
const signerId = randomUUID();
const quorumId = randomUUID();

let app: Hono<{ Variables: AppVariables }>;
let tenantApiKey = "";

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  const apiKey = generateApiKey();
  tenantApiKey = apiKey.key;
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT, name: TENANT, apiKeyHash: apiKey.hash },
      { id: OTHER_TENANT, name: OTHER_TENANT, apiKeyHash: generateApiKey().hash },
    ]);
  await getDb()
    .insert(agents)
    .values(
      [AGENT, SIBLING].map((id, index) => ({
        id,
        tenantId: TENANT,
        name: id,
        walletAddress: `0x${String(index + 1).repeat(40)}`,
      })),
    );
  await getDb()
    .insert(policies)
    .values({
      id: RULE_ID,
      agentId: AGENT,
      type: "spending-limit",
      enabled: true,
      config: { maxPerTx: "100", maxPerDay: "100", maxPerWeek: "100" },
    });
  await getDb()
    .insert(agentSigners)
    .values({
      id: signerId,
      tenantId: TENANT,
      agentId: AGENT,
      signerType: "delegated",
      subjectType: "wallet",
      subjectId: "subject",
      permissions: ["sign_message"],
    });
  await getDb()
    .insert(agentKeyQuorums)
    .values({
      id: quorumId,
      tenantId: TENANT,
      agentId: AGENT,
      name: "quorum",
      threshold: 1,
      memberSignerIds: [signerId],
      permissions: ["sign_message"],
    });
  await getDb().insert(vaultSigningFreezes).values({
    tenantId: TENANT,
    scopeType: "agent",
    agentId: AGENT,
    reason: "test",
    createdByType: "user",
    createdById: "test",
  });

  const [{ tenantAuth }, { agentRoutes }, { vaultRoutes }] = await Promise.all([
    import("../services/context"),
    import("../routes/agents"),
    import("../routes/vault"),
  ]);
  app = new Hono<{ Variables: AppVariables }>();
  app.use("*", (c, next) => tenantAuth(c, next));
  app.route("/agents", agentRoutes);
  app.route("/vault", vaultRoutes);
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function session(role: "owner" | "admin" | "developer" | "member", options = {}) {
  const { tenantId, mfa } = { tenantId: TENANT, mfa: true, ...options } as {
    tenantId: string;
    mfa: boolean;
  };
  const userId = randomUUID();
  await getDb()
    .insert(users)
    .values({ id: userId, email: `${userId}@example.test` });
  await getDb().insert(userTenants).values({ userId, tenantId, role });
  const token = await signAccessToken(
    {
      address: `0x${"1".repeat(40)}`,
      tenantId,
      userId,
      ...(mfa ? { mfaVerifiedAt: Date.now(), mfaMethod: "totp" } : {}),
    },
    "1h",
  );
  return { authorization: `Bearer ${token}` };
}

async function agentToken(agentId: string) {
  const token = await signAgentToken({ agentId, tenantId: TENANT, scopes: ["agent"] }, "1h");
  return { authorization: `Bearer ${token}` };
}

const apiKeyHeaders = () => ({ "X-Steward-Tenant": TENANT, "X-Steward-Key": tenantApiKey });

async function send(
  headers: Record<string, string>,
  path: string,
  method = "GET",
  body?: Record<string, unknown>,
) {
  const res = await app.request(path, {
    method,
    headers: { "content-type": "application/json", ...headers },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const json = (await res.json()) as { error?: string };
  return { status: res.status, error: json.error };
}

const rule = {
  type: "spending-limit",
  enabled: true,
  config: { maxPerTx: "999", maxPerDay: "999", maxPerWeek: "999" },
};
const quorum = {
  name: "new",
  threshold: 1,
  memberSignerIds: [signerId],
  permissions: ["sign_message"],
};
const base = `/agents/${AGENT}`;
const mutations: Array<{
  name: string;
  method: string;
  path: string;
  body?: Record<string, unknown>;
}> = [
  { name: "unfreeze", method: "POST", path: `${base}/unfreeze` },
  {
    name: "signer update",
    method: "PATCH",
    path: `${base}/signers/${signerId}`,
    body: { permissions: ["sign_transaction"] },
  },
  { name: "signer revocation", method: "DELETE", path: `${base}/signers/${signerId}` },
  { name: "quorum creation", method: "POST", path: `${base}/key-quorums`, body: quorum },
  {
    name: "quorum update",
    method: "PATCH",
    path: `${base}/key-quorums/${quorumId}`,
    body: { permissions: ["sign_transaction"] },
  },
  { name: "quorum revocation", method: "DELETE", path: `${base}/key-quorums/${quorumId}` },
  { name: "policy rule creation", method: "POST", path: `${base}/policies/rules`, body: rule },
  {
    name: "policy rule update",
    method: "PATCH",
    path: `${base}/policies/rules/${RULE_ID}`,
    body: { config: rule.config },
  },
  {
    name: "policy rule deletion",
    method: "DELETE",
    path: `${base}/policies/rules/${RULE_ID}`,
  },
];

async function state() {
  const db = getDb();
  return JSON.stringify([
    await db.select().from(agentSigners).where(eq(agentSigners.agentId, AGENT)),
    await db.select().from(agentKeyQuorums).where(eq(agentKeyQuorums.agentId, AGENT)),
    await db.select().from(policies).where(eq(policies.agentId, AGENT)),
    await db.select().from(vaultSigningFreezes).where(eq(vaultSigningFreezes.agentId, AGENT)),
  ]);
}

describe("agent administration", () => {
  for (const { name, method, path, body } of mutations) {
    it(`refuses ${name} to anyone but a tenant admin with recent MFA`, async () => {
      const before = await state();
      const refused = {
        member: await session("member"),
        developer: await session("developer"),
        "admin without MFA": await session("admin", { mfa: false }),
        "the agent itself": await agentToken(AGENT),
        "tenant API key": apiKeyHeaders(),
      };
      for (const [who, headers] of Object.entries(refused)) {
        expect({ who, status: (await send(headers, path, method, body)).status }).toEqual({
          who,
          status: 403,
        });
      }
      const otherTenantOwner = await session("owner", { tenantId: OTHER_TENANT });
      expect(await send(otherTenantOwner, path, method, body)).toEqual({
        status: 404,
        error: "Agent not found",
      });
      expect(await state()).toBe(before);
    });
  }

  it("lets a tenant admin with recent MFA lift the freeze", async () => {
    const admin = await session("admin");
    expect((await send(admin, `${base}/unfreeze`, "POST")).status).toBe(200);
    const [freeze] = await getDb()
      .select()
      .from(vaultSigningFreezes)
      .where(eq(vaultSigningFreezes.agentId, AGENT));
    expect(freeze?.liftedAt).toBeInstanceOf(Date);
  });
});

describe("agent vault and policy reads", () => {
  const reads = [
    `/vault/${AGENT}/history`,
    `/vault/${AGENT}/pending`,
    `/vault/${AGENT}/addresses`,
    `/agents/${AGENT}/policies/rules`,
    `/agents/${AGENT}/policies/rules/${RULE_ID}`,
  ];
  for (const path of reads) {
    it(`GET ${path.replace(AGENT, ":agentId").replace(RULE_ID, ":ruleId")} stays inside the agent and tenant`, async () => {
      expect((await send(await agentToken(AGENT), path)).status).toBe(200);
      expect((await send(await agentToken(SIBLING), path)).status).toBe(403);
      expect((await send(await session("member"), path)).status).toBe(403);
      expect((await send(await session("owner", { tenantId: OTHER_TENANT }), path)).status).toBe(
        404,
      );
    });
  }
});
