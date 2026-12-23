/** Refusals on `/approvals/:txId/approve` and `/approvals/:txId/deny`. */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { signAccessToken, signAgentToken } from "@stwd/auth";
import {
  agents,
  approvalQueue,
  closeDb,
  getDb,
  tenants,
  transactions,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

setDefaultTimeout(60_000);

const TENANT = "approval-refusal-a";
const OTHER_TENANT = "approval-refusal-b";
const AGENT = "approval-refusal-agent";

let app: Hono<{ Variables: AppVariables }>;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  for (const id of [TENANT, OTHER_TENANT]) {
    await getDb()
      .insert(tenants)
      .values({ id, name: id, apiKeyHash: `hash-${id}` });
  }
  await getDb().insert(agents).values({
    id: AGENT,
    tenantId: TENANT,
    name: AGENT,
    walletAddress: "0x1234567890123456789012345678901234567890",
  });
  const [{ tenantAuth }, { approvalRoutes }] = await Promise.all([
    import("../services/context"),
    import("../routes/approvals"),
  ]);
  app = new Hono<{ Variables: AppVariables }>();
  app.use("*", (c, next) => tenantAuth(c, next));
  app.route("/approvals", approvalRoutes);
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function session(role: string, { tenantId = TENANT, mfaVerifiedAt = Date.now() } = {}) {
  const userId = randomUUID();
  await getDb()
    .insert(users)
    .values({ id: userId, email: `${userId}@example.test` });
  await getDb().insert(userTenants).values({ userId, tenantId, role });
  return signAccessToken(
    { address: `0x${"1".repeat(40)}`, tenantId, userId, mfaVerifiedAt, mfaMethod: "totp" },
    "1h",
  );
}

async function seed(
  queueStatus: "pending" | "approved" | "rejected" = "pending",
  transactionStatus: "pending" | "signed" | "rejected" = "pending",
) {
  const txId = `tx-${randomUUID()}`;
  await getDb().insert(transactions).values({
    id: txId,
    agentId: AGENT,
    status: transactionStatus,
    toAddress: "0x0000000000000000000000000000000000000001",
    value: "1",
    chainId: 8453,
  });
  await getDb()
    .insert(approvalQueue)
    .values({ id: `aq-${txId}`, txId, agentId: AGENT, status: queueStatus });
  return txId;
}

async function stored(txId: string) {
  const [row] = await getDb()
    .select({ queue: approvalQueue.status, transaction: transactions.status })
    .from(approvalQueue)
    .innerJoin(transactions, eq(transactions.id, approvalQueue.txId))
    .where(eq(approvalQueue.txId, txId));
  return row;
}

async function decide(decision: "approve" | "deny", txId: string, token: string) {
  const res = await app.request(`/approvals/${txId}/${decision}`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({ reason: "not expected", comment: "ok" }),
  });
  const json = (await res.json()) as { error?: string };
  return { status: res.status, error: json.error };
}

for (const decision of ["approve", "deny"] as const) {
  describe(`POST /approvals/:txId/${decision}`, () => {
    it("refuses callers who are not an admin with recent MFA", async () => {
      const txId = await seed();
      const refused = {
        member: await session("member"),
        "stale MFA": await session("owner", { mfaVerifiedAt: Date.now() - 60 * 60_000 }),
        agent: await signAgentToken({ agentId: AGENT, tenantId: TENANT, scopes: ["agent"] }, "1h"),
      };
      for (const [who, token] of Object.entries(refused)) {
        expect({ who, status: (await decide(decision, txId, token)).status }).toEqual({
          who,
          status: 403,
        });
      }
      expect(await stored(txId)).toEqual({ queue: "pending", transaction: "pending" });
    });

    it("hides another tenant's approval", async () => {
      const txId = await seed();
      const outsider = await session("owner", { tenantId: OTHER_TENANT });
      expect((await decide(decision, txId, outsider)).status).toBe(404);
      expect(await stored(txId)).toEqual({ queue: "pending", transaction: "pending" });
    });

    it("refuses an approval that was already decided", async () => {
      const owner = await session("owner");
      for (const status of ["approved", "rejected"] as const) {
        const txId = await seed(status);
        expect(await decide(decision, txId, owner)).toEqual({
          status: 400,
          error: `Approval already ${status}`,
        });
        expect(await stored(txId)).toEqual({ queue: status, transaction: "pending" });
      }
    });

    it("refuses a pending approval whose transaction was already signed", async () => {
      const txId = await seed("pending", "signed");
      expect(await decide(decision, txId, await session("owner"))).toEqual({
        status: 409,
        error: "Approval transaction already signed",
      });
      expect(await stored(txId)).toEqual({ queue: "pending", transaction: "signed" });
    });
  });
}

describe("repeated denial", () => {
  it("denies once and refuses the second attempt", async () => {
    const txId = await seed();
    const owner = await session("owner");
    expect((await decide("deny", txId, owner)).status).toBe(200);
    expect((await decide("deny", txId, owner)).status).toBe(400);
    expect(await stored(txId)).toEqual({ queue: "rejected", transaction: "rejected" });
  });
});
