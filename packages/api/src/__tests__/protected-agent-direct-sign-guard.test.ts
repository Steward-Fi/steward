import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import {
  agents,
  approvalQueue,
  closeDb,
  encryptedChainKeys,
  getDb,
  tenants,
  transactions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { computeProtectedReviewDigest, GovernedVault, KeyStore, Vault } from "@stwd/vault";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";
import {
  consumeExecutionAuthorization,
  executionPayloadDigestForEvmSign,
  mintExecutionAuthorization,
} from "../services/execution-authorization";

const tenantId = crypto.randomUUID(),
  agentId = crypto.randomUUID(),
  userId = crypto.randomUUID(),
  txId = crypto.randomUUID(),
  queueId = crypto.randomUUID();
const request = {
  tenantId,
  agentId,
  chainId: 8453,
  to: "0x0000000000000000000000000000000000000002",
  value: "0",
  data: "0x1234",
  nonce: 0,
  broadcast: false,
};
const reviewDigest = computeProtectedReviewDigest(request);
let raw: Vault, mounted: Hono<{ Variables: AppVariables }>;
beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD ||= crypto.randomUUID();
  process.env.STEWARD_EXECUTION_AUTH_SECRET ||= crypto.randomUUID().replaceAll("-", "");
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, () => client.close());
  const { vaultRoutes } = await import("../routes/vault");
  mounted = new Hono<{ Variables: AppVariables }>();
  mounted.use("*", async (c, next) => {
    c.set("tenantId", tenantId);
    c.set("authType", "session-jwt");
    c.set("userId", userId);
    c.set("tenantRole", "admin");
    c.set("sessionMfaVerifiedAt", Date.now());
    await next();
  });
  mounted.route("/vault", vaultRoutes);
  await getDb()
    .insert(tenants)
    .values({ id: tenantId, name: "Guard", apiKeyHash: crypto.randomUUID() });
  raw = new Vault({ masterPassword: process.env.STEWARD_MASTER_PASSWORD });
  await raw.createAgent(tenantId, agentId, "Guard");
  await getDb()
    .update(agents)
    .set({
      isProtected: true,
      protectedConfig: {
        version: 1,
        officerUserIds: [userId],
        requiredApprovals: 1,
        reviewDigestPolicy: "required",
        pinnedAdminByChain: { "8453": request.to },
      },
    })
    .where(eq(agents.id, agentId));
  await getDb().insert(transactions).values({
    id: txId,
    agentId,
    status: "pending",
    chainId: 8453,
    value: "0",
    toAddress: request.to,
    data: request.data,
  });
  await getDb()
    .insert(approvalQueue)
    .values({
      id: queueId,
      txId,
      agentId,
      status: "approved",
      reviewDigest,
      officerApprovals: [{ userId, reviewDigest, approvedAt: new Date().toISOString() }],
    });
});
afterAll(async () => {
  await closeDb();
});
describe("protected agents reject alternate signing surfaces", () => {
  for (const path of [
    "sign-message",
    "sign-raw-hash",
    "sign-raw-digest",
    "sign-typed-data",
    "sign-user-operation",
    "sign-authorization",
    "monero/transfer",
  ])
    it(`denies the mounted ${path} route before signer setup`, async () => {
      const res = await mounted.request(`/vault/${agentId}/${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ code: "PROTECTED_AGENT_IMMUTABLE" });
    });
  it("denies raw signing and export before decrypt, including venue wallet assertions", async () => {
    const decrypt = spyOn(KeyStore.prototype, "decrypt");
    try {
      await expect(raw.signTransaction(request, { txId })).rejects.toThrow(
        "PROTECTED_AGENT_IMMUTABLE",
      );
      await expect(
        raw.signTransaction(
          { ...request, venue: "hyperliquid", walletAddress: request.to },
          { txId },
        ),
      ).rejects.toThrow("PROTECTED_AGENT_IMMUTABLE");
      await expect(
        raw.exportPrivateKey(tenantId, agentId, { breakGlass: true, actorId: userId }),
      ).rejects.toThrow("PROTECTED_AGENT_IMMUTABLE");
      expect(decrypt).not.toHaveBeenCalled();
    } finally {
      decrypt.mockRestore();
    }
  });
  it("fingerprints the local sealed binding without decrypting at review", async () => {
    const decrypt = spyOn(KeyStore.prototype, "decrypt");
    try {
      const sentinel = new Error("rollback fixture");
      await expect(
        getDb().transaction(async (tx) => {
          const before = await raw.resolveProtectedExecutionTarget(request, tx);
          expect(before.backend).toBe("local-vault");
          await tx
            .update(encryptedChainKeys)
            .set({ ciphertext: "changed-test-binding" })
            .where(eq(encryptedChainKeys.agentId, agentId));
          const after = await raw.resolveProtectedExecutionTarget(request, tx);
          expect(after.custodyFingerprint).not.toBe(before.custodyFingerprint);
          throw sentinel;
        }),
      ).rejects.toThrow(sentinel);
      expect(decrypt).not.toHaveBeenCalled();
    } finally {
      decrypt.mockRestore();
    }
  });
  it("a genuine authorization and historical quorum cannot stand in for a dispatch permit", async () => {
    const digest = executionPayloadDigestForEvmSign(request),
      auth = await mintExecutionAuthorization({
        requestId: txId,
        tenantId,
        agentId,
        capability: "wallet.sign_transaction",
        payloadDigest: digest,
        backend: "local-vault",
        approvalId: queueId,
      });
    const gateway = new GovernedVault(raw, consumeExecutionAuthorization);
    const opts = { executionAuthorization: auth, executionPayloadDigest: digest, txId };
    await expect(
      gateway.signTransactionAuthorized(request, {
        ...opts,
        protectedPermit: { queueId, txId, reviewDigest },
      }),
    ).rejects.toThrow();
    await expect(gateway.signTransactionAuthorized(request, opts)).rejects.toThrow(
      "PROTECTED_AGENT_IMMUTABLE",
    );
    const [row] = await getDb().select().from(approvalQueue).where(eq(approvalQueue.id, queueId));
    expect(row?.consumedAt).toBeNull();
  });
});
