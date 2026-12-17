import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { getDb, policies, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { getAddress, type Hex } from "viem";
import {
  allocateEvmNonce,
  buildSafeRbfReplacement,
  getUserWalletInstitutionalProfile,
  type HostedWalletRpcClient,
  isNonExportableUserWallet,
  MIN_RBF_FEE_BUMP_BPS,
  provisionUserWallet,
  reconcileHostedWalletNonce,
  Vault,
} from "../index";

const SUFFIX = crypto.randomUUID().slice(0, 8);
const TOKEN = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const RECOVERY_KEY = getAddress("0x3333333333333333333333333333333333333333");
const WALLET_ADDR = getAddress("0x1111111111111111111111111111111111111111");
const RECIPIENT = getAddress("0x2222222222222222222222222222222222222222");
const SAMPLE_TX_HASH = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as Hex;

let vault: Vault;
let pgliteHandle: Awaited<ReturnType<typeof createPGLiteDb>>;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  pgliteHandle = await createPGLiteDb();
  setPGLiteOverride(pgliteHandle.db);
  vault = new Vault({ masterPassword: "institutional-hosted-wallet-test-password" });
});

afterAll(async () => {
  setPGLiteOverride(null);
  await pgliteHandle.client.close();
});

async function ensureTenant(id: string) {
  await getDb()
    .insert(tenants)
    .values({ id, name: id, apiKeyHash: `hash-${id}` })
    .onConflictDoNothing();
}

async function ensurePersonalTenant(userId: string) {
  const tenantId = `personal-${userId}`;
  const now = new Date();
  await getDb().transaction(async (tx) => {
    await tx
      .insert(users)
      .values({ id: userId, email: `${userId}@example.test`, createdAt: now, updatedAt: now })
      .onConflictDoNothing();
    await tx
      .insert(tenants)
      .values({ id: tenantId, name: tenantId, apiKeyHash: `hash-${tenantId}` })
      .onConflictDoNothing();
    await tx.insert(userTenants).values({ userId, tenantId, role: "owner" }).onConflictDoNothing();
  });
}

describe("Institutional hosted user wallet tiers and policies", () => {
  test("institutional-kms tier fails closed without external handle unless local fallback is explicit", async () => {
    const userId = crypto.randomUUID();
    await ensurePersonalTenant(userId);

    await expect(
      provisionUserWallet(vault, userId, "Alice", undefined, 0, {
        tier: "institutional-kms",
      }),
    ).rejects.toThrow("institutional-kms tier requires externalKeyHandle");

    const ok = await provisionUserWallet(vault, userId, "Alice", undefined, 0, {
      tier: "institutional-kms",
      externalKeyHandle: { providerId: "aws-kms", keyId: "arn:aws:kms:us-east-1:123:key/abc" },
      approvedContracts: [{ address: TOKEN, selectors: ["0xa9059cbb", "0x095ea7b3"] }],
      maxApprovalAmount: "10000000",
    });
    expect(ok.tier).toBe("institutional-kms");
    expect(ok.nonExportable).toBe(true);
    expect(await isNonExportableUserWallet(ok.agentId)).toBe(true);

    const profile = await getUserWalletInstitutionalProfile(ok.agentId);
    expect(profile?.tier).toBe("institutional-kms");
    expect(profile?.custodyMode).toBe("external-kms");
    expect(profile?.externalKeyHandle?.providerId).toBe("aws-kms");

    const applied = await getDb().select().from(policies).where(eq(policies.agentId, ok.agentId));
    const types = applied.map((p) => p.type);
    expect(types).toContain("spending-limit");
    expect(types).toContain("rate-limit");
    expect(types).toContain("contract-allowlist");
    const allowlist = applied.find((p) => p.type === "contract-allowlist");
    expect(allowlist?.config.blockUnlimitedApprovals).toBe(true);
    expect(allowlist?.config.maxApprovalAmount).toBe("10000000");
  });

  test("institutional-safe tier validates 2-of-3 recovery key and marks wallet non-exportable", async () => {
    const userId = crypto.randomUUID();
    await ensurePersonalTenant(userId);

    await expect(
      provisionUserWallet(vault, userId, "Bob", undefined, 0, {
        tier: "institutional-safe",
        safeConfig: { mode: "2-of-3" },
      }),
    ).rejects.toThrow("recoveryKeyAddress");

    const res = await provisionUserWallet(vault, userId, "Bob", undefined, 0, {
      tier: "institutional-safe",
      safeConfig: { mode: "2-of-3", recoveryKeyAddress: RECOVERY_KEY },
    });
    expect(res.tier).toBe("institutional-safe");
    expect(res.nonExportable).toBe(true);
    const profile = await getUserWalletInstitutionalProfile(res.agentId);
    expect(profile?.custodyMode).toBe("safe-cosigner");
    expect(profile?.safeConfig?.recoveryKeyAddress).toBe(RECOVERY_KEY);
  });
});

describe("Hosted wallet nonce reconciliation and safe RBF replacements", () => {
  test("reconciles confirmed, pending, replaced, and dropped nonces deterministically", async () => {
    const tenantId = `nonce-tenant-${SUFFIX}`;
    await ensureTenant(tenantId);

    const allocated = await allocateEvmNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      getPendingNonce: async () => 5,
    });
    expect(allocated).toBe(5);

    // 1. Dropped in mempool -> marked dropped and reclaimed on next allocateEvmNonce
    const droppedClient: HostedWalletRpcClient = {
      async getTransactionCount({ blockTag }) {
        return blockTag === "latest" ? 5 : 5;
      },
      async getTransactionReceipt() {
        return null;
      },
      async getTransaction() {
        return null;
      },
    };
    const dropRes = await reconcileHostedWalletNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      nonce: 5,
      txHash: SAMPLE_TX_HASH,
      client: droppedClient,
    });
    expect(dropRes.state).toBe("dropped");
    expect(dropRes.canReclaimOrReplace).toBe(true);

    const reclaimed = await allocateEvmNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      getPendingNonce: async () => 5,
    });
    expect(reclaimed).toBe(5);

    // 2. Pending in mempool -> stays pending, eligible for RBF
    const pendingClient: HostedWalletRpcClient = {
      async getTransactionCount({ blockTag }) {
        return blockTag === "latest" ? 5 : 6;
      },
      async getTransactionReceipt() {
        return null;
      },
      async getTransaction() {
        return { hash: SAMPLE_TX_HASH, nonce: 5, from: WALLET_ADDR, blockNumber: null };
      },
    };
    const pendRes = await reconcileHostedWalletNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      nonce: 5,
      txHash: SAMPLE_TX_HASH,
      client: pendingClient,
    });
    expect(pendRes.state).toBe("pending");
    expect(pendRes.canReclaimOrReplace).toBe(true);

    // 3. Replaced on chain (latestNonce > 5, original txHash absent)
    const replacedClient: HostedWalletRpcClient = {
      async getTransactionCount({ blockTag }) {
        return blockTag === "latest" ? 6 : 6;
      },
      async getTransactionReceipt() {
        return null;
      },
    };
    const repRes = await reconcileHostedWalletNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      nonce: 5,
      txHash: SAMPLE_TX_HASH,
      client: replacedClient,
    });
    expect(repRes.state).toBe("replaced");
    expect(repRes.canReclaimOrReplace).toBe(false);

    // 4. Confirmed via receipt
    const confirmedClient: HostedWalletRpcClient = {
      async getTransactionCount() {
        return 6;
      },
      async getTransactionReceipt() {
        return { transactionHash: SAMPLE_TX_HASH, blockNumber: 123456n, status: "success" };
      },
    };
    const confRes = await reconcileHostedWalletNonce({
      tenantId,
      walletAddress: WALLET_ADDR,
      chainId: 8453,
      nonce: 5,
      txHash: SAMPLE_TX_HASH,
      client: confirmedClient,
    });
    expect(confRes.state).toBe("confirmed");
    expect(confRes.blockNumber).toBe(123456n);
    expect(confRes.canReclaimOrReplace).toBe(false);
  });

  test("builds bounded RBF speed-up and cancel transactions and enforces bump floor and fee cap", () => {
    const speedUp = buildSafeRbfReplacement({
      mode: "speed-up",
      reconciliationState: "pending",
      chainId: 8453,
      sender: WALLET_ADDR,
      nonce: 5,
      originalTo: RECIPIENT,
      originalValue: 1_000n,
      originalData: "0x1234",
      originalMaxFeePerGas: 10_000_000_000n,
      originalMaxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGasCap: 50_000_000_000n,
    });
    expect(speedUp.nonce).toBe(5);
    expect(speedUp.to).toBe(RECIPIENT);
    expect(speedUp.value).toBe(1_000n);
    expect(speedUp.maxFeePerGas).toBe(11_500_000_000n);
    expect(speedUp.maxPriorityFeePerGas).toBe(1_150_000_000n);

    const cancel = buildSafeRbfReplacement({
      mode: "cancel",
      reconciliationState: "dropped",
      chainId: 8453,
      sender: WALLET_ADDR,
      nonce: 5,
      originalTo: RECIPIENT,
      originalValue: 1_000n,
      originalMaxFeePerGas: 10_000_000_000n,
      originalMaxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGasCap: 50_000_000_000n,
    });
    expect(cancel.to).toBe(WALLET_ADDR);
    expect(cancel.value).toBe(0n);
    expect(cancel.data).toBe("0x");

    // Rejects bump below 12.5%
    expect(() =>
      buildSafeRbfReplacement({
        mode: "speed-up",
        reconciliationState: "pending",
        chainId: 8453,
        sender: WALLET_ADDR,
        nonce: 5,
        originalTo: RECIPIENT,
        originalValue: 1_000n,
        originalMaxFeePerGas: 10_000_000_000n,
        originalMaxPriorityFeePerGas: 1_000_000_000n,
        feeBumpBps: MIN_RBF_FEE_BUMP_BPS - 1n,
        maxFeePerGasCap: 50_000_000_000n,
      }),
    ).toThrow("below the minimum safe RBF threshold");

    // Rejects exceeding policy maxFeePerGasCap
    expect(() =>
      buildSafeRbfReplacement({
        mode: "speed-up",
        reconciliationState: "pending",
        chainId: 8453,
        sender: WALLET_ADDR,
        nonce: 5,
        originalTo: RECIPIENT,
        originalValue: 1_000n,
        originalMaxFeePerGas: 10_000_000_000n,
        originalMaxPriorityFeePerGas: 1_000_000_000n,
        maxFeePerGasCap: 11_000_000_000n,
      }),
    ).toThrow("exceeds policy maxFeePerGasCap");

    for (const state of ["confirmed", "attempt_bound"] as const) {
      expect(() =>
        buildSafeRbfReplacement({
          mode: "cancel",
          reconciliationState: state,
          chainId: 8453,
          sender: WALLET_ADDR,
          nonce: 5,
          originalTo: RECIPIENT,
          originalValue: 1_000n,
          originalMaxFeePerGas: 10_000_000_000n,
          originalMaxPriorityFeePerGas: 1_000_000_000n,
          maxFeePerGasCap: 50_000_000_000n,
        }),
      ).toThrow(`already ${state}`);
    }
  });
});
