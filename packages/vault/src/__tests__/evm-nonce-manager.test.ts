import { afterAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  and,
  cancelPrepared,
  eq,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  evmWalletNonces,
  getDb,
  prepare,
  spendAttempts,
  tenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import {
  allocateEvmNonce,
  allocateSpendAttemptNonce,
  confirmEvmNonce,
  EvmNonceAttemptBoundError,
  markEvmNonceDropped,
} from "../evm-nonce-manager";
import { reconcileHostedWalletNonce } from "../hosted-wallet-ops";

setDefaultTimeout(30000);

const openClients: Array<{ close: () => Promise<void> }> = [];
const TENANT_A = "evm-nonce-tenant-a";
const TENANT_B = "evm-nonce-tenant-b";

async function resetDb(): Promise<void> {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  openClients.push(client);
  setPGLiteOverride(db as never, async () => {
    await client.close();
  });
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_A, name: "Nonce tenant A", apiKeyHash: "nonce-tenant-a-hash" },
      { id: TENANT_B, name: "Nonce tenant B", apiKeyHash: "nonce-tenant-b-hash" },
    ]);
}

describe("EVM nonce manager", () => {
  beforeEach(async () => {
    await resetDb();
  });

  afterAll(async () => {
    for (const client of openClients) {
      await client.close().catch(() => {});
    }
    openClients.length = 0;
    delete process.env.STEWARD_PGLITE_MEMORY;
  });

  test("only the minting attempt can bind; legacy reuse clears provenance", async () => {
    const db = getDb();
    const attemptId = crypto.randomUUID();
    const tenantId = TENANT_A;
    const request = {
      tenantId,
      walletAddress: "0x1111111111111111111111111111111111111111" as const,
      chainId: 1,
      getPendingNonce: async () => 7,
      attemptId,
    };
    await db.insert(spendAttempts).values({
      tenantId,
      id: attemptId,
      reservationRef: attemptId,
      lastActor: "holder",
      leaseOwner: "holder",
      leaseUntil: new Date(Date.now() + 60000),
    });
    const input = {
      ...request,
      reservationRef: attemptId,
      actor: "holder",
      signedHash: "hash",
      noHandoff: true,
      expectedPhase: "admitted" as const,
      expectedVersion: 0,
    };
    const fresh = await allocateSpendAttemptNonce(request);
    expect(fresh).toBe(7);
    expect((await db.select().from(evmWalletNonceInflight))[0]?.attemptId).toBe(attemptId);
    const before = await db.select().from(evmWalletNonceInflight);
    for (const [latest, pending] of [
      [7, 8],
      [7, 7],
      [8, 8],
    ] as const) {
      expect(
        await reconcileHostedWalletNonce({
          ...request,
          nonce: fresh,
          client: {
            getTransactionCount: async ({ blockTag }) => (blockTag === "latest" ? latest : pending),
          },
        }),
      ).toMatchObject({ state: "attempt_bound", canReclaimOrReplace: false });
      expect(await db.select().from(evmWalletNonceInflight)).toEqual(before);
    }
    // Explicit abandonment is still allowed before T1, unlike reconciliation.
    await markEvmNonceDropped({ ...request, nonce: fresh });
    const nonce = await allocateEvmNonce(request);
    expect(nonce).toBe(fresh);
    expect(await prepare(db, { ...input, nonce })).toMatchObject({ reason: "nonce_unavailable" });
    await markEvmNonceDropped({ ...request, nonce });
    expect(await allocateSpendAttemptNonce(request)).toBe(nonce);
    expect((await prepare(db, { ...input, nonce })).status).toBe("won");
    let calls = 0;
    await expect(
      allocateSpendAttemptNonce({
        ...request,
        getPendingNonce: async () => {
          calls++;
          return 7;
        },
      }),
    ).rejects.toThrow("requires an admitted spend attempt");
    expect(calls).toBe(0);
    expect(
      (await cancelPrepared(db, { ...input, expectedPhase: "prepared", expectedVersion: 1 }))
        .status,
    ).toBe("won");
    expect(await allocateEvmNonce(request)).toBe(nonce);
    expect((await db.select().from(evmWalletNonceInflight))[0]).toMatchObject({
      state: "allocated",
      attemptId: null,
    });
  });
  test("bound nonces refuse legacy writes, stale counter upserts and reconciliation", async () => {
    const db = getDb();
    const attemptId = crypto.randomUUID();
    const slot = {
      tenantId: TENANT_A,
      walletAddress: "0x1111111111111111111111111111111111111111" as const,
      chainId: 1,
      nonce: 7,
    };
    await db.insert(spendAttempts).values({
      tenantId: TENANT_A,
      id: attemptId,
      reservationRef: attemptId,
      lastActor: "holder",
      leaseOwner: "holder",
      leaseUntil: new Date(Date.now() + 60000),
    });
    const request = { ...slot, getPendingNonce: async () => slot.nonce };
    expect(await allocateSpendAttemptNonce({ ...request, attemptId })).toBe(slot.nonce);
    expect(
      (
        await prepare(db, {
          ...slot,
          attemptId,
          actor: "holder",
          reservationRef: attemptId,
          signedHash: "hash",
          noHandoff: true,
          expectedPhase: "admitted",
          expectedVersion: 0,
        })
      ).status,
    ).toBe("won");
    const before = await db.select().from(evmWalletNonceInflight);
    await db.update(evmWalletNonces).set({ nextNonce: slot.nonce });
    const counter = await db.select().from(evmWalletNonces);
    for (const operation of [confirmEvmNonce, markEvmNonceDropped, allocateEvmNonce]) {
      const error = await operation(request).catch((error: unknown) => error);
      expect(error).toBeInstanceOf(EvmNonceAttemptBoundError);
      expect(error).toMatchObject({ attemptId });
    }
    expect(await db.select().from(evmWalletNonces)).toEqual(counter);
    const txHash = "0x1234" as const;
    for (const client of [
      { getTransactionCount: async () => 7 },
      { getTransactionCount: async () => 8 },
      {
        getTransactionCount: async ({ blockTag }: { blockTag: string }) =>
          blockTag === "latest" ? 7 : 8,
      },
      {
        getTransactionCount: async () => 7,
        getTransactionReceipt: async () => ({
          transactionHash: txHash,
          blockNumber: 1n,
          status: "success" as const,
        }),
      },
      ...[null, 1n].map((blockNumber) => ({
        getTransactionCount: async () => 7,
        getTransaction: async () => ({
          hash: txHash,
          from: slot.walletAddress,
          nonce: 7,
          blockNumber,
        }),
      })),
    ]) {
      expect(await reconcileHostedWalletNonce({ ...slot, txHash, client })).toMatchObject({
        state: "attempt_bound",
        canReclaimOrReplace: false,
      });
    }
    expect(await db.select().from(evmWalletNonceInflight)).toEqual(before);
  });
  test("allocates distinct monotonic nonces for concurrent requests from one wallet", async () => {
    const walletAddress = "0x1111111111111111111111111111111111111111";
    const allocations = await Promise.all(
      Array.from({ length: 8 }, () =>
        allocateEvmNonce({
          tenantId: TENANT_A,
          walletAddress,
          chainId: 8453,
          getPendingNonce: async () => 7,
        }),
      ),
    );

    expect([...allocations].sort((a, b) => a - b)).toEqual([7, 8, 9, 10, 11, 12, 13, 14]);
    const [row] = await getDb().select().from(evmWalletNonces);
    expect(row.nextNonce).toBe(15);
  });

  test("advances from max(stored next nonce, pending RPC nonce)", async () => {
    const walletAddress = "0x2222222222222222222222222222222222222222";
    await getDb().insert(evmWalletNonceOwners).values({
      tenantId: TENANT_A,
      walletAddress,
      chainId: 1,
    });
    await getDb().insert(evmWalletNonces).values({
      tenantId: TENANT_A,
      walletAddress,
      chainId: 1,
      nextNonce: 3,
      updatedAt: new Date(),
    });

    const nonce = await allocateEvmNonce({
      tenantId: TENANT_A,
      walletAddress,
      chainId: 1,
      getPendingNonce: async () => 10,
    });

    expect(nonce).toBe(10);
    const [row] = await getDb().select().from(evmWalletNonces);
    expect(row.nextNonce).toBe(11);
  });

  test("offline batch with no explicit nonce yields distinct incrementing nonces", async () => {
    const walletAddress = "0x3333333333333333333333333333333333333333";
    const nonces: number[] = [];
    for (let i = 0; i < 5; i++) {
      nonces.push(
        await allocateEvmNonce({
          tenantId: TENANT_A,
          walletAddress,
          chainId: 137,
          getPendingNonce: async () => 0,
        }),
      );
    }

    expect(nonces).toEqual([0, 1, 2, 3, 4]);
    const [row] = await getDb().select().from(evmWalletNonces);
    expect(row.nextNonce).toBe(5);
  });

  test("two different agentIds on the same wallet+chain do not collide (allocator ignores agentId)", async () => {
    const walletAddress = "0x4444444444444444444444444444444444444444";
    // The allocator API takes no agentId; both agents share the same
    // (wallet, chain) allocator and must receive distinct nonces.
    const agentAllocate = (_agentId: string) =>
      allocateEvmNonce({
        tenantId: TENANT_A,
        walletAddress,
        chainId: 8453,
        getPendingNonce: async () => 0,
      });

    const [a, b] = await Promise.all([agentAllocate("agent-one"), agentAllocate("agent-two")]);

    expect([a, b].sort((x, y) => x - y)).toEqual([0, 1]);
    const [row] = await getDb().select().from(evmWalletNonces);
    expect(row.nextNonce).toBe(2);
  });

  test("gap recovery reclaims a dropped nonce instead of leaving a hole", async () => {
    const walletAddress = "0x5555555555555555555555555555555555555555";
    const chainId = 8453;
    const alloc = () =>
      allocateEvmNonce({
        tenantId: TENANT_A,
        walletAddress,
        chainId,
        getPendingNonce: async () => 5,
      });

    const n0 = await alloc(); // 5
    const n1 = await alloc(); // 6
    const n2 = await alloc(); // 7
    expect([n0, n1, n2]).toEqual([5, 6, 7]);

    // The middle tx fails -> its nonce becomes reclaimable.
    await markEvmNonceDropped({
      tenantId: TENANT_A,
      walletAddress,
      chainId,
      nonce: 6,
    });

    // Next allocation must reuse 6 (>= pending), not advance to 8.
    const reclaimed = await alloc();
    expect(reclaimed).toBe(6);

    // Stored counter is untouched by a reclaim.
    const [counter] = await getDb().select().from(evmWalletNonces);
    expect(counter.nextNonce).toBe(8);

    // After the reclaim the only dropped row is gone; next allocation advances.
    const next = await alloc();
    expect(next).toBe(8);
  });

  test("a confirmed nonce is cleared and never reclaimed", async () => {
    const walletAddress = "0x6666666666666666666666666666666666666666";
    const chainId = 1;
    const alloc = () =>
      allocateEvmNonce({
        tenantId: TENANT_A,
        walletAddress,
        chainId,
        getPendingNonce: async () => 0,
      });

    const n0 = await alloc(); // 0
    await alloc(); // 1
    expect(n0).toBe(0);

    // Confirm 0 (success) -> removed from in-flight, not reclaimable.
    await confirmEvmNonce({ tenantId: TENANT_A, walletAddress, chainId, nonce: 0 });
    const remaining = await getDb()
      .select()
      .from(evmWalletNonceInflight)
      .where(
        and(
          eq(evmWalletNonceInflight.walletAddress, walletAddress),
          eq(evmWalletNonceInflight.nonce, 0),
        ),
      );
    expect(remaining).toHaveLength(0);

    // Next allocation advances monotonically; the confirmed 0 is never reused.
    const next = await alloc();
    expect(next).toBe(2);
  });

  test("fails closed when another tenant already owns the wallet nonce namespace", async () => {
    const walletAddress = "0x7777777777777777777777777777777777777777";
    const first = await allocateEvmNonce({
      tenantId: TENANT_A,
      walletAddress,
      chainId: 8453,
      getPendingNonce: async () => 2,
    });
    expect(first).toBe(2);

    await expect(
      allocateEvmNonce({
        tenantId: TENANT_B,
        walletAddress,
        chainId: 8453,
        getPendingNonce: async () => 2,
      }),
    ).rejects.toThrow("not owned by this tenant");

    const owners = await getDb().select().from(evmWalletNonceOwners);
    expect(owners).toHaveLength(1);
    expect(owners[0]?.tenantId).toBe(TENANT_A);
    const counters = await getDb().select().from(evmWalletNonces);
    expect(counters).toHaveLength(1);
    expect(counters[0]?.nextNonce).toBe(3);
  });

  test("serializes simultaneous cross-tenant claims so exactly one tenant owns the namespace", async () => {
    const walletAddress = "0x9999999999999999999999999999999999999999";
    const results = await Promise.allSettled([
      allocateEvmNonce({
        tenantId: TENANT_A,
        walletAddress,
        chainId: 8453,
        getPendingNonce: async () => 4,
      }),
      allocateEvmNonce({
        tenantId: TENANT_B,
        walletAddress,
        chainId: 8453,
        getPendingNonce: async () => 4,
      }),
    ]);

    expect(results.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
    expect(results.filter(({ status }) => status === "rejected")).toHaveLength(1);
    const [owner] = await getDb().select().from(evmWalletNonceOwners);
    expect(owner?.tenantId).toBe(TENANT_A);
    const [counter] = await getDb().select().from(evmWalletNonces);
    expect(counter?.tenantId).toBe(TENANT_A);
    expect(counter?.nextNonce).toBe(5);
  });

  test("wrong-tenant drop and confirmation cannot mutate the owner's in-flight nonce", async () => {
    const walletAddress = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const chainId = 8453;
    const nonce = await allocateEvmNonce({
      tenantId: TENANT_A,
      walletAddress,
      chainId,
      getPendingNonce: async () => 4,
    });

    await markEvmNonceDropped({
      tenantId: TENANT_B,
      walletAddress,
      chainId,
      nonce,
    });
    await confirmEvmNonce({
      tenantId: TENANT_B,
      walletAddress,
      chainId,
      nonce,
    });

    const [afterCrossTenantMutation] = await getDb()
      .select()
      .from(evmWalletNonceInflight)
      .where(
        and(
          eq(evmWalletNonceInflight.tenantId, TENANT_A),
          eq(evmWalletNonceInflight.walletAddress, walletAddress),
          eq(evmWalletNonceInflight.chainId, chainId),
          eq(evmWalletNonceInflight.nonce, nonce),
        ),
      );
    expect(afterCrossTenantMutation?.state).toBe("allocated");

    await markEvmNonceDropped({
      tenantId: TENANT_A,
      walletAddress,
      chainId,
      nonce,
    });
    const [afterOwnerDrop] = await getDb()
      .select()
      .from(evmWalletNonceInflight)
      .where(eq(evmWalletNonceInflight.tenantId, TENANT_A));
    expect(afterOwnerDrop?.state).toBe("dropped");

    await confirmEvmNonce({
      tenantId: TENANT_A,
      walletAddress,
      chainId,
      nonce,
    });
    const remaining = await getDb().select().from(evmWalletNonceInflight);
    expect(remaining).toHaveLength(0);
  });

  test("allows the same address on a different chain to have a different tenant owner", async () => {
    const walletAddress = "0x8888888888888888888888888888888888888888";
    const [baseNonce, mainnetNonce] = await Promise.all([
      allocateEvmNonce({
        tenantId: TENANT_A,
        walletAddress,
        chainId: 8453,
        getPendingNonce: async () => 0,
      }),
      allocateEvmNonce({
        tenantId: TENANT_B,
        walletAddress,
        chainId: 1,
        getPendingNonce: async () => 9,
      }),
    ]);
    expect([baseNonce, mainnetNonce]).toEqual([0, 9]);
  });
});
