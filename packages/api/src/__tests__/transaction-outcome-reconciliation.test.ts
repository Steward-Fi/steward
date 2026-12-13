import { afterAll, afterEach, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import {
  agents,
  approvalQueue,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  transactions,
  webhookConfigs,
  webhookDeliveries,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { PersistentQueue } from "@stwd/webhooks";
import { eq, sql } from "drizzle-orm";
import type { TransactionReceipt } from "viem";
import type { TransactionReceiptClient } from "../services/transaction-receipt-poller";
import {
  clearAgentAccounting,
  connectConfiguredRedis,
  disconnectConfiguredRedis,
  expectAccountingRecordedOnce,
  readAgentAccounting,
  redisConfiguredForRun,
} from "./configured-redis-accounting";

const TENANT_ID = "receipt-reconcile-tenant";
const AGENT_ID = "receipt-reconcile-agent";
const HASH = `0x${"ab".repeat(32)}` as const;
type PollerModule = typeof import("../services/transaction-receipt-poller");
let pollBroadcastTransactionReceipts: PollerModule["pollBroadcastTransactionReceipts"];
let pollTenantTransactionReceipts: PollerModule["pollTenantTransactionReceipts"];
let setReceiptPollerSeam: PollerModule["__setReceiptPollerSeamForTests"];
let getTransactionStats: typeof import("../services/context")["getTransactionStats"];
let classifyReceiptLifecycle: typeof import("../services/transaction-receipt-poller")["classifyReceiptLifecycle"];
let completeNonSolanaAccountingEffects: typeof import("../services/vault-accounting-effects")["completeNonSolanaAccountingEffects"];
let stageNonSolanaAccountingEffects: typeof import("../services/vault-accounting-effects")["stageNonSolanaAccountingEffects"];
let findUnsettledProtectedSpend: typeof import("../services/vault-accounting-effects")["findUnsettledProtectedSpend"];

setDefaultTimeout(120_000);

function receipt(status: "success" | "reverted" = "success"): TransactionReceipt {
  return {
    blockHash: `0x${"01".repeat(32)}`,
    blockNumber: 100n,
    contractAddress: null,
    cumulativeGasUsed: 21_000n,
    effectiveGasPrice: 1n,
    from: "0x0000000000000000000000000000000000000001",
    gasUsed: 21_000n,
    logs: [],
    logsBloom: `0x${"00".repeat(256)}`,
    status,
    to: "0x0000000000000000000000000000000000000002",
    transactionHash: HASH,
    transactionIndex: 0,
    type: "legacy",
  };
}

const EIGHT_DAYS_AGO = new Date(Date.now() - 8 * 86_400_000);

/** The state a protected deciding vote leaves after a crash past the prepared
 * checkpoint and recovery: a spent claim, an exact hash, outcome_unknown and a
 * held reservation on a primary EVM `transaction` proposal (the only shape the
 * claim accepts). By default the claim is older than every window, so only
 * the held reservation keeps the value counted. The accounting effect the
 * claim stages is pending, as the deciding vote leaves it. */
async function seedProtectedUnknown(
  id: string,
  options: { claimedAt?: Date; status?: "outcome_unknown" | "broadcast" } = {},
) {
  await getDb()
    .insert(transactions)
    .values({
      id,
      agentId: AGENT_ID,
      status: options.status ?? "outcome_unknown",
      toAddress: "0x0000000000000000000000000000000000000002",
      value: "1",
      chainId: 8453,
      txHash: HASH,
      actionType: "transaction",
      actionPayload: stageNonSolanaAccountingEffects(
        {
          type: "transaction",
          broadcast: true,
          protectedSpendReservation: {
            queueId: `q-${id}`,
            amount: "1",
            chainId: 8453,
            state: "held",
          },
        },
        { txId: id, occurredAt: options.claimedAt ?? EIGHT_DAYS_AGO, shouldAccount: true },
      ),
      createdAt: EIGHT_DAYS_AGO,
    });
  await getDb()
    .insert(approvalQueue)
    .values({
      id: `q-${id}`,
      txId: id,
      agentId: AGENT_ID,
      status: "approved",
      approvalKind: "transaction",
      requestedAt: EIGHT_DAYS_AGO,
      consumedAt: options.claimedAt ?? EIGHT_DAYS_AGO,
      consumedBy: "steward-protected-signer",
    });
}

async function auditCount(id: string) {
  const events = await getDb()
    .select({ action: auditEvents.action })
    .from(auditEvents)
    .where(eq(auditEvents.resourceId, id));
  return events.length;
}

async function accountingState(id: string) {
  const [row] = await getDb()
    .select({ payload: transactions.actionPayload })
    .from(transactions)
    .where(eq(transactions.id, id));
  return (row?.payload as { recoveryEffectsState?: string } | null)?.recoveryEffectsState;
}

async function reservationState(id: string) {
  const [row] = await getDb()
    .select({ status: transactions.status, payload: transactions.actionPayload })
    .from(transactions)
    .where(eq(transactions.id, id));
  return {
    status: row?.status,
    reservation: (row?.payload as { protectedSpendReservation?: { state?: string } } | null)
      ?.protectedSpendReservation?.state,
  };
}

function receiptClient(status: "success" | "reverted" | "absent"): TransactionReceiptClient {
  return {
    async getTransactionReceipt() {
      if (status === "absent") throw new Error("transaction not found");
      return receipt(status);
    },
    async getBlockNumber() {
      return 100n;
    },
  };
}

async function seedUnknown(id: string, txHash: `0x${string}` = HASH, createdAt?: Date) {
  await getDb()
    .insert(transactions)
    .values({
      id,
      agentId: AGENT_ID,
      status: "outcome_unknown",
      toAddress: "0x0000000000000000000000000000000000000002",
      value: "1",
      chainId: 8453,
      txHash,
      actionType: "transfer",
      actionPayload: { type: "transfer", broadcast: true },
      ...(createdAt ? { createdAt } : {}),
    });
}

describe("outcome_unknown receipt reconciliation", () => {
  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_DB_MODE = "pglite";
    process.env.DATABASE_URL = "postgres://pglite.invalid/steward";
    process.env.STEWARD_MASTER_PASSWORD = "receipt-reconciliation-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY = "d".repeat(64);
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
    ({
      pollBroadcastTransactionReceipts,
      pollTenantTransactionReceipts,
      __setReceiptPollerSeamForTests: setReceiptPollerSeam,
    } = await import("../services/transaction-receipt-poller"));
    ({ getTransactionStats } = await import("../services/context"));
    ({ classifyReceiptLifecycle } = await import("../services/transaction-receipt-poller"));
    ({
      completeNonSolanaAccountingEffects,
      findUnsettledProtectedSpend,
      stageNonSolanaAccountingEffects,
    } = await import("../services/vault-accounting-effects"));
    await getDb().insert(tenants).values({
      id: TENANT_ID,
      name: "Receipt Reconciliation",
      apiKeyHash: "receipt-reconciliation-hash",
    });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: "Receipt Reconciliation Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    // Integration configures REDIS_URL. Accounting then writes the real
    // backend, as the deployable server does after its startup connect.
    await connectConfiguredRedis();
    await clearAgentAccounting(AGENT_ID);
  });

  afterAll(async () => {
    await clearAgentAccounting(AGENT_ID);
    if (redisConfiguredForRun()) await disconnectConfiguredRedis();
    await closeDb();
  });

  afterEach(async () => {
    setReceiptPollerSeam(null);
    await clearAgentAccounting(AGENT_ID);
    await getDb().delete(webhookDeliveries).where(eq(webhookDeliveries.tenantId, TENANT_ID));
    await getDb().delete(webhookConfigs).where(eq(webhookConfigs.tenantId, TENANT_ID));
    await getDb().delete(approvalQueue).where(eq(approvalQueue.agentId, AGENT_ID));
    await getDb().delete(auditEvents).where(eq(auditEvents.tenantId, TENANT_ID));
    await getDb().delete(transactions).where(eq(transactions.agentId, AGENT_ID));
  });

  it("atomically reconciles the exact hash to confirmed without any repost surface", async () => {
    await seedUnknown("unknown-confirmed");
    let receiptReads = 0;
    const client: TransactionReceiptClient = {
      async getTransactionReceipt({ hash }) {
        receiptReads += 1;
        expect(hash).toBe(HASH);
        return receipt();
      },
      async getBlockNumber() {
        return 100n;
      },
    };

    const summary = await pollBroadcastTransactionReceipts({ clientFactory: () => client });
    expect(summary).toMatchObject({ checked: 1, confirmed: 1 });
    expect(receiptReads).toBe(1);
    const [row] = await getDb()
      .select({ status: transactions.status, txHash: transactions.txHash })
      .from(transactions)
      .where(eq(transactions.id, "unknown-confirmed"));
    expect(row).toEqual({ status: "confirmed", txHash: HASH });
    const events = await getDb()
      .select({ action: auditEvents.action })
      .from(auditEvents)
      .where(eq(auditEvents.resourceId, "unknown-confirmed"));
    expect(events.map(({ action }) => action)).toEqual([
      "transaction.broadcast.reconciled",
      "transaction.confirmed",
    ]);

    const replay = await pollBroadcastTransactionReceipts({ clientFactory: () => client });
    expect(replay.checked).toBe(0);
    expect(receiptReads).toBe(1);
  });

  it("keeps an absent hash unknown and never invents failure", async () => {
    await seedUnknown("unknown-absent");
    const client: TransactionReceiptClient = {
      async getTransactionReceipt() {
        throw new Error("transaction not found");
      },
      async getBlockNumber() {
        throw new Error("must not read the head without a receipt");
      },
    };
    const summary = await pollBroadcastTransactionReceipts({ clientFactory: () => client });
    expect(summary).toMatchObject({ checked: 1, skipped: 1, confirmed: 0, reverted: 0 });
    const [row] = await getDb()
      .select({ status: transactions.status })
      .from(transactions)
      .where(eq(transactions.id, "unknown-absent"));
    expect(row?.status).toBe("outcome_unknown");
  });

  it("counts outcome_unknown conservatively for cumulative spend policy", async () => {
    await seedUnknown("unknown-spend-policy");
    const stats = await getTransactionStats(AGENT_ID, 8453);
    expect(stats.spentToday).toBe(1n);
    expect(stats.spentThisWeek).toBe(1n);
  });

  it("rejects a mismatched receipt hash from an untrusted RPC", async () => {
    await seedUnknown("unknown-mismatched-receipt");
    const client: TransactionReceiptClient = {
      async getTransactionReceipt() {
        return { ...receipt(), transactionHash: `0x${"ef".repeat(32)}` };
      },
      async getBlockNumber() {
        throw new Error("must not read the head for a mismatched receipt");
      },
    };
    const summary = await pollBroadcastTransactionReceipts({ clientFactory: () => client });
    expect(summary).toMatchObject({ checked: 1, skipped: 1, confirmed: 0, reverted: 0 });
    const [row] = await getDb()
      .select({ status: transactions.status })
      .from(transactions)
      .where(eq(transactions.id, "unknown-mismatched-receipt"));
    expect(row?.status).toBe("outcome_unknown");
  });

  it("rotates a missing oldest receipt out of a bounded batch", async () => {
    const firstHash = `0x${"11".repeat(32)}` as const;
    const secondHash = `0x${"22".repeat(32)}` as const;
    await seedUnknown("unknown-oldest", firstHash, new Date("2026-01-01T00:00:00Z"));
    await seedUnknown("unknown-newer", secondHash, new Date("2026-01-02T00:00:00Z"));
    const requested: string[] = [];
    const client: TransactionReceiptClient = {
      async getTransactionReceipt({ hash }) {
        requested.push(hash);
        throw new Error("transaction not found");
      },
      async getBlockNumber() {
        throw new Error("must not read the head without a receipt");
      },
    };
    await pollBroadcastTransactionReceipts({ batchSize: 1, clientFactory: () => client });
    await pollBroadcastTransactionReceipts({ batchSize: 1, clientFactory: () => client });
    expect(requested).toEqual([firstHash, secondHash]);
  });

  it("promotes a proven but under-confirmed receipt only to broadcast", async () => {
    await seedUnknown("unknown-pending");
    const client: TransactionReceiptClient = {
      async getTransactionReceipt() {
        return receipt();
      },
      async getBlockNumber() {
        return 100n;
      },
    };
    const summary = await pollBroadcastTransactionReceipts({
      clientFactory: () => client,
      minConfirmations: 2,
    });
    expect(summary).toMatchObject({ checked: 1, pending: 1 });
    const [row] = await getDb()
      .select({ status: transactions.status })
      .from(transactions)
      .where(eq(transactions.id, "unknown-pending"));
    expect(row?.status).toBe("broadcast");
  });

  describe("protected held reservation after a crash past the prepared checkpoint", () => {
    it("stays held and counted while the receipt is absent", async () => {
      await seedProtectedUnknown("protected-absent");
      await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("absent") });
      expect(await reservationState("protected-absent")).toEqual({
        status: "outcome_unknown",
        reservation: "held",
      });
      const stats = await getTransactionStats(AGENT_ID, 8453);
      expect(stats.spentThisWeek).toBe(1n);
    });

    it("settles in the reconcile to broadcast and charges by claim time", async () => {
      await seedProtectedUnknown("protected-broadcast");
      expect((await getTransactionStats(AGENT_ID, 8453)).spentThisWeek).toBe(1n);
      await pollBroadcastTransactionReceipts({
        clientFactory: () => receiptClient("success"),
        minConfirmations: 2,
      });
      expect(await reservationState("protected-broadcast")).toEqual({
        status: "broadcast",
        reservation: "settled",
      });
      // Settled: the row is charged by its own status and claim time. The
      // eight-day-old claim is outside every window, so the cap is free.
      const stats = await getTransactionStats(AGENT_ID, 8453);
      expect(stats.spentToday).toBe(0n);
      expect(stats.spentThisWeek).toBe(0n);
      const [event] = await getDb()
        .select({ metadata: auditEvents.metadata })
        .from(auditEvents)
        .where(eq(auditEvents.resourceId, "protected-broadcast"));
      expect(event?.metadata).toMatchObject({ protectedSpendReservation: "settled" });
    });

    for (const outcome of ["success", "reverted"] as const) {
      it(`settles on a ${outcome} receipt and frees the cap`, async () => {
        const id = `protected-${outcome}`;
        await seedProtectedUnknown(id);
        expect((await getTransactionStats(AGENT_ID, 8453)).spentThisWeek).toBe(1n);
        await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient(outcome) });
        expect(await reservationState(id)).toEqual({
          status: outcome === "success" ? "confirmed" : "failed",
          reservation: "settled",
        });
        const stats = await getTransactionStats(AGENT_ID, 8453);
        expect(stats.spentToday).toBe(0n);
        expect(stats.spentThisWeek).toBe(0n);
        expect(stats.recentTxCount24h).toBe(0);
      });
    }

    it("settles an old proposal claimed recently and keeps it charged by claim time", async () => {
      // Proposal (createdAt, requestedAt) is eight days old; the claim is
      // recent. Accounting keyed on creation would free the cap on settle.
      await seedProtectedUnknown("protected-recent-claim", { claimedAt: new Date() });
      const before = await getTransactionStats(AGENT_ID, 8453);
      expect(before.spentToday).toBe(1n);
      expect(before.spentThisWeek).toBe(1n);
      await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("success") });
      expect(await reservationState("protected-recent-claim")).toEqual({
        status: "confirmed",
        reservation: "settled",
      });
      const after = await getTransactionStats(AGENT_ID, 8453);
      expect(after.spentToday).toBe(1n);
      expect(after.spentThisWeek).toBe(1n);
      expect(after.recentTxCount1h).toBe(1);
      expect(after.recentTxCount24h).toBe(1);
    });
  });

  describe("a receipt with an unclassified status proves nothing", () => {
    const malformed: Array<[string, unknown]> = [
      ["missing", undefined],
      ["hex zero", "0x0"],
      ["pending", "pending"],
      ["numeric", 1],
    ];

    it("never classifies a non-success, non-reverted status as a revert", () => {
      for (const [, status] of malformed) {
        expect(classifyReceiptLifecycle(status, 5, 1)).toBeNull();
      }
      expect(classifyReceiptLifecycle("success", 5, 1)).toBe("transaction.confirmed");
      expect(classifyReceiptLifecycle("reverted", 5, 1)).toBe("transaction.execution_reverted");
    });

    function malformedClient(status: unknown): TransactionReceiptClient {
      return {
        async getTransactionReceipt() {
          return { ...receipt(), status } as unknown as TransactionReceipt;
        },
        async getBlockNumber() {
          return 100n;
        },
      };
    }

    for (const [label, status] of malformed) {
      for (const minConfirmations of [1, 2]) {
        const threshold = minConfirmations === 1 ? "at threshold" : "below threshold";
        it(`keeps a protected outcome_unknown hold on a ${label} status ${threshold}`, async () => {
          const id = `malformed-protected-${label.replace(" ", "-")}-${minConfirmations}`;
          await seedProtectedUnknown(id);
          const summary = await pollBroadcastTransactionReceipts({
            clientFactory: () => malformedClient(status),
            minConfirmations,
          });
          expect(summary).toMatchObject({
            checked: 1,
            skipped: 1,
            confirmed: 0,
            reverted: 0,
            pending: 0,
          });
          expect(await reservationState(id)).toEqual({
            status: "outcome_unknown",
            reservation: "held",
          });
          expect(await auditCount(id)).toBe(0);
          const stats = await getTransactionStats(AGENT_ID, 8453);
          expect(stats.spentThisWeek).toBe(1n);
          expect(stats.spentToday).toBe(1n);
        });

        it(`keeps a plain broadcast row on a ${label} status ${threshold}`, async () => {
          const id = `malformed-broadcast-${label.replace(" ", "-")}-${minConfirmations}`;
          await getDb()
            .insert(transactions)
            .values({
              id,
              agentId: AGENT_ID,
              status: "broadcast",
              toAddress: "0x0000000000000000000000000000000000000002",
              value: "1",
              chainId: 8453,
              txHash: HASH,
              actionType: "transaction",
              actionPayload: { type: "transaction", broadcast: true },
            });
          const summary = await pollBroadcastTransactionReceipts({
            clientFactory: () => malformedClient(status),
            minConfirmations,
          });
          expect(summary).toMatchObject({ checked: 1, skipped: 1, confirmed: 0, reverted: 0 });
          expect(await reservationState(id)).toEqual({
            status: "broadcast",
            reservation: undefined,
          });
          expect(await auditCount(id)).toBe(0);
          expect((await getTransactionStats(AGENT_ID, 8453)).spentToday).toBe(1n);
        });
      }
    }
  });

  describe("accounting that completes while the receipt RPC is in flight", () => {
    function accountingDuringReceipt(
      id: string,
      outcome: "success" | "reverted",
    ): TransactionReceiptClient {
      return {
        async getTransactionReceipt() {
          // The poller captured the row before this call. Completing the
          // accounting effect now changes neither status nor hash.
          expect(
            await completeNonSolanaAccountingEffects({
              tenantId: TENANT_ID,
              agentId: AGENT_ID,
              txId: id,
            }),
          ).toBe(true);
          expect(await accountingState(id)).toBe("complete");
          return receipt(outcome);
        },
        async getBlockNumber() {
          return 100n;
        },
      };
    }

    for (const [label, minConfirmations, outcome, status] of [
      ["confirmation", 1, "success", "confirmed"],
      ["revert", 1, "reverted", "failed"],
      ["reconcile to broadcast", 2, "success", "broadcast"],
    ] as const) {
      it(`keeps completed accounting and the ${label} settlement`, async () => {
        const id = `accounting-race-${status}`;
        await seedProtectedUnknown(id);
        expect(await accountingState(id)).toBe("pending");
        await pollBroadcastTransactionReceipts({
          clientFactory: () => accountingDuringReceipt(id, outcome),
          minConfirmations,
        });
        expect(await reservationState(id)).toEqual({ status, reservation: "settled" });
        expect(await accountingState(id)).toBe("complete");
        const [row] = await getDb()
          .select({ payload: transactions.actionPayload })
          .from(transactions)
          .where(eq(transactions.id, id));
        const payload = row?.payload as Record<string, unknown>;
        expect(payload.recoveryEffectsCompletedAt).toEqual(expect.any(String));
        expect(payload.recoveryEffectsToken).toBeUndefined();
        expect(payload.lifecyclePolling).toMatchObject({
          receiptStatus: outcome,
          receiptHash: HASH,
          blockNumber: "100",
        });
        const [event] = await getDb()
          .select({ metadata: auditEvents.metadata })
          .from(auditEvents)
          .where(eq(auditEvents.resourceId, id));
        expect(event?.metadata).toMatchObject({ protectedSpendReservation: "settled" });
        // One debit and one aggregation event under the persisted identity,
        // and a repeat completion is deduplicated by that event id. A reverted
        // row is terminal-failed; the completer answers false and writes none.
        await expectAccountingRecordedOnce(AGENT_ID, id, {
          spend: true,
          occurredAt: EIGHT_DAYS_AGO,
        });
        expect(
          await completeNonSolanaAccountingEffects({
            tenantId: TENANT_ID,
            agentId: AGENT_ID,
            txId: id,
          }),
        ).toBe(status !== "failed");
        await expectAccountingRecordedOnce(AGENT_ID, id, {
          spend: true,
          occurredAt: EIGHT_DAYS_AGO,
        });
      });
    }
  });

  describe("the protected aggregation gate after a reconciled claim", () => {
    // Selection captures the pending payload; accounting then commits on its
    // own unit; the receipt lands. The next protected proposal under an
    // aggregation rule consults this gate and must not be stranded.
    for (const [label, minConfirmations, status] of [
      ["direct confirmation", 1, "confirmed"],
      ["under-confirmed promotion", 2, "broadcast"],
    ] as const) {
      it(`clears after ${label} when accounting committed mid-poll`, async () => {
        const id = `gate-${status}`;
        await seedProtectedUnknown(id, { claimedAt: new Date() });
        expect(await findUnsettledProtectedSpend(getDb(), AGENT_ID)).toEqual({ id });
        await pollBroadcastTransactionReceipts({
          clientFactory: () => ({
            async getTransactionReceipt() {
              expect(
                await completeNonSolanaAccountingEffects({
                  tenantId: TENANT_ID,
                  agentId: AGENT_ID,
                  txId: id,
                }),
              ).toBe(true);
              return receipt("success");
            },
            async getBlockNumber() {
              return 100n;
            },
          }),
          minConfirmations,
        });
        expect(await reservationState(id)).toEqual({ status, reservation: "settled" });
        expect(await accountingState(id)).toBe("complete");
        expect(await findUnsettledProtectedSpend(getDb(), AGENT_ID)).toBeUndefined();
        await expectAccountingRecordedOnce(AGENT_ID, id, { spend: true });
      });
    }

    it("still gates a reconciled claim whose accounting never ran", async () => {
      await seedProtectedUnknown("gate-worker-died", { claimedAt: new Date() });
      await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("success") });
      expect(await reservationState("gate-worker-died")).toEqual({
        status: "confirmed",
        reservation: "settled",
      });
      expect(await accountingState("gate-worker-died")).toBe("pending");
      expect(await findUnsettledProtectedSpend(getDb(), AGENT_ID)).toEqual({
        id: "gate-worker-died",
      });
      if (redisConfiguredForRun())
        expect(await readAgentAccounting(AGENT_ID, "gate-worker-died")).toEqual({
          aggregationRecorded: false,
          spendRecorded: false,
          txCount: 0,
          spendUnits: 0,
        });
    });
  });

  describe("scheduled batch: one short unit per row", () => {
    const TIED = new Date("2026-03-01T00:00:00Z");
    const hashA = `0x${"a1".repeat(32)}` as const;
    const hashB = `0x${"b2".repeat(32)}` as const;
    async function seedBroadcast(id: string, txHash: `0x${string}`) {
      await getDb()
        .insert(transactions)
        .values({
          id,
          agentId: AGENT_ID,
          status: "broadcast",
          toAddress: "0x0000000000000000000000000000000000000002",
          value: "1",
          chainId: 8453,
          txHash,
          actionType: "transaction",
          actionPayload: { type: "transaction", broadcast: true },
          createdAt: TIED,
        });
    }
    function matchingClient(): TransactionReceiptClient {
      return {
        async getTransactionReceipt({ hash }) {
          return { ...receipt(), transactionHash: hash };
        },
        async getBlockNumber() {
          return 100n;
        },
      };
    }

    it("a failed row unit rolls back alone: the committed row keeps its transition, audit and webhook", async () => {
      await seedBroadcast("batch-row-a", hashA);
      await seedBroadcast("batch-row-b", hashB);
      const dispatched: string[] = [];
      setReceiptPollerSeam(async (phase, detail) => {
        if (phase === "transition-audited" && detail.rowId === "batch-row-b") {
          throw new Error("injected row unit failure");
        }
      });
      const summary = await pollTenantTransactionReceipts(TENANT_ID, {
        clientFactory: matchingClient,
        dispatch: async (notification) => {
          dispatched.push(`${notification.data.transaction_id}:${notification.type}`);
        },
      });
      expect(summary).toEqual({ checked: 2, confirmed: 1, reverted: 0, pending: 0, skipped: 1 });
      expect(await reservationState("batch-row-a")).toMatchObject({ status: "confirmed" });
      expect(await reservationState("batch-row-b")).toMatchObject({ status: "broadcast" });
      expect(await auditCount("batch-row-a")).toBe(1);
      expect(await auditCount("batch-row-b")).toBe(0);
      expect(dispatched).toEqual(["batch-row-a:transaction.confirmed"]);

      // The rolled-back row stays pollable and commits on the next batch.
      setReceiptPollerSeam(null);
      const retry = await pollTenantTransactionReceipts(TENANT_ID, {
        clientFactory: matchingClient,
        dispatch: async (notification) => {
          dispatched.push(`${notification.data.transaction_id}:${notification.type}`);
        },
      });
      expect(retry).toMatchObject({ checked: 1, confirmed: 1 });
      expect(await reservationState("batch-row-b")).toMatchObject({ status: "confirmed" });
      expect(await auditCount("batch-row-b")).toBe(1);
      expect(dispatched).toEqual([
        "batch-row-a:transaction.confirmed",
        "batch-row-b:transaction.confirmed",
      ]);
    });

    it("reports a failed row unit to the test seam before counting it skipped", async () => {
      await seedBroadcast("batch-row-reported", hashA);
      const failures: Array<{ rowId?: string; message?: string }> = [];
      setReceiptPollerSeam(async (phase, detail) => {
        if (phase === "transition-audited") throw new Error("injected row unit failure");
        if (phase === "row-failed") {
          failures.push({ rowId: detail.rowId, message: (detail.error as Error).message });
        }
      });
      const summary = await pollTenantTransactionReceipts(TENANT_ID, {
        clientFactory: matchingClient,
      });
      expect(summary).toMatchObject({ checked: 1, skipped: 1, confirmed: 0 });
      expect(failures).toEqual([
        { rowId: "batch-row-reported", message: "injected row unit failure" },
      ]);
    });

    it("refuses to install the test seam outside NODE_ENV=test", () => {
      const previous = process.env.NODE_ENV;
      process.env.NODE_ENV = "production";
      try {
        expect(() => setReceiptPollerSeam(async () => {})).toThrow(
          "Test barriers can only be installed when NODE_ENV is test",
        );
        // Clearing is always allowed.
        expect(() => setReceiptPollerSeam(null)).not.toThrow();
      } finally {
        process.env.NODE_ENV = previous;
      }
    });

    it("dispatches nothing when the transition does not commit", async () => {
      await seedBroadcast("batch-row-only", hashA);
      const dispatched: string[] = [];
      setReceiptPollerSeam(async (phase) => {
        if (phase === "transition-audited") throw new Error("injected row unit failure");
      });
      await pollTenantTransactionReceipts(TENANT_ID, {
        clientFactory: matchingClient,
        dispatch: async (notification) => {
          dispatched.push(notification.type);
        },
      });
      expect(dispatched).toEqual([]);
      expect(await reservationState("batch-row-only")).toMatchObject({ status: "broadcast" });
      expect(await auditCount("batch-row-only")).toBe(0);
    });

    it("refuses to run the batch inside a caller's tenant transaction", async () => {
      const { runInternalJobForTenant } = await import("../services/tenant-job");
      await expect(
        runInternalJobForTenant(TENANT_ID, "transaction-receipt-poll", () =>
          pollBroadcastTransactionReceipts({ clientFactory: matchingClient }),
        ),
      ).rejects.toThrow("Receipt polling must run outside a tenant transaction");
    });
  });

  describe("persistently unclassified receipts escalate without any outcome change", () => {
    function unclassifiedClient(): TransactionReceiptClient {
      return {
        async getTransactionReceipt() {
          return { ...receipt(), status: "0x0" } as unknown as TransactionReceipt;
        },
        async getBlockNumber() {
          return 100n;
        },
      };
    }
    async function polling(id: string) {
      const [row] = await getDb()
        .select({ payload: transactions.actionPayload })
        .from(transactions)
        .where(eq(transactions.id, id));
      return (row?.payload as { lifecyclePolling?: Record<string, unknown> }).lifecyclePolling;
    }
    async function escalations(id: string) {
      return (
        await getDb()
          .select({ action: auditEvents.action, metadata: auditEvents.metadata })
          .from(auditEvents)
          .where(eq(auditEvents.resourceId, id))
      ).filter(
        (event) =>
          event.action === "transaction.still_pending" &&
          (event.metadata as { reason?: string }).reason === "unclassified_receipt",
      );
    }

    for (const [label, binding] of [
      ["legacy", undefined],
      ["other hash", `0x${"cd".repeat(32)}`],
      ["same hash", HASH],
    ] as const) {
      it(`does not manufacture or erase a verified binding on a malformed receipt: ${label}`, async () => {
        const id = `binding-${label}`;
        await seedProtectedUnknown(id, { status: "broadcast" });
        const prior = { receiptStatus: "success", blockNumber: "100", receiptHash: binding };
        await getDb()
          .update(transactions)
          .set({
            actionPayload: sql`jsonb_set(${transactions.actionPayload}, '{lifecyclePolling}', ${JSON.stringify(prior)}::jsonb)`,
          })
          .where(eq(transactions.id, id));
        await pollBroadcastTransactionReceipts({
          clientFactory: unclassifiedClient,
          malformedEscalateAfterCount: 1,
        });
        expect(await polling(id)).toMatchObject({
          receiptHash: HASH,
          receiptStatus: binding === HASH ? "success" : null,
          blockNumber: binding === HASH ? "100" : null,
        });
        expect((await escalations(id))[0]?.metadata).toMatchObject({ receiptHash: HASH });
        expect(await reservationState(id)).toEqual({ status: "broadcast", reservation: "held" });
      });
    }

    it("escalates once at the count threshold, then rate-limits per window, never settling", async () => {
      const id = "unclassified-count";
      await seedProtectedUnknown(id, { status: "broadcast" });
      const dispatched: Array<Record<string, unknown>> = [];
      const poll = (intervalMs = 3_600_000) =>
        pollBroadcastTransactionReceipts({
          clientFactory: unclassifiedClient,
          malformedEscalateAfterCount: 3,
          malformedEscalateAfterMs: 86_400_000,
          malformedEscalationIntervalMs: intervalMs,
          dispatch: async (notification) => {
            dispatched.push({ type: notification.type, ...notification.data });
          },
        });
      await poll();
      await poll();
      expect(await escalations(id)).toHaveLength(0);
      expect(dispatched).toHaveLength(0);
      expect(await polling(id)).toMatchObject({ malformedReceiptCount: 2 });

      await poll();
      expect(await escalations(id)).toHaveLength(1);
      expect(dispatched).toEqual([
        expect.objectContaining({
          type: "transaction.still_pending",
          transaction_id: id,
          reason: "unclassified_receipt",
          malformed_receipt_count: 3,
        }),
      ]);
      // Inside the window: counted, not re-escalated.
      await poll();
      expect(await escalations(id)).toHaveLength(1);
      expect(dispatched).toHaveLength(1);
      expect(await polling(id)).toMatchObject({ malformedReceiptCount: 4 });
      // The window elapsed: one more escalation.
      await poll(1);
      expect(await escalations(id)).toHaveLength(2);
      expect(dispatched).toHaveLength(2);

      // No status, reservation, spend or accounting change at any point.
      expect(await reservationState(id)).toEqual({ status: "broadcast", reservation: "held" });
      expect(await accountingState(id)).toBe("pending");
      expect((await getTransactionStats(AGENT_ID, 8453)).spentThisWeek).toBe(1n);
      const actions = (
        await getDb()
          .select({ action: auditEvents.action })
          .from(auditEvents)
          .where(eq(auditEvents.resourceId, id))
      ).map(({ action }) => action);
      expect(new Set(actions)).toEqual(new Set(["transaction.still_pending"]));
    });

    it("escalates by age on the first sighting past the threshold and keeps outcome_unknown", async () => {
      const id = "unclassified-age";
      await seedProtectedUnknown(id);
      await getDb()
        .update(transactions)
        .set({
          actionPayload: sql`jsonb_set(${transactions.actionPayload}, '{lifecyclePolling}', ${JSON.stringify(
            { malformedReceiptCount: 1, malformedReceiptFirstSeenAt: "2026-01-01T00:00:00.000Z" },
          )}::jsonb, true)`,
        })
        .where(eq(transactions.id, id));
      const dispatched: string[] = [];
      const summary = await pollBroadcastTransactionReceipts({
        clientFactory: unclassifiedClient,
        dispatch: async (notification) => {
          dispatched.push(notification.type);
        },
      });
      expect(summary).toMatchObject({ checked: 1, skipped: 1, confirmed: 0, reverted: 0 });
      expect(await escalations(id)).toHaveLength(1);
      expect(dispatched).toEqual(["transaction.still_pending"]);
      expect(await polling(id)).toMatchObject({
        malformedReceiptCount: 2,
        malformedReceiptFirstSeenAt: "2026-01-01T00:00:00.000Z",
      });
      expect(await reservationState(id)).toEqual({
        status: "outcome_unknown",
        reservation: "held",
      });
      expect((await getTransactionStats(AGENT_ID, 8453)).spentToday).toBe(1n);
    });
  });

  describe("still-pending reminders are decided on the live row", () => {
    const OLD = new Date(Date.now() - 86_400_000);
    async function seedDueBroadcast(id: string) {
      await getDb()
        .insert(transactions)
        .values({
          id,
          agentId: AGENT_ID,
          status: "broadcast",
          toAddress: "0x0000000000000000000000000000000000000002",
          value: "1",
          chainId: 8453,
          txHash: HASH,
          actionType: "transaction",
          actionPayload: { type: "transaction", broadcast: true },
          createdAt: OLD,
        });
    }
    async function stillPendingAudits(id: string) {
      return (
        await getDb()
          .select({ action: auditEvents.action })
          .from(auditEvents)
          .where(eq(auditEvents.resourceId, id))
      ).filter((event) => event.action === "transaction.still_pending").length;
    }
    async function livePolling(id: string) {
      const [row] = await getDb()
        .select({ payload: transactions.actionPayload })
        .from(transactions)
        .where(eq(transactions.id, id));
      return (row?.payload as { lifecyclePolling?: Record<string, unknown> }).lifecyclePolling;
    }

    it("two schedulers that both selected a due row emit exactly one reminder", async () => {
      const id = "still-pending-race";
      await seedDueBroadcast(id);
      const dispatched: string[] = [];
      const first = {
        clientFactory: () => receiptClient("absent"),
        dispatch: async (notification: { type: string }) => {
          dispatched.push(notification.type);
        },
      };
      const second = { ...first };
      // Both schedulers hold the same pre-RPC snapshot (no reminder yet)
      // before either row unit runs.
      let arrived = 0;
      let releaseBoth = () => {};
      const bothSelected = new Promise<void>((resolve) => {
        releaseBoth = resolve;
      });
      setReceiptPollerSeam(async (phase, detail) => {
        if (phase !== "selected") return;
        expect(detail.rowIds).toEqual([id]);
        arrived += 1;
        if (arrived === 2) releaseBoth();
        await bothSelected;
      });
      const results = await Promise.all([
        pollBroadcastTransactionReceipts(first),
        pollBroadcastTransactionReceipts(second),
      ]);
      expect(results.map((result) => result.checked)).toEqual([1, 1]);
      expect(results.reduce((sum, result) => sum + result.pending, 0)).toBe(1);
      expect(results.reduce((sum, result) => sum + result.skipped, 0)).toBe(1);
      expect(await stillPendingAudits(id)).toBe(1);
      expect(dispatched).toEqual(["transaction.still_pending"]);
    });

    it("a late response older than the live reminder neither emits nor moves it back", async () => {
      const id = "still-pending-late";
      await seedDueBroadcast(id);
      const newer = new Date(Date.now() + 60_000).toISOString();
      const dispatched: string[] = [];
      // After this scheduler selected (and read a due snapshot), another one
      // recorded a newer reminder.
      setReceiptPollerSeam(async (phase) => {
        if (phase !== "selected") return;
        await getDb()
          .update(transactions)
          .set({
            actionPayload: sql`jsonb_set(${transactions.actionPayload}, '{lifecyclePolling}', ${JSON.stringify(
              { lastStillPendingAt: newer, lastCheckedAt: newer },
            )}::jsonb, true)`,
          })
          .where(eq(transactions.id, id));
      });
      const summary = await pollBroadcastTransactionReceipts({
        clientFactory: () => receiptClient("absent"),
        dispatch: async (notification) => {
          dispatched.push(notification.type);
        },
      });
      expect(summary).toMatchObject({ checked: 1, pending: 0, skipped: 1 });
      expect(dispatched).toEqual([]);
      expect(await stillPendingAudits(id)).toBe(0);
      expect(await livePolling(id)).toMatchObject({
        lastStillPendingAt: newer,
        lastCheckedAt: newer,
      });
    });

    it("never moves the fairness cursor backwards", async () => {
      const id = "cursor-monotonic";
      await seedDueBroadcast(id);
      // A later selection already advanced the cursor past this one's clock.
      const later = new Date(Date.now() + 3_600_000);
      await getDb()
        .update(transactions)
        .set({ receiptPolledAt: later })
        .where(eq(transactions.id, id));
      await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("absent") });
      const [row] = await getDb()
        .select({ polledAt: transactions.receiptPolledAt })
        .from(transactions)
        .where(eq(transactions.id, id));
      expect(row?.polledAt?.getTime()).toBe(later.getTime());

      // An older cursor still advances to the database clock.
      const before = Date.now();
      await getDb()
        .update(transactions)
        .set({ receiptPolledAt: OLD })
        .where(eq(transactions.id, id));
      await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("absent") });
      const [advanced] = await getDb()
        .select({ polledAt: transactions.receiptPolledAt })
        .from(transactions)
        .where(eq(transactions.id, id));
      expect(advanced?.polledAt?.getTime()).toBeGreaterThanOrEqual(before - 1_000);
    });
  });

  describe("terminal delivery intent commits with the transition", () => {
    async function seedConfirmable(id: string) {
      await getDb()
        .insert(transactions)
        .values({
          id,
          agentId: AGENT_ID,
          status: "broadcast",
          toAddress: "0x0000000000000000000000000000000000000002",
          value: "1",
          chainId: 8453,
          txHash: HASH,
          actionType: "transaction",
          actionPayload: { type: "transaction", broadcast: true },
        });
    }
    async function subscribe(url: string, secret = "receipt-webhook-secret") {
      const [config] = await getDb()
        .insert(webhookConfigs)
        .values({ tenantId: TENANT_ID, url, secret, events: ["transaction.confirmed"] })
        .returning();
      return config;
    }
    async function deliveries() {
      return getDb()
        .select()
        .from(webhookDeliveries)
        .where(eq(webhookDeliveries.tenantId, TENANT_ID));
    }

    it("survives a crash right after commit and is sent by the retry worker", async () => {
      const id = "terminal-outbox";
      await seedConfirmable(id);
      const config = await subscribe("https://receiver.example.test/receipts");
      // Everything after the commit fails, as if the process died there.
      const summary = await pollBroadcastTransactionReceipts({
        clientFactory: () => receiptClient("success"),
        dispatch: async () => {
          throw new Error("process died after commit");
        },
      });
      expect(summary).toMatchObject({ checked: 1, confirmed: 1 });
      expect(await reservationState(id)).toMatchObject({ status: "confirmed" });

      const rows = await deliveries();
      expect(rows).toHaveLength(1);
      const [row] = rows;
      expect(row).toMatchObject({
        webhookConfigId: config?.id,
        agentId: AGENT_ID,
        eventType: "transaction.confirmed",
        status: "pending",
        attempts: 0,
        url: "https://receiver.example.test/receipts",
        events: ["transaction.confirmed"],
      });
      expect(row?.secret?.startsWith("stwd_whsec_v1:")).toBe(true);
      expect(row?.nextRetryAt?.getTime()).toBeLessThanOrEqual(Date.now());
      expect((row?.payload as { data?: Record<string, unknown> }).data).toMatchObject({
        transaction_id: id,
        receiptHash: HASH,
        status: "confirmed",
      });

      const sent: Array<{ type: string; deliveryId?: string }> = [];
      const queue = new PersistentQueue(
        {
          async dispatch(event: { type: string; deliveryId?: string }) {
            sent.push({ type: event.type, deliveryId: event.deliveryId });
            return { success: true, attempts: 1, deliveredAt: new Date() };
          },
        } as never,
        { batchSize: 10 },
      );
      expect(await queue.processQueue()).toHaveLength(1);
      expect(sent).toEqual([{ type: "transaction.confirmed", deliveryId: row?.id }]);
      const [delivered] = await deliveries();
      expect(delivered?.status).toBe("delivered");
    });

    it("a replayed transition adds no second delivery and still commits", async () => {
      const id = "terminal-replay";
      await seedConfirmable(id);
      await subscribe("https://receiver.example.test/replay");
      const poll = () =>
        pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("success") });
      expect(await poll()).toMatchObject({ confirmed: 1 });
      const [first] = await deliveries();
      // Replay the same broadcast -> confirmed transition (same key).
      await getDb()
        .update(transactions)
        .set({ status: "broadcast" })
        .where(eq(transactions.id, id));
      expect(await poll()).toMatchObject({ confirmed: 1, skipped: 0 });
      const rows = await deliveries();
      expect(rows).toHaveLength(1);
      expect(rows[0]?.id).toBe(first?.id);
    });

    it("an unusable endpoint is skipped without blocking another or the transition", async () => {
      const id = "terminal-poisoned";
      await seedConfirmable(id);
      await subscribe("https://receiver.example.test/poisoned", "stwd_whsec_v1:not-json");
      const healthy = await subscribe("https://receiver.example.test/healthy");
      expect(
        await pollBroadcastTransactionReceipts({ clientFactory: () => receiptClient("success") }),
      ).toMatchObject({ confirmed: 1 });
      expect(await reservationState(id)).toMatchObject({ status: "confirmed" });
      const rows = await deliveries();
      expect(rows.map((row) => row.webhookConfigId)).toEqual([healthy?.id]);
    });

    it("does not repeat the transaction request in an unclassified-receipt alert", async () => {
      const id = "alert-minimal";
      await seedProtectedUnknown(id, { status: "broadcast" });
      await getDb()
        .insert(webhookConfigs)
        .values({
          tenantId: TENANT_ID,
          url: "https://receiver.example.test/alerts",
          secret: "receipt-webhook-secret",
          events: ["transaction.still_pending"],
        });
      await pollBroadcastTransactionReceipts({
        clientFactory: () => ({
          async getTransactionReceipt() {
            return { ...receipt(), status: "0x0" } as unknown as TransactionReceipt;
          },
          async getBlockNumber() {
            return 100n;
          },
        }),
        malformedEscalateAfterCount: 1,
      });
      const rows = await deliveries();
      expect(rows).toHaveLength(1);
      const data = (rows[0]?.payload as { data: Record<string, unknown> }).data;
      expect(data).toMatchObject({
        transaction_id: id,
        receiptHash: HASH,
        reason: "unclassified_receipt",
      });
      expect(data).not.toHaveProperty("transaction_request");
    });
  });
});
