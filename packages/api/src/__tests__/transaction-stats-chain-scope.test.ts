/**
 * Regression for issue #110: getTransactionStats must NOT conflate native
 * `value` across chains.
 *
 * The `transactions.value` column holds raw per-chain base units (wei for EVM,
 * lamports / SPL base units for Solana). Summing it across chains and feeding
 * that single scalar to the spending-limit evaluator caused the cross-chain
 * total to be re-priced at the CURRENT request chain's native USD price (USD
 * path) or compared as one unit against a wei cap (wei fallback) — silently
 * over- or under-counting multi-chain spend caps.
 *
 * This drives the REAL getTransactionStats against an in-memory PGLite DB. It
 * seeds committed transactions across chains, including an approved pre-relay
 * reservation, then asserts the spend counters are scoped to the request chain.
 *
 * WITHOUT the fix `getTransactionStats(agentId, chainId)` ignores chainId and
 * returns the cross-chain sum, so `spentToday`/`spentThisWeek` come back as the
 * combined total and the chain-A / chain-B assertions FAIL. WITH the fix each
 * chain's counter is isolated, and the no-arg call still returns the combined
 * total (display behaviour preserved).
 */
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  agents,
  approvalQueue,
  closeDb,
  getDb,
  operatorTransferReservations,
  tenants,
  transactions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { PolicyEngine } from "@stwd/policy-engine";
import { eq } from "drizzle-orm";

// context.ts reads required env and touches the DB at module import time, so
// install the PGLite override before importing it.
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_MASTER_PASSWORD ??= "txstats-chain-master-password";
const { db: pgliteDb, client: pgliteClient } = await createPGLiteDb("memory://");
setPGLiteOverride(pgliteDb, async () => {
  await pgliteClient.close();
});

const { getTransactionStats } = await import("../services/context");

const TENANT_ID = `txstats-chain-tenant-${Date.now()}`;
const AGENT_ID = `txstats-chain-agent-${Date.now()}`;
const RECIPIENT = "0x1234567890123456789012345678901234567890";

// Two chains whose native base units are NOT comparable in raw form. We use
// deliberately different magnitudes so a cross-chain sum is obviously wrong:
//   chain ETH_MAINNET: 3 ETH worth of wei (3e18)
//   chain SOLANA:      5 SOL worth of lamports (5e9)
const ETH_MAINNET = 1;
const SOLANA = 1399811149; // Steward's Solana chain id sentinel; any distinct id works
const MONERO = 301;
const UNRELATED_CHAIN = 137;

const ETH_SPEND = "3000000000000000000"; // 3e18 wei
const SOL_SPEND = "5000000000"; // 5e9 lamports
const APPROVED_MONERO_SPEND = "17";

async function seedTx(
  idSuffix: string,
  chainId: number,
  value: string,
  status: "approved" | "signed" = "signed",
) {
  await getDb()
    .insert(transactions)
    .values({
      id: `${AGENT_ID}-${idSuffix}`,
      agentId: AGENT_ID,
      status,
      toAddress: RECIPIENT,
      value,
      chainId,
      policyResults: [],
      signedAt: new Date(),
    });
}

describe("getTransactionStats chain scoping (issue #110)", () => {
  beforeAll(async () => {
    await getDb()
      .insert(tenants)
      .values({ id: TENANT_ID, name: "TxStats Chain Tenant", apiKeyHash: `hash-${TENANT_ID}` });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: "TxStats Chain Agent",
      walletAddress: RECIPIENT,
    });

    // Committed and pre-relay reserved spend inside the rolling day/week window.
    await seedTx("eth", ETH_MAINNET, ETH_SPEND);
    await seedTx("sol", SOLANA, SOL_SPEND);
    await seedTx("monero-approved", MONERO, APPROVED_MONERO_SPEND, "approved");
    await getDb()
      .insert(operatorTransferReservations)
      .values([
        {
          tenantId: TENANT_ID,
          agentId: AGENT_ID,
          rail: "withdraw",
          idempotencyKey: "pending-operator-spend",
          destination: RECIPIENT,
          amountBaseUnits: "25000000",
          status: "pending",
        },
        {
          tenantId: TENANT_ID,
          agentId: AGENT_ID,
          rail: "usd-send",
          idempotencyKey: "final-operator-spend",
          destination: RECIPIENT,
          amountBaseUnits: "35000000",
          status: "final",
          finalizedAt: new Date(),
        },
        {
          tenantId: TENANT_ID,
          agentId: AGENT_ID,
          rail: "withdraw",
          idempotencyKey: "released-operator-spend",
          destination: RECIPIENT,
          amountBaseUnits: "900000000",
          status: "released",
          finalizedAt: new Date(),
        },
      ]);
  });

  afterAll(async () => {
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
  });

  it("scopes spentToday/spentThisWeek to the requested chain (EVM)", async () => {
    const stats = await getTransactionStats(AGENT_ID, ETH_MAINNET);
    // Must be ONLY the ETH-chain wei, not ETH wei + SOL lamports.
    expect(stats.spentToday.toString()).toBe(ETH_SPEND);
    expect(stats.spentThisWeek.toString()).toBe(ETH_SPEND);
  });

  it("scopes spentToday/spentThisWeek to the requested chain (Solana)", async () => {
    const stats = await getTransactionStats(AGENT_ID, SOLANA);
    expect(stats.spentToday.toString()).toBe(SOL_SPEND);
    expect(stats.spentThisWeek.toString()).toBe(SOL_SPEND);
  });

  it("keeps a spent protected claim charged across an unknown result", async () => {
    const db = getDb();
    const id = crypto.randomUUID();
    const baseline = await getTransactionStats(AGENT_ID, ETH_MAINNET);
    await db.insert(transactions).values({
      id,
      agentId: AGENT_ID,
      chainId: ETH_MAINNET,
      status: "pending",
      value: "37",
      toAddress: RECIPIENT,
      policyResults: [],
      createdAt: new Date(0),
    });
    try {
      await db
        .insert(approvalQueue)
        .values({ id, txId: id, agentId: AGENT_ID, tenantId: TENANT_ID, status: "approved" });
      expect((await getTransactionStats(AGENT_ID, ETH_MAINNET)).spentToday).toBe(
        baseline.spentToday,
      );
      await db
        .update(approvalQueue)
        .set({ consumedBy: "steward-protected-signer", consumedAt: new Date() })
        .where(eq(approvalQueue.id, id));
      expect((await getTransactionStats(AGENT_ID, ETH_MAINNET)).spentToday).toBe(
        baseline.spentToday + 37n,
      );
      await db
        .update(transactions)
        .set({ status: "outcome_unknown" })
        .where(eq(transactions.id, id));
      const unknown = await getTransactionStats(AGENT_ID, ETH_MAINNET);
      expect(unknown.spentToday).toBe(baseline.spentToday + 37n);
      expect(unknown.spentThisWeek).toBe(baseline.spentThisWeek + 37n);
      expect((await getTransactionStats(AGENT_ID, SOLANA)).spentToday.toString()).toBe(SOL_SPEND);
      await db
        .update(transactions)
        .set({ status: "signed", signedAt: new Date() })
        .where(eq(transactions.id, id));
      expect((await getTransactionStats(AGENT_ID, ETH_MAINNET)).spentToday).toBe(
        baseline.spentToday + 37n,
      );
      const reservation = { queueId: id, amount: "37", chainId: ETH_MAINNET, state: "held" };
      await db
        .update(transactions)
        .set({
          status: "failed",
          value: "0",
          chainId: UNRELATED_CHAIN,
          actionPayload: { protectedSpendReservation: reservation },
        })
        .where(eq(transactions.id, id));
      expect((await getTransactionStats(AGENT_ID, ETH_MAINNET)).spentToday).toBe(
        baseline.spentToday + 37n,
      );
      await db
        .update(transactions)
        .set({
          actionPayload: { protectedSpendReservation: { ...reservation, state: "released" } },
        })
        .where(eq(transactions.id, id));
      expect((await getTransactionStats(AGENT_ID, ETH_MAINNET)).spentToday).toBe(
        baseline.spentToday,
      );
    } finally {
      await db.delete(transactions).where(eq(transactions.id, id));
    }
  });

  it("counts SPL activity but excludes token base units from native SOL spend", async () => {
    const id = `${AGENT_ID}-spl`;
    const before = await getTransactionStats(AGENT_ID, SOLANA);
    await getDb()
      .insert(transactions)
      .values({
        id,
        agentId: AGENT_ID,
        status: "broadcast",
        toAddress: RECIPIENT,
        value: "9000000000000",
        chainId: SOLANA,
        actionType: "transfer",
        actionPayload: {
          type: "transfer",
          token: "So11111111111111111111111111111111111111112",
        },
        policyResults: [],
        signedAt: new Date(),
      });
    try {
      const after = await getTransactionStats(AGENT_ID, SOLANA);
      expect(after.spentToday).toBe(before.spentToday);
      expect(after.spentThisWeek).toBe(before.spentThisWeek);
      expect(after.recentTxCount24h).toBe(before.recentTxCount24h + 1);
    } finally {
      await getDb().delete(transactions).where(eq(transactions.id, id));
    }
  });

  it("prices persisted SOL and SPL debits separately and rejects only windows containing unknown legacy spend", async () => {
    const ids = ["sol-usd", "spl-usd", "legacy-usd"].map((tag) => `${AGENT_ID}-${tag}`);
    try {
      for (const [index, solanaDebits] of [
        { native: "1000000000" },
        { native: "0", spl: "1" },
      ].entries()) {
        await getDb()
          .insert(transactions)
          .values({
            id: ids[index],
            agentId: AGENT_ID,
            chainId: 101,
            status: "approved",
            toAddress: RECIPIENT,
            value: index === 1 ? "1" : "1000000000",
            actionPayload: { solanaDebits },
            policyResults: [],
          });
      }
      const evaluate = (
        stats: Awaited<ReturnType<typeof getTransactionStats>>,
        config: Record<string, number>,
      ) =>
        new PolicyEngine().evaluate(
          [{ id: "cap", type: "spending-limit", enabled: true, config }],
          {
            ...stats,
            request: {
              agentId: AGENT_ID,
              tenantId: TENANT_ID,
              chainId: 101,
              to: RECIPIENT,
              value: "100000000",
            },
            priceOracle: {
              getNativeUsdPrice: async () => 10,
              getTokenUsdPrice: async () => 90,
              usdToWei: async () => null,
              weiToUsd: async (raw, _chain, mint) =>
                mint === "spl" ? Number(raw) * 90 : Number(raw) / 1e8,
            },
          },
        );
      // The operator reservation and the two different base units remain independent.
      const priced = await getTransactionStats(AGENT_ID, 101);
      // $60 operator + $10 native + $90 SPL + $1 requested.
      expect((await evaluate(priced, { maxPerDayUsd: 160 })).approved).toBe(false);
      expect((await evaluate(priced, { maxPerDayUsd: 161 })).approved).toBe(true);
      expect(priced.solanaUsdHistory?.day).toEqual({ native: "1000000000", spl: "1" });
      expect(priced.solanaUsdHistory?.week).toEqual({ native: "1000000000", spl: "1" });
      await getDb()
        .insert(transactions)
        .values({
          id: ids[2],
          agentId: AGENT_ID,
          chainId: 101,
          status: "signed",
          toAddress: RECIPIENT,
          value: "0",
          policyResults: [],
          createdAt: new Date(Date.now() - 2 * 86400000),
        });
      const legacy = await getTransactionStats(AGENT_ID, 101);
      expect(legacy.solanaUsdHistory?.day).toEqual({ native: "1000000000", spl: "1" });
      expect(legacy.solanaUsdHistory?.week).toMatchObject({ unknown: null });
      expect((await evaluate(legacy, { maxPerWeekUsd: 1_000_000 })).approved).toBe(false);
      expect((await evaluate(legacy, { maxPerDayUsd: 161 })).approved).toBe(true);
    } finally {
      for (const id of ids) await getDb().delete(transactions).where(eq(transactions.id, id));
    }
  });

  it("returns zero spend for a chain the agent has not transacted on", async () => {
    const stats = await getTransactionStats(AGENT_ID, UNRELATED_CHAIN);
    expect(stats.spentToday.toString()).toBe("0");
    expect(stats.spentThisWeek.toString()).toBe("0");
  });

  it("reserves approved pre-relay spend before external I/O completes", async () => {
    const stats = await getTransactionStats(AGENT_ID, MONERO);
    expect(stats.spentToday.toString()).toBe(APPROVED_MONERO_SPEND);
    expect(stats.spentThisWeek.toString()).toBe(APPROVED_MONERO_SPEND);
  });

  it("preserves the cross-chain total when no chainId is supplied (display path)", async () => {
    const stats = await getTransactionStats(AGENT_ID);
    const combined = (
      BigInt(ETH_SPEND) +
      BigInt(SOL_SPEND) +
      BigInt(APPROVED_MONERO_SPEND)
    ).toString();
    expect(stats.spentToday.toString()).toBe(combined);
    expect(stats.spentThisWeek.toString()).toBe(combined);
    // Counts remain agent-wide (chain-agnostic) regardless of chain scoping and
    // include the two active operator transfers seeded above.
    expect(stats.recentTxCount24h).toBe(5);
  });

  it("returns pending and final operator USDC separately from native-chain spend", async () => {
    const stats = await getTransactionStats(AGENT_ID, ETH_MAINNET);
    expect(stats.additionalUsdSpentTodayMicros).toBe(60_000_000n);
    expect(stats.additionalUsdSpentThisWeekMicros).toBe(60_000_000n);
    // Released reservations are reusable and therefore no longer consume cap.
    expect(stats.additionalUsdSpentTodayMicros).not.toBe(960_000_000n);
    expect(stats.spentToday.toString()).toBe(ETH_SPEND);
  });

  it("counts pending and final operator transfers in core rate limits", async () => {
    const stats = await getTransactionStats(AGENT_ID, ETH_MAINNET);
    expect(stats.recentTxCount1h).toBe(5);
    expect(stats.recentTxCount24h).toBe(5);
    // The released reservation is excluded from both counters.
    expect(stats.recentTxCount24h).not.toBe(6);
  });
});

// SEC-039: the chain-scoping argument above is only effective if the
// policy-enforcement call sites actually pass it. Guard the wiring: every
// getTransactionStats call in the vault routes (all enforcement paths) must
// pass a chainId, and the user-wallet sign route must scope its stats helper
// too. Display-only callers (dashboard/agents) intentionally stay unscoped.
describe("spend-cap enforcement call sites pass chainId (SEC-039)", () => {
  const vaultRoutesSource = readFileSync(join(import.meta.dir, "..", "routes", "vault.ts"), "utf8");
  const userRoutesSource = readFileSync(join(import.meta.dir, "..", "routes", "user.ts"), "utf8");

  it("leaves no unscoped getTransactionStats call in the vault routes", () => {
    expect(vaultRoutesSource).not.toMatch(/getTransactionStats\(agentId\)/);
  });

  it("scopes the user-wallet sign stats to the request chain", () => {
    expect(userRoutesSource).toContain("getUserWalletTransactionStats(userId, chainId)");
  });
});
