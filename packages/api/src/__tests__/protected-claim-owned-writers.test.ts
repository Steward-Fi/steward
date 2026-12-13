import { afterAll, beforeAll, beforeEach, describe, expect, it, setDefaultTimeout } from "bun:test";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  agents,
  approvalQueue,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  transactions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { canonicalJsonStringify } from "@stwd/shared";
import { receiptVerifiedOutcome } from "@stwd/vault/src/protected-claim";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import type { TransactionReceipt } from "viem";
import type { AppVariables } from "../services/context";
import {
  clearAgentAccounting,
  connectConfiguredRedis,
  disconnectConfiguredRedis,
  expectAccountingRecordedOnce,
  readAgentAccounting,
  redisConfiguredForRun,
} from "./configured-redis-accounting";

setDefaultTimeout(120_000);

const TENANT_ID = `claim-owned-${crypto.randomUUID()}`;
const AGENT_ID = `claim-owned-agent-${crypto.randomUUID()}`;
const HASH_A = `0x${"ab".repeat(32)}` as const;
const HASH_B = `0x${"cd".repeat(32)}` as const;
const TARGET = "0x0000000000000000000000000000000000000002";
const CODE = "PROTECTED_CLAIM_OWNED";
const originalRedisUrl = process.env.REDIS_URL;
function restoreRedisUrl() {
  if (originalRedisUrl === undefined) delete process.env.REDIS_URL;
  else process.env.REDIS_URL = originalRedisUrl;
}

let app: Hono<{ Variables: AppVariables }>;
let context: typeof import("../services/context");
let effects: typeof import("../services/vault-accounting-effects");
let poller: typeof import("../services/transaction-receipt-poller");

const evidence = {
  version: 1 as const,
  chainFamily: "evm" as const,
  artifactHash: HASH_A,
  signer: "0x1234567890123456789012345678901234567890",
  nonce: "7",
  rawIntentDigest: "c".repeat(64),
};
const evidenceDigest = createHash("sha256").update(canonicalJsonStringify(evidence)).digest("hex");

type Status = "pending" | "signed" | "broadcast" | "confirmed" | "outcome_unknown" | "failed";

/** A primary EVM proposal in the shape the claim machinery leaves it. With
 * `claimed`, the linked queue row carries the durable consumed identity. The
 * agent itself is NOT protected: the guard must not depend on posture. */
async function seed(
  status: Status,
  options: { claimed?: boolean; accounting?: "pending" | "complete" | "none"; hash?: string } = {},
) {
  const id = crypto.randomUUID();
  const claimed = options.claimed !== false;
  const signedOnly = status === "signed";
  const accounting = options.accounting ?? (signedOnly ? "none" : "pending");
  const reservation =
    status === "pending" || status === "outcome_unknown"
      ? "held"
      : status === "failed"
        ? "released"
        : "settled";
  const base = {
    type: "transaction",
    broadcast: !signedOnly,
    ...(claimed
      ? {
          protectedSpendReservation: {
            queueId: `q-${id}`,
            amount: "1",
            chainId: 1,
            state: reservation,
          },
        }
      : {}),
  };
  const staged = effects.stageNonSolanaAccountingEffects(base, {
    txId: id,
    occurredAt: new Date(),
    shouldAccount: accounting !== "none",
  });
  await getDb()
    .insert(transactions)
    .values({
      id,
      agentId: AGENT_ID,
      status,
      toAddress: TARGET,
      value: "1",
      chainId: 1,
      txHash: options.hash ?? (signedOnly ? null : HASH_A),
      actionType: "transaction",
      actionPayload:
        accounting === "complete" ? { ...staged, recoveryEffectsState: "complete" } : staged,
      ...(signedOnly
        ? { signedArtifactEvidence: evidence, signedArtifactEvidenceDigest: evidenceDigest }
        : {}),
      signedAt: signedOnly || status === "broadcast" ? new Date() : null,
    });
  if (claimed)
    await getDb()
      .insert(approvalQueue)
      .values({
        id: `q-${id}`,
        txId: id,
        agentId: AGENT_ID,
        status: "approved",
        approvalKind: "transaction",
        reviewDigest: "d".repeat(64),
        consumedAt: new Date(),
        consumedBy: "steward-protected-signer",
      });
  return id;
}

async function read(id: string) {
  const [row] = await getDb()
    .select({
      status: transactions.status,
      txHash: transactions.txHash,
      actionPayload: transactions.actionPayload,
      signedAt: transactions.signedAt,
      confirmedAt: transactions.confirmedAt,
    })
    .from(transactions)
    .where(eq(transactions.id, id));
  if (!row) throw new Error("Missing row");
  return row;
}

async function tenantAuditIds() {
  return getDb()
    .select({ id: auditEvents.id })
    .from(auditEvents)
    .where(eq(auditEvents.tenantId, TENANT_ID))
    .orderBy(auditEvents.id);
}

function post(path: string, body: unknown) {
  return app.request(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}
const lifecycle = (id: string, body: unknown) =>
  post(`/vault/${AGENT_ID}/transactions/${id}/lifecycle`, body);
const replace = (id: string) =>
  post(`/vault/${AGENT_ID}/transactions/${id}/replace`, {
    replacementTxHash: HASH_B,
    reason: "fee bump",
  });
const retire = (id: string) =>
  post(`/vault/${AGENT_ID}/transactions/${id}/retire-signed`, { reason: "operator check" });

async function expectOwned(response: Response) {
  expect(response.status).toBe(409);
  expect(((await response.json()) as { code?: string }).code).toBe(CODE);
}

function successReceipt(): TransactionReceipt {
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
    status: "success",
    to: TARGET,
    transactionHash: HASH_A,
    transactionIndex: 0,
    type: "legacy",
  };
}
const pollSuccess = (depth = 1) =>
  poller.pollBroadcastTransactionReceipts({
    clientFactory: () => ({
      getTransactionReceipt: async () => successReceipt(),
      getBlockNumber: async () => 99n + BigInt(depth),
    }),
    minConfirmations: depth,
  });

async function withInspection<T>(result: "landed_confirmed" | "landed_broadcast", fn: () => T) {
  const original = context.vault.inspectEvmSignedArtifact.bind(context.vault);
  context.vault.inspectEvmSignedArtifact = async () => ({ result });
  try {
    return await fn();
  } finally {
    context.vault.inspectEvmSignedArtifact = original;
  }
}

const LIFECYCLE_BODIES = [
  { type: "transaction.broadcasted", txHash: HASH_B },
  { type: "transaction.confirmed" },
  { type: "transaction.execution_reverted" },
  { type: "transaction.replaced", replacementTxHash: HASH_B },
  { type: "transaction.failed" },
  { type: "transaction.provider_error" },
  { type: "transaction.still_pending" },
  { type: "wallet.funds_deposited", txHash: HASH_B },
  { type: "wallet.funds_withdrawn", txHash: HASH_B },
];

describe("a consumed protected proposal has one family of writers", () => {
  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "protected-claim-owned-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY = "e".repeat(64);
    process.env.STEWARD_EXECUTION_AUTH_SECRET = "protected-claim-owned-execution-auth-secret";
    process.env.STEWARD_ALLOW_DEV_SECRETS = "true";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
    await getDb()
      .insert(tenants)
      .values({ id: TENANT_ID, name: "Claim owned", apiKeyHash: `hash-${TENANT_ID}` });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: "Claim owned agent",
      walletAddress: "0x1234567890123456789012345678901234567890",
    });
    const { vaultRoutes } = await import("../routes/vault");
    const { approvalRoutes } = await import("../routes/approvals");
    context = await import("../services/context");
    effects = await import("../services/vault-accounting-effects");
    poller = await import("../services/transaction-receipt-poller");
    app = new Hono<{ Variables: AppVariables }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", TENANT_ID);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "admin");
      c.set("userId", "claim-owned-admin");
      c.set("sessionMfaVerifiedAt", Date.now());
      c.set("requestId", crypto.randomUUID());
      await next();
    });
    app.route("/vault", vaultRoutes);
    app.route("/approvals", approvalRoutes);
    app.onError((_error, c) => c.json({ ok: false, error: "Internal server error" }, 500));
    // Integration configures REDIS_URL; connect it as the server does at
    // startup so completion writes the real backend instead of failing closed.
    await connectConfiguredRedis();
  });

  beforeEach(async () => {
    restoreRedisUrl();
    await clearAgentAccounting(AGENT_ID);
    await getDb().delete(approvalQueue).where(eq(approvalQueue.agentId, AGENT_ID));
    await getDb().delete(auditEvents).where(eq(auditEvents.tenantId, TENANT_ID));
    await getDb().delete(transactions).where(eq(transactions.agentId, AGENT_ID));
  });

  afterAll(async () => {
    restoreRedisUrl();
    await clearAgentAccounting(AGENT_ID);
    if (redisConfiguredForRun()) await disconnectConfiguredRedis();
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_AUDIT_HMAC_KEY;
    delete process.env.STEWARD_EXECUTION_AUTH_SECRET;
    delete process.env.STEWARD_ALLOW_DEV_SECRETS;
  });

  it("refuses a wallet funds event carrying another hash on a poller-promoted claim", async () => {
    const id = await seed("outcome_unknown");
    await pollSuccess();
    const promoted = await read(id);
    expect(promoted).toMatchObject({ status: "confirmed", txHash: HASH_A, signedAt: null });
    expect(receiptVerifiedOutcome(promoted)).toBe(true);

    await expectOwned(await lifecycle(id, { type: "wallet.funds_deposited", txHash: HASH_B }));
    expect(await read(id)).toEqual(promoted);

    // Defense in depth: even a writer that bypassed the guard cannot move the
    // verified receipt onto another hash, and unbound legacy rows fail closed.
    expect(receiptVerifiedOutcome({ ...promoted, txHash: HASH_B })).toBe(false);
    const { receiptHash: _dropped, ...legacyPolling } = (
      promoted.actionPayload as { lifecyclePolling: Record<string, unknown> }
    ).lifecyclePolling;
    expect(
      receiptVerifiedOutcome({
        ...promoted,
        actionPayload: { ...promoted.actionPayload, lifecyclePolling: legacyPolling },
      }),
    ).toBe(false);
  });

  it("keeps the aggregation gate closed when a wallet funds event follows a lost acknowledgment", async () => {
    const id = await seed("outcome_unknown");
    const before = await read(id);
    await expectOwned(await lifecycle(id, { type: "wallet.funds_withdrawn", txHash: HASH_B }));
    expect(await read(id)).toEqual(before);
    expect(await effects.findUnsettledProtectedSpend(getDb(), AGENT_ID)).toEqual({ id });
  });

  it("preserves ordinary poller-confirmed spend across all failure relabels", async () => {
    const id = await seed("broadcast", { claimed: false });
    expect(
      await effects.completeNonSolanaAccountingEffects({
        tenantId: TENANT_ID,
        agentId: AGENT_ID,
        txId: id,
      }),
    ).toBe(true);
    await pollSuccess(64);
    const before = await read(id);
    const audits = await tenantAuditIds();
    expect(before).toMatchObject({
      status: "confirmed",
      txHash: HASH_A,
      actionPayload: {
        recoveryEffectsState: "complete",
        lifecyclePolling: { receiptStatus: "success", receiptHash: HASH_A, confirmations: 64 },
      },
    });
    const stats = await context.getTransactionStats(AGENT_ID, 1);
    expect(stats.spentToday).toBe(1n);
    await expectAccountingRecordedOnce(AGENT_ID, id, { spend: true });
    const accounting = redisConfiguredForRun() ? await readAgentAccounting(AGENT_ID, id) : null;
    for (const type of [
      "transaction.failed",
      "transaction.provider_error",
      "transaction.execution_reverted",
    ]) {
      const response = await lifecycle(id, { type });
      expect(response.status).toBe(409);
      expect(await response.json()).toEqual({
        ok: false,
        error: "Confirmed transactions cannot be relabeled as failed",
      });
      expect(await read(id)).toEqual(before);
      expect(await tenantAuditIds()).toEqual(audits);
      expect(await context.getTransactionStats(AGENT_ID, 1)).toEqual(stats);
      if (accounting) expect(await readAgentAccounting(AGENT_ID, id)).toEqual(accounting);
    }
  });

  it("rejects failure of a confirmed row without receipt metadata before accounting", async () => {
    const id = await seed("confirmed", { claimed: false });
    const before = await read(id);
    const audits = await tenantAuditIds();
    expect((await lifecycle(id, { type: "transaction.failed", txHash: HASH_A })).status).toBe(409);
    expect(await read(id)).toEqual(before);
    expect(await tenantAuditIds()).toEqual(audits);
  });

  it("rejects a mismatched failure hash before accounting but accepts the broadcast hash", async () => {
    const id = await seed("broadcast", { claimed: false });
    const before = await read(id);
    const audits = await tenantAuditIds();
    const response = await lifecycle(id, { type: "transaction.provider_error", txHash: HASH_B });
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({
      ok: false,
      error: "txHash does not match transaction",
    });
    expect(await read(id)).toEqual(before);
    expect(await tenantAuditIds()).toEqual(audits);
    expect((await lifecycle(id, { type: "transaction.failed", txHash: HASH_A })).status).toBe(200);
    expect(await read(id)).toMatchObject({
      status: "failed",
      txHash: HASH_A,
      actionPayload: { recoveryEffectsState: "complete" },
    });
    await expectAccountingRecordedOnce(AGENT_ID, id, { spend: true });
  });

  it("refuses a generic failed relabel of a claimed outcome", async () => {
    for (const status of ["outcome_unknown", "confirmed", "broadcast"] as const) {
      const id = await seed(status, { accounting: "complete" });
      const before = await read(id);
      for (const type of ["transaction.failed", "transaction.provider_error"])
        await expectOwned(await lifecycle(id, { type }));
      expect(await read(id)).toEqual(before);
    }
  });

  for (const [result, status] of [
    ["landed_confirmed", "confirmed"],
    ["landed_broadcast", "broadcast"],
  ] as const)
    it(`stages the debit when retirement finds a signed-only claim ${result}`, async () => {
      const id = await seed("signed");
      expect((await read(id)).actionPayload).not.toHaveProperty("recoveryEffectsType");
      expect((await withInspection(result, () => retire(id))).status).toBe(409);
      const landed = await read(id);
      expect(landed).toMatchObject({ status, txHash: HASH_A });
      expect(landed.actionPayload).toMatchObject({
        recoveryEffectsEventId: `vault:${id}`,
        recoveryEffectsState: "complete",
        signedArtifactResolution: { result },
        protectedSpendReservation: { state: "settled" },
      });
      expect(await effects.findUnsettledProtectedSpend(getDb(), AGENT_ID)).toBeUndefined();
      await expectAccountingRecordedOnce(AGENT_ID, id, { spend: true });
    });

  it("leaves a durable intent that a later completion finishes when the first one fails", async () => {
    const id = await seed("signed");
    // A configured but unreachable accounting backend: the landed transition
    // commits with its staged intent, and the completion cannot finish.
    process.env.REDIS_URL = "redis://127.0.0.1:1";
    try {
      expect((await withInspection("landed_confirmed", () => retire(id))).status).toBe(409);
    } finally {
      // Back to the run's own binding (none locally, the real one in CI).
      restoreRedisUrl();
    }
    if (redisConfiguredForRun())
      expect(await readAgentAccounting(AGENT_ID, id)).toEqual({
        aggregationRecorded: false,
        spendRecorded: false,
        txCount: 0,
        spendUnits: 0,
      });
    const landed = await read(id);
    expect(landed.status).toBe("confirmed");
    expect(landed.actionPayload).toMatchObject({
      recoveryEffectsEventId: `vault:${id}`,
      recoveryEffectsState: "pending",
    });
    expect(await effects.findUnsettledProtectedSpend(getDb(), AGENT_ID)).toEqual({ id });
    expect(
      await effects.completeNonSolanaAccountingEffects({
        tenantId: TENANT_ID,
        agentId: AGENT_ID,
        txId: id,
      }),
    ).toBe(true);
    expect(await effects.findUnsettledProtectedSpend(getDb(), AGENT_ID)).toBeUndefined();
    await expectAccountingRecordedOnce(AGENT_ID, id, { spend: true });
  });

  it("does not stage a debit when an ordinary signed artifact lands", async () => {
    const id = await seed("signed", { claimed: false });
    expect((await withInspection("landed_confirmed", () => retire(id))).status).toBe(409);
    const landed = await read(id);
    expect(landed.status).toBe("confirmed");
    expect(landed.actionPayload).not.toHaveProperty("recoveryEffectsType");
  });

  it("refuses replacement of a claimed row on both replacement surfaces", async () => {
    for (const status of ["signed", "broadcast"] as const) {
      const id = await seed(status, { accounting: status === "signed" ? "none" : "pending" });
      const before = await read(id);
      await expectOwned(await replace(id));
      await expectOwned(
        await lifecycle(id, { type: "transaction.replaced", replacementTxHash: HASH_B }),
      );
      expect(await read(id)).toEqual(before);
    }
  });

  it("merges a replacement into the live row when accounting completes after its read", async () => {
    const id = await seed("broadcast", { claimed: false, accounting: "pending" });
    // The route reads the row, then appends its authorization audit on a new
    // transaction, then writes. Complete accounting inside that window.
    const live = getDb() as unknown as { transaction: (...args: unknown[]) => Promise<unknown> };
    const original = live.transaction;
    let paused = false;
    live.transaction = async function (this: unknown, ...args: unknown[]) {
      if (!paused) {
        paused = true;
        expect(
          await effects.completeNonSolanaAccountingEffects({
            tenantId: TENANT_ID,
            agentId: AGENT_ID,
            txId: id,
          }),
        ).toBe(true);
      }
      return original.apply(this, args);
    };
    try {
      expect((await replace(id)).status).toBe(200);
    } finally {
      live.transaction = original;
    }
    expect(paused).toBe(true);
    const replaced = await read(id);
    expect(replaced).toMatchObject({ status: "broadcast", txHash: HASH_B });
    expect(replaced.actionPayload).toMatchObject({
      recoveryEffectsState: "complete",
      lifecycleOriginStatus: "broadcast",
    });
  });

  it("still serves ordinary rows on the generic lifecycle and replacement routes", async () => {
    const signed = await seed("signed", { claimed: false });
    expect(
      (await lifecycle(signed, { type: "transaction.broadcasted", txHash: HASH_A })).status,
    ).toBe(200);
    expect((await read(signed)).actionPayload).toMatchObject({
      recoveryEffectsEventId: `vault:${signed}`,
    });
    expect((await lifecycle(signed, { type: "transaction.confirmed" })).status).toBe(200);
    expect(await read(signed)).toMatchObject({ status: "confirmed", txHash: HASH_A });
    const broadcast = await seed("broadcast", { claimed: false });
    expect((await replace(broadcast)).status).toBe(200);
    expect(await read(broadcast)).toMatchObject({ status: "broadcast", txHash: HASH_B });
  });

  // Program rule 6: the recurring finding becomes a check. Every mutation
  // route that accepts a transaction id is enumerated from source, and each
  // must leave a claimed protected row untouched. A new route fails the
  // inventory assertion until it is listed here and proven to refuse.
  describe("writer coverage", () => {
    const routesDir = join(import.meta.dir, "..", "routes");
    const discovered = readdirSync(routesDir)
      .filter((file) => file.endsWith(".ts"))
      .flatMap((file) =>
        [
          ...readFileSync(join(routesDir, file), "utf8").matchAll(
            /\.(post|put|patch|delete)\(\s*"([^"]*:txId[^"]*)"/g,
          ),
        ].map((match) => `${file} ${match[1]?.toUpperCase()} ${match[2]}`),
      )
      .sort();

    /** Request(s) each discovered route receives for a claimed row. */
    const requests: Record<string, (id: string) => Array<[string, unknown]>> = {
      "approvals.ts POST /:txId/approve": (id) => [[`/approvals/${id}/approve`, {}]],
      "approvals.ts POST /:txId/deny": (id) => [[`/approvals/${id}/deny`, { reason: "no" }]],
      "vault.ts POST /:agentId/approve/:txId": (id) => [[`/vault/${AGENT_ID}/approve/${id}`, {}]],
      "vault.ts POST /:agentId/reject/:txId": (id) => [[`/vault/${AGENT_ID}/reject/${id}`, {}]],
      "vault.ts POST /:agentId/transactions/:txId/lifecycle": (id) =>
        LIFECYCLE_BODIES.map((body) => [`/vault/${AGENT_ID}/transactions/${id}/lifecycle`, body]),
      "vault.ts POST /:agentId/transactions/:txId/replace": (id) => [
        [`/vault/${AGENT_ID}/transactions/${id}/replace`, { replacementTxHash: HASH_B }],
      ],
      "vault.ts POST /:agentId/monero/transactions/:txId/reconcile": (id) => [
        [`/vault/${AGENT_ID}/monero/transactions/${id}/reconcile`, {}],
      ],
      "vault.ts POST /:agentId/transactions/:txId/retire-signed": (id) => [
        [`/vault/${AGENT_ID}/transactions/${id}/retire-signed`, { reason: "operator check" }],
      ],
      "vault.ts POST /:agentId/transactions/:txId/reconcile-solana": (id) => [
        [`/vault/${AGENT_ID}/transactions/${id}/reconcile-solana`, {}],
      ],
    };
    /** Routes that must answer with the guard's own stable code. */
    const guarded = new Set([
      "vault.ts POST /:agentId/transactions/:txId/lifecycle",
      "vault.ts POST /:agentId/transactions/:txId/replace",
    ]);
    /** The one chain-authoritative transition permitted on a claimed row. It
     * is claim-aware (stages the debit) and proven by its own cases above. */
    const claimAware = new Set(["vault.ts POST /:agentId/transactions/:txId/retire-signed signed"]);

    it("inventories every mutation route that accepts a transaction id", () => {
      expect(discovered).toEqual(Object.keys(requests).sort());
      for (const route of guarded) expect(discovered).toContain(route);
    });

    for (const status of [
      "pending",
      "signed",
      "broadcast",
      "confirmed",
      "outcome_unknown",
      "failed",
    ] as const)
      it(`no route mutates a claimed ${status} row`, async () => {
        for (const [route, build] of Object.entries(requests)) {
          if (claimAware.has(`${route} ${status}`)) continue;
          const id = await seed(status, {
            accounting: status === "signed" || status === "failed" ? "none" : "complete",
          });
          const before = await read(id);
          for (const [path, body] of build(id)) {
            const response = await withInspection("landed_confirmed", () => post(path, body));
            const label = `${route} ${JSON.stringify(body)} on ${status}`;
            expect({ label, refused: response.status >= 400 }).toEqual({ label, refused: true });
            if (guarded.has(route))
              expect({ label, code: ((await response.json()) as { code?: string }).code }).toEqual({
                label,
                code: CODE,
              });
            expect({ label, row: await read(id) }).toEqual({ label, row: before });
          }
        }
      });
  });
});
