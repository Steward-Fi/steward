import { expect, it } from "bun:test";
import { eq } from "drizzle-orm";
import { createReplayPGLiteDb } from "../pglite-replay";
import { spendAttempts, tenants } from "../schema";
import { acknowledgeDispatch, commitDispatch, reconcileReceipt } from "../spend-attempt";

// PGlite counterpart of the real-PG rejections: a rejected number never
// reaches a typed cast, the version is untouched and the outer transaction
// remains usable for a valid settle.
it("refuses unbindable receipt numbers before SQL casts on PGlite", async () => {
  const { db, client } = await createReplayPGLiteDb();
  try {
    const attemptId = "00000000-0000-4000-8000-0000000000aa";
    await db.insert(tenants).values({ id: "A", name: "A", apiKeyHash: "A" });
    await client.exec(`INSERT INTO evm_wallet_nonce_owners (tenant_id, wallet_address, chain_id)
      VALUES ('A', '0x${"a".repeat(40)}', 1)`);
    await client.exec(`INSERT INTO evm_wallet_nonce_inflight
      (tenant_id, wallet_address, chain_id, nonce, state, attempt_id)
      VALUES ('A', '0x${"a".repeat(40)}', 1, 7, 'bound', '${attemptId}')`);
    await db.insert(spendAttempts).values({
      id: attemptId,
      tenantId: "A",
      phase: "dispatch_committed",
      version: 2,
      reservationRef: "r",
      nonceOwner: attemptId,
      walletAddress: `0x${"a".repeat(40)}`,
      chainId: 1,
      nonce: 7,
      signedHash: "bound",
      leaseOwner: "one",
      leaseUntil: new Date("2100-01-01"),
      lastActor: "one",
      dispatchOwner: "one",
      chargeId: attemptId,
    });
    const base = {
      tenantId: "A",
      attemptId,
      actor: "reconciler",
      expectedVersion: 2,
      lineageHash: "bound",
      requiredDepth: 12,
    };
    const receipt = {
      eventKey: "k",
      blockNumber: 1,
      blockHash: "0x1",
      depth: 12,
      status: "success" as const,
    };
    await db.transaction(async (tx) => {
      const bad: [Record<string, unknown>, Record<string, unknown>][] = [
        [{}, { depth: 1.5 }],
        [{}, { blockNumber: 1.5 }],
        [{}, { depth: 2147483648 }],
        [{ requiredDepth: 2147483648 }, {}],
        [{}, { status: "unknown" }],
      ];
      for (const [command, evidence] of bad)
        expect(
          await reconcileReceipt(tx, {
            ...base,
            ...command,
            receipt: { ...receipt, ...evidence },
          } as never),
        ).toMatchObject({ status: "conflict", reason: "evidence", row: { version: 2 } });
      expect((await reconcileReceipt(tx, { ...base, receipt })).status).toBe("won");
    });
    const [row] = await db.select().from(spendAttempts).where(eq(spendAttempts.id, attemptId));
    expect(row).toMatchObject({ phase: "confirmed", version: 3, receiptDepth: 12 });
  } finally {
    await client.close();
  }
}, 30_000);

it("returns a fresh refusal object that callers cannot poison", async () => {
  const noSql = new Proxy({} as never, {
    get() {
      throw new Error("unexpected database access");
    },
  });
  const command = {
    tenantId: "A",
    attemptId: "00000000-0000-4000-8000-0000000000aa",
    actor: " ",
    expectedVersion: 2,
    lineageHash: "bound",
    requiredDepth: 12,
    receipt: { eventKey: "k", blockNumber: 1, blockHash: "0x1", depth: 12, status: "success" },
  } as const;
  const first = await reconcileReceipt(noSql, command);
  Object.assign(first as object, { status: "won", reason: "poisoned", row: {} });
  for (const second of [
    await reconcileReceipt(noSql, command),
    await commitDispatch(noSql, { ...command, expectedPhase: "prepared", signedHash: "b" }),
    await acknowledgeDispatch(noSql, { ...command, provider: "rpc", ackKey: "k" }),
  ])
    expect(second).toEqual({ status: "conflict", reason: "evidence", row: null });
});
