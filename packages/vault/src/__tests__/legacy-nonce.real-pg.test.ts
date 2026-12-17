import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  acknowledgeDispatch,
  and,
  commitDispatch,
  createDb,
  eq,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  evmWalletNonces,
  prepare,
  reconcileReceipt,
  spendAttempts,
  sql,
  tenants,
} from "@stwd/db";
import {
  allocateEvmNonce,
  allocateSpendAttemptNonce,
  confirmEvmNonce,
  EvmNonceAttemptBoundError,
  markEvmNonceDropped,
} from "../evm-nonce-manager";
import { reconcileHostedWalletNonce } from "../hosted-wallet-ops";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
suite("legacy nonce fencing on Postgres", () => {
  if (!url) return;
  const options = { max: 1, statementTimeoutMs: 5000 };
  const a = createDb(url, options);
  const b = createDb(url, options);
  const tenantId = crypto.randomUUID();
  const role = sql.identifier(`attempt_${tenantId.replaceAll("-", "")}`);
  beforeAll(async () => {
    await a.db.insert(tenants).values({ id: tenantId, name: "attempt", apiKeyHash: tenantId });
    await a.db.execute(sql`CREATE ROLE ${role} NOLOGIN NOSUPERUSER NOBYPASSRLS`);
    await a.db.execute(sql`GRANT USAGE ON SCHEMA steward_rls TO ${role}`);
    await a.db.execute(sql`GRANT EXECUTE ON FUNCTION steward_rls.tenant_id() TO ${role}`);
    await a.db.execute(
      sql`GRANT SELECT, UPDATE ON tenants, spend_attempts, evm_wallet_nonce_inflight TO ${role}`,
    );
    await a.db.execute(sql`GRANT INSERT, DELETE ON evm_wallet_nonce_inflight TO ${role}`);
    await a.db.execute(sql`GRANT SELECT, INSERT, UPDATE ON evm_wallet_nonces TO ${role}`);
    await a.db.execute(sql`GRANT SELECT, INSERT ON evm_wallet_nonce_owners TO ${role}`);
    await a.db.insert(evmWalletNonceOwners).values({ tenantId, walletAddress, chainId: 1 });
  });
  afterAll(async () => {
    try {
      await a.db.delete(tenants).where(eq(tenants.id, tenantId));
      expect(
        await a.db.select().from(spendAttempts).where(eq(spendAttempts.tenantId, tenantId)),
      ).toHaveLength(0);
      await a.db.execute(sql`DROP OWNED BY ${role}`);
      await a.db.execute(sql`DROP ROLE ${role}`);
    } finally {
      await Promise.all([a.client.end(), b.client.end()]);
    }
  });
  function asTenant<T>(
    handle: typeof a.db,
    run: (tx: Parameters<Parameters<typeof a.db.transaction>[0]>[0]) => Promise<T>,
  ) {
    return handle.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE ${role}`);
      await tx.execute(sql`SELECT set_config('steward.tenant_id', ${tenantId}, true)`);
      return run(tx);
    });
  }
  const walletAddress = `0x${tenantId.replaceAll("-", "")}00000000` as const;
  let next = 0;
  async function admit() {
    const nonce = ++next;
    const attemptId = crypto.randomUUID();
    const actor = "holder";
    const reservationRef = crypto.randomUUID();
    const leaseUntil = new Date(Date.now() + 60000);
    await a.db.insert(spendAttempts).values({
      tenantId,
      id: attemptId,
      lastActor: actor,
      reservationRef,
      leaseOwner: actor,
      leaseUntil,
    });
    const input = { tenantId, attemptId, actor, signedHash: "bound", noHandoff: true };
    await a.db.insert(evmWalletNonceInflight).values({
      tenantId,
      walletAddress,
      chainId: 1,
      nonce,
      attemptId,
    });
    return {
      ...input,
      expectedPhase: "admitted" as const,
      expectedVersion: 0,
      reservationRef,
      walletAddress,
      chainId: 1,
      nonce,
    };
  }
  async function wait(tx: Pick<typeof a.db, "execute">, pid: number) {
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      const [row] = await tx.execute(
        sql`SELECT pg_backend_pid() = ANY(pg_blocking_pids(${pid})) AS blocked`,
      );
      if (row?.blocked) return;
      await Bun.sleep(10);
    }
    throw new Error("second writer did not wait on the first");
  }
  // A settled transaction consumed its nonce on chain: it stays bound forever.
  for (const phase of ["prepared", "acknowledged", "confirmed", "reverted"]) {
    test(`restricted legacy writers and reconciliation refuse a ${phase} binding`, async () => {
      const input = await admit();
      expect((await asTenant(a.db, (tx) => prepare(tx, input))).status).toBe("won");
      if (phase !== "prepared")
        await asTenant(a.db, async (tx) => {
          expect(
            (await commitDispatch(tx, { ...input, expectedPhase: "prepared", expectedVersion: 1 }))
              .status,
          ).toBe("won");
          expect(
            (
              await acknowledgeDispatch(tx, {
                ...input,
                expectedVersion: 2,
                lineageHash: "bound",
                provider: "rpc",
                ackKey: crypto.randomUUID(),
              })
            ).status,
          ).toBe("won");
          if (phase !== "acknowledged")
            expect(
              (
                await reconcileReceipt(tx, {
                  ...input,
                  expectedVersion: 3,
                  lineageHash: "bound",
                  requiredDepth: 1,
                  receipt: {
                    eventKey: crypto.randomUUID(),
                    blockNumber: 1,
                    blockHash: "0xblock",
                    depth: 1,
                    status: phase === "confirmed" ? "success" : "reverted",
                  },
                })
              ).status,
            ).toBe("won");
        });
      await asTenant(b.db, async (tx) => {
        const request = { ...input, db: tx };
        for (const helper of [confirmEvmNonce, markEvmNonceDropped]) {
          await expect(helper(request)).rejects.toBeInstanceOf(EvmNonceAttemptBoundError);
        }
        expect(
          await reconcileHostedWalletNonce({
            ...request,
            client: { getTransactionCount: async () => input.nonce + 1 },
          }),
        ).toMatchObject({ state: "attempt_bound", canReclaimOrReplace: false });
        expect(
          await tx
            .select()
            .from(evmWalletNonceInflight)
            .where(eq(evmWalletNonceInflight.attemptId, input.attemptId)),
        ).toMatchObject([{ state: "bound" }]);
      });
    });
  }
  test("stale counter upsert waits for T1 and rolls back without skipping the binding", async () => {
    const input = await admit();
    await a.db
      .insert(evmWalletNonces)
      .values({ tenantId, walletAddress, chainId: 1, nextNonce: input.nonce });
    const [pid] = await b.client`select pg_backend_pid() as pid`;
    let pending: Promise<unknown> | undefined;
    await asTenant(a.db, async (tx) => {
      expect((await prepare(tx, input)).status).toBe("won");
      pending = asTenant(b.db, (other) =>
        allocateEvmNonce({ ...input, db: other, getPendingNonce: async () => input.nonce }),
      ).catch((error: unknown) => error);
      await wait(tx, Number(pid?.pid));
    });
    const error = await pending;
    expect(error).toBeInstanceOf(EvmNonceAttemptBoundError);
    expect(error).toMatchObject({ attemptId: input.attemptId });
    expect(
      await a.db.select().from(evmWalletNonces).where(eq(evmWalletNonces.tenantId, tenantId)),
    ).toMatchObject([{ nextNonce: input.nonce }]);
  });
  // Before T1 an attempt mint is not a binding, but chain observations alone
  // must never release it. Only explicit confirm/drop may abandon it.
  for (const operation of ["confirm", "drop"] as const) {
    test(`restricted reconciliation refuses an unbound mint; explicit ${operation} abandons it`, async () => {
      const input = await admit();
      const owned = eq(evmWalletNonceInflight.attemptId, input.attemptId);
      const slot = and(
        eq(evmWalletNonceInflight.tenantId, tenantId),
        eq(evmWalletNonceInflight.nonce, input.nonce),
      );
      const counter = () =>
        a.db.select().from(evmWalletNonces).where(eq(evmWalletNonces.tenantId, tenantId));
      const before = await counter();
      await asTenant(b.db, async (tx) => {
        // Pending inspection, fallthrough drop and latest-nonce confirm paths.
        for (const [latest, pending] of [
          [input.nonce, input.nonce + 1],
          [input.nonce, input.nonce],
          [input.nonce + 1, input.nonce + 1],
        ]) {
          expect(
            await reconcileHostedWalletNonce({
              ...input,
              db: tx,
              client: {
                getTransactionCount: async ({ blockTag }) =>
                  blockTag === "latest" ? latest : pending,
              },
            }),
          ).toMatchObject({ state: "attempt_bound", canReclaimOrReplace: false });
          expect(await tx.select().from(evmWalletNonceInflight).where(slot)).toMatchObject([
            { state: "allocated", attemptId: input.attemptId },
          ]);
        }
        await (operation === "confirm" ? confirmEvmNonce : markEvmNonceDropped)({
          ...input,
          db: tx,
        });
      });
      expect(await a.db.select().from(evmWalletNonceInflight).where(slot)).toMatchObject(
        operation === "confirm" ? [] : [{ state: "dropped", attemptId: null }],
      );
      expect(await a.db.select().from(evmWalletNonceInflight).where(owned)).toEqual([]);
      expect(await counter()).toEqual(before);
      // T1 cannot bind the abandoned mint; the attempt stays admitted, unbound.
      expect(await asTenant(a.db, (tx) => prepare(tx, input))).toMatchObject({
        status: "conflict",
        reason: "nonce_unavailable",
        row: { phase: "admitted", version: 0, nonceOwner: null, nonce: null },
      });
      expect(await a.db.select().from(evmWalletNonceInflight).where(slot)).toMatchObject(
        operation === "confirm" ? [] : [{ state: "dropped", attemptId: null }],
      );
      if (operation === "drop") {
        // A fresh mint reclaims the gap without moving the counter, then binds.
        const nonce = await asTenant(a.db, (tx) =>
          allocateSpendAttemptNonce({ ...input, db: tx, getPendingNonce: async () => input.nonce }),
        );
        expect(nonce).toBe(input.nonce);
        expect(await counter()).toEqual(before);
        expect(await asTenant(a.db, (tx) => prepare(tx, input))).toMatchObject({
          status: "won",
          row: { id: input.attemptId, phase: "prepared", nonce: input.nonce },
        });
        expect(await a.db.select().from(evmWalletNonceInflight).where(slot)).toMatchObject([
          { state: "bound", attemptId: input.attemptId },
        ]);
      }
    });
  }
  for (const bindFirst of [true, false]) {
    test(`T1 and legacy confirm serialize on inflight (bindFirst=${bindFirst})`, async () => {
      const input = await admit();
      const [pid] = await b.client`select pg_backend_pid() as pid`;
      let pending: Promise<unknown> | undefined;
      await asTenant(a.db, async (tx) => {
        if (bindFirst) {
          expect((await prepare(tx, input)).status).toBe("won");
          pending = asTenant(b.db, (other) => confirmEvmNonce({ ...input, db: other })).catch(
            (error: unknown) => error,
          );
        } else {
          await confirmEvmNonce({ ...input, db: tx });
          pending = asTenant(b.db, (other) => prepare(other, input));
        }
        await wait(tx, Number(pid?.pid));
      });
      const result = await pending;
      if (bindFirst) {
        expect(result).toBeInstanceOf(EvmNonceAttemptBoundError);
        expect(result).toMatchObject({ attemptId: input.attemptId });
      } else
        expect(result).toMatchObject({
          status: "conflict",
          reason: "nonce_unavailable",
          row: { phase: "admitted" },
        });
      const rows = await a.db
        .select()
        .from(evmWalletNonceInflight)
        .where(eq(evmWalletNonceInflight.attemptId, input.attemptId));
      expect(rows).toMatchObject(bindFirst ? [{ state: "bound" }] : []);
      if (!bindFirst) {
        const nonce = await asTenant(a.db, (tx) =>
          allocateSpendAttemptNonce({
            ...input,
            db: tx,
            getPendingNonce: async () => input.nonce + 1,
          }),
        );
        expect(nonce).toBe(input.nonce + 1);
        expect(await asTenant(a.db, (tx) => prepare(tx, { ...input, nonce }))).toMatchObject({
          status: "won",
          row: { id: input.attemptId, phase: "prepared", nonce },
        });
      }
    });
  }
});
