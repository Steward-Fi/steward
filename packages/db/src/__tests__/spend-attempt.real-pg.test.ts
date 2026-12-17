import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { eq, sql } from "drizzle-orm";
import { createDb } from "../client";
import { evmWalletNonceInflight, evmWalletNonceOwners, spendAttempts, tenants } from "../schema";
import { type AttemptResult, cancelPrepared, commitDispatch, prepare } from "../spend-attempt";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
suite("spend attempt fencing on Postgres", () => {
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
  const walletAddress = `0x${tenantId.replaceAll("-", "")}00000000`;
  let next = 0;
  async function admit(
    expired = false,
    nonce = ++next,
    mint: "attempt" | "legacy" | "skip" = "attempt",
  ) {
    const attemptId = crypto.randomUUID();
    const actor = "holder";
    const reservationRef = crypto.randomUUID();
    const leaseUntil = new Date(Date.now() + (expired ? -60000 : 60000));
    await a.db.insert(spendAttempts).values({
      tenantId,
      id: attemptId,
      lastActor: actor,
      reservationRef,
      leaseOwner: actor,
      leaseUntil,
    });
    const input = { tenantId, attemptId, actor, signedHash: "bound", noHandoff: true };
    if (mint !== "skip")
      await a.db.insert(evmWalletNonceInflight).values({
        tenantId,
        walletAddress,
        chainId: 1,
        nonce,
        attemptId: mint === "legacy" ? null : attemptId,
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
  async function seed(expired = false) {
    const input = await admit(expired);
    expect((await asTenant(a.db, (tx) => prepare(tx, input))).status).toBe("won");
    return { ...input, expectedPhase: "prepared" as const, expectedVersion: 1 };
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
  for (const reverse of [false, true]) {
    test(`same nonce has one T1 winner (reverse=${reverse})`, async () => {
      const first = await admit(false, ++next, reverse ? "skip" : "attempt");
      const second = await admit(false, first.nonce, reverse ? "attempt" : "skip");
      const [pid] = await b.client`select pg_backend_pid() as pid`;
      let pending: Promise<AttemptResult> | undefined;
      const winner = await asTenant(a.db, async (tx) => {
        const result = await prepare(tx, reverse ? second : first);
        expect(result.status).toBe("won");
        if (result.status !== "won") throw new Error("first prepare lost");
        pending = asTenant(b.db, (other) => prepare(other, reverse ? first : second));
        await wait(tx, Number(pid?.pid));
        return result;
      });
      expect(await pending).toEqual({ status: "conflict", reason: "nonce_taken", row: winner.row });
      expect(
        (
          await a.db
            .select()
            .from(spendAttempts)
            .where(eq(spendAttempts.id, reverse ? first.attemptId : second.attemptId))
        )[0]?.phase,
      ).toBe("admitted");
    });
  }
  test("T1 rejects legacy and foreign allocations without changing them", async () => {
    const legacy = await admit(false, ++next, "legacy");
    const own = await admit();
    const contender = await admit(false, own.nonce, "skip");
    await asTenant(a.db, async (tx) => {
      for (const input of [legacy, contender]) {
        expect(await prepare(tx, input)).toMatchObject({
          status: "conflict",
          reason: "nonce_unavailable",
          row: { id: input.attemptId, phase: "admitted" },
        });
        const [allocation] = await tx.execute(
          sql`select state,attempt_id from evm_wallet_nonce_inflight where tenant_id=${tenantId} and nonce=${input.nonce}`,
        );
        expect(allocation).toMatchObject({
          state: "allocated",
          attempt_id: input === legacy ? null : own.attemptId,
        });
      }
      expect((await prepare(tx, own)).status).toBe("won");
    });
  });
  test("allocator drop waits on the binding and cannot reclaim after T2", async () => {
    const admission = await admit();
    const input = { ...admission, expectedPhase: "prepared" as const, expectedVersion: 1 };
    const [pid] = await b.client`select pg_backend_pid() as pid`;
    let pending: Promise<unknown> | undefined;
    await asTenant(a.db, async (tx) => {
      expect((await prepare(tx, admission)).status).toBe("won");
      pending = asTenant(b.db, (other) =>
        other.execute(
          sql`update evm_wallet_nonce_inflight set state='dropped' where tenant_id=${tenantId} and nonce=${input.nonce}`,
        ),
      );
      await wait(tx, Number(pid?.pid));
      expect((await commitDispatch(tx, input)).status).toBe("won");
    });
    await expect(pending).rejects.toMatchObject({
      cause: { code: "23503", constraint_name: "spend_attempt_inflight" },
    });
  });
  test("failed preparation rolls back and only a reclaimed cancellation can bind again", async () => {
    const first = await admit();
    const second = await admit(false, first.nonce, "skip");
    await asTenant(a.db, async (tx) => {
      expect(await prepare(tx, { ...first, noHandoff: false })).toMatchObject({
        status: "conflict",
        reason: "evidence",
      });
      const state = async () =>
        (
          await tx.execute(
            sql`select state from evm_wallet_nonce_inflight where tenant_id=${tenantId} and nonce=${first.nonce}`,
          )
        )[0]?.state;
      expect(await state()).toBe("allocated");
      expect((await prepare(tx, first)).status).toBe("won");
      expect(
        (await cancelPrepared(tx, { ...first, expectedVersion: 1, expectedPhase: "prepared" }))
          .status,
      ).toBe("won");
      expect(await state()).toBe("dropped");
      expect(await prepare(tx, second)).toMatchObject({
        status: "conflict",
        reason: "nonce_unavailable",
      });
      await tx.execute(
        sql`update evm_wallet_nonce_inflight set state='allocated',attempt_id=${second.attemptId} where tenant_id=${tenantId} and nonce=${first.nonce} and state='dropped'`,
      );
      expect((await prepare(tx, second)).status).toBe("won");
      expect(await state()).toBe("bound");
    });
  });
  for (const dispatchFirst of [true, false]) {
    test(`${dispatchFirst ? "T2" : "T3"} holds the prepared version while its rival waits`, async () => {
      const input = await seed();
      const [pid] = await b.client`select pg_backend_pid() as pid`;
      let pending: Promise<AttemptResult> | undefined;
      const winner = await asTenant(a.db, async (tx) => {
        const won = await (dispatchFirst ? commitDispatch : cancelPrepared)(tx, input);
        expect(won.status).toBe("won");
        if (won.status !== "won") throw new Error("first CAS lost");
        pending = asTenant(b.db, (other) =>
          (dispatchFirst ? cancelPrepared : commitDispatch)(other, input),
        );
        await wait(tx, Number(pid?.pid));
        return won;
      });
      expect(await pending).toEqual({ status: "conflict", reason: "stale", row: winner.row });
      expect(winner.row).toMatchObject({
        version: 2,
        phase: dispatchFirst ? "dispatch_committed" : "cancelled",
        chargeId: dispatchFirst ? input.attemptId : null,
        nonce: dispatchFirst ? input.nonce : null,
        nonceOwner: dispatchFirst ? input.attemptId : null,
        dispatchOwner: dispatchFirst ? input.actor : null,
      });
    });
  }
  test("RLS hides another tenant's row even with its exact identity", async () => {
    const input = await seed();
    await a.db.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE ${role}`);
      await tx.execute(sql`SELECT set_config('steward.tenant_id', 'other', true)`);
      expect(await commitDispatch(tx, input)).toEqual({ status: "missing", row: null });
      await tx.execute(sql`SELECT set_config('steward.tenant_id', ${tenantId}, true)`);
      expect((await commitDispatch(tx, input)).status).toBe("won");
    });
  });
  test("an expired lease cannot claim a prepared version", async () => {
    const input = await seed(true);
    await asTenant(a.db, async (tx) => {
      expect(await commitDispatch(tx, input)).toMatchObject({
        status: "conflict",
        reason: "evidence",
      });
      expect((await cancelPrepared(tx, input)).status).toBe("won");
    });
  });
});
