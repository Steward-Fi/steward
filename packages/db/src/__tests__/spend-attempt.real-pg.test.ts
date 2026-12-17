import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { eq, sql } from "drizzle-orm";
import { createDb } from "../client";
import { evmWalletNonceInflight, evmWalletNonceOwners, spendAttempts, tenants } from "../schema";
import {
  type AttemptResult,
  acknowledgeDispatch,
  cancelPrepared,
  commitDispatch,
  prepare,
} from "../spend-attempt";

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
    scope: string = tenantId,
  ) {
    return handle.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE ${role}`);
      await tx.execute(sql`SELECT set_config('steward.tenant_id', ${scope}, true)`);
      return run(tx);
    });
  }
  const walletAddress = `0x${tenantId.replaceAll("-", "")}00000000`;
  let next = 0;
  async function admit(
    expired = false,
    nonce = ++next,
    mint: "attempt" | "legacy" | "skip" = "attempt",
    owner: { tenantId: string; walletAddress: string } = { tenantId, walletAddress },
  ) {
    const { tenantId, walletAddress } = owner;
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
  test("0138 accepts all four 0137 phases unchanged", async () => {
    const schema = sql.identifier(`upgrade_${tenantId.replaceAll("-", "")}`);
    await a.db.transaction(async (tx) => {
      await tx.execute(sql`CREATE SCHEMA ${schema}`);
      await tx.execute(sql`SET LOCAL search_path TO ${schema}, public`);
      await tx.execute(sql`CREATE TABLE evm_wallet_nonce_inflight (tenant_id varchar(64),
        wallet_address varchar(42), chain_id integer, nonce bigint, state varchar(16))`);
      const apply = async (name: string) => {
        const ddl = await Bun.file(new URL(`../../drizzle/${name}.sql`, import.meta.url)).text();
        for (const stmt of ddl.split("--> statement-breakpoint")) await tx.execute(sql.raw(stmt));
      };
      await apply("0133_spend_attempts");
      await apply("0137_spend_attempt_nonce");
      await tx.execute(sql`INSERT INTO evm_wallet_nonce_inflight
        SELECT ${tenantId}, ${walletAddress}, 1, n, 'bound', gen_random_uuid() FROM generate_series(1,2) n`);
      await tx.execute(sql`INSERT INTO spend_attempts
        (tenant_id,lease_owner,lease_until,last_actor,phase,version,reservation_ref,signed_hash)
        VALUES (${tenantId},'x',now(),'y','admitted',0,'a',null), (${tenantId},'x',now(),'y','cancelled',2,null,'h')`);
      await tx.execute(sql`INSERT INTO spend_attempts
        (tenant_id,id,lease_owner,lease_until,last_actor,phase,version,reservation_ref,signed_hash,
         wallet_address,chain_id,nonce,nonce_owner,dispatch_owner,charge_id)
        SELECT tenant_id,attempt_id,'x',now(),'x',
          (CASE nonce WHEN 1 THEN 'prepared' ELSE 'dispatch_committed' END)::spend_attempt_phase,
          nonce,nonce::text,'h',wallet_address,chain_id,nonce,attempt_id,
          CASE WHEN nonce=2 THEN 'x' END, CASE WHEN nonce=2 THEN attempt_id END FROM evm_wallet_nonce_inflight`);
      const before = await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`);
      expect(before).toHaveLength(4);
      await apply("0138_spend_attempt_ack");
      expect([...(await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`))]).toEqual(
        before.map((row) => ({ ...row, ack_key: null, ack_provider: null, ack_observed_at: null })),
      );
      await tx.execute(sql`DROP SCHEMA ${schema} CASCADE`);
    });
  });
  for (const contender of ["adapter-b", "adapter-a", "cancel"]) {
    test(`T4 wins against ${contender} under RLS`, async () => {
      const input = await seed();
      expect((await asTenant(a.db, (tx) => commitDispatch(tx, input))).status).toBe("won");
      const ack = (actor: string) => ({
        ...input,
        expectedVersion: 2,
        lineageHash: input.signedHash,
        actor,
        provider: actor,
        ackKey: crypto.randomUUID(),
      });
      const first = ack(contender === "adapter-a" ? "adapter-b" : "adapter-a");
      const [pid] = await b.client`select pg_backend_pid() as pid`;
      let pending: Promise<AttemptResult> | undefined;
      const winner = await asTenant(a.db, async (tx) => {
        const result = await acknowledgeDispatch(tx, first);
        if (result.status !== "won") throw new Error("first adapter lost");
        expect(result).toMatchObject({
          status: "won",
          row: {
            phase: "acknowledged",
            version: 3,
            ackKey: first.ackKey,
            ackProvider: first.actor,
            lastActor: first.actor,
            chargeId: input.attemptId,
            nonce: input.nonce,
          },
        });
        pending = asTenant(b.db, (other) =>
          contender === "cancel"
            ? cancelPrepared(other, input)
            : acknowledgeDispatch(other, ack(contender)),
        );
        await wait(tx, Number(pid?.pid));
        return result;
      });
      expect(await pending).toEqual({ status: "conflict", reason: "stale", row: winner.row });
      await expect(
        asTenant(a.db, (tx) =>
          tx
            .update(spendAttempts)
            .set({ ackKey: crypto.randomUUID() })
            .where(eq(spendAttempts.id, input.attemptId)),
        ),
      ).rejects.toMatchObject({
        cause: { code: "23514", constraint_name: "spend_attempt_ack_immutable" },
      });
    });
  }
  test("consumed ACK key rolls back only the losing savepoint", async () => {
    const first = await seed();
    const second = await seed();
    const ackKey = crypto.randomUUID();
    await asTenant(a.db, async (tx) => {
      const accept = (attemptId: string, key: string, provider = "rpc") =>
        acknowledgeDispatch(tx, {
          tenantId,
          attemptId,
          actor: "adapter",
          expectedVersion: 2,
          lineageHash: "bound",
          provider,
          ackKey: key,
        });
      for (const input of [first, second])
        expect((await commitDispatch(tx, input)).status).toBe("won");
      expect((await accept(first.attemptId, ackKey)).status).toBe("won");
      expect(await accept(second.attemptId, ackKey)).toMatchObject({
        status: "conflict",
        reason: "ack_taken",
        row: { id: second.attemptId, phase: "dispatch_committed", version: 2, ackKey: null },
      });
      expect((await accept(second.attemptId, ackKey, "another-rpc")).status).toBe("won");
    });
  });
  test("RLS: B's provider key does not block A or disclose its use", async () => {
    const other = crypto.randomUUID();
    const owner = { tenantId: other, walletAddress: `0x${other.replaceAll("-", "")}00000000` };
    await a.db.insert(tenants).values({ id: other, name: other, apiKeyHash: other });
    try {
      await a.db.insert(evmWalletNonceOwners).values({ ...owner, chainId: 1 });
      const ackKey = crypto.randomUUID();
      for (const input of [await admit(false, 1, "attempt", owner), await admit()]) {
        await asTenant(
          a.db,
          async (tx) => {
            expect((await prepare(tx, input)).status).toBe("won");
            expect(
              (
                await commitDispatch(tx, {
                  ...input,
                  expectedVersion: 1,
                  expectedPhase: "prepared",
                })
              ).status,
            ).toBe("won");
            const ack = {
              ...input,
              expectedVersion: 2,
              provider: "rpc",
              lineageHash: "bound",
              ackKey,
            };
            const winner = await acknowledgeDispatch(tx, ack);
            if (winner.status !== "won") throw new Error(`ACK rejected: ${winner.status}`);
            expect(winner.row.tenantId).toBe(input.tenantId);
            expect(await acknowledgeDispatch(tx, ack)).toEqual({
              status: "conflict",
              reason: "already_acknowledged",
              row: winner.row,
            });
            for (const stale of [
              { provider: "another-rpc" },
              { lineageHash: "foreign" },
              { ackKey: "different" },
            ])
              expect(await acknowledgeDispatch(tx, { ...ack, ...stale })).toEqual({
                status: "conflict",
                reason: "stale",
                row: winner.row,
              });
          },
          input.tenantId,
        );
      }
    } finally {
      await a.db.delete(tenants).where(eq(tenants.id, other));
    }
  });
  test("malformed ACK identifiers fail before SQL without changing the dispatch", async () => {
    const input = await seed();
    await asTenant(a.db, async (tx) => {
      const dispatch = await commitDispatch(tx, input);
      if (dispatch.status !== "won") throw new Error("dispatch lost");
      const ack = {
        ...input,
        expectedVersion: 2,
        provider: "rpc",
        ackKey: "key-\uD83D\uDE80",
        lineageHash: "bound",
      };
      const noSql = new Proxy(tx, {
        get() {
          throw new Error("unexpected database access");
        },
      });
      for (const id of ["x\0y", "x\uD800", "\uDC00y"]) {
        for (const invalid of [{ provider: id }, { ackKey: id }]) {
          expect(await acknowledgeDispatch(noSql, { ...ack, ...invalid })).toEqual({
            status: "conflict",
            reason: "evidence",
            row: null,
          });
        }
      }
      expect(
        await tx.select().from(spendAttempts).where(eq(spendAttempts.id, input.attemptId)),
      ).toEqual([dispatch.row]);
      const winner = await acknowledgeDispatch(tx, ack);
      if (winner.status !== "won") throw new Error("valid pair rejected");
      expect(await acknowledgeDispatch(tx, { ...ack, actor: "other", expectedVersion: 0 })).toEqual(
        { status: "conflict", reason: "already_acknowledged", row: winner.row },
      );
    });
  });
  test("oversized ACK IDs are typed evidence conflicts without version churn", async () => {
    const input = await seed();
    await asTenant(a.db, async (tx) => {
      expect((await commitDispatch(tx, input)).status).toBe("won");
      const ack = {
        ...input,
        expectedVersion: 2,
        provider: "é".repeat(32),
        ackKey: "é".repeat(128),
        lineageHash: "bound",
      };
      for (const oversized of [
        { provider: ack.provider + "x" },
        { ackKey: ack.ackKey + "x" },
        { ackKey: crypto.randomUUID().repeat(100) },
      ])
        expect(await acknowledgeDispatch(tx, { ...ack, ...oversized })).toMatchObject({
          status: "conflict",
          reason: "evidence",
          row: { version: 2, ackKey: null },
        });
      expect((await acknowledgeDispatch(tx, ack)).status).toBe("won");
    });
  });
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
