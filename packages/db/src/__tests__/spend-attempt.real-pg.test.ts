import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { eq, sql } from "drizzle-orm";
import { createDb } from "../client";
import {
  agents,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  spendAttempts,
  tenants,
  transactions,
} from "../schema";
import {
  type AttemptResult,
  acknowledgeDispatch,
  cancelPrepared,
  commitDispatch,
  prepare,
  type ReceiptEvidence,
  type ReceiptResult,
  reconcileReceipt,
} from "../spend-attempt";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
suite("spend attempt fencing on Postgres", () => {
  if (!url) return;
  const options = { max: 1, statementTimeoutMs: 5000 };
  const a = createDb(url, options);
  const b = createDb(url, options);
  const tenantId = crypto.randomUUID();
  const linkedAgent = crypto.randomUUID();
  const role = sql.identifier(`attempt_${tenantId.replaceAll("-", "")}`);
  beforeAll(async () => {
    await a.db.insert(tenants).values({ id: tenantId, name: "attempt", apiKeyHash: tenantId });
    await a.db.execute(sql`CREATE ROLE ${role} NOLOGIN NOSUPERUSER NOBYPASSRLS`);
    await a.db.execute(sql`GRANT USAGE ON SCHEMA steward_rls TO ${role}`);
    await a.db.execute(sql`GRANT EXECUTE ON FUNCTION steward_rls.tenant_id() TO ${role}`);
    await a.db.execute(
      sql`GRANT SELECT, UPDATE ON tenants, transactions, spend_attempts, evm_wallet_nonce_inflight TO ${role}`,
    );
    await a.db.execute(sql`GRANT SELECT, UPDATE (id) ON agents TO ${role}`);
    await a.db.insert(evmWalletNonceOwners).values({ tenantId, walletAddress, chainId: 1 });
  });
  afterAll(async () => {
    try {
      await a.db
        .update(transactions)
        .set({ status: "failed" })
        .where(eq(transactions.agentId, linkedAgent));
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
  test("0139 preserves every phase and freezes settlement; 0140 upgrades all seven phases", async () => {
    const schema = sql.identifier(`upgrade139_${tenantId.replaceAll("-", "")}`);
    await a.db.transaction(async (tx) => {
      await tx.execute(sql`CREATE SCHEMA ${schema}`);
      await tx.execute(sql`SET LOCAL search_path TO ${schema}, public`);
      await tx.execute(sql`CREATE TABLE evm_wallet_nonce_inflight (tenant_id varchar(64),
        wallet_address varchar(42), chain_id integer, nonce bigint, state varchar(16))`);
      const apply = async (name: string) => {
        const ddl = await Bun.file(new URL(`../../drizzle/${name}.sql`, import.meta.url)).text();
        for (const stmt of ddl.split("--> statement-breakpoint")) await tx.execute(sql.raw(stmt));
      };
      for (const name of ["0133_spend_attempts", "0137_spend_attempt_nonce"]) await apply(name);
      await apply("0138_spend_attempt_ack");
      await tx.execute(sql`INSERT INTO evm_wallet_nonce_inflight
        SELECT ${tenantId}, ${walletAddress}, 1, n, 'bound', gen_random_uuid() FROM generate_series(1,3) n`);
      await tx.execute(sql`INSERT INTO spend_attempts
        (tenant_id,lease_owner,lease_until,last_actor,phase,version,reservation_ref,signed_hash)
        VALUES (${tenantId},'x',now(),'y','admitted',0,'a',null), (${tenantId},'x',now(),'y','cancelled',2,null,'h')`);
      await tx.execute(sql`INSERT INTO spend_attempts
        (tenant_id,id,lease_owner,lease_until,last_actor,phase,version,reservation_ref,signed_hash,
         wallet_address,chain_id,nonce,nonce_owner,dispatch_owner,charge_id,ack_key,ack_provider,ack_observed_at)
        SELECT tenant_id,attempt_id,'x',now(),CASE nonce WHEN 3 THEN 'rpc' ELSE 'x' END,
          (ARRAY['prepared','dispatch_committed','acknowledged'])[nonce]::text::spend_attempt_phase,
          nonce,nonce::text,'h',wallet_address,chain_id,nonce,attempt_id,
          CASE WHEN nonce>1 THEN 'x' END, CASE WHEN nonce>1 THEN attempt_id END,
          CASE WHEN nonce=3 THEN 'k' END, CASE WHEN nonce=3 THEN 'rpc' END,
          CASE WHEN nonce=3 THEN now() END FROM evm_wallet_nonce_inflight`);
      const before = await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`);
      expect(before.map((row) => row.phase).sort()).toEqual([
        "acknowledged",
        "admitted",
        "cancelled",
        "dispatch_committed",
        "prepared",
      ]);
      await apply("0139_spend_attempt_receipt");
      const receipt = ["event_key", "block_number", "block_hash", "depth", "status", "observed_at"];
      expect([...(await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`))]).toEqual(
        before.map((row) => ({
          ...row,
          ...Object.fromEntries(receipt.map((column) => [`receipt_${column}`, null])),
        })),
      );
      const settle = (phase: string, version: number) =>
        tx.execute(sql`UPDATE spend_attempts SET phase=${phase}::text::spend_attempt_phase,
          version=${version}, receipt_event_key=${phase}, receipt_block_number=1,
          receipt_block_hash='b', receipt_depth=1,
          receipt_status=${phase === "confirmed" ? "success" : "reverted"},
          receipt_observed_at=now() WHERE phase::text=${phase === "confirmed" ? "acknowledged" : "dispatch_committed"}`);
      await settle("confirmed", 4);
      await settle("reverted", 3);
      // Catch inside PL/pgSQL so the outer transaction stays usable.
      await tx.execute(sql`DO $$ DECLARE c text; BEGIN
        UPDATE spend_attempts SET receipt_depth = 2 WHERE phase::text = 'confirmed';
        RAISE EXCEPTION 'settled row was not frozen';
      EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS c = CONSTRAINT_NAME;
        IF c IS DISTINCT FROM 'spend_attempt_settled_immutable' THEN RAISE; END IF;
      END $$`);
      // Restore the two source phases too, so the 0140 upgrade sees all seven.
      await tx.execute(sql`CREATE TABLE transactions (LIKE public.transactions)`);
      await tx.execute(sql`INSERT INTO evm_wallet_nonce_inflight
        SELECT ${tenantId}, ${walletAddress}, 1, n, 'bound', gen_random_uuid() FROM generate_series(4,5) n`);
      await tx.execute(sql`INSERT INTO spend_attempts
        (tenant_id,id,lease_owner,lease_until,last_actor,phase,version,reservation_ref,signed_hash,
         wallet_address,chain_id,nonce,nonce_owner,dispatch_owner,charge_id,ack_key,ack_provider,ack_observed_at)
        SELECT tenant_id,attempt_id,'x',now(),'x',
          (CASE nonce WHEN 4 THEN 'dispatch_committed' ELSE 'acknowledged' END)::spend_attempt_phase,
          nonce-2,nonce::text,'h',wallet_address,chain_id,nonce,attempt_id,'x',attempt_id,
          CASE WHEN nonce=5 THEN 'other' END, CASE WHEN nonce=5 THEN 'rpc' END,
          CASE WHEN nonce=5 THEN now() END FROM evm_wallet_nonce_inflight WHERE nonce>3`);
      const old = await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`);
      expect(new Set(old.map((r) => r.phase)).size).toBe(7);
      await apply("0140_spend_attempt_link");
      expect([...(await tx.execute(sql`SELECT * FROM spend_attempts ORDER BY id`))]).toEqual(
        old.map((row) => ({ ...row, agent_id: null, tx_id: null })),
      );
      await tx.execute(sql`DROP SCHEMA ${schema} CASCADE`);
    });
  });
  test("T1 snapshots and freezes the link; malformed or partial pairs never reach SQL", async () => {
    const input = await admit();
    const link = { agentId: linkedAgent, txId: crypto.randomUUID() };
    const noSql = new Proxy(a.db, {
      get() {
        throw new Error("unexpected SQL");
      },
    });
    for (const id of [undefined, " ", "x\0", "\uD800", "a".repeat(65)]) {
      for (const bad of [{ agentId: id }, { txId: id }])
        expect(await prepare(noSql, { ...input, ...link, ...bad })).toEqual({
          status: "conflict",
          reason: "evidence",
          row: null,
        });
    }
    await a.db.insert(agents).values({ id: link.agentId, tenantId, name: "holder", walletAddress });
    await a.db.insert(transactions).values({
      id: link.txId,
      agentId: link.agentId,
      status: "signed",
      txHash: "bound",
      chainId: 1,
      toAddress: walletAddress,
      value: "1",
    });
    const command = { ...input, ...link };
    await asTenant(a.db, async (tx) => {
      const pending = prepare(tx, command);
      Object.assign(command, { agentId: "changed", txId: "changed" });
      expect(await pending).toMatchObject({ status: "won", row: link });
    });
    await expect(
      a.db
        .update(spendAttempts)
        .set({ txId: null, agentId: null })
        .where(eq(spendAttempts.id, input.attemptId))
        .execute(),
    ).rejects.toMatchObject({ cause: { constraint_name: "spend_attempt_link_immutable" } });
    const second = await admit();
    expect(await asTenant(a.db, (tx) => prepare(tx, { ...second, ...link }))).toMatchObject({
      status: "conflict",
      reason: "tx_mismatch",
    });
  });
  test("tenant and transaction composite FKs independently reject forged links", async () => {
    const foreign = crypto.randomUUID();
    await a.db.insert(tenants).values({ id: foreign, name: "foreign", apiKeyHash: foreign });
    try {
      for (const id of [tenantId, foreign])
        await a.db.insert(agents).values({ id, tenantId: id, name: id, walletAddress });
      await a.db.insert(transactions).values({
        id: foreign,
        agentId: foreign,
        status: "signed",
        txHash: "bound",
        chainId: 1,
        toAddress: walletAddress,
        value: "1",
      });
      const input = await admit();
      expect(
        await asTenant(a.db, (tx) => prepare(tx, { ...input, agentId: foreign, txId: foreign })),
      ).toMatchObject({ status: "conflict", reason: "tx_mismatch" });
      for (const agentId of [foreign, tenantId]) {
        await expect(
          a.db.transaction(async (tx) => {
            await tx
              .update(evmWalletNonceInflight)
              .set({ state: "bound" })
              .where(eq(evmWalletNonceInflight.attemptId, input.attemptId));
            await tx
              .update(spendAttempts)
              .set({
                agentId,
                txId: foreign,
                phase: "prepared",
                version: 1,
                nonceOwner: input.attemptId,
                walletAddress,
                chainId: 1,
                nonce: input.nonce,
                signedHash: "bound",
              })
              .where(eq(spendAttempts.id, input.attemptId));
          }),
        ).rejects.toMatchObject({
          cause: {
            code: "23503",
            constraint_name: agentId === foreign ? "spend_attempt_agent" : "spend_attempt_tx",
          },
        });
      }
    } finally {
      await a.db.delete(transactions).where(eq(transactions.id, foreign));
      await a.db.delete(tenants).where(eq(tenants.id, foreign));
    }
  });
  async function dispatched(ack: boolean) {
    const input = await seed();
    await asTenant(a.db, async (tx) => {
      expect((await commitDispatch(tx, input)).status).toBe("won");
      if (ack)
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
    });
    return {
      tenantId: input.tenantId,
      attemptId: input.attemptId,
      actor: "reconciler",
      expectedVersion: ack ? 3 : 2,
      lineageHash: "bound",
      requiredDepth: 12,
    };
  }
  const receiptOf = (
    status: ReceiptEvidence["status"],
    eventKey: string = crypto.randomUUID(),
  ) => ({
    eventKey,
    blockNumber: 100,
    blockHash: "0xaa",
    depth: 12,
    status,
  });
  for (const ack of [false, true])
    for (const first of ["success", "reverted"] as const) {
      test(`T5 ${first} wins from ${ack ? "acknowledged" : "dispatch_committed"}; the rival waits and conflicts`, async () => {
        const input = await dispatched(ack);
        const [pid] = await b.client`select pg_backend_pid() as pid`;
        const second = first === "success" ? "reverted" : "success";
        let pending: Promise<ReceiptResult> | undefined;
        const winner = await asTenant(a.db, async (tx) => {
          const result = await reconcileReceipt(tx, { ...input, receipt: receiptOf(first) });
          if (result.status !== "won") throw new Error("first receipt lost");
          pending = asTenant(b.db, (other) =>
            reconcileReceipt(other, { ...input, receipt: receiptOf(second) }),
          );
          await wait(tx, Number(pid?.pid));
          return result;
        });
        expect(winner.row).toMatchObject({
          phase: first === "success" ? "confirmed" : "reverted",
          version: input.expectedVersion + 1,
          receiptStatus: first,
          receiptDepth: 12,
          lastActor: "reconciler",
          chargeId: input.attemptId,
          nonceOwner: input.attemptId,
          ackKey: ack ? expect.any(String) : null,
        });
        expect(winner.row.receiptObservedAt).toBeInstanceOf(Date);
        expect(await pending).toEqual({
          status: "conflict",
          reason: "receipt_conflict",
          row: winner.row,
        });
        // Depth may grow; the same receipt is idempotent and never rewrites.
        const again = { ...receiptOf(first, winner.row.receiptEventKey!), depth: 40 };
        expect(
          await asTenant(a.db, (tx) => reconcileReceipt(tx, { ...input, receipt: again })),
        ).toEqual({ status: "conflict", reason: "already_reconciled", row: winner.row });
        const [binding] = await a.db
          .select()
          .from(evmWalletNonceInflight)
          .where(eq(evmWalletNonceInflight.attemptId, input.attemptId));
        expect(binding?.state).toBe("bound");
      });
    }
  for (const receiptFirst of [true, false])
    test(`T5 vs T4: ${receiptFirst ? "receipt" : "ACK"} wins and the rival waits`, async () => {
      const input = await dispatched(false);
      const ack = {
        ...input,
        actor: "rpc",
        provider: "rpc",
        ackKey: crypto.randomUUID(),
      };
      const settle = { ...input, receipt: receiptOf("success") };
      const [pid] = await b.client`select pg_backend_pid() as pid`;
      let pending: Promise<ReceiptResult | AttemptResult> | undefined;
      const winner = await asTenant(a.db, async (tx) => {
        const result = receiptFirst
          ? await reconcileReceipt(tx, settle)
          : await acknowledgeDispatch(tx, ack);
        if (result.status !== "won") throw new Error("first writer lost");
        pending = asTenant(b.db, (other) =>
          receiptFirst ? acknowledgeDispatch(other, ack) : reconcileReceipt(other, settle),
        );
        await wait(tx, Number(pid?.pid));
        return result;
      });
      expect(await pending).toEqual({ status: "conflict", reason: "stale", row: winner.row });
      // The loser re-reads the winner: a fresh T5 can still settle an ACK.
      if (!receiptFirst)
        expect(
          (
            await asTenant(a.db, (tx) =>
              reconcileReceipt(tx, { ...settle, expectedVersion: winner.row.version }),
            )
          ).row,
        ).toMatchObject({ phase: "confirmed", version: 4, ackKey: ack.ackKey });
    });
  test("T5 rejects foreign hashes, shallow, malformed and early receipts with typed reasons", async () => {
    const prepared = await seed();
    const input = { ...(await dispatched(false)) };
    const cancelled = await seed();
    await asTenant(a.db, async (tx) => {
      const early = {
        ...input,
        attemptId: prepared.attemptId,
        expectedVersion: 1,
        receipt: receiptOf("success"),
      };
      expect(await reconcileReceipt(tx, early)).toMatchObject({
        status: "conflict",
        reason: "stale",
      });
      const noSql = new Proxy(tx, {
        get() {
          throw new Error("unexpected database access");
        },
      });
      for (const bad of [{ eventKey: "k\0" }, { blockHash: "\uD800" }])
        expect(
          await reconcileReceipt(noSql, { ...input, receipt: { ...receiptOf("success"), ...bad } }),
        ).toEqual({ status: "conflict", reason: "evidence", row: null });
      const cases: [Partial<typeof input>, Partial<ReceiptEvidence>, string][] = [
        [{ lineageHash: "foreign" }, {}, "hash_unknown"],
        [{}, { depth: 11 }, "insufficient_depth"],
        [{ requiredDepth: 0 }, { depth: 1 }, "evidence"],
        [{}, { eventKey: " " }, "evidence"],
        [{}, { eventKey: "k".repeat(257) }, "evidence"],
        [{}, { blockNumber: -1 }, "evidence"],
        [{}, { blockHash: "b".repeat(129) }, "evidence"],
        [{ expectedVersion: 3 }, {}, "stale"],
      ];
      for (const [command, receipt, reason] of cases)
        expect(
          await reconcileReceipt(tx, {
            ...input,
            ...command,
            receipt: { ...receiptOf("success"), ...receipt },
          }),
        ).toMatchObject({
          status: "conflict",
          reason,
          row: { phase: "dispatch_committed", version: 2, receiptEventKey: null },
        });
      expect((await cancelPrepared(tx, cancelled)).status).toBe("won");
      expect(
        await reconcileReceipt(tx, {
          ...input,
          attemptId: cancelled.attemptId,
          receipt: receiptOf("success"),
        }),
      ).toMatchObject({ status: "conflict", reason: "stale", row: { phase: "cancelled" } });
      const won = await reconcileReceipt(tx, { ...input, receipt: receiptOf("reverted") });
      if (won.status !== "won") throw new Error("valid receipt rejected");
      for (const conflict of [
        { blockNumber: 101 },
        { blockHash: "0xbb" },
        { status: "success" as const },
      ])
        expect(
          await reconcileReceipt(tx, {
            ...input,
            receipt: { ...receiptOf("reverted", won.row.receiptEventKey!), ...conflict },
          }),
        ).toEqual({ status: "conflict", reason: "receipt_conflict", row: won.row });
    });
  });
  test("T5 snapshots its command: later caller mutation changes nothing", async () => {
    const [shallow, valid] = [await dispatched(false), await dispatched(true)];
    await asTenant(a.db, async (tx) => {
      const command = { ...shallow, receipt: { ...receiptOf("success"), depth: 1 } };
      const pending = reconcileReceipt(tx, command);
      command.requiredDepth = 0;
      command.receipt.depth = 99;
      command.actor = "\0";
      expect(await pending).toMatchObject({
        status: "conflict",
        reason: "insufficient_depth",
        row: { phase: "dispatch_committed", version: 2 },
      });
      const original = receiptOf("reverted");
      const second = { ...valid, receipt: { ...original } };
      const settling = reconcileReceipt(tx, second);
      Object.assign(second.receipt, { eventKey: "other", blockHash: "0xff", status: "success" });
      second.lineageHash = "foreign";
      expect((await settling).row).toMatchObject({
        phase: "reverted",
        lastActor: "reconciler",
        receiptEventKey: original.eventKey,
        receiptBlockHash: original.blockHash,
        receiptStatus: "reverted",
      });
    });
  });
  test("T5 refuses unbindable numbers, bad actors and unknown status before casts", async () => {
    const input = await dispatched(false);
    await asTenant(a.db, async (tx) => {
      const cases: [Record<string, unknown>, Record<string, unknown>][] = [
        [{}, { depth: 1.5 }],
        [{}, { blockNumber: 1.5 }],
        [{}, { depth: 2147483648 }],
        [{}, { blockNumber: Number.MAX_SAFE_INTEGER + 1 }],
        [{ requiredDepth: 2147483648 }, {}],
        [{ requiredDepth: 1.5 }, {}],
        [{}, { status: "unknown" }],
      ];
      for (const [command, receipt] of cases)
        expect(
          await reconcileReceipt(tx, {
            ...input,
            ...command,
            receipt: { ...receiptOf("success"), ...receipt },
          } as never),
        ).toMatchObject({
          status: "conflict",
          reason: "evidence",
          row: { phase: "dispatch_committed", version: 2 },
        });
      for (const actor of ["x\uD800", "x\0y", " "]) {
        const noSql = new Proxy(tx, {
          get() {
            throw new Error("unexpected database access");
          },
        });
        const rejected = await reconcileReceipt(noSql, {
          ...input,
          actor,
          receipt: receiptOf("success"),
        });
        expect(rejected).toEqual({ status: "conflict", reason: "evidence", row: null });
        for (const writer of [
          () =>
            commitDispatch(noSql, { ...input, actor, expectedPhase: "prepared", signedHash: "b" }),
          () =>
            acknowledgeDispatch(noSql, {
              ...input,
              actor,
              provider: "rpc",
              ackKey: crypto.randomUUID(),
            }),
        ])
          expect(await writer()).toEqual({ status: "conflict", reason: "evidence", row: null });
      }
      // The outer transaction is still usable and the row unchanged.
      const won = await reconcileReceipt(tx, { ...input, receipt: receiptOf("reverted") });
      if (won.status !== "won") throw new Error("valid receipt rejected");
      expect(
        await reconcileReceipt(tx, {
          ...input,
          expectedVersion: 3,
          receipt: {
            ...receiptOf("reverted", won.row.receiptEventKey!),
            status: "unknown",
          } as never,
        }),
      ).toMatchObject({ status: "conflict", reason: "receipt_conflict" });
    });
  });
  test("receipt keys are unique per tenant: reuse conflicts in A but not across B", async () => {
    const other = crypto.randomUUID();
    const owner = { tenantId: other, walletAddress: `0x${other.replaceAll("-", "")}00000000` };
    await a.db.insert(tenants).values({ id: other, name: other, apiKeyHash: other });
    try {
      await a.db.insert(evmWalletNonceOwners).values({ ...owner, chainId: 1 });
      const eventKey = crypto.randomUUID();
      const foreign = await admit(false, 1, "attempt", owner);
      await asTenant(
        a.db,
        async (tx) => {
          expect((await prepare(tx, foreign)).status).toBe("won");
          expect(
            (
              await commitDispatch(tx, {
                ...foreign,
                expectedPhase: "prepared",
                expectedVersion: 1,
              })
            ).status,
          ).toBe("won");
          const won = await reconcileReceipt(tx, {
            ...foreign,
            expectedVersion: 2,
            lineageHash: "bound",
            requiredDepth: 1,
            receipt: receiptOf("success", eventKey),
          });
          expect(won.status).toBe("won");
        },
        other,
      );
      const [first, second] = [await dispatched(false), await dispatched(false)];
      await asTenant(a.db, async (tx) => {
        const won = await reconcileReceipt(tx, {
          ...first,
          receipt: receiptOf("success", eventKey),
        });
        expect(won.row).toMatchObject({ tenantId, phase: "confirmed" });
        expect(
          await reconcileReceipt(tx, { ...second, receipt: receiptOf("success", eventKey) }),
        ).toMatchObject({
          status: "conflict",
          reason: "receipt_conflict",
          row: { id: second.attemptId, phase: "dispatch_committed", version: 2 },
        });
        // The losing savepoint rolled back alone; a fresh key still settles.
        expect(
          (await reconcileReceipt(tx, { ...second, receipt: receiptOf("reverted") })).row,
        ).toMatchObject({ phase: "reverted" });
      });
    } finally {
      await a.db.delete(tenants).where(eq(tenants.id, other));
    }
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
