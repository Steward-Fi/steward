import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { eq, sql } from "drizzle-orm";
import { createDb } from "../client";
import { spendAttempts, tenants } from "../schema";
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
    await a.db.execute(sql`GRANT SELECT, UPDATE ON spend_attempts TO ${role}`);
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
  async function seed(expired = false) {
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
    const prepared = await asTenant(a.db, (tx) =>
      prepare(tx, {
        ...input,
        expectedPhase: "admitted",
        expectedVersion: 0,
        reservationRef,
        nonceOwner: attemptId,
      }),
    );
    expect(prepared.status).toBe("won");
    return { ...input, expectedPhase: "prepared" as const, expectedVersion: 1 };
  }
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
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const [row] = await tx.execute(
            sql`SELECT pg_backend_pid() = ANY(pg_blocking_pids(${pid?.pid})) AS blocked`,
          );
          if (row?.blocked) return won;
          await Bun.sleep(10);
        }
        throw new Error("second CAS did not wait on the first");
      });
      expect(await pending).toEqual({ status: "conflict", reason: "stale", row: winner.row });
      expect(winner.row).toMatchObject({
        version: 2,
        phase: dispatchFirst ? "dispatch_committed" : "cancelled",
        chargeId: dispatchFirst ? input.attemptId : null,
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
