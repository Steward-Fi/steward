/**
 * Real-PostgreSQL race proofs for #955 delegation chains.
 *
 * Every racing operation runs on its own single-connection pool, so each one
 * is a distinct backend session. Each case runs in two modes:
 *  - audit-lock-first: the production wrapper, which takes the per-tenant
 *    audit advisory lock before any grant row lock;
 *  - row-locks-only: the audit advisory lock is deferred to the first audit
 *    append, so the grant SELECT ... FOR UPDATE locks alone must serialize.
 * A blocker session holds the first lock each racer needs; the test waits
 * until every racer is parked behind it on its own backend, then releases.
 * Two-party races (c) and (d) park racers one at a time so the lock queue
 * order, and therefore the winner, is deterministic per round.
 * Each race is repeated several rounds.
 *
 * Skips cleanly without a real-Postgres DATABASE_URL.
 */
import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  type AppendRequiredAudit,
  closeDb,
  createDb,
  createPostgresClient,
  delegationBudgetReservations,
  delegationGrants,
  getDb,
  tenants,
  withTenantAuditedTransactionOnDb,
} from "@stwd/db";
import { DelegationError } from "@stwd/shared";
import { and, eq, inArray } from "drizzle-orm";
import { type DelegationActor, DelegationChainService } from "../services/delegation-chains";

setDefaultTimeout(60_000);
process.env.STEWARD_AUDIT_HMAC_KEY ??=
  "delegation-chains-race-real-pg-audit-hmac-key-with-adequate-entropy";

const databaseUrl = process.env.DATABASE_URL;
const realPg =
  Boolean(databaseUrl) &&
  !databaseUrl?.startsWith("file:") &&
  process.env.STEWARD_PGLITE_MEMORY !== "true";
const suite = realPg ? describe : describe.skip;

const ROUNDS = 3;
const suffix = crypto.randomUUID().replaceAll("-", "").slice(0, 16);
const tenantIds: string[] = [];
const pools: ReturnType<typeof createDb>[] = [];
const blocker = realPg && databaseUrl ? createPostgresClient(databaseUrl, { max: 1 }) : null;
const inspector = realPg && databaseUrl ? createPostgresClient(databaseUrl, { max: 1 }) : null;
const scope = { operations: ["sign"], resources: ["wallet:a"] };
const future = () => new Date(Date.now() + 3_600_000).toISOString();

type LockMode = "audit-lock-first" | "row-locks-only";
interface Racer {
  service: DelegationChainService;
  pid: number;
}

/**
 * A service bound to its own single-connection pool (one backend session).
 * "audit-lock-first" is the production wrapper. "row-locks-only" defers the
 * tenant audit advisory lock until the first audit append, after every grant
 * FOR UPDATE, so the row locks alone must keep the accounting correct.
 */
async function isolatedService(mode: LockMode): Promise<Racer> {
  if (!databaseUrl) throw new Error("real PostgreSQL is unavailable");
  const handle = createDb(databaseUrl, { max: 1 });
  pools.push(handle);
  const run = <T>(
    tenantId: string,
    fn: (tx: unknown, append: AppendRequiredAudit) => Promise<T>,
  ): Promise<T> =>
    withTenantAuditedTransactionOnDb(
      handle.db as unknown as ReturnType<typeof getDb>,
      tenantId,
      fn,
      undefined,
      mode === "row-locks-only",
    );
  const [row] = await handle.client<{ pid: number }[]>`select pg_backend_pid() as pid`;
  return { service: new DelegationChainService(run), pid: Number(row?.pid) };
}

async function newTenant(label: string): Promise<DelegationActor> {
  const id = `deleg-race-${label}-${suffix}`;
  tenantIds.push(id);
  await getDb()
    .insert(tenants)
    .values({ id, name: `Delegation race ${label}`, apiKeyHash: `hash-${id}` });
  return { tenantId: id, actorType: "api-key", actorId: "api-key" };
}

async function waitForParkedRacers(racerPids: readonly number[]): Promise<void> {
  if (!inspector) throw new Error("real PostgreSQL inspector is unavailable");
  // A racer queued behind another racer on the same row is blocked by that
  // racer rather than the blocker, so wait on "every racer is lock-blocked".
  // Bind the pid list as a text array literal and cast server-side. On a fresh
  // client postgres.js has not fetched array type OIDs yet, so sql.array()
  // would serialize as a bare "1,2,3" string and fail as a malformed literal.
  const racerPidsLiteral = `{${racerPids.map((pid) => Math.trunc(pid)).join(",")}}`;
  for (let attempt = 0; attempt < 1_000; attempt += 1) {
    const [row] = await inspector<{ count: string }[]>`
      select count(*)::text as count
      from pg_stat_activity
      where pid = any(${racerPidsLiteral}::int[])
        and cardinality(pg_blocking_pids(pid)) > 0
    `;
    if (Number(row?.count) >= racerPids.length) return;
    await Bun.sleep(10);
  }
  throw new Error(`timed out waiting for ${racerPids.length} parked delegation racers`);
}

interface Entrant<T> {
  pid: number;
  run: () => Promise<T>;
}

/**
 * Barrier: a blocker session takes the lock every racer needs first (the
 * tenant audit advisory lock, or the root grant row FOR UPDATE). Racers start,
 * the test waits until each one is parked on its own backend, then the blocker
 * commits so they contend simultaneously.
 *
 * With `ordered`, entrants launch one at a time and each is parked before the
 * next starts, so the lock queue order equals the entrant order. The ordered
 * cases race operations that lock the same first lock: the tenant advisory
 * lock in audit-lock-first mode, and in row-locks-only mode the lowest-id row
 * of one shared grant set (lockGrants sorts ids). The first entrant either
 * holds that row or is ahead of the second in its queue, and Postgres grants
 * queued lock waiters in arrival order, so the first entrant acquires first.
 */
async function race<T>(
  mode: LockMode,
  tenantId: string,
  rootGrantId: string,
  entrants: ReadonlyArray<Entrant<T>>,
  ordered = false,
): Promise<PromiseSettledResult<T>[]> {
  if (!blocker) throw new Error("real PostgreSQL blocker is unavailable");
  let release!: () => void;
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  let isLocked = false;
  let locked!: () => void;
  const holding = new Promise<void>((resolve) => {
    locked = () => {
      isLocked = true;
      resolve();
    };
  });
  const held = blocker.begin(async (tx) => {
    if (mode === "audit-lock-first") {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`steward_audit_${tenantId}`}, 0))`;
    } else {
      await tx`
        select id from delegation_grants
        where tenant_id = ${tenantId} and id = ${rootGrantId}
        for update
      `;
    }
    locked();
    await released;
  });
  // A blocker that fails before taking its lock must fail the race, not hang.
  await Promise.race([
    holding,
    held.then(() => {
      if (!isLocked) throw new Error("blocker transaction ended before taking its lock");
    }),
  ]);
  const launched: Promise<T>[] = [];
  const launch = (entrant: Entrant<T>) => {
    const pending = entrant.run();
    pending.catch(() => {});
    launched.push(pending);
  };
  let failure: { error: unknown } | null = null;
  try {
    if (ordered) {
      for (let i = 0; i < entrants.length; i += 1) {
        launch(entrants[i] as Entrant<T>);
        await waitForParkedRacers(entrants.slice(0, i + 1).map((e) => e.pid));
      }
    } else {
      for (const entrant of entrants) launch(entrant);
      await waitForParkedRacers(entrants.map((e) => e.pid));
    }
  } catch (error) {
    failure = { error };
  }
  release();
  // Always drain the blocker and every launched racer before returning or
  // rethrowing, so teardown never races their writes.
  const [blockerResult] = await Promise.allSettled([held]);
  const settled = await Promise.allSettled(launched);
  if (failure) throw failure.error;
  if (blockerResult?.status === "rejected") throw blockerResult.reason;
  return settled;
}

function delegationCode(result: PromiseSettledResult<unknown>): string | null {
  if (result.status !== "rejected") return null;
  return result.reason instanceof DelegationError ? result.reason.code : "non_delegation_error";
}

async function grants(tenantId: string, ids: readonly string[]) {
  const rows = await getDb()
    .select()
    .from(delegationGrants)
    .where(and(eq(delegationGrants.tenantId, tenantId), inArray(delegationGrants.id, [...ids])));
  return new Map(rows.map((row) => [row.id, row]));
}

async function reservations(tenantId: string) {
  return getDb()
    .select()
    .from(delegationBudgetReservations)
    .where(eq(delegationBudgetReservations.tenantId, tenantId));
}

/** Every grant's counters must equal the sum over its live/settled reservations. */
async function expectConsistentCounters(tenantId: string, ids: readonly string[]) {
  const rows = await grants(tenantId, ids);
  const all = await reservations(tenantId);
  for (const id of ids) {
    const row = rows.get(id);
    expect(row).toBeDefined();
    if (!row) continue;
    const covering = all.filter((r) => r.grantId === id || r.ancestorGrantIds.includes(id));
    const reserved = covering
      .filter((r) => r.status === "reserved")
      .reduce((sum, r) => sum + BigInt(r.amountAtomic), 0n);
    const spent = covering
      .filter((r) => r.status === "settled")
      .reduce((sum, r) => sum + BigInt(r.amountAtomic), 0n);
    expect(BigInt(row.budgetReservedAtomic)).toBe(reserved);
    expect(BigInt(row.budgetSpentAtomic)).toBe(spent);
    if (row.budgetLimitAtomic !== null) {
      expect(spent + reserved <= BigInt(row.budgetLimitAtomic)).toBe(true);
    }
  }
}

const MODES: readonly LockMode[] = ["audit-lock-first", "row-locks-only"];

suite("delegation chain races across real PostgreSQL connections", () => {
  const setup = new DelegationChainService();

  beforeAll(() => {
    delete process.env.STEWARD_DB_MODE;
    delete process.env.STEWARD_PGLITE_MEMORY;
  });

  afterAll(async () => {
    if (tenantIds.length > 0) {
      await getDb()
        .delete(tenants)
        .where(inArray(tenants.id, tenantIds))
        .catch(() => {});
    }
    await Promise.all(pools.map((pool) => pool.client.end()));
    await closeDb();
    await Promise.all([blocker?.end(), inspector?.end()]);
  });

  test.each(
    MODES,
  )("(a) sibling reservations never overdraw a shared bounded ancestor [%s]", async (mode) => {
    const actor = await newTenant(`siblings-${mode}`);
    const SIBLINGS = 5;
    const services = await Promise.all(
      Array.from({ length: SIBLINGS }, () => isolatedService(mode)),
    );
    for (let round = 0; round < ROUNDS; round += 1) {
      // Root headroom 100 admits exactly 3 of 5 reservations of 30.
      const root = await setup.createDelegationGrant(actor, {
        granteeId: "agent-root",
        resourceScope: scope,
        budgetLimitAtomic: "100",
        canDelegate: true,
        maxDepth: 2,
        expiresAt: future(),
      });
      const children = [];
      for (let i = 0; i < SIBLINGS; i += 1) {
        children.push(
          await setup.createDelegationGrant(actor, {
            parentGrantId: root.id,
            granteeId: `agent-child-${i}`,
            resourceScope: scope,
            budgetLimitAtomic: "50",
            canDelegate: false,
            maxDepth: 2,
          }),
        );
      }
      const results = await race(
        mode,
        actor.tenantId,
        root.id,
        children.map((child, i) => ({
          pid: (services[i] as Racer).pid,
          run: () =>
            (services[i] as Racer).service.reserveDelegationBudget(actor, child.id, {
              amountAtomic: "30",
              executionRef: `siblings-${round}-${i}-${suffix}`,
            }),
        })),
      );
      const ok = results.filter((r) => r.status === "fulfilled");
      const codes = results.map(delegationCode).filter((code) => code !== null);
      expect(ok.length).toBe(3);
      expect(codes).toEqual(["budget_exceeded", "budget_exceeded"]);
      const rows = await grants(actor.tenantId, [root.id]);
      expect(rows.get(root.id)?.budgetReservedAtomic).toBe("90");
      await expectConsistentCounters(actor.tenantId, [root.id, ...children.map((c) => c.id)]);
    }
  });

  test.each(
    MODES,
  )("(b) the same executionRef reserved concurrently yields one reservation [%s]", async (mode) => {
    const actor = await newTenant(`idempotent-${mode}`);
    const services = await Promise.all([isolatedService(mode), isolatedService(mode)]);
    for (let round = 0; round < ROUNDS; round += 1) {
      const root = await setup.createDelegationGrant(actor, {
        granteeId: "agent-root",
        resourceScope: scope,
        budgetLimitAtomic: "100",
        canDelegate: true,
        maxDepth: 2,
        expiresAt: future(),
      });
      const child = await setup.createDelegationGrant(actor, {
        parentGrantId: root.id,
        granteeId: "agent-child",
        resourceScope: scope,
        budgetLimitAtomic: "80",
        canDelegate: false,
        maxDepth: 2,
      });
      const executionRef = `idempotent-${round}-${suffix}`;
      const results = await race(
        mode,
        actor.tenantId,
        root.id,
        services.map(({ service, pid }) => ({
          pid,
          run: () =>
            service.reserveDelegationBudget(actor, child.id, {
              amountAtomic: "40",
              executionRef,
            }),
        })),
      );
      expect(results.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
      const values = results.map((r) => (r.status === "fulfilled" ? r.value : null));
      expect(values[0]?.reservation.id).toBe(values[1]?.reservation.id as string);
      expect(values.map((v) => v?.replayed).sort()).toEqual([false, true]);
      const rows = (await reservations(actor.tenantId)).filter(
        (r) => r.executionRef === executionRef,
      );
      expect(rows.length).toBe(1);
      expect(rows[0]?.id).toBe(values[0]?.reservation.id as string);
      const counters = await grants(actor.tenantId, [root.id, child.id]);
      expect(counters.get(root.id)?.budgetReservedAtomic).toBe("40");
      expect(counters.get(child.id)?.budgetReservedAtomic).toBe("40");
      await expectConsistentCounters(actor.tenantId, [root.id, child.id]);
    }
  });

  test.each(
    MODES,
  )("(c) concurrent settle and release reach exactly one terminal state [%s]", async (mode) => {
    const actor = await newTenant(`terminal-${mode}`);
    const settler = await isolatedService(mode);
    const releaser = await isolatedService(mode);
    for (let round = 0; round < ROUNDS; round += 1) {
      const root = await setup.createDelegationGrant(actor, {
        granteeId: "agent-root",
        resourceScope: scope,
        budgetLimitAtomic: "100",
        canDelegate: true,
        maxDepth: 2,
        expiresAt: future(),
      });
      const child = await setup.createDelegationGrant(actor, {
        parentGrantId: root.id,
        granteeId: "agent-child",
        resourceScope: scope,
        budgetLimitAtomic: "80",
        canDelegate: false,
        maxDepth: 2,
      });
      const { reservation } = await setup.reserveDelegationBudget(actor, child.id, {
        amountAtomic: "25",
        executionRef: `terminal-${round}-${suffix}`,
      });
      // Deterministic queue order: settle first on even rounds, release first
      // on odd rounds. Both lock the same grant set, so first-parked wins.
      const settleEntrant: Entrant<unknown> = {
        pid: settler.pid,
        run: () => settler.service.settleDelegationBudget(actor, reservation.id),
      };
      const releaseEntrant: Entrant<unknown> = {
        pid: releaser.pid,
        run: () => releaser.service.releaseDelegationBudget(actor, reservation.id),
      };
      const settleFirst = round % 2 === 0;
      const results = await race(
        mode,
        actor.tenantId,
        root.id,
        settleFirst ? [settleEntrant, releaseEntrant] : [releaseEntrant, settleEntrant],
        true,
      );
      const [settleResult, releaseResult] = settleFirst ? results : [results[1], results[0]];
      expect(results.filter((r) => r.status === "fulfilled").length).toBe(1);
      expect(results.map(delegationCode).filter((code) => code !== null)).toEqual(["conflict"]);
      // Tie the stored terminal status to the operation that actually won.
      const expectedStatus = settleResult?.status === "fulfilled" ? "settled" : "released";
      if (expectedStatus === "released") expect(releaseResult?.status).toBe("fulfilled");
      // The ordered barrier makes the first-parked operation the winner.
      expect(expectedStatus).toBe(settleFirst ? "settled" : "released");
      const [row] = (await reservations(actor.tenantId)).filter((r) => r.id === reservation.id);
      expect(row?.status).toBe(expectedStatus);
      const counters = await grants(actor.tenantId, [root.id, child.id]);
      const expectedSpent = expectedStatus === "settled" ? "25" : "0";
      for (const id of [root.id, child.id]) {
        expect(counters.get(id)?.budgetReservedAtomic).toBe("0");
        expect(counters.get(id)?.budgetSpentAtomic).toBe(expectedSpent);
      }
      await expectConsistentCounters(actor.tenantId, [root.id, child.id]);
    }
  });

  test.each(
    MODES,
  )("(d) root revoke racing a descendant reserve leaves no live reservation [%s]", async (mode) => {
    const actor = await newTenant(`revoke-${mode}`);
    const revoker = await isolatedService(mode);
    const reserver = await isolatedService(mode);
    for (let round = 0; round < ROUNDS; round += 1) {
      const root = await setup.createDelegationGrant(actor, {
        granteeId: "agent-root",
        resourceScope: scope,
        budgetLimitAtomic: "100",
        canDelegate: true,
        maxDepth: 3,
        expiresAt: future(),
      });
      const mid = await setup.createDelegationGrant(actor, {
        parentGrantId: root.id,
        granteeId: "agent-mid",
        resourceScope: scope,
        budgetLimitAtomic: "80",
        canDelegate: true,
        maxDepth: 3,
      });
      const leaf = await setup.createDelegationGrant(actor, {
        parentGrantId: mid.id,
        granteeId: "agent-leaf",
        resourceScope: scope,
        budgetLimitAtomic: "60",
        canDelegate: false,
        maxDepth: 3,
      });
      const ids = [root.id, mid.id, leaf.id];
      // A pre-existing reservation must also be released by the cascade.
      await setup.reserveDelegationBudget(actor, mid.id, {
        amountAtomic: "10",
        executionRef: `revoke-pre-${round}-${suffix}`,
      });
      const raceRef = `revoke-race-${round}-${suffix}`;
      // Deterministic queue order: reserve first on even rounds, revoke first
      // on odd rounds. Both lock the same grant set (root, mid, leaf) in
      // ascending id order behind the same first lock, so first-parked wins.
      const revokeEntrant: Entrant<unknown> = {
        pid: revoker.pid,
        run: () => revoker.service.revokeDelegationGrant(actor, root.id, "race"),
      };
      const reserveEntrant: Entrant<unknown> = {
        pid: reserver.pid,
        run: () =>
          reserver.service.reserveDelegationBudget(actor, leaf.id, {
            amountAtomic: "20",
            executionRef: raceRef,
          }),
      };
      const reserveFirst = round % 2 === 0;
      const results = await race(
        mode,
        actor.tenantId,
        root.id,
        reserveFirst ? [reserveEntrant, revokeEntrant] : [revokeEntrant, reserveEntrant],
        true,
      );
      const [reserveResult, revokeResult] = reserveFirst ? results : [results[1], results[0]];
      expect(revokeResult?.status).toBe("fulfilled");
      const all = await reservations(actor.tenantId);
      const raced = all.filter((r) => r.executionRef === raceRef);
      if (reserveFirst) {
        // The reserve committed first; the revoke cascade must release it.
        expect(reserveResult?.status).toBe("fulfilled");
        const reservationId =
          reserveResult?.status === "fulfilled"
            ? (reserveResult.value as { reservation: { id: string } }).reservation.id
            : null;
        expect(raced.length).toBe(1);
        expect(raced[0]?.id).toBe(reservationId as string);
        expect(raced[0]?.status).toBe("released");
      } else {
        // The revoke committed first; the reserve must see a revoked ancestor.
        expect(delegationCode(reserveResult as PromiseSettledResult<unknown>)).toBe(
          "ancestor_revoked",
        );
        expect(raced).toEqual([]);
      }
      const chainReservations = all.filter((r) => ids.includes(r.grantId));
      expect(chainReservations.filter((r) => r.status === "reserved")).toEqual([]);
      const counters = await grants(actor.tenantId, ids);
      for (const id of ids) {
        expect(counters.get(id)?.status).toBe("revoked");
        expect(counters.get(id)?.budgetReservedAtomic).toBe("0");
        expect(counters.get(id)?.budgetSpentAtomic).toBe("0");
      }
      await expectConsistentCounters(actor.tenantId, ids);
    }
  });
});
