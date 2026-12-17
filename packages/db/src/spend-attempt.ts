import { and, eq, type SQL, sql } from "drizzle-orm";
import type { Database } from "./client";
import type { PGLiteDb } from "./pglite";
import { spendAttempts as attempts, evmWalletNonceInflight as inflight, tenants } from "./schema";

type WriterDb = Pick<Database | PGLiteDb, "select" | "update">;
type AtomicDb = Pick<Database | PGLiteDb, "transaction" | "select">;
type Attempt = typeof attempts.$inferSelect;
type Command<P extends Attempt["phase"]> = {
  tenantId: string;
  attemptId: string;
  actor: string;
  expectedPhase: P;
  expectedVersion: number;
};
export type AttemptResult =
  | { status: "won"; row: Attempt }
  | {
      status: "conflict";
      reason: "stale" | "evidence" | "nonce_taken" | "nonce_unavailable";
      row: Attempt;
    }
  | { status: "missing"; row: null };

// Use a tenant-scoped READ COMMITTED handle. A separate statement sees the
// committed winner after a lock wait. Never hand off until the outer commit;
// only commitDispatch's own 'won' result grants that right, never row.dispatchOwner.
async function cas<P extends "admitted" | "prepared">(
  db: WriterDb,
  c: Command<P>,
  source: P,
  evidence: SQL,
  patch: Partial<Attempt>,
): Promise<AttemptResult> {
  const identity = and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId));
  const [won] = await db
    .update(attempts)
    .set({ ...patch, lastActor: c.actor, version: sql`${attempts.version} + 1` })
    .where(
      and(
        identity,
        // Keep the phase fence independent of the temporary B1 version pin.
        eq(attempts.phase, source),
        eq(attempts.version, c.expectedVersion),
        sql`${c.expectedPhase === source && !!c.actor.trim()}`,
        evidence,
      ),
    )
    .returning();
  if (won) return { status: "won", row: won };
  const [row] = await db.select().from(attempts).where(identity);
  if (!row) return { status: "missing", row: null };
  // Classify the fresh snapshot, not the history of competing commands.
  const reason = row.phase === source && row.version === c.expectedVersion ? "evidence" : "stale";
  return { status: "conflict", reason, row };
}

type Allocation = { walletAddress: string; chainId: number; nonce: number };
function slot(table: typeof attempts | typeof inflight, tenantId: string, key: Allocation) {
  return and(
    eq(table.tenantId, tenantId),
    eq(table.walletAddress, key.walletAddress),
    eq(table.chainId, key.chainId),
    eq(table.nonce, key.nonce),
  );
}
async function lock(db: WriterDb, c: Command<"admitted" | "prepared">) {
  await db
    .select({ id: tenants.id })
    .from(tenants)
    .where(eq(tenants.id, c.tenantId))
    .for("key share");
  const [row] = await db
    .select()
    .from(attempts)
    .where(and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId)))
    .for("update");
  return row;
}

// The FK compares the allocator-minted attempt_id with nonce_owner (= id).
// Never set provenance here: even if the provisional UPDATE finds a legacy or
// foreign allocation the FK rejects it and the savepoint undoes that UPDATE.
// A competing live binding hits the partial unique index before the FK.
export async function prepare(
  db: AtomicDb,
  c: Command<"admitted"> &
    Allocation & {
      reservationRef: string;
      signedHash: string;
      noHandoff: boolean;
    },
): Promise<AttemptResult> {
  const lost = new Error("rollback provisional allocation");
  let rejected: AttemptResult | undefined;
  try {
    return await db.transaction(async (tx): Promise<AttemptResult> => {
      const row = await lock(tx, c);
      if (!row) return { status: "missing", row: null };
      if (
        !Number.isSafeInteger(c.nonce) ||
        c.nonce < 0 ||
        !Number.isInteger(c.chainId) ||
        c.chainId < 1 ||
        c.chainId > 2147483647 ||
        !/^0x[0-9a-f]{40}$/.test(c.walletAddress)
      )
        return {
          status: "conflict",
          reason:
            row.phase === "admitted" && row.version === c.expectedVersion ? "evidence" : "stale",
          row,
        };
      await tx
        .update(inflight)
        .set({ state: "bound" })
        .where(and(slot(inflight, c.tenantId, c), eq(inflight.state, "allocated")));
      const result = await cas(
        tx,
        c,
        "admitted",
        sql`${attempts.reservationRef} = ${c.reservationRef} AND ${c.noHandoff === true && !!c.signedHash.trim()}`,
        {
          phase: "prepared",
          signedHash: c.signedHash,
          nonceOwner: c.attemptId,
          walletAddress: c.walletAddress,
          chainId: c.chainId,
          nonce: c.nonce,
        },
      );
      if (result.status === "won") return result;
      rejected = result;
      throw lost;
    });
  } catch (error) {
    if (error === lost && rejected) return rejected;
    const cause = (
      error as { cause?: { code?: string; constraint_name?: string; constraint?: string } }
    ).cause;
    const name = cause?.constraint_name ?? cause?.constraint;
    if (
      !(cause?.code === "23505" && name === "spend_attempt_live_nonce") &&
      !(cause?.code === "23503" && name === "spend_attempt_inflight")
    )
      throw error;
    if (name === "spend_attempt_live_nonce") {
      const [winner] = await db
        .select()
        .from(attempts)
        .where(slot(attempts, c.tenantId, c));
      if (winner) return { status: "conflict", reason: "nonce_taken", row: winner };
    }
    const [row] = await db
      .select()
      .from(attempts)
      .where(and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId)));
    return row
      ? { status: "conflict", reason: "nonce_unavailable", row }
      : { status: "missing", row: null };
  }
}

export function commitDispatch(db: WriterDb, c: Command<"prepared"> & { signedHash: string }) {
  // Check wall time AFTER locking, even if another transaction holds a lock
  // without changing the version. The charge namespace is one UUID per attempt.
  const lease = sql`EXISTS (SELECT 1 FROM (
    SELECT lease_until FROM spend_attempts WHERE tenant_id = ${c.tenantId}
      AND id = ${c.attemptId} AND lease_owner = ${c.actor} FOR UPDATE
  ) locked WHERE locked.lease_until > clock_timestamp())`;
  return cas(db, c, "prepared", sql`${attempts.signedHash} = ${c.signedHash} AND ${lease}`, {
    phase: "dispatch_committed",
    dispatchOwner: c.actor,
    chargeId: c.attemptId,
  });
}

export function cancelPrepared(db: AtomicDb, c: Command<"prepared"> & { noHandoff: boolean }) {
  // The phase fence is the durable proof: the protocol permits no handoff
  // before T2. A caller's assertion alone cannot cancel a committed dispatch.
  return db.transaction(async (tx) => {
    const prior = await lock(tx, c);
    const result = await cas(tx, c, "prepared", sql`${c.noHandoff === true}`, {
      phase: "cancelled",
      reservationRef: null,
      nonceOwner: null,
      walletAddress: null,
      chainId: null,
      nonce: null,
    });
    if (result.status === "won") {
      if (!prior?.walletAddress || prior.chainId === null || prior.nonce === null)
        throw new Error("Missing nonce binding");
      const released = await tx
        .update(inflight)
        .set({ state: "dropped", attemptId: null })
        .where(
          and(
            slot(inflight, c.tenantId, {
              walletAddress: prior.walletAddress,
              chainId: prior.chainId,
              nonce: prior.nonce,
            }),
            eq(inflight.state, "bound"),
          ),
        )
        .returning();
      if (released.length !== 1) throw new Error("Lost nonce binding");
    }
    return result;
  });
}
