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
type CasResult =
  | { status: "won"; row: Attempt }
  | {
      status: "conflict";
      reason:
        | "hash_unknown"
        | "ack_taken"
        | "already_acknowledged"
        | "ack_immutable"
        | "stale"
        | "evidence"
        | "nonce_taken"
        | "nonce_unavailable";
      row: Attempt;
    }
  | { status: "missing"; row: null };

// Use a tenant-scoped READ COMMITTED handle. A separate statement sees the
// committed winner after a lock wait. Never hand off until the outer commit;
// only commitDispatch's own 'won' result grants that right, never row.dispatchOwner.
async function cas<P extends "admitted" | "prepared" | "dispatch_committed">(
  db: WriterDb,
  c: Command<P>,
  source: P,
  evidence: SQL,
  patch: Partial<Omit<Attempt, "ackObservedAt">> & { ackObservedAt?: SQL },
): Promise<CasResult> {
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
async function lock(db: WriterDb, c: Command<"admitted" | "prepared" | "dispatch_committed">) {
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
): Promise<CasResult> {
  const lost = new Error("rollback provisional allocation");
  let rejected: CasResult | undefined;
  try {
    return await db.transaction(async (tx): Promise<CasResult> => {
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

// Malformed ACK identifiers are rejected before SQL, so there is no row snapshot.
export type AttemptResult = CasResult | { status: "conflict"; reason: "evidence"; row: null };

/**
 * Invocation attests a positive provider ACK for handed-off bytes. T2 alone
 * does not prove handoff. No permit, receipt or accounting effect follows.
 * `already_acknowledged` identifies (ack_key, ack_provider, stored signed_hash).
 * It intentionally ignores actor and expectedVersion; the row is the winner's.
 */
export async function acknowledgeDispatch(
  db: AtomicDb,
  input: Omit<Command<"dispatch_committed">, "expectedPhase"> & {
    lineageHash: string;
    ackKey: string;
    provider: string;
  },
): Promise<AttemptResult> {
  // PostgreSQL rejects NUL; UTF-8 encoding replaces lone surrogates. In
  // Unicode mode a valid surrogate pair is one code point outside this range.
  const malformed = (id: string) => id.includes("\0") || /[\uD800-\uDFFF]/u.test(id);
  if (malformed(input.ackKey) || malformed(input.provider))
    return { status: "conflict", reason: "evidence", row: null };
  const c = { ...input, expectedPhase: "dispatch_committed" as const };
  // Byte bounds match 0138 and keep even multibyte IDs below btree limits.
  const valid =
    !!c.ackKey.trim() &&
    !!c.provider.trim() &&
    new TextEncoder().encode(c.ackKey).byteLength <= 256 &&
    new TextEncoder().encode(c.provider).byteLength <= 64;
  const retry = (row: Attempt) =>
    row.phase === "acknowledged" &&
    row.ackKey === c.ackKey &&
    row.ackProvider === c.provider &&
    row.signedHash === c.lineageHash;
  try {
    return await db.transaction(async (tx): Promise<AttemptResult> => {
      if (!(await lock(tx, c))) return { status: "missing", row: null };
      const result = await cas(
        tx,
        c,
        "dispatch_committed",
        sql`${attempts.signedHash} = ${c.lineageHash} AND ${valid}`,
        {
          phase: "acknowledged",
          ackKey: c.ackKey,
          ackProvider: c.provider,
          ackObservedAt: sql`clock_timestamp()`,
        },
      );
      if (result.status === "conflict" && retry(result.row))
        return { ...result, reason: "already_acknowledged" };
      if (
        result.status === "conflict" &&
        result.reason === "evidence" &&
        result.row.signedHash !== c.lineageHash
      )
        return { ...result, reason: "hash_unknown" };
      return result;
    });
  } catch (error) {
    // Roll back the savepoint before reading. Return only the caller's attempt.
    const cause = (
      error as { cause?: { code?: string; constraint_name?: string; constraint?: string } }
    ).cause;
    const name = cause?.constraint_name ?? cause?.constraint;
    const immutable = cause?.code === "23514" && name === "spend_attempt_ack_immutable";
    if (!immutable && !(cause?.code === "23505" && name === "spend_attempt_ack_key")) throw error;
    const [row] = await db
      .select()
      .from(attempts)
      .where(and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId)));
    if (!row) return { status: "missing", row: null };
    const reason = retry(row)
      ? "already_acknowledged"
      : immutable
        ? "ack_immutable"
        : row.phase === c.expectedPhase && row.version === c.expectedVersion
          ? "ack_taken"
          : "stale";
    return { status: "conflict", reason, row };
  }
}
