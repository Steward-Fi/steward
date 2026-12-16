import { and, eq, type SQL, sql } from "drizzle-orm";
import type { Database } from "./client";
import type { PGLiteDb } from "./pglite";
import { spendAttempts as attempts } from "./schema";

type WriterDb = Pick<Database | PGLiteDb, "select" | "update">;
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
  | { status: "conflict"; reason: "stale" | "evidence"; row: Attempt }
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

// Trusted preparer binds the signed digest and an attempt-derived ownership
// marker. B1 neither stores nor fences an allocator nonce.
export function prepare(
  db: WriterDb,
  c: Command<"admitted"> & {
    reservationRef: string;
    signedHash: string;
    nonceOwner: string;
    noHandoff: boolean;
  },
) {
  return cas(
    db,
    c,
    "admitted",
    sql`${attempts.reservationRef} = ${c.reservationRef} AND ${c.noHandoff === true && !!c.signedHash.trim() && c.nonceOwner === c.attemptId}`,
    { phase: "prepared", signedHash: c.signedHash, nonceOwner: c.nonceOwner },
  );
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

export function cancelPrepared(db: WriterDb, c: Command<"prepared"> & { noHandoff: boolean }) {
  // The phase fence is the durable proof: the protocol permits no handoff
  // before T2. A caller's assertion alone cannot cancel a committed dispatch.
  return cas(db, c, "prepared", sql`${c.noHandoff === true}`, {
    phase: "cancelled",
    reservationRef: null,
    nonceOwner: null,
  });
}
