import { and, eq, inArray, type SQL, sql } from "drizzle-orm";
import type { Database } from "./client";
import type { PGLiteDb } from "./pglite";
import {
  agents,
  spendAttempts as attempts,
  evmWalletNonceInflight as inflight,
  tenants,
  transactions,
} from "./schema";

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
        | "tx_mismatch"
        | "nonce_taken"
        | "nonce_unavailable";
      row: Attempt;
    }
  | { status: "missing"; row: null };

// PostgreSQL rejects NUL; UTF-8 encoding replaces lone surrogates. In
// Unicode mode a valid surrogate pair is one code point outside this range.
const malformed = (id: unknown) =>
  typeof id !== "string" || id.includes("\0") || /[\uD800-\uDFFF]/u.test(id);
const bytes = (id: string) => new TextEncoder().encode(id).byteLength;
const text = (id: unknown): id is string => !malformed(id) && !!(id as string).trim();
const int4 = (n: unknown, min: number) =>
  Number.isSafeInteger(n) && (n as number) >= min && (n as number) <= 2147483647;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/**
 * Writers copy their command synchronously on entry and never read the
 * caller's objects again, so mutation after invocation cannot change what is
 * validated, written or classified. Identity text that SQL would reject or
 * rewrite (NUL, lone surrogates, blank) is refused before any statement.
 */
function snapshot<C extends Omit<Command<Attempt["phase"]>, "expectedPhase">>(input: C) {
  const c = { ...input };
  const sane =
    text(c.tenantId) &&
    bytes(c.tenantId) <= 64 &&
    typeof c.attemptId === "string" &&
    uuid.test(c.attemptId) &&
    text(c.actor) &&
    int4(c.expectedVersion, 0) &&
    Object.values(c).every((v) => typeof v !== "string" || !malformed(v));
  return sane ? c : null;
}
// A fresh object per refusal: callers may mutate results, and a frozen shared
// constant would turn such a mutation into a TypeError in strict mode.
const refused = () => ({ status: "conflict", reason: "evidence", row: null }) as const;

// Use a tenant-scoped READ COMMITTED handle. A separate statement sees the
// committed winner after a lock wait. Never hand off until the outer commit;
// only commitDispatch's own 'won' result grants that right, never row.dispatchOwner.
async function cas<P extends "admitted" | "prepared" | "dispatch_committed" | "acknowledged">(
  db: WriterDb,
  c: Command<P>,
  source: P | readonly P[],
  evidence: SQL,
  patch: Partial<Omit<Attempt, "ackObservedAt" | "receiptObservedAt">> & {
    ackObservedAt?: SQL;
    receiptObservedAt?: SQL;
  },
): Promise<CasResult> {
  const sources: readonly Attempt["phase"][] = typeof source === "string" ? [source] : source;
  const identity = and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId));
  const [won] = await db
    .update(attempts)
    .set({ ...patch, lastActor: c.actor, version: sql`${attempts.version} + 1` })
    .where(
      and(
        identity,
        // Keep the phase fence independent of the temporary B1 version pin.
        sources.length === 1 ? eq(attempts.phase, sources[0]!) : inArray(attempts.phase, sources),
        eq(attempts.version, c.expectedVersion),
        sql`${sources.includes(c.expectedPhase) && !!c.actor.trim()}`,
        evidence,
      ),
    )
    .returning();
  if (won) return { status: "won", row: won };
  const [row] = await db.select().from(attempts).where(identity);
  if (!row) return { status: "missing", row: null };
  // Classify the fresh snapshot, not the history of competing commands.
  const reason =
    sources.includes(row.phase) && row.version === c.expectedVersion ? "evidence" : "stale";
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
type Identity = Pick<Command<Attempt["phase"]>, "tenantId" | "attemptId">;
async function lock(db: WriterDb, c: Identity) {
  await lockTenant(db, c);
  return lockAttempt(db, c);
}
async function lockTenant(db: WriterDb, c: Identity) {
  await db
    .select({ id: tenants.id })
    .from(tenants)
    .where(eq(tenants.id, c.tenantId))
    .for("key share");
}
async function lockAttempt(db: WriterDb, c: Identity) {
  const [row] = await db
    .select()
    .from(attempts)
    .where(and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId)))
    .for("update");
  return row;
}

// Call only AFTER locking the transaction FOR UPDATE. At READ COMMITTED
// this separate statement sees a T1 that committed during the lock wait.
// Never lock the attempt in reverse order. Even cancelled links are final.
export async function hasSpendAttemptLink(
  db: Pick<WriterDb, "select">,
  tenantId: string,
  agentId: string,
  txId: string,
) {
  const [link] = await db
    .select({ txId: attempts.txId })
    .from(attempts)
    .where(
      and(eq(attempts.tenantId, tenantId), eq(attempts.agentId, agentId), eq(attempts.txId, txId)),
    );
  return !!link;
}

// The FK compares the allocator-minted attempt_id with nonce_owner (= id).
// Never set provenance here: even if the provisional UPDATE finds a legacy or
// foreign allocation the FK rejects it and the savepoint undoes that UPDATE.
// A competing live binding hits the partial unique index before the FK.
export async function prepare(
  db: AtomicDb,
  input: Command<"admitted"> &
    Allocation & {
      agentId?: string;
      txId?: string;
      reservationRef: string;
      signedHash: string;
      noHandoff: boolean;
    },
): Promise<AttemptResult> {
  const c = snapshot(input);
  if (!c) return refused();
  let link: { agentId: string; txId: string } | undefined;
  if (c.agentId !== undefined || c.txId !== undefined) {
    if (
      !text(c.agentId) ||
      [...c.agentId].length > 64 ||
      !text(c.txId) ||
      [...c.txId].length > 64 ||
      !text(c.signedHash)
    )
      return refused();
    link = { agentId: c.agentId, txId: c.txId };
  }
  const lost = new Error("rollback provisional allocation");
  let rejected: CasResult | undefined;
  try {
    return await db.transaction(async (tx): Promise<CasResult> => {
      await lockTenant(tx, c);
      // Match deletion's class 7 -> 8 -> 9 order. Otherwise the agent FK
      // would first request KEY SHARE after locking the transaction.
      let target: { hash: string | null; chainId: number } | undefined;
      if (link) {
        const [agent] = await tx
          .select({ id: agents.id })
          .from(agents)
          .where(and(eq(agents.tenantId, c.tenantId), eq(agents.id, link.agentId)))
          .for("key share");
        if (agent)
          [target] = await tx
            .select({ hash: transactions.txHash, chainId: transactions.chainId })
            .from(transactions)
            .where(and(eq(transactions.agentId, link.agentId), eq(transactions.id, link.txId)))
            .for("update", { of: transactions });
      }
      const row = await lockAttempt(tx, c);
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
      if (
        link &&
        row.phase === "admitted" &&
        row.version === c.expectedVersion &&
        (!target ||
          target.hash !== c.signedHash ||
          target.chainId !== c.chainId ||
          (await hasSpendAttemptLink(tx, c.tenantId, link.agentId, link.txId)))
      )
        return { status: "conflict", reason: "tx_mismatch", row };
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
          ...link,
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

export async function commitDispatch(
  db: WriterDb,
  input: Command<"prepared"> & { signedHash: string },
): Promise<AttemptResult> {
  const c = snapshot(input);
  if (!c) return refused();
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

export async function cancelPrepared(
  db: AtomicDb,
  input: Command<"prepared"> & { noHandoff: boolean },
): Promise<AttemptResult> {
  const c = snapshot(input);
  if (!c) return refused();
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

function constraintOf(error: unknown) {
  const cause = (
    error as { cause?: { code?: string; constraint_name?: string; constraint?: string } }
  ).cause;
  return { code: cause?.code, name: cause?.constraint_name ?? cause?.constraint };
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
  const copy = snapshot(input);
  if (!copy || !text(copy.lineageHash)) return refused();
  const c = { ...copy, expectedPhase: "dispatch_committed" as const };
  // Byte bounds match 0138 and keep even multibyte IDs below btree limits.
  const valid =
    !!c.ackKey.trim() && !!c.provider.trim() && bytes(c.ackKey) <= 256 && bytes(c.provider) <= 64;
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

export type ReceiptEvidence = {
  /** Opaque receipt event identity, unique within the tenant. */
  eventKey: string;
  blockNumber: number;
  blockHash: string;
  /** Confirmations observed for this receipt, at least 1. */
  depth: number;
  status: "success" | "reverted";
};
export type ReceiptResult =
  | CasResult
  | {
      status: "conflict";
      reason: "insufficient_depth" | "receipt_conflict" | "already_reconciled";
      row: Attempt;
    }
  | { status: "conflict"; reason: "evidence"; row: null };

/**
 * T5: a matching receipt at the required depth settles a dispatched attempt
 * (dispatch_committed or acknowledged) as confirmed or reverted. Only the
 * original lineage (signed_hash) is accepted until T6 exists. No receipt is
 * not evidence, and this writer never charges, mints a permit, re-dispatches,
 * releases the nonce or emits accounting, sponsorship, audit or webhook events.
 * Settled rows are absorbing. On the fresh row an exact duplicate (event key,
 * block, outcome and lineage; depth may have grown) is `already_reconciled`
 * with the winner; any other receipt there is `receipt_conflict`.
 */
export async function reconcileReceipt(
  db: AtomicDb,
  input: Omit<Command<"dispatch_committed">, "expectedPhase"> & {
    lineageHash: string;
    receipt: ReceiptEvidence;
    requiredDepth: number;
  },
): Promise<ReceiptResult> {
  // Copy the command and its all-primitive receipt before anything else.
  const copy = snapshot(input);
  const r: ReceiptEvidence = { ...input.receipt };
  if (!copy || !text(copy.lineageHash) || malformed(r.eventKey) || malformed(r.blockHash))
    return refused();
  const c = { ...copy, receipt: r, expectedPhase: "dispatch_committed" as const };
  const settled = r.status === "success" ? "confirmed" : "reverted";
  // Bounds match 0139 and int4/bigint. A rejected value never reaches SQL:
  // invalid input is classified against the locked row without an UPDATE.
  const valid =
    (r.status === "success" || r.status === "reverted") &&
    !!r.eventKey.trim() &&
    bytes(r.eventKey) <= 256 &&
    !!r.blockHash.trim() &&
    bytes(r.blockHash) <= 128 &&
    Number.isSafeInteger(r.blockNumber) &&
    r.blockNumber >= 0 &&
    int4(r.depth, 1) &&
    int4(c.requiredDepth, 1);
  // Identity is compared in SQL (key, block height and hash, outcome, hash
  // lineage), never depth. Invalid input is never a duplicate.
  const classify = async (
    handle: Pick<WriterDb, "select">,
    row: Attempt,
    fallback: ReceiptResult & { status: "conflict" },
  ): Promise<ReceiptResult> => {
    if (row.phase !== "confirmed" && row.phase !== "reverted") return fallback;
    const [same] = valid
      ? await handle
          .select({ id: attempts.id })
          .from(attempts)
          .where(
            and(
              eq(attempts.tenantId, c.tenantId),
              eq(attempts.id, c.attemptId),
              eq(attempts.phase, settled),
              eq(attempts.receiptStatus, r.status),
              eq(attempts.receiptEventKey, r.eventKey),
              eq(attempts.receiptBlockNumber, r.blockNumber),
              eq(attempts.receiptBlockHash, r.blockHash),
              eq(attempts.signedHash, c.lineageHash),
            ),
          )
      : [];
    return { status: "conflict", reason: same ? "already_reconciled" : "receipt_conflict", row };
  };
  try {
    return await db.transaction(async (tx): Promise<ReceiptResult> => {
      const locked = await lock(tx, c);
      if (!locked) return { status: "missing", row: null };
      if (!valid) {
        const open =
          (locked.phase === "dispatch_committed" || locked.phase === "acknowledged") &&
          locked.version === c.expectedVersion;
        return classify(tx, locked, {
          status: "conflict",
          reason: open ? "evidence" : "stale",
          row: locked,
        });
      }
      const result = await cas(
        tx,
        c,
        ["dispatch_committed", "acknowledged"],
        // Depth stays in SQL so the replay can perturb this guard alone.
        sql`${attempts.signedHash} = ${c.lineageHash} AND ${r.depth}::integer >= ${c.requiredDepth}::integer`,
        {
          phase: settled,
          receiptEventKey: r.eventKey,
          receiptBlockNumber: r.blockNumber,
          receiptBlockHash: r.blockHash,
          receiptDepth: r.depth,
          receiptStatus: r.status,
          receiptObservedAt: sql`clock_timestamp()`,
        },
      );
      if (result.status !== "conflict") return result;
      if (result.reason !== "evidence") return classify(tx, result.row, result);
      const reason =
        result.row.signedHash !== c.lineageHash
          ? "hash_unknown"
          : r.depth < c.requiredDepth
            ? "insufficient_depth"
            : "evidence";
      return { ...result, reason };
    });
  } catch (error) {
    // The savepoint is rolled back. Re-read and return only the caller's row.
    // The settled freeze stays an exception: the phase fence must keep it unreachable.
    const { code, name } = constraintOf(error);
    if (!(code === "23505" && name === "spend_attempt_receipt_key")) throw error;
    const [row] = await db
      .select()
      .from(attempts)
      .where(and(eq(attempts.tenantId, c.tenantId), eq(attempts.id, c.attemptId)));
    if (!row) return { status: "missing", row: null };
    return classify(db, row, { status: "conflict", reason: "receipt_conflict", row });
  }
}
