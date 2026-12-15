import { approvalQueue, LockClass, noteRowLock, type OrderedTx, transactions } from "@stwd/db";
import { CLAIM_CONSUMER, nonClaimWriteRefused } from "@stwd/vault/src/protected-claim-core";
import { and, eq, isNotNull, or } from "drizzle-orm";

/** Stable refusal code for a non-claim writer that reached a claimed row. */
export const PROTECTED_CLAIM_OWNED = "PROTECTED_CLAIM_OWNED";

/**
 * Durable proposal identity of a consumed protected claim: a linked
 * approval_queue row that carries a review digest (or the claim consumer
 * mark) and a consumption time. consumed_at is never reset, so this stays
 * true for the life of the row. Current agent posture and the pending queue
 * are deliberately not consulted: both change after the claim is spent.
 */
export async function isConsumedProtectedProposal(
  tx: Pick<OrderedTx, "select">,
  agentId: string,
  txId: string,
): Promise<boolean> {
  const [claimed] = await tx
    .select({ id: approvalQueue.id })
    .from(approvalQueue)
    .where(
      and(
        eq(approvalQueue.txId, txId),
        eq(approvalQueue.agentId, agentId),
        isNotNull(approvalQueue.consumedAt),
        or(isNotNull(approvalQueue.reviewDigest), eq(approvalQueue.consumedBy, CLAIM_CONSUMER)),
      ),
    )
    .limit(1);
  return claimed !== undefined;
}

/**
 * The single write guard for every writer outside the protected claim family
 * (the deciding vote, its finalizer, the receipt poller and the effects-only
 * accounting helper). A claimed protected row has exactly that one family of
 * writers; status, hash and payload changes from anywhere else are refused.
 *
 * Race: the deciding vote locks the linked transaction row FOR UPDATE and
 * marks the queue consumed in that same transaction. This guard takes the
 * same row lock first and reads the queue in a SECOND statement, so at READ
 * COMMITTED it either runs wholly before the claim (the claim then observes
 * this writer's committed row) or observes the committed consumption. An
 * anti-join inside the locking statement could have snapshotted the queue
 * before the claimant committed.
 *
 * Lock order: the linked transaction row (class 8) is the only lock taken
 * and is declared to the order checker. Callers take it before their audit
 * append (class 10), the same order the deciding vote uses, and it is the
 * lock their own UPDATE of that row needs anyway. The queue read does not
 * lock.
 *
 * Returns the live locked row: callers derive every write from it, never
 * from a snapshot read before the lock.
 */
export async function lockRowForNonClaimWrite(
  tx: Pick<OrderedTx, "select">,
  agentId: string,
  txId: string,
): Promise<{ row: typeof transactions.$inferSelect | undefined; claimOwned: boolean }> {
  noteRowLock(tx, LockClass.linkedTransaction, `transaction:${txId}`);
  const [row] = await tx
    .select()
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .for("update");
  if (!row) return { row: undefined, claimOwned: false };
  return {
    row,
    claimOwned: nonClaimWriteRefused(await isConsumedProtectedProposal(tx, agentId, txId)),
  };
}
