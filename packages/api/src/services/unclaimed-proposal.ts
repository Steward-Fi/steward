import { approvalQueue, type OrderedTx, transactions } from "@stwd/db";
import { canCloseUnclaimed } from "@stwd/vault/src/protected-claim-core";
import { and, eq, isNotNull, isNull, or } from "drizzle-orm";

/** Take the linked row before inspecting the queue in a SECOND statement:
 * at READ COMMITTED an anti-join in the locking statement could have taken
 * its snapshot before the claimant committed while this writer waited. */
export async function lockUnclaimedProposal(
  tx: Pick<OrderedTx, "select">,
  tenantId: string,
  agentId: string,
  txId: string,
  allowApproved = false,
) {
  const [row] = await tx
    .select({ status: transactions.status })
    .from(transactions)
    .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
    .for("update");
  if (row?.status !== "pending" && !(allowApproved && row?.status === "approved")) return false;
  const [spent] = await tx
    .select({ id: approvalQueue.id })
    .from(approvalQueue)
    .where(
      and(
        eq(approvalQueue.txId, txId),
        eq(approvalQueue.agentId, agentId),
        eq(approvalQueue.approvalKind, "transaction"),
        or(eq(approvalQueue.tenantId, tenantId), isNull(approvalQueue.tenantId)),
        isNotNull(approvalQueue.consumedAt),
      ),
    )
    .limit(1);
  return canCloseUnclaimed(row.status, spent !== undefined, allowApproved);
}
