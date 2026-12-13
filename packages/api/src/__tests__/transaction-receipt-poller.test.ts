import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const apiRoot = join(import.meta.dir, "..");
const pollerSource = readFileSync(
  join(apiRoot, "services", "transaction-receipt-poller.ts"),
  "utf8",
);
const apiIndexSource = readFileSync(join(apiRoot, "index.ts"), "utf8");

describe("transaction receipt poller", () => {
  it("classifies receipts only after the configured confirmation threshold", () => {
    const classifyStart = pollerSource.indexOf("export function classifyReceiptLifecycle");
    const classifyBody = pollerSource.slice(
      classifyStart,
      pollerSource.indexOf("function actionReferenceId"),
    );
    expect(classifyStart).toBeGreaterThanOrEqual(0);
    expect(classifyBody).toContain("confirmations < minConfirmations");
    expect(classifyBody).toContain('"transaction.confirmed"');
    expect(classifyBody).toContain('"transaction.execution_reverted"');
  });

  it("reconciles broadcast and outcome_unknown transactions only by deterministic hash", () => {
    expect(pollerSource).toContain(
      'inArray(transactions.status, ["broadcast", "outcome_unknown"])',
    );
    expect(pollerSource).toContain("isNotNull(transactions.txHash)");
    expect(pollerSource).toContain("isHexHash(row.txHash)");
    expect(pollerSource).toContain(
      "receipt.transactionHash.toLowerCase() !== row.txHash.toLowerCase()",
    );
    // Reconcile-to-broadcast is reachable only from outcome_unknown, and the
    // guarded UPDATE re-checks the polled status and exact hash on the live row.
    expect(pollerSource).toContain('if (row.status !== "outcome_unknown") return null;');
    expect(pollerSource).toContain("eq(transactions.status, row.status)");
    expect(pollerSource).toContain('systemLifecycleAudit(row, "transaction.broadcast.reconciled"');
    // Each row is its own ordered audited unit: row lock (class 8) noted
    // first, then the deferred audit chain (class 10), released at commit.
    expect(pollerSource).toContain("withOrderedAuditedTransaction(row.tenantId");
    expect(pollerSource).toContain(
      "noteRowLock(tx, LockClass.linkedTransaction, `transaction:${row.id}`)",
    );
    // Selection never waits on a row and has a total order.
    expect(pollerSource).toContain('.for("update", { of: transactions, skipLocked: true })');
    expect(pollerSource).toContain("asc(transactions.id)");
    expect(pollerSource).not.toContain("sendRawTransaction");
    expect(pollerSource).not.toContain("writeContract");
  });

  it("rotates durable polling batches instead of pinning the oldest missing receipt", () => {
    expect(pollerSource).toContain("statement_timestamp()");
    expect(pollerSource).toContain("receiptPolledAt} ASC NULLS FIRST");
  });

  it("never converts receipt absence into failure or a repost", () => {
    const absenceGuard = pollerSource.slice(
      pollerSource.indexOf("if (!receipt)"),
      pollerSource.indexOf("// Without a trustworthy chain head"),
    );
    expect(absenceGuard).toContain('row.status === "outcome_unknown"');
    expect(absenceGuard).toContain('return "skipped"');
    expect(absenceGuard).not.toContain('status: "failed"');
    expect(absenceGuard).not.toContain("broadcast(");
  });

  it("does not mark transactions failed for transient RPC lookup errors", () => {
    const receiptLookup = pollerSource.slice(
      pollerSource.indexOf("try {"),
      pollerSource.indexOf("if (!receipt)"),
    );
    expect(receiptLookup).toContain("console.warn");
    expect(receiptLookup).not.toContain('status: "failed"');
    expect(receiptLookup).not.toContain("transaction.provider_error");
  });

  it("does not finalize when the chain head (current block number) is unavailable", () => {
    const blockStart = pollerSource.indexOf("let currentBlock");
    const finalizeCall = pollerSource.indexOf("await finalizeReceipt(", blockStart);
    const degradationBody = pollerSource.slice(blockStart, finalizeCall);

    expect(blockStart).toBeGreaterThanOrEqual(0);
    expect(finalizeCall).toBeGreaterThan(blockStart);
    // On getBlockNumber() failure the head is null and the cycle is skipped (no confirmations=1).
    expect(degradationBody).toContain("currentBlock = null");
    expect(degradationBody).toContain('if (currentBlock === null) return "skipped"');
    // The receipt-block fallback (confirmations forced to 1) must be gone.
    expect(degradationBody).not.toContain("receipt block as one confirmation");
  });

  it("emits transaction and user-operation lifecycle webhooks from automatic finalization", () => {
    expect(pollerSource).toContain("lifecycleNotification(");
    expect(pollerSource).toContain('"user_operation.completed"');
    expect(pollerSource).toContain('"user_operation.failed"');
    expect(pollerSource).toContain("systemLifecycleAudit(");
    // Notifications are emitted only after the row unit commits.
    expect(pollerSource).toContain("await dispatchCommitted(options, notifications)");
    expect(pollerSource).toContain("await persistLifecycleIntents(options, tx, terminal)");
  });

  it("starts and stops the scheduler from the long-lived API runtime", () => {
    expect(apiIndexSource).toContain("import { startTransactionReceiptPollingScheduler }");
    expect(apiIndexSource).toContain(
      "cancelTransactionReceiptPolling = startTransactionReceiptPollingScheduler()",
    );
    expect(apiIndexSource).toContain(
      "if (cancelTransactionReceiptPolling) cancelTransactionReceiptPolling()",
    );
  });

  it("defaults Ethereum L1 mainnet to 12 confirmations unless explicitly overridden (SEC-152)", async () => {
    const { minConfirmationsForChain } = await import("../services/transaction-receipt-poller");
    // Mainnet L1 is reorg-unsafe at 1 confirmation — the per-chain default applies.
    expect(minConfirmationsForChain(1)).toBe(12);
    // Other chains keep the global fallback.
    expect(minConfirmationsForChain(84532)).toBe(1);
    expect(minConfirmationsForChain(8453)).toBe(1);
    // An explicit operator override always wins, on every chain.
    expect(minConfirmationsForChain(1, 6)).toBe(6);
    expect(minConfirmationsForChain(8453, 3)).toBe(3);
  });
});
