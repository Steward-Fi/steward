import {
  type AppendRequiredAudit,
  hasTenantTransactionDatabase,
  LockClass,
  noteRowLock,
  runInLockOrderScope,
  withOrderedAuditedTransaction,
} from "@stwd/db";
import { redactedThrownDiagnostics, toCaip2 } from "@stwd/shared";
import { and, asc, eq, inArray, isNotNull, not, type SQL, sql } from "drizzle-orm";
import { createPublicClient, http, type TransactionReceipt } from "viem";
import { agents, db, transactions } from "./context";
import { resolveRuntimeChainId, runtimeCustodyValue } from "./custody-runtime";
import { internalJobTenantIds, runInternalJobForTenant } from "./tenant-job";
import { enqueueWebhookDurablyWithinTx } from "./webhook-dispatch";

const DEFAULT_RECEIPT_POLL_INTERVAL_MS = 60_000;
const DEFAULT_RECEIPT_POLL_BATCH_SIZE = 50;
const DEFAULT_MIN_CONFIRMATIONS = 1;
// SEC-152: 1-block finality is reorg-unsafe for high-value mainnet flows. When
// the operator has not set STEWARD_TRANSACTION_RECEIPT_CONFIRMATIONS, these
// per-chain defaults apply (Ethereum L1 mainnet waits 12); everything else
// falls back to DEFAULT_MIN_CONFIRMATIONS. An explicit env value always wins.
const DEFAULT_MIN_CONFIRMATIONS_BY_CHAIN: Record<number, number> = {
  1: 12, // Ethereum L1 mainnet
};
const DEFAULT_STILL_PENDING_AFTER_MS = 10 * 60_000;
const DEFAULT_STILL_PENDING_INTERVAL_MS = 10 * 60_000;
// A provider that keeps answering with an unclassified receipt status never
// proves an outcome, so the row stays pollable. Escalate to operators once it
// has persisted this long or this many times, at most once per window.
export const MALFORMED_RECEIPT_ESCALATE_AFTER_COUNT = 5;
export const MALFORMED_RECEIPT_ESCALATE_AFTER_MS = 30 * 60_000;
export const MALFORMED_RECEIPT_ESCALATION_INTERVAL_MS = 60 * 60_000;
const RECEIPT_POLL_JOB = "transaction-receipt-poll";

const EVM_CHAIN_RPCS: Record<number, string> = {
  1: "https://eth.llamarpc.com",
  56: "https://bsc-dataseed.binance.org",
  97: "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  100: "https://rpc.gnosischain.com",
  137: "https://polygon-rpc.com",
  8453: "https://mainnet.base.org",
  42161: "https://arb1.arbitrum.io/rpc",
  84532: "https://sepolia.base.org",
};

type PollableTransaction = typeof transactions.$inferSelect & { tenantId: string };
type TransactionLifecycleEventType =
  | "transaction.broadcasted"
  | "transaction.confirmed"
  | "transaction.execution_reverted"
  | "transaction.provider_error"
  | "transaction.still_pending";

export interface TransactionReceiptPollerOptions {
  batchSize?: number;
  minConfirmations?: number;
  stillPendingAfterMs?: number;
  stillPendingIntervalMs?: number;
  /** Dependency injection for deterministic tests; production uses a read-only viem client. */
  clientFactory?: (rpcUrl: string) => TransactionReceiptClient;
  /** Persistently unclassified receipts escalate past these thresholds. */
  malformedEscalateAfterCount?: number;
  malformedEscalateAfterMs?: number;
  malformedEscalationIntervalMs?: number;
  /** Post-commit observer of each lifecycle notification. Durability never
   * depends on it: the delivery intent is already persisted with the
   * transition (see persistLifecycleIntents), and the webhook retry worker is
   * the sender. Defaults to a no-op. */
  dispatch?: (notification: LifecycleNotification) => Promise<void>;
}

/** One lifecycle webhook; its delivery intent commits with its transition. */
export interface LifecycleNotification {
  tenantId: string;
  agentId: string;
  type: TransactionLifecycleEventType | "user_operation.completed" | "user_operation.failed";
  data: Record<string, unknown>;
  /** Deterministic per committed transition, so a retried dispatch dedupes. */
  idempotencyKey: string;
}

/** Runs one short database unit; the scheduler binds it to a tenant transaction. */
type ReceiptPollUnit = <T>(fn: () => Promise<T>) => Promise<T>;

/** A test may return a visit order for the "selected" phase; ids outside the
 * selected batch are ignored, so it can only reorder or drop rows. The
 * "row-failed" phase reports a row unit's error before the batch counts it as
 * skipped, so a test can tell a lost race from a failure. */
type ReceiptPollerSeam = (
  phase: "selected" | "lifecycle-intent" | "transition-audited" | "row-failed",
  detail: {
    tenantId: string | null;
    rowId?: string;
    /** lifecycle-intent: the event and whether its deliveries are written. */
    eventType?: string;
    stage?: "before" | "after";
    rowIds?: readonly string[];
    error?: unknown;
    options: TransactionReceiptPollerOptions;
  },
) => Promise<void | readonly string[]>;
let receiptPollerSeamForTests: ReceiptPollerSeam | null = null;

/** Test-only barrier at the poller's unit boundaries. Refused outside an
 * explicit test runtime. */
export function __setReceiptPollerSeamForTests(seam: ReceiptPollerSeam | null): void {
  if (seam !== null && process.env.NODE_ENV !== "test") {
    throw new Error("Test barriers can only be installed when NODE_ENV is test");
  }
  receiptPollerSeamForTests = seam;
}

export interface TransactionReceiptClient {
  getTransactionReceipt(input: { hash: `0x${string}` }): Promise<TransactionReceipt>;
  getBlockNumber(): Promise<bigint>;
}

type ResolvedTransactionReceiptPollerOptions = Required<
  Omit<TransactionReceiptPollerOptions, "clientFactory" | "minConfirmations" | "dispatch">
> &
  Pick<TransactionReceiptPollerOptions, "minConfirmations"> & {
    clientFactory: (rpcUrl: string) => TransactionReceiptClient;
    dispatch: (notification: LifecycleNotification) => Promise<void>;
    source: TransactionReceiptPollerOptions;
    tenantId: string | null;
    unit: ReceiptPollUnit;
  };

function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function isHexHash(value: string | null): value is `0x${string}` {
  return typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value);
}

function rpcEnvKey(chainId: number): string {
  return `STEWARD_RPC_${chainId}`;
}

export function resolveEvmReceiptRpcUrl(chainId: number): string | null {
  const chainSpecific = runtimeCustodyValue(rpcEnvKey(chainId))?.trim();
  if (chainSpecific) return chainSpecific;

  const activeChainId = parsePositiveInt(String(resolveRuntimeChainId(84532)), 84532);
  const defaultRpc = runtimeCustodyValue("RPC_URL")?.trim();
  if (defaultRpc && activeChainId === chainId) return defaultRpc;

  return EVM_CHAIN_RPCS[chainId] ?? null;
}

/**
 * Provider data is untrusted at runtime whatever its static type says. Only an
 * exact "success" or "reverted" status, with a block number, is a classified
 * receipt. Anything else proves nothing about the outcome.
 */
export function isClassifiedReceipt(receipt: unknown): receipt is TransactionReceipt {
  if (!receipt || typeof receipt !== "object") return false;
  const { status, blockNumber } = receipt as Record<string, unknown>;
  return (status === "success" || status === "reverted") && typeof blockNumber === "bigint";
}

/** An unrecognized status is never a revert: it classifies as nothing, and
 * pollOneTransaction refuses such a receipt before any transition. */
export function classifyReceiptLifecycle(
  status: unknown,
  confirmations: number,
  minConfirmations: number,
): "transaction.confirmed" | "transaction.execution_reverted" | null {
  if (confirmations < minConfirmations) return null;
  if (status === "success") return "transaction.confirmed";
  if (status === "reverted") return "transaction.execution_reverted";
  return null;
}

/** Confirmation threshold for a chain: explicit override wins, else the
 * per-chain default (SEC-152), else the global fallback. */
export function minConfirmationsForChain(chainId: number, override?: number): number {
  return override ?? DEFAULT_MIN_CONFIRMATIONS_BY_CHAIN[chainId] ?? DEFAULT_MIN_CONFIRMATIONS;
}

function actionReferenceId(payload: unknown): string | null {
  if (!payload || typeof payload !== "object") return null;
  const value = payload as Record<string, unknown>;
  const referenceId = value.referenceId ?? value.reference_id;
  return typeof referenceId === "string" && referenceId.trim() ? referenceId : null;
}

function transactionRequestPayload(row: typeof transactions.$inferSelect): Record<string, unknown> {
  return {
    to: row.toAddress,
    value: row.value,
    data: row.data ?? "0x",
    chainId: row.chainId,
    ...(row.txHash ? { transaction_hash: row.txHash } : {}),
  };
}

function userOperationEventPayload(
  agentId: string,
  row: typeof transactions.$inferSelect,
  payload: {
    txHash?: string | null;
    status: "completed" | "failed";
    error?: string;
    blockNumber?: string | number;
    confirmations?: number;
  },
): Record<string, unknown> | null {
  if (row.actionType !== "user_operation" || !row.actionPayload) return null;
  const actionPayload = row.actionPayload as Record<string, unknown>;
  const userOperationHash = actionPayload.userOperationHash;
  if (typeof userOperationHash !== "string" || !userOperationHash) return null;
  const caip2 = toCaip2(row.chainId) ?? `eip155:${row.chainId}`;
  return {
    wallet_id: agentId,
    transaction_id: row.id,
    user_operation_hash: userOperationHash,
    caip2,
    status: payload.status,
    ...(typeof actionPayload.entryPoint === "string"
      ? { entry_point: actionPayload.entryPoint }
      : {}),
    ...(typeof actionPayload.sender === "string" ? { sender: actionPayload.sender } : {}),
    ...(payload.txHash ? { transaction_hash: payload.txHash } : {}),
    ...(payload.error ? { error: payload.error } : {}),
    ...(payload.blockNumber !== undefined ? { blockNumber: payload.blockNumber } : {}),
    ...(payload.confirmations !== undefined ? { confirmations: payload.confirmations } : {}),
  };
}

function shouldEmitStillPending(
  row: PollableTransaction,
  now: Date,
  afterMs: number,
  intervalMs: number,
): boolean {
  if (now.getTime() - row.createdAt.getTime() < afterMs) return false;
  const polling =
    row.actionPayload?.lifecyclePolling && typeof row.actionPayload.lifecyclePolling === "object"
      ? (row.actionPayload.lifecyclePolling as Record<string, unknown>)
      : {};
  const lastStillPendingAt = polling.lastStillPendingAt;
  if (typeof lastStillPendingAt !== "string") return true;
  const parsed = Date.parse(lastStillPendingAt);
  return !Number.isFinite(parsed) || now.getTime() - parsed >= intervalMs;
}

function lifecycleNotification(
  row: PollableTransaction,
  type: TransactionLifecycleEventType,
  idempotencyKey: string,
  payload: {
    status?: string;
    error?: string;
    blockNumber?: string | number;
    confirmations?: number;
    transactionRequest?: Record<string, unknown> | null;
    extra?: Record<string, unknown>;
  },
): LifecycleNotification {
  const caip2 = toCaip2(row.chainId) ?? `eip155:${row.chainId}`;
  return {
    tenantId: row.tenantId,
    agentId: row.agentId,
    type,
    idempotencyKey,
    data: {
      txId: row.id,
      wallet_id: row.agentId,
      transaction_id: row.id,
      ...(row.txHash ? { txHash: row.txHash, transaction_hash: row.txHash } : {}),
      chainId: row.chainId,
      caip2,
      ...(payload.status ? { status: payload.status } : {}),
      ...(payload.error ? { error: payload.error } : {}),
      ...(payload.blockNumber !== undefined ? { blockNumber: payload.blockNumber } : {}),
      ...(payload.confirmations !== undefined ? { confirmations: payload.confirmations } : {}),
      ...(actionReferenceId(row.actionPayload)
        ? { reference_id: actionReferenceId(row.actionPayload) }
        : {}),
      ...(payload.transactionRequest ? { transaction_request: payload.transactionRequest } : {}),
      ...(payload.extra ?? {}),
    },
  };
}

function systemLifecycleAudit(
  row: PollableTransaction,
  action: string,
  metadata: Record<string, unknown>,
) {
  return {
    tenantId: row.tenantId,
    actorType: "system" as const,
    actorId: "transaction-receipt-poller",
    action,
    resourceType: "transaction",
    resourceId: row.id,
    metadata,
  };
}

/**
 * Report notifications for a transition that has already committed. Their
 * delivery rows were written in the same unit, so an observer failure (or a
 * crash right here) loses nothing and never fails the batch.
 */
async function dispatchCommitted(
  options: ResolvedTransactionReceiptPollerOptions,
  notifications: LifecycleNotification[],
): Promise<void> {
  for (const notification of notifications) {
    try {
      await options.dispatch(notification);
    } catch (error) {
      console.warn(
        `[tx-poller] Lifecycle notification failed for ${notification.data.transaction_id}`,
        redactedThrownDiagnostics(error),
      );
    }
  }
}

/**
 * Merge only the poller-owned lifecyclePolling key into the LIVE column. The
 * payload read before the RPC is stale: accounting may have claimed or
 * completed its effect meanwhile without changing status or hash, and writing
 * the snapshot back would undo it.
 */
function mergeLivePollingMetadata(metadata: Record<string, unknown>): SQL {
  const live = sql`coalesce(${transactions.actionPayload}, '{}'::jsonb)`;
  const polling = sql`case when jsonb_typeof(${transactions.actionPayload}->'lifecyclePolling') = 'object' then ${transactions.actionPayload}->'lifecyclePolling' else '{}'::jsonb end`;
  return sql`jsonb_set(${live}, '{lifecyclePolling}', ${polling} || ${JSON.stringify(metadata)}::jsonb, true)`;
}

/** True only while the live row still holds a protected reservation. */
const liveReservationHeld = sql`coalesce(${transactions.actionPayload}->'protectedSpendReservation'->>'state' = 'held', false)`;

/**
 * Apply one receipt transition to the live row. A protected claim holds its
 * spend reservation until the outcome is known; a classified receipt for the
 * exact hash proves the value left custody (or was mined and reverted), so a
 * still-held reservation is settled in the same guarded UPDATE. Both the merge
 * and the held predicate read the current row version (PostgreSQL re-evaluates
 * a concurrently updated row before writing it), so the settled bit and the
 * audit derive from the fresh value, not the pre-RPC snapshot.
 *
 * Lock order: each unit locks exactly one linked transaction row (class 8).
 * The unit may then take class 9 webhook config key shares and insert
 * delivery rows (the outbox, see persistLifecycleIntents). The audit chain
 * lock (class 10) is deferred so it follows both, never precedes them, and
 * every lock is released when that unit commits (see runRowUnit).
 */
async function transitionPolledRow(
  tx: typeof db,
  row: PollableTransaction,
  set: { status: "broadcast" | "confirmed" | "failed"; confirmedAt?: Date | null },
  polling: Record<string, unknown>,
): Promise<{ transitioned: typeof transactions.$inferSelect; reservationSettled: boolean } | null> {
  const guard = and(
    eq(transactions.id, row.id),
    eq(transactions.agentId, row.agentId),
    eq(transactions.status, row.status),
    sql`${transactions.txHash} = ${row.txHash}`,
  );
  const merged = mergeLivePollingMetadata(polling);
  const [settled] = await tx
    .update(transactions)
    .set({
      ...set,
      actionPayload: sql`jsonb_set(${merged}, '{protectedSpendReservation,state}', '"settled"'::jsonb, false)`,
    })
    .where(and(guard, liveReservationHeld))
    .returning();
  if (settled) return { transitioned: settled, reservationSettled: true };
  const [plain] = await tx
    .update(transactions)
    .set({ ...set, actionPayload: merged })
    .where(and(guard, not(liveReservationHeld)))
    .returning();
  return plain ? { transitioned: plain, reservationSettled: false } : null;
}

const POLLER_SELECTION = {
  id: transactions.id,
  executionRef: transactions.executionRef,
  agentId: transactions.agentId,
  tenantId: agents.tenantId,
  status: transactions.status,
  toAddress: transactions.toAddress,
  value: transactions.value,
  data: transactions.data,
  chainId: transactions.chainId,
  txHash: transactions.txHash,
  actionType: transactions.actionType,
  actionPayload: transactions.actionPayload,
  signedArtifactEvidence: transactions.signedArtifactEvidence,
  signedArtifactEvidenceDigest: transactions.signedArtifactEvidenceDigest,
  executionPayloadDigest: transactions.executionPayloadDigest,
  executionPolicyRevisionHash: transactions.executionPolicyRevisionHash,
  executionBackend: transactions.executionBackend,
  executionBackendIdentityDigest: transactions.executionBackendIdentityDigest,
  policyResults: transactions.policyResults,
  createdAt: transactions.createdAt,
  signedAt: transactions.signedAt,
  confirmedAt: transactions.confirmedAt,
  receiptPolledAt: transactions.receiptPolledAt,
};

/**
 * One short audited unit for one linked transaction: the guarded row write
 * first (class 8), then the outbox's config key shares and delivery inserts
 * (class 9), then the audit chain (class 10), all released at commit. No unit
 * ever holds one transaction row while waiting on another, so concurrent
 * pollers cannot deadlock
 * whatever order they visit rows in. Notifications are returned, not sent:
 * the caller emits them only after this unit commits.
 */
function runRowUnit<T>(
  options: ResolvedTransactionReceiptPollerOptions,
  row: PollableTransaction,
  fn: (tx: typeof db, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  return options.unit(() =>
    withOrderedAuditedTransaction(row.tenantId, async (rawTx, appendRequiredAudit) => {
      const tx = rawTx as typeof db;
      noteRowLock(tx, LockClass.linkedTransaction, `transaction:${row.id}`);
      const result = await fn(tx, appendRequiredAudit);
      await receiptPollerSeamForTests?.("transition-audited", {
        tenantId: options.tenantId,
        rowId: row.id,
        options: options.source,
      });
      return result;
    }),
  );
}

/**
 * Durable delivery intent, written in the row unit AFTER the guarded row write
 * (class 8) and BEFORE the first audit append (class 10), so the transition,
 * its audit and its pending webhook deliveries commit or roll back together.
 * A crash after commit leaves pending, due rows for the webhook retry worker.
 *
 * Locks taken here are class 9 (child rows), the same slot the intent
 * finalization outbox uses: a plain read of the tenant's enabled webhook
 * configs and delivery INSERTs whose FK takes a key-share lock on the config
 * row. The config row is never written here: a legacy plaintext secret is
 * sealed into the delivery snapshot only, so two pollers can never wait on
 * each other's config upgrade (key share does not conflict with key share).
 * No advisory or other class lock is taken. Webhook config routes lock a
 * config row and then the audit chain (9 then 10), so this order cannot
 * invert theirs.
 *
 * Delivery ids are deterministic in (config, event type, transition key) and
 * the insert tolerates a conflict on that key, so a replayed transition never
 * adds a second row. Only a config whose stored secret is permanently
 * unusable is skipped, with a warning and before any SQL for it. Any other
 * failure (lock timeout, deadlock, serialization, FK, unknown) propagates:
 * the whole row unit rolls back with no transition and no audit, and the row
 * stays pollable for the next batch, so a transient fault never commits a
 * transition without its delivery intent.
 */
async function persistLifecycleIntents(
  options: ResolvedTransactionReceiptPollerOptions,
  tx: typeof db,
  notifications: readonly LifecycleNotification[],
): Promise<void> {
  if (notifications.length === 0) return;
  noteRowLock(tx, LockClass.childRows);
  for (const notification of notifications) {
    const seam = (stage: "before" | "after") =>
      receiptPollerSeamForTests?.("lifecycle-intent", {
        tenantId: notification.tenantId,
        rowId: String(notification.data.transaction_id),
        eventType: notification.type,
        stage,
        options: options.source,
      });
    await seam("before");
    await enqueueWebhookDurablyWithinTx(
      tx,
      notification.tenantId,
      notification.agentId,
      notification.type,
      notification.data,
      notification.idempotencyKey,
      {
        idempotent: true,
        onConfigFailure: (configId, error) => {
          console.warn(
            `[tx-poller] Lifecycle delivery intent skipped for webhook ${configId} on ${notification.data.transaction_id}`,
            redactedThrownDiagnostics(error),
          );
        },
      },
    );
    await seam("after");
  }
}

function pollingRecord(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== "object") return {};
  const polling = (payload as Record<string, unknown>).lifecyclePolling;
  return polling && typeof polling === "object" && !Array.isArray(polling)
    ? (polling as Record<string, unknown>)
    : {};
}

function exactRowGuard(row: PollableTransaction) {
  return and(
    eq(transactions.id, row.id),
    eq(transactions.agentId, row.agentId),
    eq(transactions.status, row.status),
    sql`${transactions.txHash} = ${row.txHash}`,
  );
}

/** The later of a stored ISO timestamp and `now`, so a delayed observation
 * never moves a poller timestamp backwards. */
function latestIso(stored: unknown, now: Date): string {
  const parsed = typeof stored === "string" ? Date.parse(stored) : Number.NaN;
  return Number.isFinite(parsed) && parsed > now.getTime()
    ? new Date(parsed).toISOString()
    : now.toISOString();
}

/**
 * Emit the throttled still-pending reminder. The pre-RPC snapshot is only a
 * hint: two schedulers can both read a due row, so the decision is re-made on
 * the LIVE row under its lock (exact id, agent, status and hash). The loser,
 * and any response older than the live reminder, emits nothing, and the
 * stored timestamps only ever move forward.
 */
async function markStillPending(
  row: PollableTransaction,
  now: Date,
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<boolean> {
  const notification = await runRowUnit(options, row, async (tx, appendRequiredAudit) => {
    const [live] = await tx
      .select({ actionPayload: transactions.actionPayload })
      .from(transactions)
      .where(exactRowGuard(row))
      .for("update");
    if (!live) return null;
    if (
      !shouldEmitStillPending(
        { ...row, actionPayload: live.actionPayload },
        now,
        options.stillPendingAfterMs,
        options.stillPendingIntervalMs,
      )
    ) {
      return null;
    }
    const polling = pollingRecord(live.actionPayload);
    const [updated] = await tx
      .update(transactions)
      .set({
        actionPayload: mergeLivePollingMetadata({
          lastCheckedAt: latestIso(polling.lastCheckedAt, now),
          lastStillPendingAt: latestIso(polling.lastStillPendingAt, now),
        }),
      })
      .where(exactRowGuard(row))
      .returning();
    if (!updated) return null;
    const pending = lifecycleNotification(
      { ...row, actionPayload: updated.actionPayload },
      "transaction.still_pending",
      `tx-poller:${row.id}:still_pending:${now.toISOString()}`,
      { status: "broadcast", transactionRequest: transactionRequestPayload(row) },
    );
    await persistLifecycleIntents(options, tx, [pending]);
    await appendRequiredAudit(
      systemLifecycleAudit(row, "transaction.still_pending", {
        txHash: row.txHash,
        status: "broadcast",
        chainId: row.chainId,
      }),
    );
    return pending;
  });
  if (!notification) return false;
  await dispatchCommitted(options, [notification]);
  return true;
}

/**
 * Record a receipt whose status proves nothing, and escalate to operators once
 * it persists past a count or age threshold, at most once per window. Never
 * changes status, settles, releases or fails the row.
 */
async function noteUnclassifiedReceipt(
  row: PollableTransaction,
  now: Date,
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<void> {
  const notification = await runRowUnit(options, row, async (tx, appendRequiredAudit) => {
    const [live] = await tx
      .select({ actionPayload: transactions.actionPayload })
      .from(transactions)
      .where(exactRowGuard(row))
      .for("update");
    if (!live) return null;
    const polling = pollingRecord(live.actionPayload);
    const previousCount =
      typeof polling.malformedReceiptCount === "number" &&
      Number.isSafeInteger(polling.malformedReceiptCount) &&
      polling.malformedReceiptCount > 0
        ? polling.malformedReceiptCount
        : 0;
    const count = previousCount + 1;
    const parsedFirst =
      typeof polling.malformedReceiptFirstSeenAt === "string"
        ? Date.parse(polling.malformedReceiptFirstSeenAt)
        : Number.NaN;
    const firstSeen = Number.isFinite(parsedFirst) ? new Date(parsedFirst) : now;
    const parsedLast =
      typeof polling.malformedReceiptEscalatedAt === "string"
        ? Date.parse(polling.malformedReceiptEscalatedAt)
        : Number.NaN;
    const persistent =
      count >= options.malformedEscalateAfterCount ||
      now.getTime() - firstSeen.getTime() >= options.malformedEscalateAfterMs;
    const windowOpen =
      !Number.isFinite(parsedLast) ||
      now.getTime() - parsedLast >= options.malformedEscalationIntervalMs;
    const escalate = persistent && windowOpen;
    // Bind the observation to the exact hash, but never attach a legacy
    // success/block pair to a new hash. Only a previously classified receipt
    // for this same hash can still prove a recorded outcome after this alert.
    const [observed] = await tx
      .update(transactions)
      .set({
        actionPayload: mergeLivePollingMetadata({
          lastCheckedAt: latestIso(polling.lastCheckedAt, now),
          receiptHash: row.txHash,
          ...(polling.receiptHash === row.txHash ? {} : { receiptStatus: null, blockNumber: null }),
          malformedReceiptCount: count,
          malformedReceiptFirstSeenAt: firstSeen.toISOString(),
          malformedReceiptLastSeenAt: now.toISOString(),
          ...(escalate ? { malformedReceiptEscalatedAt: now.toISOString() } : {}),
        }),
      })
      .where(exactRowGuard(row))
      .returning({ id: transactions.id });
    if (!observed || !escalate) return null;
    const evidence = {
      receiptHash: row.txHash,
      reason: "unclassified_receipt",
      malformed_receipt_count: count,
      malformed_receipt_first_seen_at: firstSeen.toISOString(),
    };
    // An operator alert: the identifiers and hash suffice, so the request
    // body (recipient, value, calldata) is not repeated here.
    const alert = lifecycleNotification(
      row,
      "transaction.still_pending",
      `tx-poller:${row.id}:unclassified_receipt:${now.toISOString()}`,
      { status: row.status, extra: evidence },
    );
    await persistLifecycleIntents(options, tx, [alert]);
    await appendRequiredAudit(
      systemLifecycleAudit(row, "transaction.still_pending", {
        txHash: row.txHash,
        status: row.status,
        chainId: row.chainId,
        ...evidence,
      }),
    );
    return alert;
  });
  if (notification) await dispatchCommitted(options, [notification]);
}

async function finalizeReceipt(
  row: PollableTransaction,
  receipt: TransactionReceipt,
  eventType: "transaction.confirmed" | "transaction.execution_reverted",
  confirmations: number,
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<boolean> {
  const now = new Date();
  const nextStatus = eventType === "transaction.confirmed" ? "confirmed" : "failed";
  const blockNumber = receipt.blockNumber.toString();
  const polling = {
    lastCheckedAt: now.toISOString(),
    receiptStatus: receipt.status,
    // The exact hash this receipt was verified for. The guarded UPDATE only
    // matches while the row still carries it, so the pair is bound on write.
    receiptHash: row.txHash,
    blockNumber,
    confirmations,
    effectiveGasPrice: receipt.effectiveGasPrice?.toString(),
    gasUsed: receipt.gasUsed?.toString(),
  };

  const key = `tx-poller:${row.id}:${row.status}:${nextStatus}`;
  const notifications = await runRowUnit(options, row, async (tx, appendRequiredAudit) => {
    const result = await transitionPolledRow(
      tx,
      row,
      {
        status: nextStatus,
        confirmedAt: eventType === "transaction.confirmed" ? now : row.confirmedAt,
      },
      polling,
    );
    if (!result) return null;
    const { transitioned, reservationSettled } = result;

    const terminal = [
      lifecycleNotification({ ...row, actionPayload: transitioned.actionPayload }, eventType, key, {
        status: nextStatus,
        extra: { receiptHash: row.txHash },
        blockNumber,
        confirmations,
      }),
    ];
    const userOperationPayload = userOperationEventPayload(row.agentId, transitioned, {
      txHash: row.txHash,
      status: eventType === "transaction.confirmed" ? "completed" : "failed",
      error:
        eventType === "transaction.execution_reverted"
          ? "Transaction execution reverted"
          : undefined,
      blockNumber,
      confirmations,
    });
    if (userOperationPayload) {
      terminal.push({
        tenantId: row.tenantId,
        agentId: row.agentId,
        type:
          eventType === "transaction.confirmed"
            ? "user_operation.completed"
            : "user_operation.failed",
        data: { ...userOperationPayload, receiptHash: row.txHash },
        idempotencyKey: key,
      });
    }
    await persistLifecycleIntents(options, tx, terminal);

    if (row.status === "outcome_unknown") {
      await appendRequiredAudit(
        systemLifecycleAudit(row, "transaction.broadcast.reconciled", {
          txHash: row.txHash,
          previousStatus: "outcome_unknown",
          chainId: row.chainId,
          evidence: "transaction_receipt",
          ...(reservationSettled ? { protectedSpendReservation: "settled" } : {}),
        }),
      );
    }
    await appendRequiredAudit(
      systemLifecycleAudit(row, eventType, {
        txHash: row.txHash,
        status: nextStatus,
        chainId: row.chainId,
        blockNumber,
        confirmations,
        previousStatus: row.status,
        ...(reservationSettled ? { protectedSpendReservation: "settled" } : {}),
      }),
    );
    return terminal;
  });
  if (!notifications) return false;
  await dispatchCommitted(options, notifications);
  return true;
}

/**
 * A receipt proves that the exact, locally-derived transaction hash was
 * accepted by the chain. Promote an ambiguous outcome without ever resending
 * signed bytes. The guarded update and audit append commit atomically.
 */
async function reconcileOutcomeUnknownAsBroadcast(
  row: PollableTransaction,
  receipt: TransactionReceipt,
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<PollableTransaction | null> {
  const now = new Date();
  if (row.status !== "outcome_unknown") return null;
  const polling = {
    lastCheckedAt: now.toISOString(),
    receiptStatus: receipt.status,
    // The exact hash this receipt was verified for. The guarded UPDATE only
    // matches while the row still carries it, so the pair is bound on write.
    receiptHash: row.txHash,
    blockNumber: receipt.blockNumber.toString(),
    reconciledAt: now.toISOString(),
  };
  const updated = await runRowUnit(options, row, async (tx, appendRequiredAudit) => {
    const result = await transitionPolledRow(tx, row, { status: "broadcast" }, polling);
    if (!result) return null;
    const { transitioned, reservationSettled } = result;
    const reconciled = { ...transitioned, tenantId: row.tenantId } as PollableTransaction;
    const notification = lifecycleNotification(
      reconciled,
      "transaction.broadcasted",
      `tx-poller:${row.id}:outcome_unknown:broadcast`,
      {
        status: "broadcast",
        transactionRequest: transactionRequestPayload(reconciled),
        extra: { receiptHash: row.txHash },
      },
    );
    await persistLifecycleIntents(options, tx, [notification]);
    await appendRequiredAudit(
      systemLifecycleAudit(row, "transaction.broadcast.reconciled", {
        txHash: row.txHash,
        previousStatus: "outcome_unknown",
        status: "broadcast",
        chainId: row.chainId,
        evidence: "transaction_receipt",
        ...(reservationSettled ? { protectedSpendReservation: "settled" } : {}),
      }),
    );
    return { reconciled, notification };
  });
  if (!updated) return null;
  await dispatchCommitted(options, [updated.notification]);
  return updated.reconciled;
}

/** Runs with no database unit open: the receipt RPC never holds a lock. */
async function pollOneTransaction(
  row: PollableTransaction,
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<"confirmed" | "reverted" | "pending" | "skipped"> {
  const now = new Date();
  if (!isHexHash(row.txHash)) return "skipped";
  const rpcUrl = resolveEvmReceiptRpcUrl(row.chainId);
  if (!rpcUrl) return "skipped";

  const client = options.clientFactory(rpcUrl);
  let receipt: TransactionReceipt | null = null;
  try {
    receipt = await client.getTransactionReceipt({ hash: row.txHash });
  } catch (error) {
    const message = error instanceof Error ? error.message.toLowerCase() : String(error);
    if (!message.includes("not found") && !message.includes("could not find")) {
      console.warn(
        `[tx-poller] Receipt lookup failed for ${row.id}`,
        redactedThrownDiagnostics(error),
      );
    }
  }

  if (!receipt) {
    // Absence of a receipt cannot prove that an ambiguous submission failed.
    // Keep outcome_unknown terminal and, critically, never call a broadcast API.
    if (row.status === "outcome_unknown") return "skipped";
    if (
      shouldEmitStillPending(row, now, options.stillPendingAfterMs, options.stillPendingIntervalMs)
    ) {
      return (await markStillPending(row, now, options)) ? "pending" : "skipped";
    }
    return "skipped";
  }

  // Bind the provider-controlled response back to the exact deterministic
  // hash requested. A malicious RPC must not reconcile using another receipt.
  if (
    typeof receipt.transactionHash !== "string" ||
    receipt.transactionHash.toLowerCase() !== row.txHash.toLowerCase()
  ) {
    console.warn(`[tx-poller] Receipt hash mismatch for ${row.id}; refusing reconciliation`);
    return "skipped";
  }
  // A missing or unrecognized status is not a proven revert, and a protected
  // hold must never be cleared on it. Refuse before both the finalize and the
  // under-confirmed reconcile paths: no transition, no settlement. Persistent
  // refusals escalate to operators; they never release or fail the row.
  if (!isClassifiedReceipt(receipt)) {
    console.warn(`[tx-poller] Unclassified receipt for ${row.id}; keeping it unreconciled`);
    await noteUnclassifiedReceipt(row, now, options);
    return "skipped";
  }

  // Without a trustworthy chain head we cannot compute confirmations. Do NOT assume
  // confirmations=1 (that would finalize at the default minConfirmations=1 even when
  // the RPC head is unavailable/reorging). Treat unknown head as "not yet confirmable".
  let currentBlock: bigint | null = null;
  try {
    currentBlock = await client.getBlockNumber();
  } catch {
    currentBlock = null;
  }
  if (currentBlock === null) return "skipped";
  const confirmations =
    currentBlock >= receipt.blockNumber ? Number(currentBlock - receipt.blockNumber + 1n) : 0;
  const eventType = classifyReceiptLifecycle(
    receipt.status,
    confirmations,
    minConfirmationsForChain(row.chainId, options.minConfirmations),
  );
  if (!eventType) {
    if (row.status === "outcome_unknown") {
      const reconciled = await reconcileOutcomeUnknownAsBroadcast(row, receipt, options);
      return reconciled ? "pending" : "skipped";
    }
    return "skipped";
  }

  if (!(await finalizeReceipt(row, receipt, eventType, confirmations, options))) return "skipped";
  return eventType === "transaction.confirmed" ? "confirmed" : "reverted";
}

/**
 * Select one fair batch and advance its cursor in ONE short unit. Rows another
 * unit holds are skipped, so selection never waits on a row lock; `id` breaks
 * cursor and creation ties so the order is total.
 */
async function selectReceiptBatch(
  options: ResolvedTransactionReceiptPollerOptions,
): Promise<PollableTransaction[]> {
  return options.unit(() =>
    db.transaction(async (rawTx) => {
      const tx = rawTx as unknown as typeof db;
      const rows = await tx
        .select(POLLER_SELECTION)
        .from(transactions)
        .innerJoin(agents, eq(transactions.agentId, agents.id))
        .where(
          and(
            inArray(transactions.status, ["broadcast", "outcome_unknown"]),
            isNotNull(transactions.txHash),
          ),
        )
        .orderBy(
          sql`${transactions.receiptPolledAt} ASC NULLS FIRST`,
          asc(transactions.createdAt),
          asc(transactions.id),
        )
        .limit(options.batchSize)
        .for("update", { of: transactions, skipLocked: true });
      if (rows.length === 0) return rows;
      // SKIP LOCKED: this unit takes only free rows and never waits on one.
      noteRowLock(tx, LockClass.linkedTransaction);
      // Advance the durable fairness cursor before validation or I/O. A
      // malformed hash, unsupported chain, or permanently absent receipt must
      // not monopolize the oldest fixed-size batch across scheduler ticks.
      // Database time, never earlier than the stored cursor: a selection
      // that was delayed (pool wait, row locks) and commits after a later one
      // cannot move a row's cursor backwards and re-favor it.
      await tx
        .update(transactions)
        .set({
          receiptPolledAt: sql`greatest(coalesce(${transactions.receiptPolledAt}, '-infinity'::timestamptz), statement_timestamp())`,
        })
        .where(
          inArray(
            transactions.id,
            rows.map((row) => row.id),
          ),
        );
      return rows;
    }),
  );
}

function resolvePollerOptions(
  options: TransactionReceiptPollerOptions,
  tenantId: string | null,
  unit: ReceiptPollUnit,
): ResolvedTransactionReceiptPollerOptions {
  return {
    batchSize: options.batchSize ?? DEFAULT_RECEIPT_POLL_BATCH_SIZE,
    // Left undefined when unset so pollOneTransaction applies the per-chain
    // default (SEC-152); an explicit value applies to every chain.
    minConfirmations: options.minConfirmations,
    stillPendingAfterMs: options.stillPendingAfterMs ?? DEFAULT_STILL_PENDING_AFTER_MS,
    stillPendingIntervalMs: options.stillPendingIntervalMs ?? DEFAULT_STILL_PENDING_INTERVAL_MS,
    malformedEscalateAfterCount:
      options.malformedEscalateAfterCount ?? MALFORMED_RECEIPT_ESCALATE_AFTER_COUNT,
    malformedEscalateAfterMs:
      options.malformedEscalateAfterMs ?? MALFORMED_RECEIPT_ESCALATE_AFTER_MS,
    malformedEscalationIntervalMs:
      options.malformedEscalationIntervalMs ?? MALFORMED_RECEIPT_ESCALATION_INTERVAL_MS,
    clientFactory:
      options.clientFactory ??
      ((rpcUrl) => createPublicClient({ transport: http(rpcUrl) }) as TransactionReceiptClient),
    // Delivery intent is persisted inside each row unit; nothing to do after
    // commit unless a caller observes notifications.
    dispatch: options.dispatch ?? (async () => {}),
    source: options,
    tenantId,
    unit,
  };
}

async function pollReceiptBatch(options: ResolvedTransactionReceiptPollerOptions): Promise<{
  checked: number;
  confirmed: number;
  reverted: number;
  pending: number;
  skipped: number;
}> {
  const selected = await selectReceiptBatch(options);
  const order = await receiptPollerSeamForTests?.("selected", {
    tenantId: options.tenantId,
    rowIds: selected.map((row) => row.id),
    options: options.source,
  });
  const rows = Array.isArray(order)
    ? order.flatMap((id) => selected.filter((row) => row.id === id))
    : selected;
  const summary = { checked: rows.length, confirmed: 0, reverted: 0, pending: 0, skipped: 0 };
  for (const row of rows) {
    // Each row commits or rolls back alone. A failed unit leaves that row
    // pollable (its cursor already advanced) and never undoes another row.
    let result: Awaited<ReturnType<typeof pollOneTransaction>>;
    try {
      result = await pollOneTransaction(row, options);
    } catch (error) {
      console.warn(
        `[tx-poller] Receipt unit failed for ${row.id}; left pollable`,
        redactedThrownDiagnostics(error),
      );
      try {
        await receiptPollerSeamForTests?.("row-failed", {
          tenantId: options.tenantId,
          rowId: row.id,
          error,
          options: options.source,
        });
      } catch {
        // A test observer never changes the batch outcome.
      }
      result = "skipped";
    }
    summary[result] += 1;
  }
  return summary;
}

/**
 * Poll one batch on the current database binding. Each unit (selection, each
 * row transition) is its own transaction with its own lock-order scope. Must
 * not run inside a tenant transaction: that would hold every row and the
 * audit chain across the whole batch.
 */
export async function pollBroadcastTransactionReceipts(
  options: TransactionReceiptPollerOptions = {},
): Promise<{
  checked: number;
  confirmed: number;
  reverted: number;
  pending: number;
  skipped: number;
}> {
  if (hasTenantTransactionDatabase()) {
    throw new Error("Receipt polling must run outside a tenant transaction");
  }
  return pollReceiptBatch(resolvePollerOptions(options, null, (fn) => runInLockOrderScope(fn)));
}

/** One tenant's batch: every unit is a separate short internal-job tenant
 * transaction, so RLS binds each unit and no lock outlives its unit. */
export function pollTenantTransactionReceipts(
  tenantId: string,
  options: TransactionReceiptPollerOptions = {},
) {
  return pollReceiptBatch(
    resolvePollerOptions(options, tenantId, (fn) =>
      runInternalJobForTenant(tenantId, RECEIPT_POLL_JOB, fn),
    ),
  );
}

export async function pollBroadcastTransactionReceiptsForAllTenants(
  options: TransactionReceiptPollerOptions = {},
) {
  const total = { checked: 0, confirmed: 0, reverted: 0, pending: 0, skipped: 0 };
  for (const tenantId of await internalJobTenantIds()) {
    const value = await pollTenantTransactionReceipts(tenantId, options);
    total.checked += value.checked;
    total.confirmed += value.confirmed;
    total.reverted += value.reverted;
    total.pending += value.pending;
    total.skipped += value.skipped;
  }
  return total;
}

export function startTransactionReceiptPollingScheduler(): () => void {
  if (process.env.STEWARD_TRANSACTION_RECEIPT_POLLER === "false") {
    console.log("[tx-poller] Disabled by STEWARD_TRANSACTION_RECEIPT_POLLER=false");
    return () => {};
  }

  const intervalMs = parsePositiveInt(
    process.env.STEWARD_TRANSACTION_RECEIPT_POLL_INTERVAL_MS,
    DEFAULT_RECEIPT_POLL_INTERVAL_MS,
  );
  const batchSize = parsePositiveInt(
    process.env.STEWARD_TRANSACTION_RECEIPT_POLL_BATCH_SIZE,
    DEFAULT_RECEIPT_POLL_BATCH_SIZE,
  );
  // SEC-152: when unset (or invalid), leave undefined so each chain's default
  // applies (e.g. 12 for Ethereum L1 mainnet) instead of forcing 1 everywhere.
  const confirmationsEnv = process.env.STEWARD_TRANSACTION_RECEIPT_CONFIRMATIONS?.trim();
  const parsedConfirmations = confirmationsEnv ? Number(confirmationsEnv) : undefined;
  const minConfirmations =
    parsedConfirmations !== undefined &&
    Number.isInteger(parsedConfirmations) &&
    parsedConfirmations > 0
      ? parsedConfirmations
      : undefined;
  const stillPendingAfterMs = parsePositiveInt(
    process.env.STEWARD_TRANSACTION_STILL_PENDING_AFTER_MS,
    DEFAULT_STILL_PENDING_AFTER_MS,
  );
  const stillPendingIntervalMs = parsePositiveInt(
    process.env.STEWARD_TRANSACTION_STILL_PENDING_INTERVAL_MS,
    DEFAULT_STILL_PENDING_INTERVAL_MS,
  );
  let running = false;

  const tick = () => {
    if (running) return;
    running = true;
    void pollBroadcastTransactionReceiptsForAllTenants({
      batchSize,
      minConfirmations,
      stillPendingAfterMs,
      stillPendingIntervalMs,
    })
      .then((summary) => {
        if (summary.confirmed || summary.reverted || summary.pending) {
          console.log(
            `[tx-poller] checked=${summary.checked} confirmed=${summary.confirmed} reverted=${summary.reverted} pending=${summary.pending}`,
          );
        }
      })
      .catch((error) => {
        console.error("[tx-poller] Receipt polling tick failed", redactedThrownDiagnostics(error));
      })
      .finally(() => {
        running = false;
      });
  };

  const timer = setInterval(tick, intervalMs);
  timer.unref?.();
  tick();

  return () => {
    clearInterval(timer);
  };
}
