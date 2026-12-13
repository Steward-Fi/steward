import { createHash, randomUUID } from "node:crypto";
import { auditEvents, type TradeOrderRecoveryRow, tradeOrderRecoveries } from "@stwd/db";
import { and, eq, lt, sql } from "drizzle-orm";
import type { AuditEventInput, DbHandle } from "../context";

export type TradeRecoveryVenue = "hyperliquid" | "polymarket";
export type TradeRecoveryEnvelope = {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
};

export const EFFECT_LEASE_MS = 30_000;
const RELEASED_CLAIM_TIME = new Date(0);

export function tradeRecoveryHash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export type BeginTradeRecoveryResult =
  | { kind: "new"; row: TradeOrderRecoveryRow; claimToken: string }
  | { kind: "existing"; row: TradeOrderRecoveryRow }
  | { kind: "conflict"; row: TradeOrderRecoveryRow };

export async function findTradeRecovery(
  db: DbHandle,
  input: {
    tenantId: string;
    agentId: string;
    venue: TradeRecoveryVenue;
    idempotencyKey: string;
    bodyHash: string;
  },
): Promise<{ kind: "existing" | "conflict"; row: TradeOrderRecoveryRow } | null> {
  const [row] = await db
    .select()
    .from(tradeOrderRecoveries)
    .where(
      and(
        eq(tradeOrderRecoveries.tenantId, input.tenantId),
        eq(tradeOrderRecoveries.agentId, input.agentId),
        eq(tradeOrderRecoveries.venue, input.venue),
        eq(tradeOrderRecoveries.idempotencyKeyHash, tradeRecoveryHash(input.idempotencyKey)),
      ),
    )
    .limit(1);
  if (!row) return null;
  return { kind: row.bodyHash === input.bodyHash ? "existing" : "conflict", row };
}

export async function beginTradeRecovery(
  db: DbHandle,
  input: {
    tenantId: string;
    agentId: string;
    sessionId: string;
    venue: TradeRecoveryVenue;
    idempotencyKey: string;
    bodyHash: string;
  },
): Promise<BeginTradeRecoveryResult> {
  const claimToken = randomUUID();
  const idempotencyKeyHash = tradeRecoveryHash(input.idempotencyKey);
  const inserted = await db
    .insert(tradeOrderRecoveries)
    .values({
      tenantId: input.tenantId,
      agentId: input.agentId,
      sessionId: input.sessionId,
      venue: input.venue,
      idempotencyKeyHash,
      bodyHash: input.bodyHash,
      claimToken,
    })
    .onConflictDoNothing()
    .returning();
  if (inserted[0]) return { kind: "new", row: inserted[0], claimToken };

  const [existing] = await db
    .select()
    .from(tradeOrderRecoveries)
    .where(
      and(
        eq(tradeOrderRecoveries.tenantId, input.tenantId),
        eq(tradeOrderRecoveries.agentId, input.agentId),
        eq(tradeOrderRecoveries.venue, input.venue),
        eq(tradeOrderRecoveries.idempotencyKeyHash, idempotencyKeyHash),
      ),
    )
    .limit(1);
  if (!existing) throw new Error("TRADE_RECOVERY_INSERT_LOST");
  return existing.bodyHash === input.bodyHash
    ? { kind: "existing", row: existing }
    : { kind: "conflict", row: existing };
}

export async function checkpointTradeSubmissionStart(
  db: DbHandle,
  input: { id: string; claimToken: string; venueIdentity: string },
): Promise<boolean> {
  // T4 starts the venue lease, independent of time spent in prepared.
  const now = new Date();
  const rows = await db
    .update(tradeOrderRecoveries)
    .set({
      state: "submitting",
      claimedAt: now,
      venueIdentity: input.venueIdentity,
      submitStartedAt: now,
      updatedAt: now,
    })
    .where(
      and(
        eq(tradeOrderRecoveries.id, input.id),
        eq(tradeOrderRecoveries.claimToken, input.claimToken),
        eq(tradeOrderRecoveries.state, "prepared"),
      ),
    )
    .returning({ id: tradeOrderRecoveries.id });
  return rows.length === 1;
}

export async function checkpointTradeResult(
  db: DbHandle,
  input: {
    id: string;
    claimToken: string;
    venueResult: Record<string, unknown>;
    envelope: TradeRecoveryEnvelope;
    rejected?: boolean;
  },
): Promise<boolean> {
  const rows = await db
    .update(tradeOrderRecoveries)
    .set({
      state: input.rejected ? "rejected" : "submitted",
      venueResult: input.venueResult,
      responseEnvelope: input.envelope as Record<string, unknown>,
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(tradeOrderRecoveries.id, input.id),
        eq(tradeOrderRecoveries.claimToken, input.claimToken),
        eq(tradeOrderRecoveries.state, "submitting"),
      ),
    )
    .returning({ id: tradeOrderRecoveries.id });
  return rows.length === 1;
}

export async function checkpointTradeAmbiguous(
  db: DbHandle,
  input: { id: string; claimToken: string; envelope: TradeRecoveryEnvelope },
): Promise<boolean> {
  const rows = await db
    .update(tradeOrderRecoveries)
    .set({
      state: "ambiguous",
      responseEnvelope: input.envelope as Record<string, unknown>,
      claimedAt: RELEASED_CLAIM_TIME,
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(tradeOrderRecoveries.id, input.id),
        eq(tradeOrderRecoveries.claimToken, input.claimToken),
        eq(tradeOrderRecoveries.state, "submitting"),
      ),
    )
    .returning({ id: tradeOrderRecoveries.id });
  return rows.length === 1;
}

// T13: claim and publish together. At READ COMMITTED a waiting UPDATE
// rechecks the predicate after the winner commits; there is no visible
// claimed-but-unresolved intermediate row. Also accepts a transaction.
export async function checkpointReconciledTradeResult(
  tx: Pick<DbHandle, "update">,
  input: {
    id: string;
    venueResult: Record<string, unknown>;
    envelope: TradeRecoveryEnvelope;
  },
): Promise<{ claimToken: string; row: TradeOrderRecoveryRow } | null> {
  const claimToken = randomUUID();
  const now = new Date();
  const staleBefore = new Date(now.getTime() - EFFECT_LEASE_MS);
  const updated = await tx
    .update(tradeOrderRecoveries)
    .set({
      state: "submitted",
      venueResult: input.venueResult,
      responseEnvelope: input.envelope as Record<string, unknown>,
      claimToken,
      claimedAt: now,
      updatedAt: now,
    })
    .where(
      and(
        eq(tradeOrderRecoveries.id, input.id),
        sql`${tradeOrderRecoveries.state} IN ('submitting','ambiguous')`,
        lt(tradeOrderRecoveries.claimedAt, staleBefore),
      ),
    )
    .returning();
  return updated[0] ? { claimToken, row: updated[0] } : null;
}

export function tradeRecoveryEnvelope(row: TradeOrderRecoveryRow): TradeRecoveryEnvelope | null {
  if (!row.responseEnvelope || typeof row.responseEnvelope !== "object") return null;
  const candidate = row.responseEnvelope as Record<string, unknown>;
  if (typeof candidate.status !== "number" || !("body" in candidate)) return null;
  return candidate as TradeRecoveryEnvelope;
}

// T6/T9/T13b: a loser must never echo its own result or an old ambiguous
// envelope. A live lease with no terminal result is a legal retryable 409.
export async function readTradeCheckpointAfterLoss(
  db: DbHandle,
  id: string,
): Promise<TradeRecoveryEnvelope> {
  const row = await refreshTradeRecovery(db, id);
  if (row.state === "submitted" || row.state === "completed" || row.state === "rejected") {
    const envelope = tradeRecoveryEnvelope(row);
    if (envelope) return envelope;
  }
  return {
    status: 409,
    body: { ok: false, error: "Trade submission recovery is in progress" },
    headers: { "Retry-After": "1" },
  };
}

async function claimRecoveryEffects(
  db: DbHandle,
  id: string,
  currentToken?: string,
): Promise<string | null> {
  const claimToken = currentToken ?? randomUUID();
  const staleBefore = new Date(Date.now() - EFFECT_LEASE_MS);
  const rows = await db
    .update(tradeOrderRecoveries)
    .set({ claimToken, claimedAt: new Date(), updatedAt: new Date() })
    .where(
      and(
        eq(tradeOrderRecoveries.id, id),
        sql`${tradeOrderRecoveries.auditDeliveredAt} IS NULL`,
        sql`${tradeOrderRecoveries.state} IN ('submitted','completed')`,
        currentToken
          ? eq(tradeOrderRecoveries.claimToken, currentToken)
          : lt(tradeOrderRecoveries.claimedAt, staleBefore),
      ),
    )
    .returning({ id: tradeOrderRecoveries.id });
  return rows.length === 1 ? claimToken : null;
}

async function requiredAuditExists(db: DbHandle, tenantId: string, recoveryId: string) {
  const rows = await db
    .select({ id: auditEvents.id })
    .from(auditEvents)
    .where(
      and(
        eq(auditEvents.tenantId, tenantId),
        sql`${auditEvents.metadata}->>'tradeRecoveryId' = ${recoveryId}`,
      ),
    )
    .limit(1);
  return rows.length === 1;
}

/**
 * Drain the required submitted audit for a checkpointed venue result.
 *
 * The stable recovery id is also protected by a partial unique index on the
 * signed audit log.  If a worker dies after append but before completion, a
 * stale claimant observes the existing event and only marks the effect done.
 */
export async function drainTradeRecoveryAudit(
  db: DbHandle,
  input: {
    row: TradeOrderRecoveryRow;
    currentClaimToken?: string;
    writeAuditEvent(event: AuditEventInput): Promise<void>;
    details: Record<string, unknown>;
  },
): Promise<boolean> {
  if (input.row.auditDeliveredAt) return true;
  const claimToken = await claimRecoveryEffects(db, input.row.id, input.currentClaimToken);
  if (!claimToken) return false;
  try {
    if (!(await requiredAuditExists(db, input.row.tenantId, input.row.id))) {
      await input.writeAuditEvent({
        tenantId: input.row.tenantId,
        actorType: "agent",
        actorId: input.row.agentId,
        action: "trade.order.submitted",
        resourceType: "trade",
        resourceId: input.row.sessionId,
        requestId: input.row.sessionId,
        metadata: {
          ...input.details,
          correlationId: input.row.sessionId,
          tradeRecoveryId: input.row.id,
          occurrenceAt: input.row.occurrenceAt.toISOString(),
          venueIdentity: input.row.venueIdentity,
        },
      });
    }
    const completed = await db
      .update(tradeOrderRecoveries)
      .set({ state: "completed", auditDeliveredAt: new Date(), updatedAt: new Date() })
      .where(
        and(
          eq(tradeOrderRecoveries.id, input.row.id),
          eq(tradeOrderRecoveries.claimToken, claimToken),
          sql`${tradeOrderRecoveries.auditDeliveredAt} IS NULL`,
        ),
      )
      .returning({ id: tradeOrderRecoveries.id });
    return completed.length === 1;
  } catch {
    // A uniqueness race means another claimant committed the exact signed
    // event.  Treat it as success only after reading that immutable identity.
    if (await requiredAuditExists(db, input.row.tenantId, input.row.id)) {
      await db
        .update(tradeOrderRecoveries)
        .set({ state: "completed", auditDeliveredAt: new Date(), updatedAt: new Date() })
        .where(
          and(
            eq(tradeOrderRecoveries.id, input.row.id),
            eq(tradeOrderRecoveries.claimToken, claimToken),
          ),
        );
      return true;
    }
    await db
      .update(tradeOrderRecoveries)
      .set({ claimedAt: RELEASED_CLAIM_TIME, updatedAt: new Date() })
      .where(
        and(
          eq(tradeOrderRecoveries.id, input.row.id),
          eq(tradeOrderRecoveries.claimToken, claimToken),
        ),
      );
    return false;
  }
}

export async function refreshTradeRecovery(
  db: DbHandle,
  id: string,
): Promise<TradeOrderRecoveryRow> {
  const [row] = await db
    .select()
    .from(tradeOrderRecoveries)
    .where(eq(tradeOrderRecoveries.id, id))
    .limit(1);
  if (!row) throw new Error("TRADE_RECOVERY_NOT_FOUND");
  return row;
}

/**
 * Hyperliquid order states that prove the venue accepted the order. Canceled
 * orders existed on the book before they were canceled, so they count. Every
 * `<reason>Canceled` variant (e.g. `marginCanceled`) is matched by suffix.
 */
const HYPERLIQUID_ACCEPTED_STATUSES = new Set([
  "open",
  "filled",
  "triggered",
  "canceled",
  "scheduledCancel",
]);

/**
 * `accepted`/`rejected` for a Hyperliquid order state, or null when the state
 * is not recognizably either. `rejected` and every `<reason>Rejected` variant
 * are refusals, matched by suffix so a new refusal reason is never reported as
 * a submitted order.
 */
export function classifyHyperliquidOrderStatus(status: string): "accepted" | "rejected" | null {
  if (status === "rejected" || /^[a-z][A-Za-z0-9]*Rejected$/.test(status)) return "rejected";
  if (HYPERLIQUID_ACCEPTED_STATUSES.has(status) || /^[a-z][A-Za-z0-9]*Canceled$/.test(status)) {
    return "accepted";
  }
  return null;
}

/** Hyperliquid cloids are 0x-prefixed hex; compare them case-insensitively. */
export function normalizeCloid(value: string): string {
  return value.trim().toLowerCase();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function venueDecimal(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) && value >= 0 ? value : null;
  if (typeof value !== "string" || !/^\d+(\.\d+)?$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function venueOrderOid(value: unknown): string | null {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  return typeof value === "string" && /^\d+$/.test(value) ? value : null;
}

/** Classified evidence from a Hyperliquid `orderStatus` lookup about THIS order. */
export type HyperliquidOrderStatusEvidence =
  | {
      kind: "accepted";
      /** Venue oid when reported, else the client identity (display only). */
      orderId: string;
      status: string;
      /** `origSz - sz`, clamped to `[0, origSz]`; 0 when either size is unusable. */
      filledQty: number;
      /** The lookup carries no average fill price; reported as 0. */
      avgPrice: number;
    }
  | { kind: "rejected"; orderId: string; status: string };

export type PolymarketOrderStatusEvidence = {
  /** The venue order id, equal to the journal's signed-order hash. */
  orderId: string;
  /** Normalized affirmative status: `live` or `matched`. */
  status: "live" | "matched";
  /** `size_matched` when it is a non-negative decimal, else 0. */
  filledQty: number;
  /** Order `price` when it is a non-negative decimal, else null. */
  avgPrice: number | null;
};

/**
 * Polymarket `GET /data/order/<hash>` returns an `OpenOrder` whose `id` is the
 * EIP-712 hash of the signed order. The journal's `venueIdentity` is that same
 * hash, computed before the POST by `orderIdentity`.
 *
 * The result is evidence that THIS order landed only when all of these hold:
 *   - the body is a plain object (not an array, not an error wrapper);
 *   - `id` is a string equal (case-normalized) to the journal identity;
 *   - `status` is an affirmative placement state: `LIVE` (resting) or
 *     `MATCHED` (filled), with an optional `ORDER_STATUS_` prefix.
 * Error-shaped bodies, a missing or different id, and any other status
 * (including unmatched, canceled or unknown values) return null, so the row
 * stays ambiguous and its reservation stays held.
 */
export function polymarketOrderStatusEvidence(
  evidence: unknown,
  venueIdentity: string,
): PolymarketOrderStatusEvidence | null {
  if (!isRecord(evidence) || !venueIdentity) return null;
  if (evidence.error !== undefined && evidence.error !== null && evidence.error !== "") return null;
  if (typeof evidence.id !== "string" || evidence.id.length === 0) return null;
  if (evidence.id.toLowerCase() !== venueIdentity.toLowerCase()) return null;
  if (typeof evidence.status !== "string") return null;
  const status = evidence.status
    .trim()
    .toLowerCase()
    .replace(/^order_status_/, "");
  if (status !== "live" && status !== "matched") return null;
  return {
    orderId: venueIdentity,
    status,
    filledQty: venueDecimal(evidence.size_matched) ?? 0,
    avgPrice: venueDecimal(evidence.price),
  };
}

/**
 * Hyperliquid's `orderStatus` info response nests twice:
 * `{ status: "order", order: { order: { oid, cloid, origSz, sz, ... }, status, statusTimestamp } }`.
 *
 * The result is evidence about THIS order only when all of these hold:
 *   - the full nested shape is present with a non-empty state;
 *   - the venue reports a string `cloid` equal (case-normalized) to the
 *     requested client identity. A missing, null or different `cloid` is not
 *     proof of identity: every order this service submits carries a cloid, so
 *     a venue order without ours is not ours, and the evidence layer cannot
 *     observe which key the adapter queried by;
 *   - the state classifies as accepted or rejected.
 * Anything short of that returns null and the row stays ambiguous. The client
 * identity is used as the reported order id only when the venue gives no oid;
 * it is never identity proof.
 */
export function hyperliquidOrderStatusEvidence(
  evidence: unknown,
  clientIdentity: string,
): HyperliquidOrderStatusEvidence | null {
  if (!isRecord(evidence) || evidence.status !== "order") return null;
  const wrapper = evidence.order;
  if (!isRecord(wrapper) || !isRecord(wrapper.order)) return null;
  const status =
    typeof wrapper.status === "string" && wrapper.status.length > 0 ? wrapper.status : null;
  if (status === null) return null;
  const details = wrapper.order;
  if (
    typeof details.cloid !== "string" ||
    normalizeCloid(details.cloid) !== normalizeCloid(clientIdentity)
  ) {
    return null;
  }
  const kind = classifyHyperliquidOrderStatus(status);
  if (kind === null) return null;
  const orderId = venueOrderOid(details.oid) ?? clientIdentity;
  if (kind === "rejected") return { kind, orderId, status };
  const originalSize = venueDecimal(details.origSz);
  const remainingSize = venueDecimal(details.sz);
  const filledQty =
    originalSize === null || remainingSize === null
      ? 0
      : Math.min(originalSize, Math.max(0, originalSize - remainingSize));
  return { kind, orderId, status, filledQty, avgPrice: 0 };
}
