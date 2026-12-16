/**
 * Replay adapter: `quint/trading_session_policy.qnt` against the real
 * `@stwd/trade-sessions` `TradeSessionManager` (with an in-memory Redis), the
 * real trade recovery journal (`plugin-trading/src/routes/trade-recovery.ts`)
 * on in-memory PGLite, the real `evaluateTradeOrder` and the real Hyperliquid
 * normalizer (`submitOrder` over a stub transport).
 *
 * Each model action replays the production calls of the Hyperliquid order
 * route (`plugin-trading/src/routes/trade.ts`), in route order:
 *
 * - `admit`: cache-first `getActive`, then `evaluateTradeOrder` on that
 *   snapshot (route admission, before the fence).
 * - `fence`: `withActiveSubmissionFence`, then the atomic `reserveSpend`.
 * - `dispatch`: the pre-POST cache-first `getActive`; `releaseSpend` when it
 *   fails, otherwise `beginTradeRecovery` and `checkpointTradeSubmissionStart`.
 * - `preDispatchFail`: `releaseSpend` before any venue call.
 * - `venue`: a raw `/exchange` response is normalized by `submitOrder` and
 *   classified by its `kind`: unknown (and thrown) is held `ambiguous`, a
 *   rejection releases, an acceptance re-checks `getActive` (audit decision);
 *   each then runs its token checkpoint CAS. A missed CAS (reconcile won)
 *   rolls nothing back. T6/T9 re-read the winner without completing the store.
 * - `reconcile`: replay the linearization of two accepted lookups. The
 *   submitting lease is either live or aged past T4's refreshed deadline.
 * - `revoke`: `revokeSession`. `expire`: the manager clock passes `expiresAt`.
 * - `staleCacheWrite`: replays the manager's last active Redis snapshot after
 *   revoke's delete (FINDING T1 schedule, `gapStep` corpus only).
 *
 * Boundary: the route handler, vault signer, Polymarket adapter and audit sink
 * are not run; Polymarket admission (`checkActiveOrder`) is not replayed. The
 * ledger is read from `trade_sessions`, the order state from the recovery row.
 * Mutants are adapter-side substitutions for one route or manager step.
 */
import { agents, closeDb, eq, getDb, tenants, tradeOrderRecoveries, tradeSessions } from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { evaluateTradeOrder } from "@stwd/policy-engine";
import {
  type TradeSession,
  TradeSessionManager,
  type TradeSessionRedisLike,
} from "@stwd/trade-sessions";
import { submitOrder } from "@stwd/venue-hyperliquid";
import { and, sql } from "drizzle-orm";
import {
  DurableIdempotencyStore,
  type IdempotencyRecord,
} from "../../../plugin-trading/src/routes/idempotency";
import {
  beginTradeRecovery,
  checkpointReconciledTradeResult,
  checkpointTradeAmbiguous,
  checkpointTradeResult,
  checkpointTradeSubmissionStart,
  EFFECT_LEASE_MS,
  readTradeCheckpointAfterLoss,
} from "../../../plugin-trading/src/routes/trade-recovery";
import {
  asBool,
  asInt,
  asMap,
  asRecord,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export type TradingMutant =
  | "none"
  | "trading_ignore_revoke"
  | "trading_release_leak"
  | "trading_unknown_releases_spend"
  | "trading_missing_pre_submit_recheck"
  | "trading_missing_post_submit_recheck"
  | "trading_fence_ignores_expiry"
  | "trading_fill_after_revoke_unaudited"
  | "trading_loser_stores_502"
  | "trading_non_atomic_checkpoint"
  | "trading_late_result_dropped"
  | "trading_stale_cache_authoritative"
  | "trading_bare_err_rejected"
  | "trading_unknown_result_accepted";

export const TRADING_MUTANTS: readonly TradingMutant[] = [
  "trading_ignore_revoke",
  "trading_release_leak",
  "trading_unknown_releases_spend",
  "trading_missing_pre_submit_recheck",
  "trading_missing_post_submit_recheck",
  "trading_fence_ignores_expiry",
  "trading_fill_after_revoke_unaudited",
  "trading_loser_stores_502",
  "trading_non_atomic_checkpoint",
  "trading_late_result_dropped",
  "trading_stale_cache_authoritative",
  "trading_bare_err_rejected",
  "trading_unknown_result_accepted",
];

const ORDERS = [0, 1, 2] as const;
const ASSETS: Readonly<Record<number, string>> = { 0: "BTC", 1: "ETH", 2: "SOL" };
const TENANT_ID = "replay-trading";
const AGENT_ID = "replay-trading-agent";
const BASE_TIME = Date.parse("2026-01-01T00:00:00.000Z");
const SESSION_TTL_SECONDS = 3600;

type LocalState = "none" | "rejected" | "admitted" | "reserved" | "released";

interface OrderRow {
  readonly id: string;
  readonly claimToken: string;
}

const ENVELOPE = { status: 200, body: { ok: true } };

/**
 * Raw Hyperliquid `/exchange` responses per model venue kind. `submitOrder`
 * (the real normalizer) classifies them; thrown and not-attempted are
 * transport-level and do not reach the normalizer.
 */
const RAW_HL: Readonly<Record<string, { status: number; body: unknown }>> = {
  filled: {
    status: 200,
    body: {
      status: "ok",
      response: {
        type: "order",
        data: { statuses: [{ filled: { oid: 7, totalSz: "1", avgPx: "40" } }] },
      },
    },
  },
  resting: {
    status: 200,
    body: {
      status: "ok",
      response: { type: "order", data: { statuses: [{ resting: { oid: 8 } }] } },
    },
  },
  bareErr: { status: 200, body: { status: "err", response: "Order could not be processed" } },
  okEmpty: {
    status: 200,
    body: { status: "ok", response: { type: "order", data: { statuses: [{}] } } },
  },
  rejected: {
    status: 200,
    body: {
      status: "ok",
      response: { type: "order", data: { statuses: [{ error: "Insufficient margin" }] } },
    },
  },
  thrown: { status: 502, body: { error: "bad gateway" } },
};

const SIGNED = {
  action: { type: "order" },
  nonce: 1,
  signature: { r: "0x1", s: "0x2", v: 27 },
};

/**
 * Route classification of a normalized Hyperliquid result (`trade.ts` HL
 * branch): a thrown call or `kind: "unknown"` is held ambiguous, only
 * `kind: "rejected"` releases, only `kind: "accepted"` is checkpointed. The
 * returned label is the model venue kind the route behavior corresponds to.
 */
async function classifyHyperliquid(kind: string, mutant: TradingMutant): Promise<string> {
  if (kind === "notAttempted") return "notAttempted";
  const raw = RAW_HL[kind];
  if (!raw) throw new Error(`No raw venue fixture for ${kind}`);
  let result: Awaited<ReturnType<typeof submitOrder>>;
  try {
    result = await submitOrder(SIGNED as never, {
      baseUrl: "http://replay.invalid",
      transport: {
        fetch: async () =>
          new Response(JSON.stringify(raw.body), {
            status: raw.status,
            headers: { "content-type": "application/json" },
          }),
      },
    });
  } catch {
    return "thrown";
  }
  // MUTANT: treat an HTTP 200 `{status:"err"}` as a definitive rejection.
  if (mutant === "trading_bare_err_rejected" && result.status === "err") return "rejected";
  // MUTANT (pre-D1 behavior, v6-1): every non-rejected result is accepted.
  if (mutant === "trading_unknown_result_accepted" && result.kind === "unknown") return "resting";
  if (result.kind === "rejected") return "rejected";
  if (result.kind === "accepted") return result.status === "filled" ? "filled" : "resting";
  // Unknown outcome: held exactly like a thrown call.
  return "unknown";
}

/** In-memory Redis with a controllable stale write. */
class ReplayRedis implements TradeSessionRedisLike {
  readonly data = new Map<string, string>();
  /** Value most recently written for the session key (the active snapshot). */
  lastWrite: string | null = null;
  async get(key: string): Promise<string | null> {
    return this.data.get(key) ?? null;
  }
  async setex(key: string, _ttl: number, value: string): Promise<string> {
    this.data.set(key, value);
    if (key.startsWith("trade:session:") && !key.includes(":index:")) this.lastWrite = value;
    return "OK";
  }
  async del(...keys: string[]): Promise<number> {
    let n = 0;
    for (const k of keys) if (this.data.delete(k)) n += 1;
    return n;
  }
}

/** One trace: one fresh session on the shared PGLite database. */
class TradingSessionSut {
  active = true;
  expired = false;
  lastOutcome = "init";
  lastCas = { path: "none", claimed: false, status: 0, stored: 0 };
  private readonly store = new DurableIdempotencyStore<IdempotencyRecord>({
    namespace: "trade:hl",
    getRedisClient: () => null,
  });
  private readonly completions = new Map<string, (record: IdempotencyRecord) => Promise<void>>();
  submitsAfterRevoke = 0;
  cacheStale = false;
  staleEver = false;
  readonly local = new Map<number, LocalState>(ORDERS.map((o) => [o, "none"]));
  readonly rows = new Map<number, OrderRow>();
  readonly pending = new Set<number>();
  readonly filled = new Set<number>();
  readonly notional = new Map<number, number>(ORDERS.map((o) => [o, 0]));
  readonly acceptedAfterRevoke = new Set<number>();
  readonly afterRevokeAudit = new Set<number>();
  readonly reconciledAfterRevoke = new Set<number>();
  readonly lateReleased = new Set<number>();
  private clock = BASE_TIME;
  readonly redis = new ReplayRedis();
  readonly manager: TradeSessionManager;
  /** SQL-only manager: what a D3 `getActiveAuthoritative` would read. */
  readonly sqlManager: TradeSessionManager;
  sessionId = "";

  constructor(
    private readonly mutant: TradingMutant,
    private readonly traceNo: number,
  ) {
    const now = () => new Date(this.clock);
    this.manager = new TradeSessionManager({ redis: this.redis, now });
    this.sqlManager = new TradeSessionManager({ redis: null, now });
  }

  async open(): Promise<void> {
    const session = await this.manager.createSession({
      agentId: AGENT_ID,
      tenantId: TENANT_ID,
      venue: "hyperliquid",
      walletId: "0x1111111111111111111111111111111111111111",
      dailyCapUsd: 100,
      perOrderCapUsd: 50,
      leverageCap: 2,
      allowedAssets: ["BTC", "ETH"],
      ttlSeconds: SESSION_TTL_SECONDS,
    });
    this.sessionId = session.id;
  }

  private key() {
    return { tenantId: TENANT_ID, id: this.sessionId };
  }

  /** Route activity check: cache-first `getActive` (MUTANT: SQL only). */
  private async observedActive(): Promise<TradeSession | null> {
    const m = this.mutant === "trading_stale_cache_authoritative" ? this.sqlManager : this.manager;
    return m.getActive(TENANT_ID, this.sessionId);
  }

  /** Authoritative row read with no expiry refresh side effect. */
  async row(): Promise<{ status: string; dailySpendUsd: number }> {
    const [r] = await getDb()
      .select({
        status: tradeSessions.status,
        revokedAt: tradeSessions.revokedAt,
        dailySpendUsd: tradeSessions.dailySpendUsd,
      })
      .from(tradeSessions)
      .where(and(eq(tradeSessions.id, this.sessionId), eq(tradeSessions.tenantId, TENANT_ID)));
    if (!r) throw new Error("replay session row vanished");
    // `revokedAt` is the revocation fact: `refreshExpiry` on a stale cached
    // snapshot can overwrite status "revoked" with "expired" (FINDING T3).
    return {
      status: r.revokedAt !== null ? "revoked" : r.status,
      dailySpendUsd: Number(r.dailySpendUsd),
    };
  }

  /** MUTANT `trading_fence_ignores_expiry`: the fence query without `expiresAt > now`. */
  private async fenceIgnoringExpiry<T>(cb: (s: TradeSession) => Promise<T>): Promise<T | null> {
    const ok = await getDb().transaction(async (tx) => {
      const [r] = await tx
        .select({ id: tradeSessions.id })
        .from(tradeSessions)
        .where(
          and(
            eq(tradeSessions.id, this.sessionId),
            eq(tradeSessions.tenantId, TENANT_ID),
            eq(tradeSessions.status, "active"),
          ),
        );
      return r !== undefined;
    });
    if (!ok) return null;
    const session = await this.sqlManager.getSession(this.key());
    if (!session) return null;
    return cb({ ...session, status: "active" });
  }

  private async release(o: number): Promise<void> {
    await this.manager.releaseSpend({ ...this.key(), amountUsd: this.notional.get(o) ?? 0 });
  }

  /** HL route admission: cache-first `getActive`, then `evaluateTradeOrder`. */
  async admit(o: number, asset: number, notional: number): Promise<void> {
    if (this.local.get(o) !== "none" || this.rows.has(o)) {
      this.lastOutcome = "duplicate_order";
      return;
    }
    const symbol = ASSETS[asset];
    if (symbol === undefined) throw new Error(`No asset fixture for ${String(asset)}`);
    const session = await this.observedActive();
    if (!session) {
      this.local.set(o, "rejected");
      this.lastOutcome = "session-not-active";
      return;
    }
    const policy = evaluateTradeOrder(
      {
        venue: session.venue,
        allowedVenues: [session.venue],
        leverageCap: session.leverageCap,
        allowedAssets: session.allowedAssets,
        allowBuilderPerps: false,
        dailySpendUsd: session.dailySpendUsd,
        dailyCapUsd: session.dailyCapUsd,
        perOrderCapUsd: session.perOrderCapUsd,
      },
      { venue: "hyperliquid", asset: symbol, leverage: 1, estimatedOrderUsd: notional },
    );
    if (!policy.allow) {
      this.local.set(o, "rejected");
      this.lastOutcome = policyOutcome(policy.reason ?? "");
      return;
    }
    this.local.set(o, "admitted");
    this.notional.set(o, notional);
    this.lastOutcome = "admitted";
  }

  /** Fence plus atomic reservation (route callback start). */
  async fence(o: number): Promise<void> {
    if (this.local.get(o) !== "admitted") {
      this.lastOutcome = "fence_noop";
      return;
    }
    const notional = this.notional.get(o) ?? 0;
    const reserveInFence = async (): Promise<string> => {
      const reserved = await this.manager.reserveSpend({ ...this.key(), amountUsd: notional });
      return reserved ? "reserved" : "daily-cap-exceeded";
    };
    const verdict =
      this.mutant === "trading_fence_ignores_expiry"
        ? await this.fenceIgnoringExpiry(reserveInFence)
        : await this.manager.withActiveSubmissionFence(this.key(), reserveInFence);
    const outcome = verdict ?? "session-not-active";
    if (outcome === "reserved") {
      this.local.set(o, "reserved");
    } else {
      this.local.set(o, "rejected");
      this.notional.set(o, 0);
    }
    this.lastOutcome = outcome;
  }

  async dispatch(o: number): Promise<void> {
    if (this.local.get(o) !== "reserved") {
      this.lastOutcome = "dispatch_noop";
      return;
    }
    // Route: `activeAfterSign` / `activeAfterBuild` (cache-first).
    const live =
      this.mutant === "trading_missing_pre_submit_recheck"
        ? true
        : (await this.observedActive()) !== null;
    if (!live) {
      await this.release(o);
      this.local.set(o, "released");
      this.lastOutcome = "revoked-before-submit";
      return;
    }
    const recovery = await beginTradeRecovery(getDb(), {
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      sessionId: this.sessionId,
      venue: "hyperliquid",
      idempotencyKey: `replay-${String(this.traceNo)}-${String(o)}`,
      bodyHash: `body-${String(o)}`,
    });
    if (recovery.kind !== "new") throw new Error(`replay journal collision: ${recovery.kind}`);
    // Simulate an old insert to distinguish a refreshed lease from T3's.
    await getDb()
      .update(tradeOrderRecoveries)
      .set({ claimedAt: new Date(0) })
      .where(eq(tradeOrderRecoveries.id, recovery.row.id));
    const check = await this.store.check(TENANT_ID, recovery.row.id, "body");
    const owner = await check.claim?.();
    if (!owner?.store) throw new Error("missing direct idempotency claim");
    this.completions.set(recovery.row.id, owner.store);
    const started = await checkpointTradeSubmissionStart(getDb(), {
      id: recovery.row.id,
      claimToken: recovery.claimToken,
      venueIdentity: `cloid-${String(this.traceNo)}-${String(o)}`,
    });
    if (!started) throw new Error("TRADE_RECOVERY_SUBMIT_CLAIM_LOST");
    if ((await this.row()).status === "revoked") this.submitsAfterRevoke += 1;
    this.rows.set(o, { id: recovery.row.id, claimToken: recovery.claimToken });
    this.pending.add(o);
    this.local.set(o, "released"); // superseded by the recovery row from here on
    this.lastOutcome = "submitting";
  }

  async preDispatchFail(o: number): Promise<void> {
    if (this.local.get(o) !== "reserved") {
      this.lastOutcome = "prefail_noop";
      return;
    }
    await this.release(o);
    this.local.set(o, "released");
    this.lastOutcome = "pre-dispatch-failed";
  }

  private async rowState(o: number): Promise<string | null> {
    const handle = this.rows.get(o);
    if (!handle) return null;
    const [r] = await getDb()
      .select({ state: tradeOrderRecoveries.state })
      .from(tradeOrderRecoveries)
      .where(eq(tradeOrderRecoveries.id, handle.id));
    return r?.state ?? null;
  }

  private async directLoss(id: string, unknown: boolean): Promise<void> {
    const response = await readTradeCheckpointAfterLoss(getDb(), id);
    if (unknown && this.mutant === "trading_loser_stores_502") {
      await this.completions.get(id)!({ status: 502, body: {} });
    }
    const check = await this.store.check(TENANT_ID, id, "body");
    this.lastCas = {
      path: "direct",
      claimed: false,
      status: response.status,
      stored: check.record?.status ?? 0,
    };
  }

  /**
   * The direct route consumes its outstanding venue result once, in route
   * order: release or post-submit re-check, then the token checkpoint CAS,
   * whose result decides ownership. Nothing is rolled back when it misses.
   */
  async venue(o: number, rawKind: string): Promise<void> {
    const handle = this.rows.get(o);
    if (!handle || !this.pending.has(o)) {
      this.lastOutcome = "venue_noop";
      return;
    }
    this.pending.delete(o);
    // MUTANT: drop a direct result once reconcile has claimed the row.
    if (
      this.mutant === "trading_late_result_dropped" &&
      (await this.rowState(o)) !== "submitting"
    ) {
      this.lastOutcome = "late_accepted";
      return;
    }
    const kind = await classifyHyperliquid(rawKind, this.mutant);
    const db = getDb();
    if (kind === "thrown" || kind === "unknown") {
      if (this.mutant === "trading_unknown_releases_spend") await this.release(o);
      const owned = await checkpointTradeAmbiguous(db, {
        ...handle,
        envelope: { status: 502, body: {} },
      });
      if (!owned) await this.directLoss(handle.id, true);
      this.lastOutcome = owned ? "ambiguous" : "late_ambiguous";
      return;
    }
    if (kind === "rejected" || kind === "notAttempted") {
      if (this.mutant !== "trading_release_leak") await this.release(o);
      const owned = await checkpointTradeResult(db, {
        ...handle,
        venueResult: kind === "rejected" ? { status: "rejected" } : { rejectedBeforePost: true },
        envelope: { status: 400, body: {} },
        rejected: true,
      });
      if (!owned) {
        this.lateReleased.add(o);
        this.lastOutcome = "late_rejected";
        return;
      }
      this.lastOutcome = kind === "rejected" ? "rejected" : "pre-dispatch-failed";
      return;
    }
    // An allow-listed acceptance: filled or resting.
    const revokedNow = (await this.row()).status === "revoked";
    const activeAfterSubmit =
      this.mutant === "trading_missing_post_submit_recheck"
        ? true
        : (await this.observedActive()) !== null;
    const audit =
      !activeAfterSubmit &&
      !(this.mutant === "trading_fill_after_revoke_unaudited" && kind === "filled");
    if (revokedNow) this.acceptedAfterRevoke.add(o);
    if (audit) this.afterRevokeAudit.add(o);
    const owned = await checkpointTradeResult(db, {
      ...handle,
      venueResult: { status: kind },
      envelope: ENVELOPE,
    });
    if (!owned) {
      await this.directLoss(handle.id, false);
      if (audit && revokedNow) this.lastOutcome = "late_accepted_after_revoke";
      else if (audit) this.lastOutcome = "late_accepted_after_expiry";
      else this.lastOutcome = "late_accepted";
      return;
    }
    if (kind === "filled") this.filled.add(o);
    if (audit && revokedNow)
      this.lastOutcome = kind === "filled" ? "filled_after_revoke" : "submitted_after_revoke";
    else if (audit) this.lastOutcome = "submitted_after_expiry";
    else if (kind === "filled") this.lastOutcome = "filled";
    else this.lastOutcome = "submitted";
  }

  async reconcile(o: number, aged: boolean): Promise<void> {
    const handle = this.rows.get(o);
    if (!handle) {
      this.lastOutcome = "reconcile_noop";
      return;
    }
    const db = getDb();
    const prior = await this.rowState(o);
    if (aged && prior === "submitting") {
      await db
        .update(tradeOrderRecoveries)
        .set({ claimedAt: sql`now() - make_interval(secs => ${(2 * EFFECT_LEASE_MS) / 1000})` })
        .where(eq(tradeOrderRecoveries.id, handle.id));
    }
    const before = (await this.row()).status;
    const input = { id: handle.id, venueResult: { status: "order" }, envelope: ENVELOPE };
    const live = prior === "submitting" && !aged;
    const unresolved = prior === "submitting" || prior === "ambiguous";
    // MUTANT: publish just the claim. A concurrent loser can now read the
    // unresolved row between statements, even though the original lease expired.
    const split = unresolved && !live && this.mutant === "trading_non_atomic_checkpoint";
    const reconciled = split
      ? (
          await db
            .update(tradeOrderRecoveries)
            .set({ claimToken: crypto.randomUUID(), claimedAt: sql`now()` })
            .where(eq(tradeOrderRecoveries.id, handle.id))
            .returning()
        )[0]
      : await checkpointReconciledTradeResult(db, input);
    if (unresolved) {
      if (await checkpointReconciledTradeResult(db, input))
        throw new ReplayDivergence("second reconcile won");
      const loser = await readTradeCheckpointAfterLoss(db, handle.id);
      this.lastCas = {
        path: live ? "live" : "race",
        claimed: !!reconciled,
        status: loser.status,
        stored: 0,
      };
      if (split && reconciled) {
        await db
          .update(tradeOrderRecoveries)
          .set({ state: "submitted", venueResult: input.venueResult, responseEnvelope: ENVELOPE })
          .where(
            and(
              eq(tradeOrderRecoveries.id, handle.id),
              eq(tradeOrderRecoveries.claimToken, reconciled.claimToken),
            ),
          );
      }
    }
    if (reconciled && before === "revoked") this.reconciledAfterRevoke.add(o);
    this.lastOutcome = reconciled ? "reconciled" : live ? "lease_live" : "reconcile_lost";
  }

  async revoke(): Promise<void> {
    // MUTANT: the kill switch is never persisted.
    if (this.mutant !== "trading_ignore_revoke") {
      await this.manager.revokeSession({ ...this.key(), revokedBy: "replay" });
    }
    this.active = false;
    this.cacheStale = false;
    this.lastOutcome = "revoked";
  }

  expire(): void {
    this.clock = BASE_TIME + (SESSION_TTL_SECONDS + 1) * 1000;
    this.expired = true;
    this.cacheStale = false;
    this.lastOutcome = "expired";
  }

  /**
   * FINDING T1 schedule: the most recent active snapshot the manager wrote
   * (for example `reserveSpend`'s post-commit `writeRedis`) lands after
   * revoke's `deleteRedis`. Replays the manager's own serialized value.
   */
  async staleCacheWrite(): Promise<void> {
    const snapshot = this.redis.lastWrite;
    if (!snapshot) throw new Error("no active snapshot was ever cached");
    await this.redis.setex(`trade:session:${TENANT_ID}:${this.sessionId}`, 60, snapshot);
    this.cacheStale = true;
    this.staleEver = true;
    this.lastOutcome = "stale_cache_active";
  }

  /** Model order state derived from the journal row, or the pre-journal state. */
  async orderState(o: number): Promise<string> {
    const state = await this.rowState(o);
    if (state === null) return this.local.get(o) ?? "none";
    if (state === "rejected") return "released";
    if (state === "submitted" && this.filled.has(o)) return "filled";
    return state;
  }
}

/** Maps an `evaluateTradeOrder` refusal to the model's verdict. */
function policyOutcome(reason: string): string {
  if (reason.startsWith("asset-allowlist")) return "asset-not-allowed";
  if (reason.startsWith("per-order-cap")) return "per-order-cap-exceeded";
  if (reason.startsWith("daily-spend-cap")) return "daily-cap-exceeded";
  return `policy:${reason}`;
}

function fail(trace: ItfTrace, state: ItfState, detail: string): never {
  throw new ReplayDivergence(
    `[trading_session_policy] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
  );
}

async function compare(trace: ItfTrace, state: ItfState, sut: TradingSessionSut): Promise<void> {
  const v = state.vars;
  const eq = (what: string, model: unknown, impl: unknown) => {
    if (model !== impl) fail(trace, state, `${what}: model=${String(model)} impl=${String(impl)}`);
  };
  const cas = asRecord(v.lastCas, "lastCas");
  for (const key of ["path", "claimed", "status", "stored"] as const) {
    eq(`lastCas.${key}`, cas[key], sut.lastCas[key]);
  }
  eq("lastOutcome", asStr(v.lastOutcome, "lastOutcome"), sut.lastOutcome);
  eq("active", asBool(v.active, "active"), sut.active);
  eq("expired", asBool(v.expired, "expired"), sut.expired);
  eq("reserved", asInt(v.reserved, "reserved"), (await sut.row()).dailySpendUsd);
  eq(
    "submitsAfterRevoke",
    asInt(v.submitsAfterRevoke, "submitsAfterRevoke"),
    sut.submitsAfterRevoke,
  );
  eq("cacheStale", asBool(v.cacheStale, "cacheStale"), sut.cacheStale);
  eq("staleEver", asBool(v.staleEver, "staleEver"), sut.staleEver);
  const st = asMap(v.orderState, "orderState");
  const nt = asMap(v.orderNotional, "orderNotional");
  const acc = asMap(v.acceptedAfterRevoke, "acceptedAfterRevoke");
  const aud = asMap(v.afterRevokeAudit, "afterRevokeAudit");
  const rec = asMap(v.reconciledAfterRevoke, "reconciledAfterRevoke");
  const pend = asMap(v.pending, "pending");
  const late = asMap(v.lateReleased, "lateReleased");
  for (const o of ORDERS) {
    const i = String(o);
    eq(`orderState[${i}]`, asStr(st.get(o), "orderState[o]"), await sut.orderState(o));
    eq(`orderNotional[${i}]`, asInt(nt.get(o), "orderNotional[o]"), sut.notional.get(o));
    eq(`acceptedAfterRevoke[${i}]`, asBool(acc.get(o), "acc[o]"), sut.acceptedAfterRevoke.has(o));
    eq(`afterRevokeAudit[${i}]`, asBool(aud.get(o), "aud[o]"), sut.afterRevokeAudit.has(o));
    eq(
      `reconciledAfterRevoke[${i}]`,
      asBool(rec.get(o), "rec[o]"),
      sut.reconciledAfterRevoke.has(o),
    );
    eq(`pending[${i}]`, asBool(pend.get(o), "pending[o]"), sut.pending.has(o));
    eq(`lateReleased[${i}]`, asBool(late.get(o), "late[o]"), sut.lateReleased.has(o));
  }
}

async function withReplayDb<T>(fn: () => Promise<T>): Promise<T> {
  const savedMemory = process.env.STEWARD_PGLITE_MEMORY;
  const savedStore = process.env.STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY;
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createReplayPGLiteDb();
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  try {
    // Replay owns a single isolated in-memory database and idempotency store.
    process.env.STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY = "true";
    await getDb().insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: "hash" });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: AGENT_ID,
      walletAddress: "0x0000000000000000000000000000000000000020",
    });
    return await fn();
  } finally {
    await closeDb().catch(() => {});
    if (savedStore === undefined) delete process.env.STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY;
    else process.env.STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY = savedStore;
    if (savedMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
    else process.env.STEWARD_PGLITE_MEMORY = savedMemory;
  }
}

/**
 * `releaseSpend` clamps at zero (`greatest(spend - amount, 0)`), which the model
 * writes as `clampRelease`. Conservation keeps the clamp unengaged on every
 * model path, so the replay checks the clamp directly once per run.
 */
async function checkReleaseClamp(): Promise<void> {
  const sut = new TradingSessionSut("none", -1);
  await sut.open();
  await sut.manager.reserveSpend({ tenantId: TENANT_ID, id: sut.sessionId, amountUsd: 20 });
  await sut.manager.releaseSpend({ tenantId: TENANT_ID, id: sut.sessionId, amountUsd: 40 });
  const ledger = (await sut.row()).dailySpendUsd;
  if (ledger !== 0) {
    throw new ReplayDivergence(
      `[trading_session_policy] releaseSpend clamp: model=clampRelease(20, 40)=0 impl=${String(ledger)}`,
    );
  }
}

/** Replays every step of every trace through the real trade-session manager and journal. */
export async function replayTradingSession(
  traces: readonly ItfTrace[],
  mutant: TradingMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  return withReplayDb(async () => {
    await checkReleaseClamp();
    let steps = 0;
    const outcomes: Record<string, number> = {};
    let traceNo = 0;
    for (const trace of traces) {
      traceNo += 1;
      const sut = new TradingSessionSut(mutant, traceNo);
      await sut.open();
      for (const state of trace.states) {
        noteReplayStep("trading_session_policy", trace, state);
        const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
        const int = (n: string) => asInt(nondetPick(state, n), `nondet ${n}`);
        switch (action) {
          case "init":
            break;
          case "admit":
            await sut.admit(int("o"), int("a"), int("n"));
            break;
          case "fence":
            await sut.fence(int("o"));
            break;
          case "staleCacheWrite":
            await sut.staleCacheWrite();
            break;
          case "dispatch":
            await sut.dispatch(int("o"));
            break;
          case "preDispatchFail":
            await sut.preDispatchFail(int("o"));
            break;
          case "venue":
            await sut.venue(int("o"), asStr(nondetPick(state, "k"), "nondet k"));
            break;
          case "reconcile":
            await sut.reconcile(int("o"), asBool(nondetPick(state, "aged"), "nondet aged"));
            break;
          case "revoke":
            await sut.revoke();
            break;
          case "expire":
            sut.expire();
            break;
          default:
            fail(trace, state, `unknown action '${action}'`);
        }
        await compare(trace, state, sut);
        const key = `${action}:${sut.lastOutcome}`;
        outcomes[key] = (outcomes[key] ?? 0) + 1;
        steps += 1;
      }
    }
    return { steps, outcomes };
  });
}
