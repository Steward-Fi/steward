/**
 * Replay adapter: `quint/trading_session_policy.qnt` against the real
 * `@stwd/trade-sessions` `TradeSessionManager` and the real trade recovery
 * journal (`plugin-trading/src/routes/trade-recovery.ts`) on in-memory PGLite.
 *
 * Every model action is replayed through the production calls the order
 * routes (`plugin-trading/src/routes/trade.ts`) make, in route order:
 *
 * - `reserve`: `withActiveSubmissionFence`, then `checkOrderAllowed` on the
 *   fenced session, then the atomic `reserveSpend`.
 * - `dispatch`: the pre-POST `getActive` re-check; `releaseSpend` when it fails,
 *   otherwise `beginTradeRecovery` and `checkpointTradeSubmissionStart`.
 * - `preDispatchFail`: `releaseSpend` before any venue call.
 * - `venue`: the route's classification of the venue result:
 *   `checkpointTradeResult` (submitted or rejected), `checkpointTradeAmbiguous`,
 *   `releaseSpend`, and the post-submit `getActive` re-check that decides the
 *   `trade.order.submitted-after-revoke` audit.
 * - `reconcile`: `checkpointReconciledTradeResult` (stale-claim CAS). The
 *   adapter ages a `submitting` claim past the lease first; time passing is the
 *   only thing it simulates.
 * - `revoke`: `revokeSession`. `expire`: the manager clock passes `expiresAt`.
 *
 * The venue, the vault signer and the audit sink are not called: the route's
 * decision about them is recorded by the adapter. The ledger is read from the
 * `trade_sessions` row, and the order state from the recovery row. Mutants are
 * adapter-side substitutions for one route or manager step.
 */
import {
  agents,
  closeDb,
  eq,
  getDb,
  tenants,
  tradeOrderRecoveries,
  tradeSessions,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import {
  checkOrderAllowed,
  type TradeSession,
  TradeSessionManager,
} from "@stwd/trade-sessions";
import { and, sql } from "drizzle-orm";
import {
  beginTradeRecovery,
  checkpointReconciledTradeResult,
  checkpointTradeAmbiguous,
  checkpointTradeResult,
  checkpointTradeSubmissionStart,
} from "../../../plugin-trading/src/routes/trade-recovery";
import {
  asBool,
  asInt,
  asMap,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";

export type TradingMutant =
  | "none"
  | "trading_ignore_revoke"
  | "trading_release_leak"
  | "trading_unknown_releases_spend"
  | "trading_missing_pre_submit_recheck"
  | "trading_missing_post_submit_recheck"
  | "trading_fence_ignores_expiry"
  | "trading_fill_after_revoke_unaudited";

export const TRADING_MUTANTS: readonly TradingMutant[] = [
  "trading_ignore_revoke",
  "trading_release_leak",
  "trading_unknown_releases_spend",
  "trading_missing_pre_submit_recheck",
  "trading_missing_post_submit_recheck",
  "trading_fence_ignores_expiry",
  "trading_fill_after_revoke_unaudited",
];

const ORDERS = [0, 1, 2] as const;
const ASSETS: Readonly<Record<number, string>> = { 0: "BTC", 1: "ETH", 2: "SOL" };
const TENANT_ID = "replay-trading";
const AGENT_ID = "replay-trading-agent";
const BASE_TIME = Date.parse("2026-01-01T00:00:00.000Z");
const SESSION_TTL_SECONDS = 3600;
const EFFECT_LEASE_MS = 30_000;

type LocalState = "none" | "rejected" | "reserved" | "released";

interface OrderRow {
  readonly id: string;
  readonly claimToken: string;
}

const ENVELOPE = { status: 200, body: { ok: true } };

/** One trace: one fresh session on the shared PGLite database. */
class TradingSessionSut {
  active = true;
  expired = false;
  lastOutcome = "init";
  submitsAfterRevoke = 0;
  readonly local = new Map<number, LocalState>(ORDERS.map((o) => [o, "none"]));
  readonly rows = new Map<number, OrderRow>();
  readonly filled = new Set<number>();
  readonly notional = new Map<number, number>(ORDERS.map((o) => [o, 0]));
  readonly acceptedAfterRevoke = new Set<number>();
  readonly afterRevokeAudit = new Set<number>();
  readonly reconciledAfterRevoke = new Set<number>();
  private clock = BASE_TIME;
  readonly manager: TradeSessionManager;
  sessionId = "";

  constructor(
    private readonly mutant: TradingMutant,
    private readonly traceNo: number,
  ) {
    this.manager = new TradeSessionManager({ redis: null, now: () => new Date(this.clock) });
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

  /** Authoritative row read with no expiry refresh side effect. */
  async row(): Promise<{ status: string; dailySpendUsd: number }> {
    const [r] = await getDb()
      .select({ status: tradeSessions.status, dailySpendUsd: tradeSessions.dailySpendUsd })
      .from(tradeSessions)
      .where(and(eq(tradeSessions.id, this.sessionId), eq(tradeSessions.tenantId, TENANT_ID)));
    if (!r) throw new Error("replay session row vanished");
    return { status: r.status, dailySpendUsd: Number(r.dailySpendUsd) };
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
    const session = await this.manager.getSession(this.key());
    if (!session) return null;
    return cb({ ...session, status: "active" });
  }

  private async release(o: number): Promise<void> {
    await this.manager.releaseSpend({ ...this.key(), amountUsd: this.notional.get(o) ?? 0 });
  }

  async reserve(o: number, asset: number, notional: number): Promise<void> {
    if (this.local.get(o) !== "none" || this.rows.has(o)) {
      this.lastOutcome = "duplicate_order";
      return;
    }
    const symbol = ASSETS[asset];
    if (symbol === undefined) throw new Error(`No asset fixture for ${String(asset)}`);
    const admit = async (session: TradeSession): Promise<string> => {
      const check = checkOrderAllowed(session, { asset: symbol, notionalUsd: notional });
      if (!check.allowed) return check.reason;
      const reserved = await this.manager.reserveSpend({ ...this.key(), amountUsd: notional });
      // The routes map a refused reservation to "Trade session cap exceeded".
      return reserved ? "reserved" : "daily-cap-exceeded";
    };
    const verdict =
      this.mutant === "trading_fence_ignores_expiry"
        ? await this.fenceIgnoringExpiry(admit)
        : await this.manager.withActiveSubmissionFence(this.key(), admit);
    const outcome = verdict ?? "session-not-active";
    if (outcome === "reserved") {
      this.local.set(o, "reserved");
      this.notional.set(o, notional);
    } else {
      this.local.set(o, "rejected");
    }
    this.lastOutcome = outcome;
  }

  async dispatch(o: number): Promise<void> {
    if (this.local.get(o) !== "reserved") {
      this.lastOutcome = "dispatch_noop";
      return;
    }
    // Route: `activeAfterSign` / `activeAfterBuild`.
    const live =
      this.mutant === "trading_missing_pre_submit_recheck"
        ? true
        : (await this.manager.getActive(TENANT_ID, this.sessionId)) !== null;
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
    const started = await checkpointTradeSubmissionStart(getDb(), {
      id: recovery.row.id,
      claimToken: recovery.claimToken,
      venueIdentity: `cloid-${String(this.traceNo)}-${String(o)}`,
    });
    if (!started) throw new Error("TRADE_RECOVERY_SUBMIT_CLAIM_LOST");
    if ((await this.row()).status === "revoked") this.submitsAfterRevoke += 1;
    this.rows.set(o, { id: recovery.row.id, claimToken: recovery.claimToken });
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

  async venue(o: number, kind: string): Promise<void> {
    const handle = this.rows.get(o);
    if (!handle || (await this.rowState(o)) !== "submitting") {
      this.lastOutcome = "venue_noop";
      return;
    }
    const db = getDb();
    if (kind === "thrown") {
      // Possible send: keep the spend, ambiguous checkpoint.
      if (this.mutant === "trading_unknown_releases_spend") await this.release(o);
      await checkpointTradeAmbiguous(db, { ...handle, envelope: { status: 502, body: {} } });
      this.lastOutcome = "ambiguous";
      return;
    }
    if (kind === "rejected" || kind === "notAttempted") {
      if (this.mutant !== "trading_release_leak") await this.release(o);
      await checkpointTradeResult(db, {
        ...handle,
        venueResult:
          kind === "rejected" ? { status: "rejected" } : { rejectedBeforePost: true },
        envelope: { status: 400, body: {} },
        rejected: true,
      });
      this.lastOutcome = kind === "rejected" ? "rejected" : "pre-dispatch-failed";
      return;
    }
    // filled, resting, or a bare {status:"err"}: any other returned result.
    const revokedNow = (await this.row()).status === "revoked";
    const activeAfterSubmit =
      this.mutant === "trading_missing_post_submit_recheck"
        ? true
        : (await this.manager.getActive(TENANT_ID, this.sessionId)) !== null;
    const audit =
      !activeAfterSubmit && !(this.mutant === "trading_fill_after_revoke_unaudited" && kind === "filled");
    if (revokedNow) this.acceptedAfterRevoke.add(o);
    if (audit) this.afterRevokeAudit.add(o);
    const ok = await checkpointTradeResult(db, {
      ...handle,
      venueResult: { status: kind === "bareErr" ? "err" : kind },
      envelope: ENVELOPE,
    });
    if (!ok) throw new Error("TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED");
    if (kind === "filled") this.filled.add(o);
    if (kind === "filled") this.lastOutcome = audit ? "filled_after_revoke" : "filled";
    else this.lastOutcome = audit ? "submitted_after_revoke" : "submitted";
  }

  async reconcile(o: number): Promise<void> {
    const handle = this.rows.get(o);
    if (!handle) {
      this.lastOutcome = "reconcile_noop";
      return;
    }
    // Simulated time: a live `submitting` claim ages past the effect lease.
    await getDb()
      .update(tradeOrderRecoveries)
      .set({ claimedAt: new Date(Date.now() - 2 * EFFECT_LEASE_MS) })
      .where(
        and(eq(tradeOrderRecoveries.id, handle.id), sql`${tradeOrderRecoveries.state} = 'submitting'`),
      );
    const before = (await this.row()).status;
    const reconciled = await checkpointReconciledTradeResult(getDb(), {
      id: handle.id,
      venueResult: { status: "order" },
      envelope: ENVELOPE,
    });
    if (reconciled && before === "revoked") this.reconciledAfterRevoke.add(o);
    this.lastOutcome = reconciled ? "reconciled" : "reconcile_noop";
  }

  async revoke(): Promise<void> {
    // MUTANT: the kill switch is never persisted.
    if (this.mutant !== "trading_ignore_revoke") {
      await this.manager.revokeSession({ ...this.key(), revokedBy: "replay" });
    }
    this.active = false;
    this.lastOutcome = "revoked";
  }

  expire(): void {
    this.clock = BASE_TIME + (SESSION_TTL_SECONDS + 1) * 1000;
    this.expired = true;
    this.lastOutcome = "expired";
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
  eq("lastOutcome", asStr(v.lastOutcome, "lastOutcome"), sut.lastOutcome);
  eq("active", asBool(v.active, "active"), sut.active);
  eq("expired", asBool(v.expired, "expired"), sut.expired);
  eq("reserved", asInt(v.reserved, "reserved"), (await sut.row()).dailySpendUsd);
  eq("submitsAfterRevoke", asInt(v.submitsAfterRevoke, "submitsAfterRevoke"), sut.submitsAfterRevoke);
  const st = asMap(v.orderState, "orderState");
  const nt = asMap(v.orderNotional, "orderNotional");
  const acc = asMap(v.acceptedAfterRevoke, "acceptedAfterRevoke");
  const aud = asMap(v.afterRevokeAudit, "afterRevokeAudit");
  const rec = asMap(v.reconciledAfterRevoke, "reconciledAfterRevoke");
  for (const o of ORDERS) {
    const i = String(o);
    eq(`orderState[${i}]`, asStr(st.get(o), "orderState[o]"), await sut.orderState(o));
    eq(`orderNotional[${i}]`, asInt(nt.get(o), "orderNotional[o]"), sut.notional.get(o));
    eq(`acceptedAfterRevoke[${i}]`, asBool(acc.get(o), "acc[o]"), sut.acceptedAfterRevoke.has(o));
    eq(`afterRevokeAudit[${i}]`, asBool(aud.get(o), "aud[o]"), sut.afterRevokeAudit.has(o));
    eq(`reconciledAfterRevoke[${i}]`, asBool(rec.get(o), "rec[o]"), sut.reconciledAfterRevoke.has(o));
  }
}

async function withReplayDb<T>(fn: () => Promise<T>): Promise<T> {
  const savedMemory = process.env.STEWARD_PGLITE_MEMORY;
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db as never, async () => {
    await client.close();
  });
  try {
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
        const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
        const int = (n: string) => asInt(nondetPick(state, n), `nondet ${n}`);
        switch (action) {
          case "init":
            break;
          case "reserve":
            await sut.reserve(int("o"), int("a"), int("n"));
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
            await sut.reconcile(int("o"));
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
