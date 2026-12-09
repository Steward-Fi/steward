/**
 * Replay adapter: `quint/trading_session_policy.qnt` against the real
 * `@stwd/trade-sessions` pre-venue gate (`checkOrderAllowed`).
 *
 * Admission (session state, asset allowlist, per-order cap, rolling daily cap)
 * is decided by the real implementation; the adapter models the reservation
 * ledger the same way the conditional `UPDATE` does (check and add in one
 * step). Mutants live only in the adapter's ledger/session orchestration.
 */
import { checkOrderAllowed, type TradeSessionStatus } from "@stwd/trade-sessions";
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

export type TradingMutant = "none" | "trading_ignore_revoke" | "trading_release_leak";

export const TRADING_MUTANTS: readonly TradingMutant[] = [
  "trading_ignore_revoke",
  "trading_release_leak",
];

const ORDERS = [0, 1, 2] as const;
const ASSETS: Readonly<Record<number, string>> = { 0: "BTC", 1: "ETH", 2: "SOL" };
const ALLOWED_ASSETS = ["BTC", "ETH"];
const PER_ORDER_CAP_USD = 50;
const DAILY_CAP_USD = 100;

type OrderState = "none" | "reserved" | "rejected" | "filled" | "released";

class TradingSessionSut {
  active = true;
  expired = false;
  reserved = 0;
  readonly orderState = new Map<number, OrderState>(ORDERS.map((o) => [o, "none"]));
  readonly orderNotional = new Map<number, number>(ORDERS.map((o) => [o, 0]));
  fillsAfterRevoke = 0;
  lastOutcome = "init";

  constructor(private readonly mutant: TradingMutant) {}

  private sessionStatus(): TradeSessionStatus {
    // MUTANT: the kill switch is not reflected in the persisted session status.
    const revoked = !this.active && this.mutant !== "trading_ignore_revoke";
    if (revoked) return "revoked";
    if (this.expired) return "expired";
    return "active";
  }

  reserve(o: number, asset: number, notional: number): void {
    if (this.orderState.get(o) !== "none") {
      this.lastOutcome = "duplicate_order";
      return;
    }
    const symbol = ASSETS[asset];
    if (symbol === undefined) throw new Error(`No asset fixture for ${String(asset)}`);
    const res = checkOrderAllowed(
      {
        status: this.sessionStatus(),
        allowedAssets: ALLOWED_ASSETS,
        perOrderCapUsd: PER_ORDER_CAP_USD,
        dailyCapUsd: DAILY_CAP_USD,
        dailySpendUsd: this.reserved,
      },
      { asset: symbol, notionalUsd: notional },
    );
    if (res.allowed) {
      this.reserved += notional;
      this.orderState.set(o, "reserved");
      this.orderNotional.set(o, notional);
      this.lastOutcome = "reserved";
    } else {
      this.orderState.set(o, "rejected");
      this.lastOutcome = res.reason;
    }
  }

  settle(o: number, filled: boolean): void {
    const pending = this.orderState.get(o) === "reserved";
    const fillOk = pending && filled && this.sessionStatus() === "active";
    if (fillOk) {
      this.orderState.set(o, "filled");
      if (!this.active) this.fillsAfterRevoke += 1;
      this.lastOutcome = "filled";
      return;
    }
    if (pending) {
      // MUTANT: a failed venue submission keeps its reservation.
      if (this.mutant !== "trading_release_leak") this.reserved -= this.orderNotional.get(o) ?? 0;
      this.orderState.set(o, "released");
      this.lastOutcome = "released";
      return;
    }
    this.lastOutcome = "settle_noop";
  }

  revoke(): void {
    this.active = false;
    this.lastOutcome = "revoked";
  }

  expire(): void {
    this.expired = true;
    this.lastOutcome = "expired";
  }
}

function fail(trace: ItfTrace, state: ItfState, detail: string): never {
  throw new ReplayDivergence(
    `[trading_session_policy] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
  );
}

function compare(trace: ItfTrace, state: ItfState, sut: TradingSessionSut): void {
  const v = state.vars;
  const eq = (what: string, model: unknown, impl: unknown) => {
    if (model !== impl) fail(trace, state, `${what}: model=${String(model)} impl=${String(impl)}`);
  };
  eq("lastOutcome", asStr(v.lastOutcome, "lastOutcome"), sut.lastOutcome);
  eq("active", asBool(v.active, "active"), sut.active);
  eq("expired", asBool(v.expired, "expired"), sut.expired);
  eq("reserved", asInt(v.reserved, "reserved"), sut.reserved);
  eq("fillsAfterRevoke", asInt(v.fillsAfterRevoke, "fillsAfterRevoke"), sut.fillsAfterRevoke);
  const st = asMap(v.orderState, "orderState");
  const nt = asMap(v.orderNotional, "orderNotional");
  for (const o of ORDERS) {
    eq(`orderState[${String(o)}]`, asStr(st.get(o), "orderState[o]"), sut.orderState.get(o));
    eq(
      `orderNotional[${String(o)}]`,
      asInt(nt.get(o), "orderNotional[o]"),
      sut.orderNotional.get(o),
    );
  }
}

/** Replays every step of every trace through the real trade-session gate. */
export function replayTradingSession(
  traces: readonly ItfTrace[],
  mutant: TradingMutant,
): { steps: number; outcomes: Record<string, number> } {
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new TradingSessionSut(mutant);
    for (const state of trace.states) {
      const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
      const int = (n: string) => asInt(nondetPick(state, n), `nondet ${n}`);
      switch (action) {
        case "init":
          break;
        case "reserve":
          sut.reserve(int("o"), int("a"), int("n"));
          break;
        case "settle":
          sut.settle(int("o"), asBool(nondetPick(state, "f"), "nondet f"));
          break;
        case "revoke":
          sut.revoke();
          break;
        case "expire":
          sut.expire();
          break;
        default:
          fail(trace, state, `unknown action '${action}'`);
      }
      compare(trace, state, sut);
      const key = `${action}:${sut.lastOutcome}`;
      outcomes[key] = (outcomes[key] ?? 0) + 1;
      steps += 1;
    }
  }
  return { steps, outcomes };
}
