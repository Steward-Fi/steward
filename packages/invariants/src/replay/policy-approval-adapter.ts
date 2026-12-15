/**
 * Replay adapter: `quint/policy_approval_lifecycle.qnt` against the real
 * `@stwd/policy-engine` (`PolicyEngine.evaluate` with the real
 * `approved-addresses` and `auto-approve-threshold` evaluators).
 *
 * The adapter is the thin orchestration layer the API performs around the
 * engine (submit -> queue -> digest-bound approval with re-evaluation ->
 * single-use execution). Mutants are injected ONLY into this orchestration
 * layer, never into the engine, so a killed mutant proves the replay can see a
 * real protocol bug in the request lifecycle.
 */
import { createHash } from "node:crypto";
import { PolicyEngine } from "@stwd/policy-engine";
import type { PolicyRule, SignRequest } from "@stwd/shared";
import {
  asBool,
  asInt,
  asMap,
  asRecord,
  asSet,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export type PolicyMutant =
  | "none"
  | "policy_hard_fail_queued"
  | "policy_skip_reeval"
  | "policy_double_execute";

export const POLICY_MUTANTS: readonly PolicyMutant[] = [
  "policy_hard_fail_queued",
  "policy_skip_reeval",
  "policy_double_execute",
];

const REQUESTS = [0, 1] as const;
const CHAIN_ID = 8453;
const THRESHOLD_WEI = "2";
const DEST_ADDRESSES: Readonly<Record<number, string>> = {
  0: "0x1111111111111111111111111111111111111111",
  1: "0x2222222222222222222222222222222222222222",
};

type Status = "none" | "authorized" | "queued" | "denied" | "executed";
type Verdict = "ALLOW" | "NEEDS_MANUAL" | "NACK";

interface Grant {
  allowlisted: boolean;
  policiesOn: boolean;
  digestBound: boolean;
}

function destAddress(d: number): string {
  const a = DEST_ADDRESSES[d];
  if (!a) throw new Error(`No address fixture for destination ${String(d)}`);
  return a;
}

/** Content digest binding an approval to the exact request (destination, value, chain). */
export function requestDigest(dest: number, value: number): string {
  return createHash("sha256")
    .update(JSON.stringify({ chainId: CHAIN_ID, to: destAddress(dest), value: String(value) }))
    .digest("hex");
}

class PolicyApprovalSut {
  private readonly engine = new PolicyEngine();
  readonly status = new Map<number, Status>(REQUESTS.map((r) => [r, "none"]));
  readonly reqDest = new Map<number, number>(REQUESTS.map((r) => [r, 0]));
  readonly reqValue = new Map<number, number>(REQUESTS.map((r) => [r, 0]));
  readonly allowlist = new Set<number>([0]);
  policiesOn = true;
  readonly execCount = new Map<number, number>(REQUESTS.map((r) => [r, 0]));
  readonly grant = new Map<number, Grant>(
    REQUESTS.map((r) => [r, { allowlisted: false, policiesOn: false, digestBound: false }]),
  );
  lastOutcome = "init";

  constructor(private readonly mutant: PolicyMutant) {}

  private rules(): PolicyRule[] {
    return [
      {
        id: "allowlist",
        type: "approved-addresses",
        enabled: this.policiesOn,
        config: { mode: "whitelist", addresses: [...this.allowlist].sort().map(destAddress) },
      },
      {
        id: "auto-approve",
        type: "auto-approve-threshold",
        enabled: this.policiesOn,
        config: { threshold: THRESHOLD_WEI },
      },
    ];
  }

  private async verdict(dest: number, value: number): Promise<Verdict> {
    const request: SignRequest = {
      agentId: "replay-agent",
      tenantId: "replay-tenant",
      to: destAddress(dest),
      value: String(value),
      chainId: CHAIN_ID,
    };
    const res = await this.engine.evaluate(this.rules(), {
      request,
      recentTxCount1h: 0,
      recentTxCount24h: 0,
      spentToday: 0n,
      spentThisWeek: 0n,
    });
    if (res.approved) return "ALLOW";
    if (res.requiresManualApproval) return "NEEDS_MANUAL";
    // MUTANT: a hard failure is upgraded to "needs manual approval".
    if (this.mutant === "policy_hard_fail_queued" && this.policiesOn) return "NEEDS_MANUAL";
    return "NACK";
  }

  async submit(r: number, d: number, v: number): Promise<void> {
    if (this.status.get(r) !== "none") {
      this.lastOutcome = "duplicate";
      return;
    }
    const vd = await this.verdict(d, v);
    this.reqDest.set(r, d);
    this.reqValue.set(r, v);
    if (vd === "ALLOW") {
      this.status.set(r, "authorized");
      this.grant.set(r, { allowlisted: true, policiesOn: true, digestBound: true });
    } else {
      this.status.set(r, vd === "NEEDS_MANUAL" ? "queued" : "denied");
    }
    this.lastOutcome = vd;
  }

  async approve(r: number, presentedDigest: string): Promise<void> {
    const queued = this.status.get(r) === "queued";
    const dest = this.reqDest.get(r) ?? 0;
    const value = this.reqValue.get(r) ?? 0;
    const digestOk = presentedDigest === requestDigest(dest, value);
    if (!queued) {
      this.lastOutcome = "not_queued";
      return;
    }
    if (!digestOk) {
      this.lastOutcome = "digest_mismatch";
      return;
    }
    // Re-evaluate the CURRENT policy set under the approval lock.
    const reOk =
      this.mutant === "policy_skip_reeval" ? true : (await this.verdict(dest, value)) !== "NACK";
    if (!reOk) {
      this.status.set(r, "denied");
      this.lastOutcome = "reeval_denied";
      return;
    }
    this.status.set(r, "authorized");
    this.grant.set(r, {
      allowlisted: this.allowlist.has(dest),
      policiesOn: this.policiesOn,
      digestBound: digestOk,
    });
    this.lastOutcome = "approved";
  }

  execute(r: number): void {
    const st = this.status.get(r);
    const consumable =
      st === "authorized" || (this.mutant === "policy_double_execute" && st === "executed");
    if (consumable) {
      this.status.set(r, "executed");
      this.execCount.set(r, (this.execCount.get(r) ?? 0) + 1);
      this.lastOutcome = "executed";
      return;
    }
    this.lastOutcome = st === "executed" ? "already_executed" : "execute_denied";
  }

  setAllowlisted(d: number, on: boolean): void {
    if (on) this.allowlist.add(d);
    else this.allowlist.delete(d);
    this.lastOutcome = "policy_changed";
  }

  setPolicies(on: boolean): void {
    this.policiesOn = on;
    this.lastOutcome = "policy_changed";
  }
}

function fail(trace: ItfTrace, state: ItfState, detail: string): never {
  throw new ReplayDivergence(
    `[policy_approval_lifecycle] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
  );
}

function compare(trace: ItfTrace, state: ItfState, sut: PolicyApprovalSut): void {
  const v = state.vars;
  const eq = (what: string, model: unknown, impl: unknown) => {
    if (model !== impl) fail(trace, state, `${what}: model=${String(model)} impl=${String(impl)}`);
  };
  eq("lastOutcome", asStr(v.lastOutcome, "lastOutcome"), sut.lastOutcome);
  eq("policiesOn", asBool(v.policiesOn, "policiesOn"), sut.policiesOn);
  const allow = [...asSet(v.allowlist, "allowlist")].map((x) => asInt(x, "allowlist[]")).sort();
  eq("allowlist", allow.join(","), [...sut.allowlist].sort().join(","));
  const status = asMap(v.status, "status");
  const exec = asMap(v.execCount, "execCount");
  const grant = asMap(v.grant, "grant");
  for (const r of REQUESTS) {
    eq(`status[${String(r)}]`, asStr(status.get(r), "status[r]"), sut.status.get(r));
    eq(`execCount[${String(r)}]`, asInt(exec.get(r), "execCount[r]"), sut.execCount.get(r));
    const g = asRecord(grant.get(r), "grant[r]");
    const sg = sut.grant.get(r);
    eq(`grant[${String(r)}].allowlisted`, asBool(g.allowlisted, "g"), sg?.allowlisted);
    eq(`grant[${String(r)}].policiesOn`, asBool(g.policiesOn, "g"), sg?.policiesOn);
    eq(`grant[${String(r)}].digestBound`, asBool(g.digestBound, "g"), sg?.digestBound);
  }
}

/** Replays every step of every trace through the real engine; returns steps replayed. */
export async function replayPolicyApproval(
  traces: readonly ItfTrace[],
  mutant: PolicyMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new PolicyApprovalSut(mutant);
    for (const state of trace.states) {
      noteReplayStep("policy_approval_lifecycle", trace, state);
      const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
      const int = (n: string) => asInt(nondetPick(state, n), `nondet ${n}`);
      const bool = (n: string) => asBool(nondetPick(state, n), `nondet ${n}`);
      switch (action) {
        case "init":
          break;
        case "submit":
          await sut.submit(int("r"), int("d"), int("v"));
          break;
        case "approve":
          await sut.approve(int("r"), requestDigest(int("pd"), int("pv")));
          break;
        case "execute":
          sut.execute(int("r"));
          break;
        case "setAllowlisted":
          sut.setAllowlisted(int("d"), bool("on"));
          break;
        case "setPolicies":
          sut.setPolicies(bool("on"));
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
