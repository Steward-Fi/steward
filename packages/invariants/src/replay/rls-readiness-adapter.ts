/**
 * `rls_readiness.qnt` -> the real RLS readiness gate (`createRlsReadinessGate`
 * in packages/api/src/rls-readiness.ts) and env policy (`decideRlsReadiness`
 * in @stwd/db). Model authority `a` is a distinct DATABASE_URL with the same
 * four roles; the catalog check is an injected deferred `assertReady` that the
 * adapter settles at each model `complete` with the model's `safe` verdict.
 * After every step the adapter asserts the request outcome (skip reason,
 * typed refusal code, served, or still pending), the number of catalog checks
 * started per authority, how many parked callers were served or failed, and
 * the gate's per-authority status against the model `st`.
 */
import { __setRlsReadinessFaultForTests, type RlsReadinessFault } from "@stwd/db";
import {
  asBool,
  asInt,
  asMap,
  asRecord,
  asStr,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const RLS_READINESS_MUTANTS = [
  "rls_cache_failure_as_success",
  "rls_skip_pglite_mode_without_override",
  "rls_unknown_env_not_enforced",
  "rls_serve_before_ready",
  "rls_authority_key_ignores_url",
  "rls_duplicate_check",
] as const;
export type RlsReadinessMutant = (typeof RLS_READINESS_MUTANTS)[number];

const FAULTS: Record<RlsReadinessMutant, RlsReadinessFault> = {
  rls_cache_failure_as_success: "cache_failure_as_success",
  rls_skip_pglite_mode_without_override: "skip_pglite_mode_without_override",
  rls_unknown_env_not_enforced: "unknown_env_not_enforced",
  rls_serve_before_ready: "serve_before_ready",
  rls_authority_key_ignores_url: "authority_key_ignores_url",
  rls_duplicate_check: "duplicate_check",
};
const AUTHS = [1, 2, 3] as const;
const CAP = 2;

type Gate = import("../../../api/src/rls-readiness").RlsReadinessGate;
type Caller = { state: "pending" | "served" | "failed"; code?: string; reason?: string };
type Deferred = { resolve: () => void; reject: (error: Error) => void };

const flush = () => new Promise<void>((resolve) => setImmediate(resolve));

function envFor(nodeEnv: string, pgliteMode: boolean, a: number) {
  const env: Record<string, string | undefined> = {
    DATABASE_URL: `postgresql://replay.invalid/authority-${String(a)}`,
    DATABASE_DRIVER: "postgres-js",
    STEWARD_APP_DATABASE_ROLE: "steward_app",
    STEWARD_PLATFORM_DATABASE_ROLE: "steward_platform",
    STEWARD_BOOTSTRAP_DATABASE_ROLE: "steward_bootstrap_owner",
    STEWARD_MIGRATION_DATABASE_ROLE: "steward_migrator",
  };
  if (nodeEnv !== "unset") env.NODE_ENV = nodeEnv;
  if (pgliteMode) env.STEWARD_DB_MODE = "pglite";
  return env;
}

export async function replayRlsReadiness(
  traces: readonly ItfTrace[],
  mutant: RlsReadinessMutant | "none",
) {
  const { createRlsReadinessGate } = (await import("../../../api/src/rls-readiness")) as {
    createRlsReadinessGate: (o: { maxAuthorities: number }) => Gate;
  };
  const outcomes: Record<string, number> = {};
  const bump = (k: string) => {
    outcomes[k] = (outcomes[k] ?? 0) + 1;
  };
  let steps = 0;
  if (mutant !== "none") __setRlsReadinessFaultForTests(FAULTS[mutant]);
  try {
    for (const trace of traces) {
      const first = trace.states.find((s) => s.vars.nodeEnv !== undefined)?.vars ?? {};
      const nodeEnv = asStr(first.nodeEnv, "nodeEnv");
      const override = asBool(first.override, "override");
      const pgliteMode = asBool(first.pgliteMode, "pgliteMode");
      const gate = createRlsReadinessGate({ maxAuthorities: CAP });
      const started = new Map<number, number>(AUTHS.map((a) => [a, 0]));
      const pendingChecks = new Map<number, Deferred[]>(AUTHS.map((a) => [a, []]));
      const parked = new Map<number, Caller[]>(AUTHS.map((a) => [a, []]));
      const assertReady = async (db: unknown) => {
        const a = (db as { authority: number }).authority;
        started.set(a, (started.get(a) ?? 0) + 1);
        await new Promise<void>((resolve, reject) => {
          pendingChecks.get(a)?.push({ resolve, reject });
        });
      };
      for (const state of trace.states) {
        noteReplayStep("rls_readiness", trace, state);
        if (state.vars.event === undefined) continue;
        const where = `${trace.source}:${String(state.index)}`;
        const diverge = (detail: string): never => {
          throw new ReplayDivergence(`[rls_readiness] divergence ${where}: ${detail}`);
        };
        const e = asRecord(state.vars.event, "event");
        const op = asStr(e.op, "op");
        const a = asInt(e.a, "a");
        const outcome = asStr(e.outcome, "outcome");
        const st = asMap(state.vars.st, "st");
        const inflight = asMap(state.vars.inflight, "inflight");
        if (op === "request") {
          const before = started.get(a) ?? 0;
          const caller: Caller = { state: "pending" };
          gate
            .ensure(envFor(nodeEnv, pgliteMode, a), {
              pgliteOverride: override,
              db: () => ({ authority: a }) as never,
              assertReady: assertReady as never,
            })
            .then(
              (decision) => {
                caller.state = "served";
                caller.reason = decision.kind === "skip" ? decision.reason : "check";
              },
              (error: { code?: unknown }) => {
                caller.state = "failed";
                caller.code = typeof error?.code === "string" ? error.code : "uncoded";
              },
            );
          await flush();
          const newChecks = (started.get(a) ?? 0) - before;
          const expect = (want: Caller["state"], extra?: string) => {
            if (caller.state !== want)
              diverge(`request ${outcome}: caller ${caller.state}, model ${want}`);
            if (extra !== undefined && (caller.code ?? caller.reason) !== extra)
              diverge(`request ${outcome}: got ${String(caller.code ?? caller.reason)}`);
          };
          if (outcome === "skip_embedded") expect("served", "embedded");
          else if (outcome === "skip_env") expect("served", "unenforced-env");
          else if (outcome === "refused_pglite")
            expect("failed", "RLS_READINESS_PGLITE_WITHOUT_OVERRIDE");
          else if (outcome === "cap_exhausted")
            expect("failed", "RLS_READINESS_AUTHORITY_CACHE_EXHAUSTED");
          else if (outcome === "served") expect("served", "check");
          else if (outcome === "started" || outcome === "joined") {
            expect("pending");
            parked.get(a)?.push(caller);
          } else diverge(`unexpected request outcome ${outcome}`);
          const wantChecks = outcome === "started" ? 1 : 0;
          if (newChecks !== wantChecks)
            diverge(`request ${outcome}: ${String(newChecks)} catalog checks started`);
          bump(`request:${outcome}`);
        } else if (op === "complete") {
          const k = asInt(e.k, "k");
          const checks = pendingChecks.get(k) ?? [];
          if (checks.length !== 1) diverge(`complete: ${String(checks.length)} checks in flight`);
          const check = checks.shift() as Deferred;
          if (outcome === "ready") check.resolve();
          else check.reject(new Error("RLS_DEPLOYMENT_ROLE_UNSAFE"));
          await flush();
          const callers = parked.get(k) ?? [];
          parked.set(k, []);
          const served = callers.filter((c) => c.state === "served").length;
          if (served !== asInt(e.served, "served"))
            diverge(`complete ${outcome}: served ${String(served)}, model ${String(e.served)}`);
          if (callers.some((c) => c.state === "pending")) diverge("a parked caller never settled");
          bump(`complete:${outcome}`);
        } else if (op === "repair") bump("repair");
        else if (op !== "init") diverge(`unexpected op ${op}`);
        for (const k of AUTHS) {
          const status = gate.status(envFor(nodeEnv, pgliteMode, k));
          const model = asStr(st.get(k) as ItfValue, "st");
          // The real gate holds no entry for a refused or skipped config.
          if (status !== model) diverge(`authority ${String(k)} status ${status}, model ${model}`);
          const inFlight = (pendingChecks.get(k) ?? []).length;
          if (inFlight !== asInt(inflight.get(k) as ItfValue, "inflight"))
            diverge(`authority ${String(k)} has ${String(inFlight)} catalog checks in flight`);
        }
        steps++;
      }
      // Release anything a trace left in flight so no promise outlives the run.
      for (const checks of pendingChecks.values()) for (const c of checks) c.resolve();
      await flush();
    }
  } finally {
    if (mutant !== "none") __setRlsReadinessFaultForTests(null);
  }
  return { steps, outcomes };
}
