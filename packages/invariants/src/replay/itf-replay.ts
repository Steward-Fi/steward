/**
 * Quint-to-code ITF trace replay harness.
 *
 * Generates LIVE traces with `quint run --mbt --out-itf=...` (the `--mbt` flag
 * records the action taken and every nondeterministic pick per state) and
 * replays every concrete step against real Steward workspace code:
 *
 * - `policy_approval_lifecycle.qnt`  -> `@stwd/policy-engine` (`PolicyEngine`)
 * - `trading_session_policy.qnt`     -> `@stwd/trade-sessions` (`checkOrderAllowed`)
 * - `credential_proxy_capability.qnt` -> `@stwd/proxy` + `@stwd/plugin-capabilities` (in-memory PGLite)
 * - `pqc_crypto_agility.qnt`         -> `@stwd/shared/pqc` + `@stwd/vault` (`HybridPqKeystoreBackend`)
 *
 * State and verdict parity is asserted after EVERY transition.
 *
 * Usage:
 *   bun packages/invariants/src/replay/itf-replay.ts          # clean replay, must pass
 *   REPLAY_MUTANT=1 bun packages/invariants/src/replay/itf-replay.ts
 *       # injects every known protocol mutant; exits NON-ZERO when a mutant is detected
 *   REPLAY_MUTANT=<name> ...                                   # one specific mutant
 *
 * The gate's `itf-mutant` target inverts the exit code: the mutant run must FAIL.
 */
import {
  CREDENTIAL_PROXY_MUTANTS,
  type CredentialProxyMutant,
  replayCredentialProxyCapability,
} from "./credential-proxy-capability-adapter";
import {
  generateMbtTraces,
  generateTestWitnessTraces,
  type ItfTrace,
  ReplayDivergence,
} from "./itf";
import { POLICY_MUTANTS, type PolicyMutant, replayPolicyApproval } from "./policy-approval-adapter";
import { PQC_MUTANTS, type PqcMutant, replayPqcCryptoAgility } from "./pqc-crypto-agility-adapter";
import {
  replayTradingSession,
  TRADING_MUTANTS,
  type TradingMutant,
} from "./trading-session-adapter";

export type ReplayMutant = PolicyMutant | TradingMutant | CredentialProxyMutant | PqcMutant;

export const ALL_MUTANTS: readonly ReplayMutant[] = [
  ...POLICY_MUTANTS,
  ...TRADING_MUTANTS,
  ...CREDENTIAL_PROXY_MUTANTS,
  ...PQC_MUTANTS,
];

export interface ReplaySummary {
  readonly protocol:
    | "policy_approval_lifecycle"
    | "trading_session_policy"
    | "credential_proxy_capability"
    | "pqc_crypto_agility";
  readonly seed: string;
  readonly traces: number;
  readonly stepsReplayed: number;
  readonly mutant: ReplayMutant;
  readonly outcomes: Readonly<Record<string, number>>;
}

export interface ReplayOptions {
  readonly seed?: string;
  readonly policyTraces?: number;
  readonly tradingTraces?: number;
  readonly credentialProxyTraces?: number;
  readonly pqcTraces?: number;
  readonly maxSteps?: number;
}

export const DEFAULT_SEED = "0x5157";

// Outcomes that must be exercised by the clean replay, otherwise the replay is
// vacuous (e.g. random simulation never reached a manual approval).
const REQUIRED_POLICY_OUTCOMES = [
  "submit:ALLOW",
  "submit:NEEDS_MANUAL",
  "submit:NACK",
  "approve:approved",
  "approve:digest_mismatch",
  "approve:reeval_denied",
  "execute:executed",
  "execute:already_executed",
];
const REQUIRED_TRADING_OUTCOMES = [
  "reserve:reserved",
  "reserve:asset-not-allowed",
  "reserve:per-order-cap-exceeded",
  "reserve:daily-cap-exceeded",
  "reserve:session-not-active",
  "settle:filled",
  "settle:released",
];
const REQUIRED_CREDENTIAL_PROXY_OUTCOMES = [
  "invoke:signature_rejected",
  "invoke:grant_rejected",
  "invoke:quota_exhausted",
  "invoke:dispatched",
  "readSecret:readback_denied",
  "tick:tick",
];

interface TraceCorpus {
  readonly policy: readonly ItfTrace[];
  readonly trading: readonly ItfTrace[];
  readonly credentialProxy: readonly ItfTrace[];
  readonly pqc: readonly ItfTrace[];
}

// Every model operation must be replayed with the verdict the model requires.
const REQUIRED_PQC_OUTCOMES = [
  "rewrap3:accepted",
  "rewrap3:rejected",
  "rewrap5:accepted",
  "wrapRetired:rejected",
  "openWrongContext:rejected",
  "openTampered:rejected",
  "open:accepted",
  "openLegacyDisabled:rejected",
  "openLegacyMigration:accepted",
  "verifyHybridBoth:accepted",
  "verifyPqOnly:accepted",
  "verifyHybridClassical:rejected",
  "verifyHybridPq:rejected",
];

/** Generates the live MBT trace corpus for all replayed protocols. */
export function generateCorpus(opts: ReplayOptions = {}): TraceCorpus {
  const seed = opts.seed ?? DEFAULT_SEED;
  const maxSteps = opts.maxSteps ?? 25;
  const tradingTraces = opts.tradingTraces ?? 600;
  const credentialProxyTraces = opts.credentialProxyTraces ?? 40;
  return {
    policy: generateMbtTraces({
      spec: "policy_approval_lifecycle.qnt",
      seed,
      traces: opts.policyTraces ?? 300,
      maxSteps,
    }),
    trading: [
      // Full step: includes the kill switch and expiry.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: Math.ceil(tradingTraces / 2),
        maxSteps: 12,
      }),
      // Order-focused step: reaches the rolling-cap and fill paths.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: Math.ceil(tradingTraces / 2),
        maxSteps: 12,
        step: "orderStep",
      }),
    ],
    credentialProxy: [
      // Full step: exercises tick/grant-expiry, readSecret, and mixed rejections.
      ...generateMbtTraces({
        spec: "credential_proxy_capability.qnt",
        seed,
        traces: Math.ceil(credentialProxyTraces / 2),
        maxSteps: 16,
      }),
      // Invoke-focused step: drives traces deep into dispatch and quota exhaustion.
      ...generateMbtTraces({
        spec: "credential_proxy_capability.qnt",
        seed,
        traces: Math.ceil(credentialProxyTraces / 2),
        maxSteps: 35,
        step: "invokeStep",
      }),
    ],
    pqc: [
      // Named witnesses pin the upgrade-then-downgrade path deterministically.
      ...generateTestWitnessTraces("pqc_crypto_agility.qnt"),
      ...generateMbtTraces({
        spec: "pqc_crypto_agility.qnt",
        seed,
        traces: opts.pqcTraces ?? 60,
        maxSteps: 12,
      }),
    ],
  };
}

function isPqcMutant(m: ReplayMutant): m is PqcMutant {
  return m === "none" || (PQC_MUTANTS as readonly string[]).includes(m);
}

function isPolicyMutant(m: ReplayMutant): m is PolicyMutant {
  return m === "none" || (POLICY_MUTANTS as readonly string[]).includes(m);
}

function isTradingMutant(m: ReplayMutant): m is TradingMutant {
  return m === "none" || (TRADING_MUTANTS as readonly string[]).includes(m);
}

function isCredentialProxyMutant(m: ReplayMutant): m is CredentialProxyMutant {
  return m === "none" || (CREDENTIAL_PROXY_MUTANTS as readonly string[]).includes(m);
}

function assertCoverage(protocol: string, outcomes: Record<string, number>, required: string[]) {
  const missing = required.filter((k) => (outcomes[k] ?? 0) === 0);
  if (missing.length > 0) {
    throw new Error(
      `[${protocol}] vacuous replay: outcomes never exercised: ${missing.join(", ")}`,
    );
  }
}

/** Replays the corpus against real Steward code under one mutant ("none" = clean). */
export async function replayCorpus(
  corpus: TraceCorpus,
  mutant: ReplayMutant,
  seed = DEFAULT_SEED,
): Promise<ReplaySummary[]> {
  const summaries: ReplaySummary[] = [];
  if (isPolicyMutant(mutant)) {
    const res = await replayPolicyApproval(corpus.policy, mutant);
    if (mutant === "none") {
      assertCoverage("policy_approval_lifecycle", res.outcomes, REQUIRED_POLICY_OUTCOMES);
    }
    summaries.push({
      protocol: "policy_approval_lifecycle",
      seed,
      traces: corpus.policy.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isTradingMutant(mutant)) {
    const res = replayTradingSession(corpus.trading, mutant);
    if (mutant === "none") {
      assertCoverage("trading_session_policy", res.outcomes, REQUIRED_TRADING_OUTCOMES);
    }
    summaries.push({
      protocol: "trading_session_policy",
      seed,
      traces: corpus.trading.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isCredentialProxyMutant(mutant)) {
    const res = await replayCredentialProxyCapability(corpus.credentialProxy, mutant);
    if (mutant === "none") {
      assertCoverage(
        "credential_proxy_capability",
        res.outcomes,
        REQUIRED_CREDENTIAL_PROXY_OUTCOMES,
      );
    }
    summaries.push({
      protocol: "credential_proxy_capability",
      seed,
      traces: corpus.credentialProxy.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isPqcMutant(mutant)) {
    const res = await replayPqcCryptoAgility(corpus.pqc, mutant);
    if (mutant === "none") {
      assertCoverage("pqc_crypto_agility", res.outcomes, REQUIRED_PQC_OUTCOMES);
    }
    summaries.push({
      protocol: "pqc_crypto_agility",
      seed,
      traces: corpus.pqc.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  return summaries;
}

/** Runs each mutant and reports whether replay detected (killed) it. */
export async function killMutants(
  corpus: TraceCorpus,
  mutants: readonly ReplayMutant[] = ALL_MUTANTS,
): Promise<{ mutant: ReplayMutant; killed: boolean; detail: string }[]> {
  const results: { mutant: ReplayMutant; killed: boolean; detail: string }[] = [];
  for (const mutant of mutants) {
    try {
      await replayCorpus(corpus, mutant);
      results.push({ mutant, killed: false, detail: "replay passed (mutant SURVIVED)" });
    } catch (err) {
      // Only a genuine model/implementation divergence counts as a kill. Any
      // other error (bad trace shape, quint failure) is infrastructure and is rethrown.
      if (!(err instanceof ReplayDivergence)) throw err;
      results.push({ mutant, killed: true, detail: err.message });
    }
  }
  return results;
}

function selectedMutants(raw: string | undefined): readonly ReplayMutant[] | null {
  if (raw === undefined || raw === "" || raw === "0" || raw === "none") return null;
  if (raw === "1" || raw === "all") return ALL_MUTANTS;
  const names = raw.split(",").map((s) => s.trim());
  for (const n of names) {
    if (!(ALL_MUTANTS as readonly string[]).includes(n)) {
      throw new Error(`Unknown REPLAY_MUTANT '${n}'. Known: ${ALL_MUTANTS.join(", ")}`);
    }
  }
  return names as ReplayMutant[];
}

async function main(): Promise<number> {
  const seed = process.env.REPLAY_SEED ?? DEFAULT_SEED;
  const corpus = generateCorpus({ seed });
  const mutants = selectedMutants(process.env.REPLAY_MUTANT);

  if (mutants === null) {
    const summaries = await replayCorpus(corpus, "none", seed);
    for (const s of summaries) {
      console.log(
        `[itf-replay] ${s.protocol}: ${String(s.traces)} traces, ${String(s.stepsReplayed)} steps replayed against real code, parity OK`,
      );
    }
    return 0;
  }

  const results = await killMutants(corpus, mutants);
  let killed = 0;
  for (const r of results) {
    console.log(
      `[itf-replay] mutant ${r.mutant}: ${r.killed ? "KILLED" : "SURVIVED"} (${r.detail})`,
    );
    if (r.killed) killed += 1;
  }
  const allKilled = killed === results.length;
  console.log(
    `[itf-replay] ${String(killed)}/${String(results.length)} mutants killed${allKilled ? "" : " (SURVIVORS PRESENT)"}`,
  );
  // Exit codes: 1 = every injected mutant was detected (expected for REPLAY_MUTANT runs),
  // 3 = at least one mutant survived (replay is too weak), so the gate can tell them apart.
  return allKilled ? 1 : 3;
}

if (import.meta.main) {
  main()
    .then((code) => process.exit(code))
    .catch(() => {
      console.error("[itf-replay] unexpected fatal error");
      process.exit(2);
    });
}
