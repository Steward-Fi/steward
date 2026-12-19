/**
 * Quint-to-code ITF trace replay harness.
 *
 * Generates LIVE traces with `quint run --mbt --out-itf=...` (the `--mbt` flag
 * records the action taken and every nondeterministic pick per state) and
 * replays every concrete step against real Steward workspace code:
 *
 * - `auth_session_tenant_switch.qnt` -> `@stwd/auth` (JWT, claims, policy, memory store)
 * - `policy_approval_lifecycle.qnt`  -> `@stwd/policy-engine` (`PolicyEngine`)
 * - `trading_session_policy.qnt`     -> `@stwd/trade-sessions` (`TradeSessionManager`) + the
 *   plugin-trading recovery journal (in-memory PGLite)
 * - `credential_proxy_capability.qnt` -> `@stwd/proxy` + `@stwd/plugin-capabilities` (in-memory PGLite)
 * - `onchain_protected_signer.qnt` -> production officer decision + private handoff on an in-memory store
 * - `spend_recovery.qnt` -> api accounting effects, receipt poller, replace/lifecycle
 *   routes and `executeLocalEvmBroadcast` (in-memory PGLite, fake Upstash)
 * - `delegation_chains_attenuation.qnt` -> `/v2/delegations` routes and
 *   `DelegationChainService` (in-memory PGLite)
 * - `oidc_pkce_auth_code.qnt` -> `/auth/oidc/authorize` and `/auth/oidc/token`
 *   routes (in-memory PGLite, memory challenge store)
 * - `safe_multisig_orchestrator.qnt` -> `/safe` routes (in-memory PGLite, injected RPC)
 * - `audit_hmac_rotation.qnt` -> `@stwd/db` audit writer + api `verifyAuditChain` (in-memory PGLite)
 * - `rls_readiness.qnt` -> api `createRlsReadinessGate` + `@stwd/db` `decideRlsReadiness`
 *   (injected deferred catalog check)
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
  AUDIT_HMAC_MUTANTS,
  type AuditHmacMutant,
  replayAuditHmacRotation,
} from "./audit-hmac-rotation-adapter";
import { AUTH_MUTANTS, type AuthMutant, replayAuth } from "./auth-session-tenant-switch-adapter";
import {
  CREDENTIAL_PROXY_MUTANTS,
  type CredentialProxyMutant,
  replayCredentialProxyCapability,
} from "./credential-proxy-capability-adapter";
import {
  DELEGATION_MUTANTS,
  DELEGATION_REPLAYED_WITNESSES,
  type DelegationMutant,
  replayDelegationChains,
} from "./delegation-chains-adapter";
import {
  ROTATION_MUTANTS,
  type RotationMutant,
  replayIdentityKeyRotation,
} from "./identity-key-rotation-adapter";
import {
  generateMbtTraces,
  generateTestWitnessTraces,
  type ItfTrace,
  ReplayDivergence,
} from "./itf";
import { OIDC_MUTANTS, type OidcMutant, replayOidcPkce } from "./oidc-pkce-adapter";
import {
  replaySigner,
  SIGNER_COORDINATOR_MUTANTS,
  SIGNER_CORE_MUTANTS,
  SIGNER_MUTANTS,
  type SignerMutant,
} from "./onchain-protected-signer-adapter";
import { POLICY_MUTANTS, type PolicyMutant, replayPolicyApproval } from "./policy-approval-adapter";
import { replayProgress, sanitizeErrorMessage } from "./replay-diagnostics";
import {
  RLS_READINESS_MUTANTS,
  type RlsReadinessMutant,
  replayRlsReadiness,
} from "./rls-readiness-adapter";
import { replaySafe, SAFE_MUTANTS, type SafeMutant } from "./safe-multisig-adapter";
import { ATTEMPT_MUTANTS, type AttemptMutant, replaySpendAttempt } from "./spend-attempt-adapter";
import {
  replaySpendRecovery,
  SPEND_RECOVERY_MUTANTS,
  type SpendRecoveryMutant,
} from "./spend-recovery-adapter";
import {
  REVOCATION_MUTANTS,
  type RevocationMutant,
  replayRevocation,
} from "./token-revocation-adapter";
import {
  replayTradingSession,
  TRADING_MUTANTS,
  type TradingMutant,
} from "./trading-session-adapter";

export type ReplayMutant =
  | RevocationMutant
  | PolicyMutant
  | TradingMutant
  | CredentialProxyMutant
  | AuthMutant
  | SignerMutant
  | AttemptMutant
  | SpendRecoveryMutant
  | DelegationMutant
  | OidcMutant
  | SafeMutant
  | RotationMutant
  | AuditHmacMutant
  | RlsReadinessMutant;

export const ALL_MUTANTS: readonly ReplayMutant[] = [
  ...POLICY_MUTANTS,
  ...TRADING_MUTANTS,
  ...CREDENTIAL_PROXY_MUTANTS,
  ...AUTH_MUTANTS,
  ...SIGNER_MUTANTS,
  ...ATTEMPT_MUTANTS,
  ...SPEND_RECOVERY_MUTANTS,
  ...DELEGATION_MUTANTS,
  ...OIDC_MUTANTS,
  ...SAFE_MUTANTS,
  ...REVOCATION_MUTANTS,
  ...ROTATION_MUTANTS,
  ...AUDIT_HMAC_MUTANTS,
  ...RLS_READINESS_MUTANTS,
];

export interface ReplaySummary {
  readonly protocol:
    | "policy_approval_lifecycle"
    | "trading_session_policy"
    | "credential_proxy_capability"
    | "auth_session_tenant_switch"
    | "onchain_protected_signer"
    | "spend_attempt"
    | "spend_recovery"
    | "delegation_chains_attenuation"
    | "token_revocation"
    | "oidc_pkce_auth_code"
    | "safe_multisig_orchestrator"
    | "identity_key_rotation"
    | "audit_hmac_rotation"
    | "rls_readiness";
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
  /** Random traces, in addition to all deterministic signer witnesses. */
  readonly signerTraces?: number;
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
  "admit:admitted",
  "admit:asset-not-allowed",
  "admit:per-order-cap-exceeded",
  "admit:daily-cap-exceeded",
  "admit:session-not-active",
  "fence:reserved",
  "fence:session-not-active",
  "dispatch:submitting",
  "dispatch:revoked-before-submit",
  "preDispatchFail:pre-dispatch-failed",
  "venue:filled",
  "venue:submitted",
  "venue:rejected",
  "venue:pre-dispatch-failed",
  "venue:ambiguous",
  // Revoke or expiry while the order was in flight: audited.
  "venue:filled_after_revoke",
  "venue:submitted_after_revoke",
  "venue:submitted_after_expiry",
  // Direct result after reconcile claimed the row (r1 P1).
  "venue:late_ambiguous",
  "reconcile:lease_live",
  "venue:late_accepted",
  "venue:late_accepted_after_revoke",
  "reconcile:reconciled",
  // A second reconcile on an already-claimed row.
  "reconcile:reconcile_lost",
  // gapStep (current divergences, FINDING T1 and T2).
  "staleCacheWrite:stale_cache_active",
  "venue:late_rejected",
];
const REQUIRED_AUTH_OUTCOMES = [
  "verified",
  "factor_denied",
  "rotated",
  "switched",
  "invalid",
  "reuse",
  "step_up_required",
  "login_method_not_allowed",
  // Fresh MFA and a member destination, but missing or prototype-named provenance.
  "provenance_unverified",
  "not_member",
  "enrolled",
  "personal_issued",
  "personal_unverified",
  "personal_disabled",
  "session_enrolled",
  "enrollment_denied",
  "already_registered",
];
const REQUIRED_CREDENTIAL_PROXY_OUTCOMES = [
  "invoke:signature_rejected",
  "invoke:grant_rejected",
  "invoke:quota_exhausted",
  "invoke:dispatched",
  "readSecret:readback_denied",
  "tick:tick",
];

const REQUIRED_SPEND_RECOVERY_OUTCOMES = [
  "admitted",
  "signed_only",
  "checkpointed",
  "checkpoint_failed",
  "sent",
  "accepted",
  "outcome_unknown_lost",
  "outcome_unknown_refused",
  "completed_in_request",
  "committed",
  "rolled_back",
  "completed",
  "completed_marker_hit",
  "already_complete",
  "fault_released",
  "poll_skip",
  "poll_no_receipt",
  "poll_shallow_broadcast",
  "poll_promoted",
  "poll_confirmed",
  "poll_reverted",
  "replaced",
  "poll_cas_lost",
  "operator_broadcast",
  // driftStep: S2, S3 (lifecycle relabels on the real handler) and S7.
  "replaced_signed",
  "operator_failed",
  "operator_confirmed",
  "operator_failed_confirmed",
  "operator_failed_hash_conflict",
  "refused_poll_confirmed",
  "refused_pending_hash_conflict",
  "operator_failed_noop",
  "operator_failed_signed_origin",
  "operator_confirm_rejected",
  "operator_accounting_pending",
  "rolled_back_after_send",
  "rolled_back_after_debit",
  "readmitted_after_orphan",
  "charged_again_after_orphan",
];

const REQUIRED_DELEGATION_OUTCOMES = [
  "createRoot:ok",
  "createRoot:forbidden",
  "createChild:ok",
  "createChild:scope_widened",
  "createChild:budget_widened",
  "createChild:expiry_widened",
  "createChild:depth_widened",
  "createChild:depth_exceeded",
  "createChild:delegation_forbidden",
  "createChild:invalid_scope",
  "createChild:ancestor_revoked",
  "createChild:ancestor_expired",
  "createChild:not_found",
  "reserve:ok",
  "reserve:replayed",
  "reserve:conflict",
  "reserve:budget_exceeded",
  "reserve:ancestor_revoked",
  "reserve:ancestor_expired",
  "reserve:not_found",
  "settled:ok",
  "settled:idempotent",
  "settled:conflict",
  "settled:not_found",
  "released:ok",
  "released:idempotent",
  "released:conflict",
  "released:not_found",
  "createRoot:depth_exceeded",
  "createRoot:invalid_scope",
  "revoke:ok",
  "revoke:not_found",
  "revokeBegin:ok",
  "revokeCommit:ok",
  "tick:ok",
  // Derived: D1 out-of-scope reserve, D2 stale cascade and orphan settle.
  "reserve_out_of_scope",
  "stale_cascade_missed",
  "orphan_settled",
];

const REQUIRED_OIDC_OUTCOMES = [
  "authorize:issued",
  "authorize:login_required",
  "authorize:invalid_client",
  "authorize:redirect_mismatch",
  "authorize:client_tenant_denied",
  "authorize:method_rejected",
  "authorize:challenge_invalid",
  "token:token",
  "token:token_with_nonce",
  "token:invalid_grant",
  "token:client_mismatch",
  "token:client_tenant_mismatch",
  "token:redirect_mismatch",
  "token:verifier_invalid",
  "token:pkce_failed",
  "token:access_denied",
  "revoke:ok",
  "restore:ok",
  "rebind:ok",
  "tick:ok",
  // Exact 120s TTL boundary, probed once outside the model traces.
  "boundary:token_at_119999ms",
  "boundary:invalid_grant_at_120000ms",
];

const REQUIRED_SAFE_OUTCOMES = [
  "account:forbidden",
  "account:found",
  "account:noAccount",
  "cancel:cancelled",
  "cancel:closed",
  "cancel:forbidden",
  "cancel:mfa",
  "cancel:noProposal",
  "payload:afterAdvance",
  "payload:mfa",
  "payload:noProposal",
  "payload:nonce_consumed",
  "payload:notNext",
  "payload:notReady",
  "payload:owners_drift",
  "payload:payload",
  "payload:repeat",
  "payload:rpc_unavailable",
  "payload:threshold_drift",
  "proposal:forbidden",
  "proposal:found",
  "proposal:noProposal",
  "propose:created",
  "propose:delegateDenied",
  "propose:identical",
  "propose:mfa",
  "propose:noAccount",
  "propose:nonce_consumed",
  "propose:owners_drift",
  "propose:rpc_unavailable",
  "propose:threshold_drift",
  "raceSign:ready",
  "raceSign:signatures_changed",
  "recheck:ready",
  "recheck:alreadyReady",
  "recheck:rpc_unavailable",
  "recheck:closed",
  "recheck:pending",
  "recheck:signer_independence",
  "recheck:forbidden",
  "recheck:mfa",
  "recheck:noProposal",
  "refresh:changed",
  "refresh:mfa",
  "refresh:noAccount",
  "refresh:rpc_unavailable",
  "refresh:unchanged",
  "register:forbidden",
  "register:mfa",
  "register:registered",
  "register:registeredAlready",
  "register:roleConflict",
  "register:rpc_unavailable",
  "sign:badSignature",
  "sign:closed",
  "sign:custody",
  "sign:demotion",
  "sign:duplicate",
  "sign:mfa",
  "sign:noProposal",
  "sign:nonOwner",
  "sign:nonce_consumed",
  "sign:owners_drift",
  "sign:pending",
  "sign:ready",
  "sign:rpc_unavailable",
  "sign:signer_independence",
  "sign:threshold_drift",
];

interface TraceCorpus {
  readonly auth: readonly ItfTrace[];
  readonly signer: readonly ItfTrace[];
  readonly policy: readonly ItfTrace[];
  readonly trading: readonly ItfTrace[];
  readonly credentialProxy: readonly ItfTrace[];
  readonly spendAttempt: readonly ItfTrace[];
  readonly spendRecovery: readonly ItfTrace[];
  readonly delegation: readonly ItfTrace[];
  readonly revocation: readonly ItfTrace[];
  readonly oidc: readonly ItfTrace[];
  readonly safe: readonly ItfTrace[];
  readonly rotation: readonly ItfTrace[];
  readonly auditHmac: readonly ItfTrace[];
  readonly rlsReadiness: readonly ItfTrace[];
}

/**
 * Run the first witness of each trading outcome before redundant schedules.
 * Each mutant starts with a fresh PGLite journal and stops at its first
 * divergence. Keep every trace, in order within each group, and never reorder
 * steps inside a trace. Clean replay still checks the complete corpus.
 */
function tradingWitnessesFirst(traces: ItfTrace[]): ItfTrace[] {
  const seen = new Set<string>();
  const witnesses: ItfTrace[] = [];
  const rest: ItfTrace[] = [];
  for (const trace of traces) {
    const before = seen.size;
    for (const { vars } of trace.states) {
      if (typeof vars.lastOutcome === "string") seen.add(vars.lastOutcome);
    }
    (seen.size > before ? witnesses : rest).push(trace);
  }
  return witnesses.concat(rest);
}

/** Generates the live MBT trace corpus for all replayed protocols. */
export function generateCorpus(opts: ReplayOptions = {}): TraceCorpus {
  const seed = opts.seed ?? DEFAULT_SEED;
  const maxSteps = opts.maxSteps ?? 25;
  const tradingTraces = opts.tradingTraces ?? 600;
  const credentialProxyTraces = opts.credentialProxyTraces ?? 40;
  return {
    auth: [
      ...generateMbtTraces({
        spec: "auth_session_tenant_switch.qnt",
        seed,
        traces: 200,
        maxSteps,
      }),
      ...generateMbtTraces({
        spec: "auth_session_tenant_switch.qnt",
        seed,
        traces: 64,
        maxSteps: 9,
        step: "enrollmentStep",
      }),
    ],
    signer: [
      ...generateTestWitnessTraces("onchain_protected_signer.qnt"),
      ...generateMbtTraces({
        spec: "onchain_protected_signer.qnt",
        seed,
        traces: opts.signerTraces ?? 40,
        maxSteps,
      }),
    ],
    policy: generateMbtTraces({
      spec: "policy_approval_lifecycle.qnt",
      seed,
      traces: opts.policyTraces ?? 300,
      maxSteps,
    }),
    trading: tradingWitnessesFirst([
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
      // Single-order step with the kill switch: reaches revoke and expiry while
      // an order is in flight, and the reconcile CAS.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: Math.ceil(tradingTraces / 2),
        maxSteps: 10,
        step: "inFlightStep",
      }),
      // Keep both orders of direct acceptance vs reconcile after revoke
      // covered independently of the random lease choices in gapStep.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: 40,
        maxSteps: 6,
        step: "revokeRaceStep",
      }),
      // Rolling cap: admission and reservation only.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: 20,
        maxSteps: 8,
        step: "capStep",
      }),
      // Expiry while in flight, without revoke.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: 40,
        maxSteps: 6,
        step: "expiryStep",
      }),
      // Current-code schedules: stale cache after revoke and late rejection
      // after reconcile, checked against `invCurrentCode`.
      ...generateMbtTraces({
        spec: "trading_session_policy.qnt",
        seed,
        traces: Math.ceil(tradingTraces / 2),
        maxSteps: 10,
        step: "gapStep",
        invariant: "invCurrentCode",
      }),
    ]),
    spendAttempt: [
      ...generateTestWitnessTraces("spend_attempt.qnt"),
      ...generateMbtTraces({ spec: "spend_attempt.qnt", seed, traces: 16, maxSteps: 10 }),
    ],
    spendRecovery: [
      // Full step: signed-only, operator broadcast, replacement, checkpoint failure.
      ...generateMbtTraces({ spec: "spend_recovery.qnt", seed, traces: 30, maxSteps: 20 }),
      // Race step: one send, receipts, accounting faults and the replace race.
      ...generateMbtTraces({
        spec: "spend_recovery.qnt",
        seed,
        traces: 30,
        maxSteps: 20,
        step: "raceStep",
      }),
      // Drift step: the divergences the mounted handlers exhibit (S2, S3, S7),
      // simulated against invCurrentCode: lifecycle relabels, rollback after
      // handoff or debit, readmission under a fresh id.
      ...generateMbtTraces({
        spec: "spend_recovery.qnt",
        seed,
        traces: 60,
        maxSteps: 25,
        step: "driftStep",
        invariant: "invCurrentCode",
      }),
      // Readmit step: rollback after handoff or debit, readmission under a
      // fresh id (both charged, orphan debit visible), blocked relabel.
      ...generateMbtTraces({
        spec: "spend_recovery.qnt",
        seed,
        traces: 40,
        maxSteps: 25,
        step: "readmitStep",
        invariant: "invCurrentCode",
      }),
    ],
    delegation: [
      // Deterministic witnesses whose every step is a CURRENT request. Forced
      // (record) and PLANNED-only witnesses are excluded by name.
      ...generateTestWitnessTraces("delegation_chains_attenuation.qnt").filter((t) =>
        DELEGATION_REPLAYED_WITNESSES.some((name) => t.source.startsWith(`${name}_`)),
      ),
      // Use path: reservations, settle/release, revoke and expiry by holders.
      ...generateMbtTraces({
        spec: "delegation_chains_attenuation.qnt",
        seed,
        traces: 80,
        maxSteps: 14,
        step: "useStep",
        invariant: "invCurrentCode",
      }),
      // CURRENT relation, including the row-locks-only revoke split (D2).
      ...generateMbtTraces({
        spec: "delegation_chains_attenuation.qnt",
        seed,
        traces: 120,
        maxSteps: 20,
        step: "stepCurrentCode",
        invariant: "invCurrentCode",
      }),
      // Race schedule: a revoke of the root begins, the child's holder
      // sub-delegates in the window, then uses and the stale commit.
      ...generateMbtTraces({
        spec: "delegation_chains_attenuation.qnt",
        seed,
        traces: 60,
        maxSteps: 12,
        step: "raceStep",
        invariant: "invCurrentCode",
      }),
    ],
    safe: [
      ...generateTestWitnessTraces("safe_multisig_orchestrator.qnt"),
      ...generateMbtTraces({
        spec: "safe_multisig_orchestrator.qnt",
        seed,
        traces: 32,
        maxSteps: 16,
      }),
    ],
    revocation: [
      ...generateTestWitnessTraces("token_revocation.qnt"),
      ...generateMbtTraces({ spec: "token_revocation.qnt", seed, traces: 30, maxSteps: 16 }),
    ],
    rotation: [
      // Gated keyring rotations, then the legacy env path's untimed swaps
      // (I2/I3 counterexamples). The unsanitized publisher and the signer that
      // ignores an unpublishable keyset are faulty models, not the code.
      ...generateTestWitnessTraces("identity_key_rotation.qnt").filter(
        (t) =>
          !t.source.startsWith("unsanitizedPublish") &&
          !t.source.startsWith("unpublishedIssueCounterexample"),
      ),
      ...generateMbtTraces({
        spec: "identity_key_rotation.qnt",
        seed,
        traces: 24,
        maxSteps: 20,
      }).map((t) => ({ ...t, source: `keyring:${t.source}` })),
      ...generateMbtTraces({
        spec: "identity_key_rotation.qnt",
        seed,
        traces: 24,
        maxSteps: 20,
        step: "envSwapStep",
        invariant: "invCurrentCode",
      }),
      // Today's code with a previous-keys list discovery cannot publish.
      ...generateMbtTraces({
        spec: "identity_key_rotation.qnt",
        seed,
        traces: 24,
        maxSteps: 20,
        step: "brokenConfigStep",
        invariant: "invCurrentCode",
      }),
    ],
    auditHmac: [
      // Rotation, retirement and tamper witnesses (not the faulty counterexamples).
      ...generateTestWitnessTraces("audit_hmac_rotation.qnt").filter(
        (t) => !/^\w+CounterexampleTest_/.test(t.source),
      ),
      ...generateMbtTraces({ spec: "audit_hmac_rotation.qnt", seed, traces: 40, maxSteps: 14 }),
    ],
    rlsReadiness: [
      // Shared, retried, cap-bounded, refused and skipped witnesses (not the
      // faulty counterexamples), then random schedules over every env.
      ...generateTestWitnessTraces("rls_readiness.qnt").filter(
        (t) => !/^\w+CounterexampleTest_/.test(t.source),
      ),
      ...generateMbtTraces({ spec: "rls_readiness.qnt", seed, traces: 60, maxSteps: 14 }),
    ],
    oidc: [
      // Every reachability and rejection witness, then random schedules.
      ...generateTestWitnessTraces("oidc_pkce_auth_code.qnt"),
      ...generateMbtTraces({ spec: "oidc_pkce_auth_code.qnt", seed, traces: 60, maxSteps: 16 }),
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
  };
}

function isAuthMutant(m: ReplayMutant): m is AuthMutant | "none" {
  return m === "none" || (AUTH_MUTANTS as readonly string[]).includes(m);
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

function isSpendRecoveryMutant(m: ReplayMutant): m is SpendRecoveryMutant {
  return m === "none" || (SPEND_RECOVERY_MUTANTS as readonly string[]).includes(m);
}

function isDelegationMutant(m: ReplayMutant): m is DelegationMutant {
  return m === "none" || (DELEGATION_MUTANTS as readonly string[]).includes(m);
}

function isOidcMutant(m: ReplayMutant): m is OidcMutant | "none" {
  return m === "none" || (OIDC_MUTANTS as readonly string[]).includes(m);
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
    const res = await replayTradingSession(corpus.trading, mutant);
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
  if (isAuthMutant(mutant)) {
    const res = await replayAuth(corpus.auth, mutant);
    if (mutant === "none")
      assertCoverage("auth_session_tenant_switch", res.outcomes, REQUIRED_AUTH_OUTCOMES);
    summaries.push({
      protocol: "auth_session_tenant_switch",
      seed,
      traces: corpus.auth.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (SIGNER_MUTANTS as readonly string[]).includes(mutant)) {
    const res = replaySigner(corpus.signer, mutant as SignerMutant);
    if (mutant === "none")
      assertCoverage("onchain_protected_signer", res.outcomes, [
        "below_threshold",
        "claimed",
        "committed_without_ack",
        "worker_gone",
        "request_rolled_back",
        "failed",
        "signed",
        "taken",
        "permit_denied",
        "completion_denied",
        "dispatched",
        "outcome_unknown",
        "direct_denied",
        "claim_owned",
        "generic_written",
        "generic_permitted",
        "expiry_denied",
        "expired",
        "rollback",
        "no_top_level_commit",
        "locked_digest_mismatch",
        "PROTECTED_CONFIG_INVALID",
        "unlinked",
        "PROTECTED_ADMIN_MISMATCH",
        "OFFICER_NOT_ELIGIBLE",
        "OFFICER_SELF_APPROVAL_FORBIDDEN",
        "OFFICER_DUPLICATE_APPROVAL",
        "REVIEW_DIGEST_MISMATCH",
      ]);
    summaries.push({
      protocol: "onchain_protected_signer",
      seed,
      traces: corpus.signer.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (ATTEMPT_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replaySpendAttempt(corpus.spendAttempt, mutant as AttemptMutant);
    if (mutant === "none")
      assertCoverage("spend_attempt", res.outcomes, [
        "T1:won",
        "T2:won",
        "T3:won",
        "T4:won",
        "T4:conflict",
        "T4:missing",
        "T5:won",
        "T5:conflict",
        "T5:missing",
        "T1:missing",
        "T1:conflict",
        "T2:conflict",
        "T3:conflict",
        "race:won",
        "race:conflict",
        "relabel:linked",
        "relabel:replaced",
        "legacyConfirm:attempt_bound",
        "legacyConfirm:moved",
        "legacyDrop:attempt_bound",
        "legacyDrop:moved",
        "drop:conflict",
        "reclaim:conflict",
        "reclaim:moved",
      ]);
    summaries.push({
      protocol: "spend_attempt",
      seed,
      traces: corpus.spendAttempt.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isSpendRecoveryMutant(mutant)) {
    const res = await replaySpendRecovery(corpus.spendRecovery, mutant);
    if (mutant === "none") {
      assertCoverage("spend_recovery", res.outcomes, REQUIRED_SPEND_RECOVERY_OUTCOMES);
    }
    summaries.push({
      protocol: "spend_recovery",
      seed,
      traces: corpus.spendRecovery.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isDelegationMutant(mutant)) {
    const res = await replayDelegationChains(corpus.delegation, mutant);
    if (mutant === "none") {
      assertCoverage("delegation_chains_attenuation", res.outcomes, REQUIRED_DELEGATION_OUTCOMES);
    }
    summaries.push({
      protocol: "delegation_chains_attenuation",
      seed,
      traces: corpus.delegation.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (isOidcMutant(mutant)) {
    const res = await replayOidcPkce(corpus.oidc, mutant);
    if (mutant === "none")
      assertCoverage("oidc_pkce_auth_code", res.outcomes, REQUIRED_OIDC_OUTCOMES);
    summaries.push({
      protocol: "oidc_pkce_auth_code",
      seed,
      traces: corpus.oidc.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (SAFE_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replaySafe(corpus.safe, mutant as SafeMutant | "none");
    if (mutant === "none")
      assertCoverage("safe_multisig_orchestrator", res.outcomes, REQUIRED_SAFE_OUTCOMES);
    summaries.push({
      protocol: "safe_multisig_orchestrator",
      seed,
      traces: corpus.safe.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (REVOCATION_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replayRevocation(corpus.revocation, mutant as RevocationMutant | "none");
    if (mutant === "none")
      assertCoverage("token_revocation", res.outcomes, [
        "check:allowed",
        "check:denied",
        "check:503",
        "revoke:503",
        "revoke:ok",
        "restart:idle",
      ]);
    summaries.push({
      protocol: "token_revocation",
      seed,
      traces: corpus.revocation.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (ROTATION_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replayIdentityKeyRotation(corpus.rotation, mutant as RotationMutant | "none");
    if (mutant === "none")
      assertCoverage("identity_key_rotation", res.outcomes, [
        "stage:ok",
        "stage:private_stripped",
        "activate:ok",
        "swap:ok",
        "retire:ok",
        "issue:ok",
        "verify:ok",
        "verify:ok_refreshed",
        "verify:expired",
        "verify:unknown_kid",
        "tick:ok",
        "verify:jwks_unavailable",
        "breakConfig:ok",
        "repairConfig:ok",
        "probe:refused_unpublished",
        "probe:ttl_capped",
        "probe:gate_open",
        "probe:gate_closed",
        "tick:auto_removed",
        "probe:retire_short",
        "probe:retire_short_older_later",
        "probe:predecessor_cleanup",
        "keyring:activate",
        "keyring:verify",
        "dedup:active_first",
        "dedup:previous_first",
      ]);
    summaries.push({
      protocol: "identity_key_rotation",
      seed,
      traces: corpus.rotation.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (AUDIT_HMAC_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replayAuditHmacRotation(corpus.auditHmac, mutant as AuditHmacMutant | "none");
    if (mutant === "none")
      assertCoverage("audit_hmac_rotation", res.outcomes, [
        "append:ok",
        "append:legacy_row",
        "append:across_kids",
        "verify:valid",
        "verify:valid_multi_kid",
        "verify:broken",
        "verify:broken_unknown_kid",
        "relabel",
        "edit",
        "truncate",
        "swap",
        "stage",
        "activate",
        "retire",
        "unsafeRetire",
      ]);
    summaries.push({
      protocol: "audit_hmac_rotation",
      seed,
      traces: corpus.auditHmac.length,
      stepsReplayed: res.steps,
      mutant,
      outcomes: res.outcomes,
    });
  }
  if (mutant === "none" || (RLS_READINESS_MUTANTS as readonly string[]).includes(mutant)) {
    const res = await replayRlsReadiness(
      corpus.rlsReadiness,
      mutant as RlsReadinessMutant | "none",
    );
    if (mutant === "none")
      assertCoverage("rls_readiness", res.outcomes, [
        "request:started",
        "request:joined",
        "request:served",
        "request:cap_exhausted",
        "request:refused_pglite",
        "request:skip_embedded",
        "request:skip_env",
        "complete:ready",
        "complete:failed",
        "repair",
      ]);
    summaries.push({
      protocol: "rls_readiness",
      seed,
      traces: corpus.rlsReadiness.length,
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
  process.env.NODE_ENV ??= "test";
  const seed = process.env.REPLAY_SEED ?? DEFAULT_SEED;
  const corpus = generateCorpus({ seed });
  const mutants = selectedMutants(process.env.REPLAY_MUTANT);

  console.log(
    `[itf-replay] signer mutants perturbing production rule usage: ${SIGNER_CORE_MUTANTS.join(", ")}`,
  );
  console.log(
    `[itf-replay] signer mutants at production decision/permit/finalization seams: ${SIGNER_COORDINATOR_MUTANTS.join(", ")}`,
  );
  if (mutants === null) {
    const summaries = await replayCorpus(corpus, "none", seed);
    for (const s of summaries) {
      console.log(
        `[itf-replay] ${s.protocol}: ${String(s.traces)} traces, ${String(s.stepsReplayed)} steps replayed${s.protocol === "onchain_protected_signer" ? " against production claim core + in-memory commit/worker harness" : " against real code"}, parity OK`,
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
  const cursor: { location?: string } = {};
  replayProgress
    .run(cursor, main)
    .then((code) => process.exit(code))
    .catch((error: unknown) => {
      console.error(
        `[itf-replay] fatal error; last step: ${cursor.location ?? "not started"}\n${sanitizeErrorMessage(error)}`,
      );
      process.exit(2);
    });
}
