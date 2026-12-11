/**
 * Live pure-code seam: config parsing, chain/admin pin, locked review digest,
 * eligibility, duplicate-user checks and quorum counting are production code.
 * Alias -> authenticated user and one fixed queue/tx are replay fixtures.
 * No database, signing key, provider, or claim coordinator is exercised here.
 */
import {
  assertPinnedAdminForChain,
  computeProtectedReviewDigest,
  countBindingOfficerApprovals,
  evaluateOfficerApprovalStep,
  type ProtectedOfficerApproval,
  type ProtectedSignerConfig,
  ProtectedSignerError,
  validateProtectedSignerConfig,
} from "@stwd/vault/src/protected-signer";
import {
  asBool,
  asInt,
  asRecord,
  asSet,
  asStr,
  type ItfState,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";

export const SIGNER_CORE_MUTANTS = [
  "signer_count_duplicate_person",
  "signer_ignore_digest",
  "signer_trust_vote_length",
  "signer_allow_proposer",
] as const;
export const SIGNER_REFERENCE_MUTANTS = [
  "signer_double_claim",
  "signer_remint_permit",
  "signer_retry_unknown",
  "signer_expire_consumed",
  "signer_direct_without_permit",
] as const;
export const SIGNER_MUTANTS = [...SIGNER_CORE_MUTANTS, ...SIGNER_REFERENCE_MUTANTS] as const;
export type SignerMutant = "none" | (typeof SIGNER_MUTANTS)[number];

const userId = (n: number) => `officer-${n}`;
const addr = (n: number) => `0x${n.toString(16).padStart(40, "0")}`;
const time = new Date(0);
function readVotes(v: ItfValue | undefined) {
  if (!Array.isArray(v)) throw new Error("Expected vote list");
  return v.map((item) => {
    const rec = asRecord(item, "vote");
    return { user: asInt(rec.user, "user"), digest: asInt(rec.digest, "digest") };
  });
}

// TODO(slice3): replace with production coordinator, private handoff and finalizer.
// Drive each event from the previous implementation state, never the expected next row.
class ClaimAttempt {
  readonly config: ProtectedSignerConfig | null;
  readonly maker: string | null;
  verdict = "init";
  readonly chain: number;
  readonly destination: string;
  readonly separated: boolean;
  readonly digest: string;
  votes: ProtectedOfficerApproval[];
  queue: string;
  tx = "pending";
  consumed = false;
  permit = -1;
  inFlight = -1;
  prepared = -1;
  claims = 0;
  uses = 0;
  calls = 0;

  constructor(
    state: ItfState,
    readonly mutant: SignerMutant,
  ) {
    const cfg = asRecord(state.vars.cfg, "cfg");
    const parsed = validateProtectedSignerConfig({
      pinnedAdminByChain: { "1": addr(11), "2": addr(22) },
      officerUserIds: [...asSet(cfg.officers, "officers")].map((x) => userId(asInt(x, "officer"))),
      requiredApprovals: asInt(cfg.threshold, "threshold"),
    });
    this.config = parsed.ok ? parsed.config : null;
    const maker = asInt(state.vars.maker, "maker");
    this.maker = maker === -1 ? null : userId(maker);
    this.chain = asInt(cfg.chain, "chain");
    this.destination = addr(asInt(cfg.admin, "admin"));
    this.separated = asBool(cfg.separated, "separated");
    this.digest = this.review(1);
    const row = asRecord(state.vars.row, "initial row");
    this.queue = asStr(row.queue, "queue");
    this.votes = readVotes(row.votes).map((v) => ({
      userId: userId(v.user),
      reviewDigest: this.review(v.digest),
      approvedAt: time.toISOString(),
    }));
  }

  review(payload: number) {
    return computeProtectedReviewDigest({
      tenantId: "tenant",
      agentId: "agent",
      chainId: this.chain,
      to: this.destination,
      value: "0",
      data: payload === 1 ? "0x01" : "0x02",
    });
  }

  vote(op: string, actor: number, supplied: number): string {
    const user = userId(Math.floor(actor / 2));
    // Simulate a distinct final voter using a stale pending CAS predicate.
    // An already recorded voter does not constitute a second CAS contender.
    const staleCAS =
      this.mutant === "signer_double_claim" &&
      this.consumed &&
      op === "vote" &&
      !this.votes.some((v) => v.userId === user);
    if (this.tx !== "pending" || (!staleCAS && (this.queue !== "pending" || this.consumed)))
      return "closed";
    if (!this.config) return "PROTECTED_CONFIG_INVALID";
    // Reference only: a failed tenant join. No tenant state or production RLS check here.
    if (op === "foreignTenant") return "unlinked";
    try {
      assertPinnedAdminForChain(this.config, this.chain, this.destination);
    } catch (e) {
      if (e instanceof ProtectedSignerError) return e.code;
      throw e;
    }
    if (this.review(op === "changedPayload" ? 2 : 1) !== this.digest)
      return "locked_digest_mismatch";
    const proposer = this.mutant === "signer_allow_proposer" ? null : this.maker;
    // Model the identity bug at the real evaluator seam: an existing credential
    // of this same human is treated as a separately configured officer.
    const split =
      this.mutant === "signer_count_duplicate_person" && this.votes.some((v) => v.userId === user);
    const config = split
      ? { ...this.config, officerUserIds: [...this.config.officerUserIds, `${user}-alias`] }
      : this.config;
    const result = evaluateOfficerApprovalStep({
      config,
      existingApprovals: this.votes,
      approverUserId: split ? `${user}-alias` : user,
      proposerUserId: proposer,
      suppliedReviewDigest:
        this.mutant === "signer_ignore_digest" ? this.digest : this.review(supplied),
      expectedReviewDigest: this.digest,
      now: time,
    });
    if (!result.ok) return result.code;
    const binding = countBindingOfficerApprovals(config, result.approvals, this.digest, proposer);
    if (binding >= config.requiredApprovals !== result.satisfied)
      throw new Error("inconsistent production vote result");
    const quorum =
      this.mutant === "signer_trust_vote_length"
        ? result.approvals.length >= config.requiredApprovals
        : result.satisfied;
    if (op === "abortVote") return "rollback";
    if (quorum && !this.separated) return "no_top_level_commit";
    this.votes = result.approvals;
    if (!quorum) return "below_threshold";
    this.queue = "approved";
    this.consumed = true;
    this.claims++;
    if (op === "lostAck") return "committed_without_ack";
    this.permit = actor;
    return "claimed";
  }

  effect(op: string, actor: number): string {
    switch (op) {
      case "crash":
        if (this.inFlight === actor) this.inFlight = -1;
        if (this.permit === actor) this.permit = -1;
        if (this.prepared === actor) this.prepared = -1;
        return "worker_gone";
      case "rollbackRequest":
        return "request_rolled_back";
      case "recoverById":
      case "directTx":
      case "typedData":
      case "message":
        if (this.mutant === "signer_direct_without_permit") this.calls++;
        return "direct_denied";
      case "expire":
        if (this.tx !== "pending" || (this.consumed && this.mutant !== "signer_expire_consumed"))
          return "expiry_denied";
        this.tx = "expired";
        return "expired";
      case "take":
        if (this.mutant === "signer_retry_unknown" && this.tx === "outcome_unknown") {
          this.tx = "pending";
          this.permit = actor;
        }
        if (this.permit !== actor) return "permit_denied";
        this.permit = this.mutant === "signer_remint_permit" ? actor : -1;
        this.prepared = actor;
        this.uses++;
        return "taken";
      case "dispatch":
      case "changedBinding":
      case "refuse":
        if (this.prepared !== actor) return "not_prepared";
        this.prepared = -1;
        if (op !== "dispatch") {
          this.tx = "failed";
          return "failed";
        }
        this.calls++;
        this.inFlight = actor;
        return "dispatched";
      case "success":
        if (
          this.tx !== "pending" ||
          this.calls !== 1 ||
          (this.inFlight !== -1 && this.inFlight !== actor)
        )
          return "completion_denied";
        this.tx = "signed";
        this.inFlight = -1;
        return "signed";
      case "unknown":
        if (
          this.tx !== "pending" ||
          !this.consumed ||
          [this.permit, this.prepared, this.inFlight].some(
            (owner) => owner !== -1 && owner !== actor,
          )
        )
          return "completion_denied";
        this.tx = "outcome_unknown";
        if (this.permit === actor) this.permit = -1;
        if (this.prepared === actor) this.prepared = -1;
        if (this.inFlight === actor) this.inFlight = -1;
        return this.tx;
      default:
        throw new Error(`Unknown signer event ${op}`);
    }
  }
}

function compare(trace: ItfTrace, state: ItfState, sut: ClaimAttempt) {
  const eq = (field: string, model: unknown, impl: unknown) => {
    if (model !== impl)
      throw new ReplayDivergence(
        `[onchain_protected_signer] divergence in ${trace.source} at state ${state.index}: ${field}: model=${String(model)} impl=${String(impl)}`,
      );
  };
  const row = asRecord(state.vars.row, "row");
  eq("queue", asStr(row.queue, "queue"), sut.queue);
  eq("tx", asStr(row.tx, "tx"), sut.tx);
  eq("consumed", asBool(row.consumed, "consumed"), sut.consumed);
  for (const field of ["claims", "permit", "prepared", "inFlight", "uses", "calls"] as const)
    eq(field, asInt(state.vars[field], field), sut[field]);
  const model = readVotes(row.votes).map((v) => `${userId(v.user)}:${sut.review(v.digest)}`);
  const actual = sut.votes.map((v) => `${v.userId}:${v.reviewDigest}`);
  eq("votes", JSON.stringify(model), JSON.stringify(actual));
  eq("verdict", asStr(state.vars.verdict, "verdict"), sut.verdict);
}

export function replaySigner(traces: readonly ItfTrace[], mutant: SignerMutant) {
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new ClaimAttempt(trace.states[0], mutant);
    for (const state of trace.states) {
      const e = asRecord(state.vars.event, "event");
      const op = asStr(e.op, "op");
      if (state.index === 0 && op !== "init") throw new Error("Missing signer init");
      if (state.index > 0) {
        const actor = asInt(e.actor, "actor");
        const outcome = [
          "vote",
          "abortVote",
          "changedPayload",
          "foreignTenant",
          "lostAck",
        ].includes(op)
          ? sut.vote(op, actor, asInt(e.digest, "digest"))
          : sut.effect(op, actor);
        sut.verdict = outcome;
        outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;
        steps++;
      }
      compare(trace, state, sut);
    }
  }
  return { steps, outcomes };
}
