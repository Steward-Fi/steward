/** ITFs drive the real vote evaluator, mutation builder, capability registry,
 * snapshot fence and finalizer eligibility. Storage, commit acks, process
 * lifetime, liveness observations and provider effects are in-memory here;
 * PostgreSQL schedules exercise the actual transaction and RLS boundaries. */
import { ClaimRefusal, evaluateProtectedVote } from "@stwd/vault/src/protected-claim";
import {
  canCloseUnclaimed,
  canRecordClaimOutcome,
  custodySnapshotAuthorized,
  DispatchBoundary,
  decidingVoteAllowed,
  expiredProposal,
  nonClaimWriteRefused,
  OneShotDispatchRegistry,
  openVote,
  protectedVoteWrite,
} from "@stwd/vault/src/protected-claim-core";
import {
  computeProtectedReviewDigest,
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
import { noteReplayStep } from "./replay-diagnostics";

export const SIGNER_CORE_MUTANTS = [
  "signer_count_duplicate_person",
  "signer_ignore_digest",
  "signer_trust_vote_length",
  "signer_allow_proposer",
] as const;
export const SIGNER_COORDINATOR_MUTANTS = [
  "signer_double_claim",
  "signer_remint_permit",
  "signer_retry_unknown",
  "signer_expire_consumed",
  "signer_direct_without_permit",
  "signer_generic_write_consumed",
] as const;
export const SIGNER_MUTANTS = [...SIGNER_CORE_MUTANTS, ...SIGNER_COORDINATOR_MUTANTS] as const;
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

// The test registry is isolated from production. Actor indexes address only
// ephemeral worker mailboxes; they are never capabilities to the real gateway.
// Drive each event from the previous implementation state, never the expected next row.
class ClaimAttempt {
  boundary = new DispatchBoundary();
  readonly registry = new OneShotDispatchRegistry<number>();
  readonly mailboxes = new Map<number, object>();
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

  issue(actor: number) {
    this.mailboxes.set(actor, this.registry.issue(actor));
    this.permit = actor;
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
    const queueStatus = staleCAS ? "pending" : this.queue;
    const consumed = staleCAS ? false : this.consumed;
    if (!openVote(this.tx, queueStatus, consumed)) return "closed";
    if (!this.config) return "PROTECTED_CONFIG_INVALID";
    // In PG this is a missing row from the tenant-scoped join.
    if (op === "foreignTenant") return "unlinked";
    const split =
      this.mutant === "signer_count_duplicate_person" && this.votes.some((v) => v.userId === user);
    const config = split
      ? { ...this.config, officerUserIds: [...this.config.officerUserIds, `${user}-alias`] }
      : this.config;
    const actorUser = split ? `${user}-alias` : user;
    let result: ReturnType<typeof evaluateProtectedVote>;
    try {
      result = evaluateProtectedVote(
        {
          tenantId: "tenant",
          agentId: "agent",
          txId: "tx",
          userId: actorUser,
          suppliedDigest:
            this.mutant === "signer_ignore_digest" ? this.digest : this.review(supplied),
        },
        {
          status: "pending",
          chainId: this.chain,
          toAddress: this.destination,
          value: "0",
          data: op === "changedPayload" ? "0x02" : "0x01",
        },
        {
          status: "pending",
          consumedAt: null,
          officerApprovals: this.votes,
          reviewDigest: this.digest,
          requestedByType:
            this.maker === null || this.mutant === "signer_allow_proposer" ? "agent" : "user",
          requestedById: this.mutant === "signer_allow_proposer" ? null : this.maker,
        },
        config,
        time,
      );
    } catch (err) {
      if (err instanceof ProtectedSignerError)
        return err.code === "REVIEW_DIGEST_MISMATCH" && op === "changedPayload"
          ? "locked_digest_mismatch"
          : err.code;
      if (err instanceof ClaimRefusal) return "closed";
      throw err;
    }
    const { step } = result;
    const quorum =
      this.mutant === "signer_trust_vote_length"
        ? step.approvals.length >= config.requiredApprovals
        : step.satisfied;
    if (op === "abortVote") return "rollback";
    if (!decidingVoteAllowed(quorum, this.separated)) return "no_top_level_commit";
    const write = protectedVoteWrite(step.approvals, quorum, time, actorUser);
    this.votes = write.officerApprovals;
    if (!write.status) return "below_threshold";
    this.queue = write.status;
    this.consumed = Boolean(write.consumedAt);
    this.claims++;
    if (op === "lostAck") return "committed_without_ack";
    this.issue(actor);
    return "claimed";
  }

  effect(op: string, actor: number): string {
    switch (op) {
      case "crash":
        if (this.inFlight === actor) this.inFlight = -1;
        if (this.permit === actor) {
          this.permit = -1;
          this.mailboxes.delete(actor);
        }
        if (this.prepared === actor) this.prepared = -1;
        return "worker_gone";
      case "rollbackRequest":
        return "request_rolled_back";
      case "genericWrite":
        // Fault: the non-claim writer skips the durable consumed identity.
        if (nonClaimWriteRefused(this.mutant !== "signer_generic_write_consumed" && this.consumed))
          return "claim_owned";
        if (this.tx !== "pending" && !this.consumed) return "generic_permitted";
        this.tx = "failed";
        return "generic_written";
      case "recoverById":
      case "directTx":
      case "typedData":
      case "message":
        if (custodySnapshotAuthorized(this.mutant !== "signer_direct_without_permit", 1))
          this.calls++;
        return "direct_denied";
      case "expire":
        if (
          !canCloseUnclaimed(this.tx, this.mutant !== "signer_expire_consumed" && this.consumed) ||
          (this.queue !== "pending" && !(this.mutant === "signer_expire_consumed" && this.consumed))
        )
          return "expiry_denied";
        this.tx = expiredProposal.tx;
        this.queue = expiredProposal.queue;
        return "expired";
      case "take":
        if (this.mutant === "signer_retry_unknown" && this.tx === "outcome_unknown") {
          // Fault at the handoff seam: issue from a recovered row rather
          // than from acknowledgment of a new deciding commit.
          this.issue(actor);
        }
        if (this.registry.take(this.mailboxes.get(actor) ?? {}) !== actor) return "permit_denied";
        this.permit = -1;
        if (this.mutant === "signer_remint_permit") this.issue(actor);
        this.prepared = actor;
        this.uses++;
        return "taken";
      case "dispatch":
      case "changedBinding":
      case "refuse":
        if (this.prepared !== actor) return "not_prepared";
        this.prepared = -1;
        if (
          op === "refuse" ||
          !custodySnapshotAuthorized(true, op === "changedBinding" ? 2 : 1, 1)
        ) {
          this.tx = "failed";
          return "failed";
        }
        if (!this.boundary.enter()) return "not_prepared";
        this.calls++;
        this.inFlight = actor;
        return "dispatched";
      case "success":
        if (
          this.calls !== 1 ||
          !canRecordClaimOutcome(
            this.tx,
            this.consumed,
            this.inFlight !== -1 && this.inFlight !== actor,
          )
        )
          return "completion_denied";
        this.tx = "signed";
        this.inFlight = -1;
        return "signed";
      case "unknown":
        if (
          !canRecordClaimOutcome(
            this.tx,
            this.consumed,
            [this.permit, this.prepared, this.inFlight].some(
              (owner) => owner !== -1 && owner !== actor,
            ),
          )
        )
          return "completion_denied";
        this.tx = "outcome_unknown";
        if (this.permit === actor) {
          this.permit = -1;
          this.mailboxes.delete(actor);
        }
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
      noteReplayStep("onchain_protected_signer", trace, state);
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
