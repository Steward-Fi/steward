// covered_files: packages/vault/src/governed-vault.ts, packages/vault/src/protected-signer.ts, packages/vault/src/protected-claim-core.ts, packages/vault/src/protected-claim.ts, packages/vault/src/protected-admission.ts, packages/vault/src/vault.ts, packages/api/src/routes/vault.ts, packages/api/src/services/unclaimed-proposal.ts, packages/api/src/services/protected-claim-owned.ts, packages/api/src/services/execution-authorization.ts, packages/db/src/committed-unit.ts
// last_checked_sha: 129ab4eb
// drift_reviewed: Legacy relabel guard follows the consumed-claim refusal. Quorum, claim and handoff unchanged.
// drift_reviewed: s3b routes/vault.ts typed WebhookConfigBusyError import + Solana busy return; EVM quorum/claim/permit/consume/policy-eval unchanged (slice 3b review)
// drift_reviewed: locked-row lifecycle failed-relabel source and hash guards; no change to EVM quorum/claim/permit/consume/policy-eval
// Decision, one-shot handoff and outcome guards replay against production seams.
// This pin does not certify the PostgreSQL schedules or provider behavior.
// One fixed (tenant, agent, queue, linked primary EVM tx). Transitions linearize
// at top-level commit, private handoff, first signer I/O, or result commit.
// Worker handles stand for private request-local state, not client-supplied ids.
// Two handles with the same (handle / 2) authenticate as the same officer.
// cfg.separated is false for an embedded request with no independent commit.
// PG lock acquisition, nonce/audit persistence, spend accounting, and the locked
// key snapshot are integration obligations, not simulated database operations.
module onchain_protected_signer {
  type Vote = { user: int, digest: int }
  type Row = { queue: str, tx: str, votes: List[Vote], consumed: bool }
  // -1 for a non-human proposer. Worker handles remain distinct even for aliases of one user.
  var maker: int
  var verdict: str
  var row: Row
  var cfg: { officers: Set[int], threshold: int, chain: int, admin: int, separated: bool }
  // Worker id, or -1. Only the worker observing commit owns the capability.
  var permit: int
  // Tracks the live worker awaiting completion, not reusable signing authority.
  var inFlight: int
  var prepared: int
  var claims: int
  var uses: int
  var calls: int
  var priorCalls: int
  var priorPrepared: int
  // Linked transaction status before the last event (non-claim writer check).
  var priorTx: str
  var sealedVotes: List[Vote]
  var unknownCalls: int
  // Action inputs (also present on deterministic witness ITFs without MBT metadata).
  type Command = { op: str, actor: int, digest: int }
  var event: Command
  pure def cmd(op: str, actor: int, digest: int): Command = { op: op, actor: actor, digest: digest }
  pure def pinned(chain: int): int = if (chain == 1) 11 else 22
  pure def ballot(user: int, digest: int): Vote = { user: user, digest: digest }
  pure def pool(m: int): Set[int] = if (m == 1) Set(0, 2, 3) else Set(0, 1, 2, 3)
  // Digest 1 denotes the locked review payload, 2 a different payload.
  def binding(vs: List[Vote]): Set[int] = vs.indices().map(i => vs[i]).filter(v => cfg.officers.contains(v.user)
    and v.user != maker and v.digest == 1).map(v => v.user)

  action beginRow(m: int, chain: int, admin: int, separated: bool, legacy: bool, stale: bool, proposer: int): bool = all {
    maker' = proposer, verdict' = "init",
    cfg' = { officers: pool(m), threshold: m, chain: chain, admin: admin, separated: separated },
    row' = { queue: if (legacy) "approved" else "pending", tx: "pending",
      votes: if (legacy) [ballot(2, 1), ballot(3, 1)]
        else if (stale and m == 3) [ballot(3, 1), ballot(3, 1), ballot(0, 2)]
        else if (stale) [ballot(3, 2)] else [], consumed: false },
    permit' = -1, prepared' = -1, inFlight' = -1, claims' = 0, uses' = 0, calls' = 0, priorCalls' = 0, priorPrepared' = -1, priorTx' = "pending",
    sealedVotes' = [], unknownCalls' = -1, event' = cmd("init", -1, 0),
  }
  action start(m: int, chain: int, admin: int, separated: bool, legacy: bool): bool =
    beginRow(m, chain, admin, separated, legacy, false, 0)
  action init = {
    nondet m = Set(1, 2, 3, 5).oneOf()
    nondet chain = Set(1, 2).oneOf()
    nondet admin = Set(11, 22).oneOf()
    nondet separate = Set(true, false).oneOf()
    nondet legacy = Set(true, false).oneOf()
    nondet stale = Set(true, false).oneOf()
    nondet proposer = Set(0, -1).oneOf()
    beginRow(m, chain, admin, separate, legacy, stale, proposer)
  }

  // A failed nonce/audit or missing commit rolls back the ENTIRE vote (abortVote).
  // A lost acknowledgement commits a deciding vote without releasing its permit.
  action vote(op: str, actor: int, digest: int): bool = {
    val user = actor / 2
    val votes = row.votes.append(ballot(user, digest))
    val quorum = binding(votes).size() >= cfg.threshold
    val result = if (row.queue != "pending" or row.consumed or row.tx != "pending") "closed"
      else if (cfg.threshold > cfg.officers.size()) "PROTECTED_CONFIG_INVALID"
      else if (op == "foreignTenant") "unlinked"
      else if (cfg.admin != pinned(cfg.chain)) "PROTECTED_ADMIN_MISMATCH"
      else if (op == "changedPayload") "locked_digest_mismatch"
      else if (not(cfg.officers.contains(user))) "OFFICER_NOT_ELIGIBLE"
      else if (user == maker) "OFFICER_SELF_APPROVAL_FORBIDDEN"
      else if (row.votes.indices().exists(i => row.votes[i].user == user)) "OFFICER_DUPLICATE_APPROVAL"
      else if (digest != 1) "REVIEW_DIGEST_MISMATCH"
      else if (op == "abortVote") "rollback"
      else if (quorum and not(cfg.separated)) "no_top_level_commit"
      else if (quorum and op == "lostAck") "committed_without_ack"
      else if (quorum) "claimed" else "below_threshold"
    val won = result == "claimed" or result == "committed_without_ack"
    val valid = won or result == "below_threshold"
    all {
      priorCalls' = calls, priorPrepared' = prepared, priorTx' = row.tx, maker' = maker, verdict' = result,
      row' = if (won) { ...row, votes: votes, queue: "approved", consumed: true }
        else if (valid) { ...row, votes: votes } else row,
      claims' = if (won) claims + 1 else claims,
      permit' = if (result == "claimed") actor else permit,
      sealedVotes' = if (won) votes else sealedVotes,
      cfg' = cfg, prepared' = prepared, inFlight' = inFlight, calls' = calls, uses' = uses,
      unknownCalls' = unknownCalls, event' = cmd(op, actor, digest),
    }
  }
  // 'take' is synchronous consumption before async dispatch. 'refuse' proves
  // no I/O happened. No public direct path (tx, typed data, message) can take.
  action effect(op: str, actor: int): bool = {
    val live = row.consumed and row.tx == "pending"
    val take = live and op == "take" and permit == actor
    val ready = live and prepared == actor
    val send = ready and op == "dispatch"
    val refuse = ready and (op == "refuse" or op == "changedBinding")
    val crash = op == "crash"
    val unknown = live and op == "unknown" and (prepared == -1 or prepared == actor)
      and (permit == -1 or permit == actor) and (inFlight == -1 or inFlight == actor)
    val success = live and calls == 1 and op == "success" and (inFlight == -1 or inFlight == actor)
    val expire = not(row.consumed) and row.tx == "pending" and row.queue == "pending" and op == "expire"
    // A writer outside the claim family (generic lifecycle, replacement). It
    // takes the linked row lock and re-reads the durable consumed identity, so
    // it linearizes wholly before the claim or is refused after it. Only its
    // write to a still-pending proposal is modeled; the later lifecycle of an
    // ordinary (never consumed) row is outside this model.
    val generic = op == "genericWrite"
    val foreign = generic and not(row.consumed) and row.tx == "pending"
    all {
      priorCalls' = calls, priorPrepared' = prepared, priorTx' = row.tx, maker' = maker,
      verdict' = if (generic and row.consumed) "claim_owned" else if (foreign) "generic_written"
        else if (generic) "generic_permitted" else if (take) "taken" else if (send) "dispatched" else if (refuse) "failed"
        else if (success) "signed" else if (unknown) "outcome_unknown" else if (expire) "expired"
        else if (crash) "worker_gone" else if (op == "rollbackRequest") "request_rolled_back"
        else if (op == "expire") "expiry_denied" else if (op == "take") "permit_denied"
        else if (Set("refuse", "changedBinding", "dispatch").contains(op)) "not_prepared"
        else if (Set("success", "unknown").contains(op)) "completion_denied" else "direct_denied",
      row' = if (unknown) { ...row, tx: "outcome_unknown" }
        else if (success) { ...row, tx: "signed" }
        else if (refuse or foreign) { ...row, tx: "failed" }
        else if (expire) { ...row, tx: "rejected", queue: "expired" } else row,
      // An owner can surrender its own handle; reconciliation cannot revoke another worker.
      permit' = if (take or ((unknown or crash) and permit == actor)) -1 else permit,
      inFlight' = if (send) actor else if (success or ((unknown or crash) and inFlight == actor)) -1 else inFlight,
      prepared' = if (take) actor else if (send or refuse or ((unknown or crash) and prepared == actor)) -1 else prepared,
      uses' = if (take) uses + 1 else uses,
      calls' = if (send) calls + 1 else calls,
      unknownCalls' = if (unknown) calls else unknownCalls,
      claims' = claims, sealedVotes' = sealedVotes, cfg' = cfg, event' = cmd(op, actor, 0),
    }
  }
  action step = {
    nondet actor = 0.to(9).oneOf()
    nondet digest = Set(1, 2).oneOf()
    nondet op = Set("take", "dispatch", "refuse", "unknown", "success", "expire", "directTx", "typedData", "message", "recoverById", "changedBinding", "crash", "rollbackRequest", "genericWrite").oneOf()
    any {
      vote("vote", actor, digest), vote("abortVote", actor, digest), vote("changedPayload", actor, digest),
      vote("foreignTenant", actor, digest), vote("lostAck", actor, digest), effect(op, actor),
    }
  }

  val soleWinner = claims <= 1 and (row.consumed == (claims == 1))
  val spentQuorum = row.consumed implies (row.votes == sealedVotes and row.queue == "approved"
    and cfg.threshold <= cfg.officers.size() and binding(row.votes).size() >= cfg.threshold and cfg.admin == pinned(cfg.chain))
  val authorizedDispatch = calls <= uses and uses <= claims and
    (permit >= 0 implies (row.consumed and uses == 0)) and
    (prepared >= 0 implies (uses == 1 and permit == -1 and calls == 0))
  val noDirectSigning = calls > priorCalls implies (event.op == "dispatch" and
    priorPrepared == event.actor and priorPrepared >= 0 and row.consumed and cfg.separated)
  val unknownTerminal = unknownCalls >= 0 implies (row.tx == "outcome_unknown" and
    calls == unknownCalls and permit == -1 and prepared == -1 and inFlight == -1)
  val durableBoundary = not(cfg.separated) implies (claims == 0 and calls == 0)
  val expiryExcludesClaim = row.queue == "expired" implies (row.tx == "rejected" and not(row.consumed))
  val refusalBeforeDispatch = row.tx == "failed" implies calls == 0
  // A consumed claim has one family of writers: a non-claim writer changes nothing.
  val nonClaimWriterInert = (event.op == "genericWrite" and row.consumed) implies
    (verdict == "claim_owned" and row.tx == priorTx)
  val signedAfterDispatch = row.tx == "signed" implies calls == 1
  val inv = expiryExcludesClaim and refusalBeforeDispatch and signedAfterDispatch and
    soleWinner and spentQuorum and authorizedDispatch and noDirectSigning and unknownTerminal and durableBoundary and
    nonClaimWriterInert

  action fresh = start(2, 1, 11, true, false)
  action first = vote("vote", 2, 1)
  action decide = vote("vote", 4, 1)
  run signerReachableTest = fresh.then(first).expect(row.queue == "pending" and row.votes.length() == 1 and permit == -1 and inv)
    .then(decide).expect(row.consumed and permit == 4 and row.tx == "pending" and inv)
    .then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("success", 4)).expect(row.tx == "signed" and calls == 1 and inv)
  run refusalReachableTest = fresh.then(first).then(decide).then(effect("take", 4)).then(effect("refuse", 4))
    .expect(row.tx == "failed" and calls == 0 and inv)
  run liveWorkerTakeoverRejectTest = fresh.then(first).then(decide)
    .then(effect("unknown", 6)).expect(verdict == "completion_denied" and permit == 4 and inv)
    .then(effect("take", 4)).then(effect("unknown", 6))
    .expect(verdict == "completion_denied" and prepared == 4 and inv)
    .then(effect("dispatch", 4)).then(effect("success", 6))
    .expect(verdict == "completion_denied" and inFlight == 4 and row.tx == "pending" and inv)
    .then(effect("unknown", 6))
    .expect(verdict == "completion_denied" and inFlight == 4 and row.tx == "pending" and inv)
    .then(effect("crash", 4)).then(effect("unknown", 6))
    .expect(row.tx == "outcome_unknown" and calls == 1 and inv)
  run timeoutReachableTest = fresh.then(first).then(decide).then(effect("take", 4)).then(effect("dispatch", 4))
    .then(effect("unknown", 4)).then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("success", 4))
    .expect(row.tx == "outcome_unknown" and calls == 1 and inv)
  run lostAckRejectTest = fresh.then(first).then(vote("lostAck", 4, 1))
    .expect(row.consumed and permit == -1 and inv).then(effect("take", 4)).then(effect("unknown", 4)).then(effect("take", 4)).then(effect("dispatch", 4))
    .expect(row.tx == "outcome_unknown" and calls == 0 and inv)
  run crashAfterClaimRejectTest = fresh.then(first).then(decide).then(effect("crash", 4))
    .expect(row.consumed and permit == -1 and row.tx == "pending" and inv)
    .then(decide).then(effect("recoverById", 4)).then(effect("take", 4)).then(effect("dispatch", 4))
    .then(effect("unknown", 4))
    .expect(row.consumed and row.tx == "outcome_unknown" and calls == 0 and inv)
  run requestRollbackRejectTest = fresh.then(first).then(decide).then(effect("rollbackRequest", 4))
    .expect(row.consumed and row.queue == "approved" and row.tx == "pending" and inv)
    .then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("success", 4)).then(effect("rollbackRequest", 4))
    .then(decide).then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("unknown", 4))
    .expect(row.tx == "signed" and calls == 1 and inv)
  run officerRejectTest = fresh.then(vote("vote", 1, 1)).then(vote("vote", 8, 1)).then(vote("vote", 2, 2))
    .expect(row.votes == [] and inv).then(first).then(vote("vote", 3, 1)).then(vote("abortVote", 4, 1)).then(vote("changedPayload", 4, 1))
    .expect(row.votes == [ballot(1, 1)] and not(row.consumed) and inv)
  run raceRejectTest = fresh.then(first).then(decide).then(vote("vote", 6, 1)).then(effect("take", 6))
    .then(effect("expire", 6)).then(effect("directTx", 4)).then(effect("typedData", 4)).then(effect("message", 4))
    .expect(claims == 1 and permit == 4 and row.tx == "pending" and calls == 0 and inv)
    .then(effect("take", 4)).then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("dispatch", 4))
    .expect(uses == 1 and calls == 1 and inv)
  run expiryFirstRejectTest = fresh.then(first).then(effect("expire", 6)).then(decide)
    .expect(row.tx == "rejected" and row.queue == "expired" and not(row.consumed) and inv)
  run legacyRejectTest = start(2, 1, 11, true, true).then(vote("vote", 2, 1)).then(effect("take", 2)).then(effect("dispatch", 2))
    .expect(binding(row.votes).size() == 2 and row.queue == "approved" and not(row.consumed) and calls == 0 and inv)
  run embeddedRejectTest = start(2, 1, 11, false, false).then(first).then(decide).then(effect("directTx", 4))
    .expect(row.votes == [ballot(1, 1)] and permit == -1 and calls == 0 and inv)
  run genericWriterClaimOwnedRejectTest = fresh.then(first).then(decide).then(effect("genericWrite", 6))
    .expect(verdict == "claim_owned" and row.tx == "pending" and row.consumed and permit == 4 and inv)
    .then(effect("take", 4)).then(effect("dispatch", 4)).then(effect("unknown", 4)).then(effect("genericWrite", 6))
    .expect(verdict == "claim_owned" and row.tx == "outcome_unknown" and calls == 1 and inv)
  run genericWriterSignedRejectTest = fresh.then(first).then(decide).then(effect("take", 4)).then(effect("dispatch", 4))
    .then(effect("success", 4)).then(effect("genericWrite", 6))
    .expect(verdict == "claim_owned" and row.tx == "signed" and inv)
  run genericWriterFirstReachableTest = fresh.then(first).then(effect("genericWrite", 6))
    .expect(verdict == "generic_written" and row.tx == "failed" and not(row.consumed) and inv)
    .then(decide).expect(verdict == "closed" and not(row.consumed) and claims == 0 and permit == -1 and inv)
    .then(effect("genericWrite", 6)).expect(verdict == "generic_permitted" and row.tx == "failed" and inv)
  run pinRejectTest = start(1, 2, 11, true, false).then(decide).expect(row.votes == [] and inv)
  run staleVotesReachableTest = beginRow(2, 1, 11, true, false, true, 0).then(first)
    .expect(row.votes.length() == 2 and not(row.consumed) and inv).then(decide)
    .expect(row.consumed and binding(row.votes).size() == 2 and inv)
  run historicalDuplicatesReachableTest = beginRow(3, 1, 11, true, false, true, 0).then(first)
    .expect(row.votes.length() == 4 and binding(row.votes).size() == 2 and not(row.consumed) and inv)
    .then(decide).expect(row.consumed and binding(row.votes).size() == 3 and inv)
  run reverseDecisionReachableTest = fresh.then(decide).then(first).then(decide)
    .expect(permit == 2 and verdict == "closed" and row.votes == [ballot(2, 1), ballot(1, 1)] and inv)
  run nonHumanMakerReachableTest = beginRow(1, 1, 11, true, false, false, -1).then(vote("vote", 0, 1))
    .expect(permit == 0 and row.consumed and inv)
  run malformedConfigRejectTest = start(5, 1, 11, true, false).then(first)
    .expect(verdict == "PROTECTED_CONFIG_INVALID" and row.votes == [] and inv)
  run scopeRejectTest = fresh.then(first).then(vote("foreignTenant", 4, 1))
    .expect(verdict == "unlinked" and not(row.consumed) and inv).then(decide)
    .then(effect("recoverById", 4)).expect(verdict == "direct_denied" and calls == 0 and inv)
    .then(effect("take", 4)).then(effect("changedBinding", 4)).then(effect("dispatch", 4))
    .expect(row.tx == "failed" and calls == 0 and inv)
  run configuredReachableTest = start(1, 2, 22, true, false).then(first).expect(row.votes == [] and inv)
    .then(decide).expect(row.consumed and row.votes.length() == 1 and inv)
}
