// covered_files: packages/vault/src/governed-vault.ts, packages/vault/src/protected-signer.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts
// last_checked_sha: 68e6ae4f
// TARGET of protected-agent-quorum-claim.md, not a certification of develop.
// Pin at introduction of the pure evaluator; coordinator and raw boundary still drift.
// One fixed (tenant, agent, queue, linked primary EVM tx). Transitions linearize
// at top-level commit, private handoff, first signer I/O, or result commit.
// Alias / 2 is the authenticated user, not a second credential's identity.
module onchain_protected_signer {
  type Vote = { user: int, digest: int }
  type Row = { queue: str, tx: str, votes: Set[Vote], consumed: bool }
  var row: Row
  var cfg: { officers: Set[int], threshold: int, chain: int, admin: int, separated: bool }
  // Worker id, or -1. Only the worker observing commit owns the capability.
  var permit: int
  var prepared: int
  var claims: int
  var uses: int
  var calls: int
  var sealedVotes: Set[Vote]
  var unknownCalls: int
  // Action inputs (also present on deterministic witness ITFs without MBT metadata).
  type Command = { op: str, actor: int, digest: int }
  var event: Command
  pure def cmd(op: str, actor: int, digest: int): Command = { op: op, actor: actor, digest: digest }
  pure def pinned(chain: int): int = if (chain == 1) 11 else 22
  pure def ballot(user: int, digest: int): Vote = { user: user, digest: digest }
  pure def pool(m: int): Set[int] = if (m == 1) Set(0, 2, 3) else Set(0, 1, 2, 3)
  // Fixed proposer user 0. Digest 1 denotes the locked review payload, 2 a different payload.
  def binding(vs: Set[Vote]): Set[int] = vs.filter(v => cfg.officers.contains(v.user)
    and v.user != 0 and v.digest == 1).map(v => v.user)

  action beginRow(m: int, chain: int, admin: int, separated: bool, legacy: bool, stale: bool): bool = all {
    cfg' = { officers: pool(m), threshold: m, chain: chain, admin: admin, separated: separated },
    row' = { queue: if (legacy) "approved" else "pending", tx: "pending",
      votes: if (legacy) Set(ballot(2,1), ballot(3,1)) else if (stale) Set(ballot(3,2)) else Set(), consumed: false },
    permit' = -1, prepared' = -1, claims' = 0, uses' = 0, calls' = 0,
    sealedVotes' = Set(), unknownCalls' = -1, event' = cmd("init", -1, 0),
  }
  action start(m: int, chain: int, admin: int, separated: bool, legacy: bool): bool =
    beginRow(m, chain, admin, separated, legacy, false)
  action init = {
    nondet m = Set(1, 2, 3).oneOf()
    nondet chain = Set(1, 2).oneOf()
    nondet admin = Set(11,22).oneOf()
    nondet separate = Set(true, false).oneOf()
    nondet legacy = Set(true, false).oneOf()
    nondet stale = Set(true, false).oneOf()
    beginRow(m, chain, admin, separate, legacy, stale)
  }

  // A failed nonce/audit or missing commit rolls back the ENTIRE vote (abortVote).
  // A lost acknowledgement after commit is covered by unknown without dispatch.
  action vote(op: str, actor: int, digest: int): bool = {
    val user = actor / 2
    val votes = row.votes.union(Set(ballot(user,digest)))
    val quorum = binding(votes).size() >= cfg.threshold
    val valid = row.queue == "pending" and not(row.consumed) and row.tx == "pending"
      and cfg.admin == pinned(cfg.chain) and cfg.officers.contains(user) and user != 0
      and not(row.votes.exists(v => v.user == user)) and digest == 1
      and op == "vote" and (not(quorum) or cfg.separated)
    val won = valid and quorum
    all {
      row' = if (won) { ...row, votes: votes, queue: "approved", consumed: true }
        else if (valid) { ...row, votes: votes } else row,
      claims' = if (won) claims + 1 else claims,
      permit' = if (won) actor else permit,
      sealedVotes' = if (won) votes else sealedVotes,
      cfg' = cfg, prepared' = prepared, calls' = calls, uses' = uses,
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
    val refuse = ready and op == "refuse"
    val unknown = live and op == "unknown"
    val success = live and calls == 1 and op == "success"
    val expire = not(row.consumed) and row.tx == "pending" and op == "expire"
    all {
      row' = if (unknown) { ...row, tx: "outcome_unknown" }
        else if (success) { ...row, tx: "signed" }
        else if (refuse) { ...row, tx: "failed" }
        else if (expire) { ...row, tx: "expired" } else row,
      permit' = if (take or unknown) -1 else permit,
      prepared' = if (take) actor else if (send or refuse or unknown) -1 else prepared,
      uses' = if (take) uses + 1 else uses,
      calls' = if (send) calls + 1 else calls,
      unknownCalls' = if (unknown) calls else unknownCalls,
      claims' = claims, sealedVotes' = sealedVotes, cfg' = cfg, event' = cmd(op, actor, 0),
    }
  }
  action step = {
    nondet actor = 0.to(9).oneOf()
    nondet digest = Set(1,2).oneOf()
    nondet op = Set("take","dispatch","refuse","unknown","success","expire","directTx","typedData","message").oneOf()
    any { vote("vote",actor,digest), vote("abortVote",actor,digest), vote("changedPayload",actor,digest), effect(op,actor) }
  }

  val soleWinner = claims <= 1 and (row.consumed == (claims == 1))
  val spentQuorum = row.consumed implies (row.votes == sealedVotes and row.queue == "approved"
    and binding(row.votes).size() >= cfg.threshold and cfg.admin == pinned(cfg.chain))
  val authorizedDispatch = calls <= uses and uses <= claims and
    (permit >= 0 implies (row.consumed and uses == 0)) and
    (prepared >= 0 implies (uses == 1 and permit == -1 and calls == 0))
  val unknownTerminal = unknownCalls >= 0 implies (row.tx == "outcome_unknown" and
    calls == unknownCalls and permit == -1 and prepared == -1)
  val durableBoundary = not(cfg.separated) implies (claims == 0 and calls == 0)
  val inv = soleWinner and spentQuorum and authorizedDispatch and unknownTerminal and durableBoundary

  action fresh = start(2,1,11,true,false)
  action first = vote("vote",2,1)
  action decide = vote("vote",4,1)
  run signerReachableTest = fresh.then(first).expect(row.queue == "pending" and row.votes.size() == 1 and permit == -1 and inv)
    .then(decide).expect(row.consumed and permit == 4 and row.tx == "pending" and inv)
    .then(effect("take",4)).then(effect("dispatch",4)).then(effect("success",4)).expect(row.tx == "signed" and calls == 1 and inv)
  run refusalReachableTest = fresh.then(first).then(decide).then(effect("take",4)).then(effect("refuse",4))
    .expect(row.tx == "failed" and calls == 0 and inv)
  run timeoutReachableTest = fresh.then(first).then(decide).then(effect("take",4)).then(effect("dispatch",4))
    .then(effect("unknown",4)).then(effect("take",4)).then(effect("dispatch",4)).then(effect("success",4))
    .expect(row.tx == "outcome_unknown" and calls == 1 and inv)
  run lostAckRejectTest = fresh.then(first).then(decide).then(effect("unknown",4)).then(effect("take",4)).then(effect("dispatch",4))
    .expect(row.tx == "outcome_unknown" and calls == 0 and inv)
  run officerRejectTest = fresh.then(vote("vote",1,1)).then(vote("vote",8,1)).then(vote("vote",2,2))
    .expect(row.votes == Set() and inv).then(first).then(vote("vote",3,1)).then(vote("abortVote",4,1)).then(vote("changedPayload",4,1))
    .expect(row.votes == Set(ballot(1,1)) and not(row.consumed) and inv)
  run raceRejectTest = fresh.then(first).then(decide).then(vote("vote",6,1)).then(effect("take",6))
    .then(effect("expire",6)).then(effect("directTx",4)).then(effect("typedData",4)).then(effect("message",4))
    .expect(claims == 1 and permit == 4 and row.tx == "pending" and calls == 0 and inv)
    .then(effect("take",4)).then(effect("take",4)).then(effect("dispatch",4)).then(effect("dispatch",4))
    .expect(uses == 1 and calls == 1 and inv)
  run expiryFirstRejectTest = fresh.then(first).then(effect("expire",6)).then(decide)
    .expect(row.tx == "expired" and not(row.consumed) and inv)
  run legacyRejectTest = start(2,1,11,true,true).then(vote("vote",2,1)).then(effect("take",2)).then(effect("dispatch",2))
    .expect(binding(row.votes).size() == 2 and row.queue == "approved" and not(row.consumed) and calls == 0 and inv)
  run embeddedRejectTest = start(2,1,11,false,false).then(first).then(decide).then(effect("directTx",4))
    .expect(row.votes == Set(ballot(1,1)) and permit == -1 and calls == 0 and inv)
  run pinRejectTest = start(1,2,11,true,false).then(decide).expect(row.votes == Set() and inv)
  run staleVotesReachableTest = beginRow(2,1,11,true,false,true).then(first)
    .expect(row.votes.size() == 2 and not(row.consumed) and inv).then(decide)
    .expect(row.consumed and binding(row.votes).size() == 2 and inv)
  run configuredReachableTest = start(1,2,22,true,false).then(first).expect(row.votes == Set() and inv)
    .then(decide).expect(row.consumed and row.votes.size() == 1 and inv)
}
