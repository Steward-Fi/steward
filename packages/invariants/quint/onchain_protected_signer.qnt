// covered_files: packages/vault/src/governed-vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/routes/vault.ts
// last_checked_sha: 0c85efa0
//
// Protocol: governed signing for a protected (institutional, self-hosted) wallet.
//
// proposal -> read-back of the exact payload digest -> approvals from two distinct
// officers who are not the proposer (maker/checker separation of duties) ->
// sign once under an executionRef (a retry with the same ref is idempotent and
// never signs twice, a different ref is rejected) -> durable broadcast checkpoint
// of the deterministic transaction hash -> exactly one broadcast.
// Alternate signing paths (direct raw-vault signing) are denied on protected wallets.
//
// Officer aliases map to people: person(alias) = alias / 2, so aliases 0 and 1
// are the same human and must never count as two approvals.
module onchain_protected_signer {
  pure val PROPOSALS = 0.to(1)
  pure val ALIASES = 0.to(5)
  pure val REFS = Set(1, 2)
  pure val NO_REF = 0

  pure def person(alias: int): int = alias / 2

  var status: int -> str
  var proposer: int -> int
  var readBackOk: int -> bool
  var approvals: int -> Set[int]
  var execRef: int -> int
  var signCount: int -> int
  var checkpointed: int -> bool
  var broadcastCount: int -> int
  var protectedDirectSigs: int
  var openDirectSigs: int
  var lastOutcome: str

  pure def approverPeople(apps: Set[int], maker: int): Set[int] =
    apps.map(a => person(a)).exclude(Set(person(maker)))

  def quorumMet(p: int): bool = approverPeople(approvals.get(p), proposer.get(p)).size() >= 2

  action init = all {
    status' = PROPOSALS.mapBy(_ => "none"),
    proposer' = PROPOSALS.mapBy(_ => 0),
    readBackOk' = PROPOSALS.mapBy(_ => false),
    approvals' = PROPOSALS.mapBy(_ => Set()),
    execRef' = PROPOSALS.mapBy(_ => NO_REF),
    signCount' = PROPOSALS.mapBy(_ => 0),
    checkpointed' = PROPOSALS.mapBy(_ => false),
    broadcastCount' = PROPOSALS.mapBy(_ => 0),
    protectedDirectSigs' = 0,
    openDirectSigs' = 0,
    lastOutcome' = "init",
  }

  action propose(p: int, maker: int): bool = {
    val ok = status.get(p) == "none"
    all {
      status' = if (ok) status.set(p, "proposed") else status,
      proposer' = if (ok) proposer.set(p, maker) else proposer,
      readBackOk' = readBackOk,
      approvals' = approvals,
      execRef' = execRef,
      signCount' = signCount,
      checkpointed' = checkpointed,
      broadcastCount' = broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' = if (ok) "proposed" else "propose_denied",
    }
  }

  // The proposer reads back the stored payload; only an exact digest match arms approvals.
  action readBack(p: int, digestMatches: bool): bool = {
    val ok = status.get(p) == "proposed" and digestMatches
    all {
      status' = if (ok) status.set(p, "pending_approval") else status,
      proposer' = proposer,
      readBackOk' = if (ok) readBackOk.set(p, true) else readBackOk,
      approvals' = approvals,
      execRef' = execRef,
      signCount' = signCount,
      checkpointed' = checkpointed,
      broadcastCount' = broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' = if (ok) "read_back" else "read_back_denied",
    }
  }

  action approve(p: int, officer: int): bool = {
    val pending = status.get(p) == "pending_approval"
    val sod = person(officer) != person(proposer.get(p))
    val dupPerson = approvals.get(p).exists(a => person(a) == person(officer))
    val ok = pending and sod and not(dupPerson)
    val newApps = if (ok) approvals.get(p).union(Set(officer)) else approvals.get(p)
    val reached = approverPeople(newApps, proposer.get(p)).size() >= 2
    all {
      status' = if (ok and reached) status.set(p, "approved") else status,
      proposer' = proposer,
      readBackOk' = readBackOk,
      approvals' = approvals.set(p, newApps),
      execRef' = execRef,
      signCount' = signCount,
      checkpointed' = checkpointed,
      broadcastCount' = broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' =
        if (not(pending)) "approve_not_pending"
        else if (not(sod)) "sod_rejected"
        else if (dupPerson) "duplicate_person"
        else "approved_one",
    }
  }

  // Sign under an executionRef. Same ref after signing is an idempotent replay.
  action execute(p: int, ref: int): bool = {
    val fresh = status.get(p) == "approved"
    val signedAlready = Set("signed", "checkpointed", "broadcast").contains(status.get(p))
    val replay = signedAlready and execRef.get(p) == ref
    all {
      status' = if (fresh) status.set(p, "signed") else status,
      proposer' = proposer,
      readBackOk' = readBackOk,
      approvals' = approvals,
      execRef' = if (fresh) execRef.set(p, ref) else execRef,
      signCount' = if (fresh) signCount.setBy(p, c => c + 1) else signCount,
      checkpointed' = checkpointed,
      broadcastCount' = broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' =
        if (fresh) "signed"
        else if (replay) "idempotent_replay"
        else if (signedAlready) "ref_conflict"
        else "execute_denied",
    }
  }

  action checkpoint(p: int): bool = {
    val ok = status.get(p) == "signed"
    all {
      status' = if (ok) status.set(p, "checkpointed") else status,
      proposer' = proposer,
      readBackOk' = readBackOk,
      approvals' = approvals,
      execRef' = execRef,
      signCount' = signCount,
      checkpointed' = if (ok) checkpointed.set(p, true) else checkpointed,
      broadcastCount' = broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' = if (ok) "checkpointed" else "checkpoint_denied",
    }
  }

  action broadcast(p: int): bool = {
    val ok = status.get(p) == "checkpointed"
    all {
      status' = if (ok) status.set(p, "broadcast") else status,
      proposer' = proposer,
      readBackOk' = readBackOk,
      approvals' = approvals,
      execRef' = execRef,
      signCount' = signCount,
      checkpointed' = checkpointed,
      broadcastCount' = if (ok) broadcastCount.setBy(p, c => c + 1) else broadcastCount,
      protectedDirectSigs' = protectedDirectSigs,
      openDirectSigs' = openDirectSigs,
      lastOutcome' =
        if (ok) "broadcast"
        else if (status.get(p) == "signed") "broadcast_not_checkpointed"
        else "broadcast_denied",
    }
  }

  // Alternate (non-governed) signing path. Allowed only on unprotected wallets.
  action directSign(isProtected: bool): bool = all {
    status' = status,
    proposer' = proposer,
    readBackOk' = readBackOk,
    approvals' = approvals,
    execRef' = execRef,
    signCount' = signCount,
    checkpointed' = checkpointed,
    broadcastCount' = broadcastCount,
    protectedDirectSigs' = protectedDirectSigs,
    openDirectSigs' = if (isProtected) openDirectSigs else openDirectSigs + 1,
    lastOutcome' = if (isProtected) "direct_denied" else "direct_signed",
  }

  action step = {
    nondet p = PROPOSALS.oneOf()
    nondet officer = ALIASES.oneOf()
    nondet ref = REFS.oneOf()
    nondet flag = Set(true, false).oneOf()
    any {
      propose(p, officer),
      readBack(p, flag),
      approve(p, officer),
      execute(p, ref),
      checkpoint(p),
      broadcast(p),
      directSign(flag),
    }
  }

  // Safety: no signature without read-back and a 2-person quorum excluding the
  // proposer, at most one signature and one broadcast per proposal, broadcast
  // only after a checkpoint, and never a direct signature on a protected wallet.
  val inv = protectedDirectSigs == 0 and PROPOSALS.forall(p =>
    signCount.get(p) <= 1
    and broadcastCount.get(p) <= 1
    and (signCount.get(p) == 1 implies (readBackOk.get(p) and quorumMet(p) and execRef.get(p) != NO_REF))
    and (broadcastCount.get(p) == 1 implies (checkpointed.get(p) and signCount.get(p) == 1))
    and approvals.get(p).forall(a => person(a) != person(proposer.get(p)))
  )

  // Reachability: full governed path to a single broadcast, plus an idempotent retry.
  run protectedSignerReachableTest = init
    .then(propose(0, 0)).expect(status.get(0) == "proposed" and inv)
    .then(readBack(0, true)).expect(status.get(0) == "pending_approval" and inv)
    .then(approve(0, 2)).expect(status.get(0) == "pending_approval" and inv)
    .then(approve(0, 4)).expect(status.get(0) == "approved" and inv)
    .then(execute(0, 1)).expect(signCount.get(0) == 1 and execRef.get(0) == 1 and inv)
    .then(execute(0, 1)).expect(signCount.get(0) == 1 and lastOutcome == "idempotent_replay" and inv)
    .then(checkpoint(0)).expect(checkpointed.get(0) and inv)
    .then(broadcast(0)).expect(broadcastCount.get(0) == 1 and status.get(0) == "broadcast" and inv)
    .then(directSign(false)).expect(openDirectSigs == 1 and inv)

  // Adversarial rejection: proposer self-approval, a second alias of an approver,
  // signing before quorum, a different executionRef, broadcast before checkpoint,
  // and direct signing on a protected wallet are all rejected.
  run protectedSignerRejectTest = init
    .then(propose(0, 0))
    .then(approve(0, 2)).expect(lastOutcome == "approve_not_pending" and approvals.get(0) == Set() and inv)
    .then(readBack(0, false)).expect(status.get(0) == "proposed" and lastOutcome == "read_back_denied" and inv)
    .then(readBack(0, true))
    .then(approve(0, 1)).expect(lastOutcome == "sod_rejected" and approvals.get(0) == Set() and inv)
    .then(approve(0, 2))
    .then(approve(0, 3)).expect(lastOutcome == "duplicate_person" and status.get(0) == "pending_approval" and inv)
    .then(execute(0, 1)).expect(signCount.get(0) == 0 and lastOutcome == "execute_denied" and inv)
    .then(approve(0, 5))
    .then(execute(0, 1))
    .then(execute(0, 2)).expect(signCount.get(0) == 1 and lastOutcome == "ref_conflict" and inv)
    .then(broadcast(0)).expect(broadcastCount.get(0) == 0 and lastOutcome == "broadcast_not_checkpointed" and inv)
    .then(directSign(true)).expect(protectedDirectSigs == 0 and lastOutcome == "direct_denied" and inv)
}
