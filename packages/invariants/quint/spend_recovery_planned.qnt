// drift_reviewed_s3b_poller: last covered poller or tenant-context change: slice 3b total: per-row units, outbox before audit, monotonic cursor, deferred tenant-context side effects; status/hash CAS, live JSONB merge, hash binding, depth and promote unchanged (DRIFT.md slice 3b poller section)
// covered_files: docs/design/701-spend-recovery-state-machine.md, packages/api/src/services/vault-accounting-effects.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/services/transaction-receipt-poller.ts
// last_checked_sha: 129ab4eb
// drift_reviewed: 0140 and route guards implement no successor, T6 or accounting obligations. Planned schedules unchanged.
// drift_reviewed: 701 doc records live T5 (0139) without obligations; planned T5/T6 schedules and Q2/Q7/Q8 unchanged.
// drift_reviewed: T5 is live only for the original hash (no accounting or events, Q2/Q7 open). T6 and successor receipts stay planned here.
// drift_reviewed: T4 is live only for the original hash. Q8 still blocks successor ACKs and T6.
// drift_reviewed: Legacy helpers refuse bound slots; no change to T1-T3 or planned T4-T6.
// drift_reviewed: 0137 implements the allocator assumption of the abstract prefix; T4-T6 unchanged.
// drift_reviewed: B1 status note only; T4-T6 table and open questions unchanged.
// drift_reviewed: s3b routes/vault.ts typed WebhookConfigBusyError import + busy return in the Solana-only completeSolanaRecoveryEffects; non-Solana /sign, accounting, /lifecycle and /replace paths unchanged (slice 3b review)
// drift_reviewed: locked-row failure refusals do not implement planned T5 receipt reconciliation or T6 verified replacement.
//
// PLANNED, NOT CURRENT. Target non-Solana spend recovery for #967 / #701,
// Option B of docs/design/701-spend-recovery-state-machine.md (section 5, B1
// transition skeleton T1-T6) with the locked supervisor
// decisions. The design doc is the primary dependency; the code files are
// integration surfaces. T1-T5 (original hash only) are live in spend_attempt.qnt. Keep their
// abstract prefix here solely to explore end-to-end T6 schedules (and T5 over a
// replaced lineage, still planned) and
// hypothetical handoff, charge and escalation behavior. No route integration
// or dispatch permit delivery is live. spend_recovery.qnt covers /sign.
//
// One versioned attempt record. Every T-command carries the expected version
// `ev`, the actor, and its evidence; a successful CAS advances the version
// by one. A losing command changes nothing (stutter); the real loser must
// re-read the winner, which a stutter only approximates (review R3).
//
// Actors: ACTORS = {1, 2}. `leaseHolder` is the actor holding the agent spend
// lease (`withPoolSafeAgentSpendLock`); `leaseLost` models expiry/loss.
//
// B1 table, exactly:
// - T1 admitted -> prepared (preparer): matching reservation, signed hash,
//   no handoff. Binds hash 1, the nonce owner and the reservation.
// - T2 prepared -> dispatch_committed (dispatcher): VALID LEASE, bound bytes,
//   no cancellation. Persists the dispatch owner and the single charge
//   identity, and mints ONE handoff permit for the bound hash. Only a
//   supported broadcast adapter may dispatch; unsupported is disabled.
// - T3 prepared -> cancelled (canceller): proven no handoff. Claims the same
//   prepared version as T2. Releases only this attempt's reservation and
//   allocator nonce.
// - T4 dispatch_committed -> acknowledged (provider adapter): positive ACK for
//   a lineage hash that was handed off. Persists evidence (immutable ACK key).
// - T5 dispatch_committed | acknowledged -> confirmed | reverted
//   (reconciler): matching deep receipt for any lineage hash; immutable
//   receipt key. Live for signed_hash only; a successor-hash receipt needs T6.
// - T6 dispatch_committed | acknowledged -> same phase, extended lineage
//   (lifecycle writer): VERIFIED replacement bound to this attempt (externally
//   verified successor evidence `successorVerified`), predecessor hash equals
//   the head, actor authorized (the dispatch owner). Appends hash 2 without
//   erasing predecessor evidence or changing the charge identity. A lineage
//   update is NOT a dispatch permit: it never mints a handoff permit.
//
// Proposed extension (isolated, `t4SuccessorAck`, pending design Q8): an ACK
// for the successor while already acknowledged records evidence only and
// does not move the phase.
//
// Proof scope (review r2 finding 5)
// - Dispatch ownership is checked with INDEPENDENT evidence: `handoffActor`
//   records who actually handed the bytes off, separately from the guard, and
//   `dispatchOwnership` requires it to equal the T2 `dispatchOwner`.
//   `forgeForeignHandoff` (in no schedule) shows the invariant, not only the
//   guard, rejects a foreign handoff.
// - T1 is a GUARD-LEVEL check under a stated assumption: there is a single
//   allocator reservation and it matches this attempt. T1 checks only the
//   phase and version and then records `reservationHeld`. A mismatched
//   reservation, a foreign nonce owner or a caller-supplied nonce cannot be
//   represented here. spend_attempt.qnt models and replays allocator identity,
//   provenance and uniqueness; this planned prefix still assumes them.
// - No production equivalence is claimed for any planned transition.
//
// handoff(actor): consumes the one-use permit; only the dispatch owner with a
// valid lease may use it, and only for the hash the permit was minted for.
// A successor hash is broadcast by the provider/operator outside Steward
// (`successorSentExternally`), never by a Steward handoff.
module spend_recovery_planned {
  pure val ACTORS = Set(1, 2)
  pure val TERMINAL = Set("confirmed", "reverted", "cancelled")
  pure val DISPATCHED = Set("dispatch_committed", "acknowledged")

  var phase: str
  var version: int
  var casCount: int
  var lastAppliedEv: int
  var lineage: Set[int]
  var headHash: int
  var ackKeys: Set[int]
  var receiptKeys: Set[int]
  var chargeId: int
  var chargeKeys: Set[int]
  var charges: int
  var adapterOk: bool
  // Lease and dispatch ownership.
  var leaseHolder: int
  var leaseLost: bool
  var dispatchOwner: int
  // One-use handoff permit: 0 none, else the hash it was minted for.
  var permitHash: int
  var permitUsed: bool
  var handoffs: int
  // Independent evidence: the actor that performed the handoff (0 none).
  var handoffActor: int
  // Reservation / allocator nonce ownership (bound at T1, released at T3).
  var reservationHeld: bool
  var successorVerified: bool
  var dispatchedEver: bool
  var reopened: bool
  var aged: bool
  var escalated: bool
  var sent: Set[int]
  var steward_sent: Set[int]
  var minedHash: int
  var minedOk: bool
  var deep: bool
  var lastOutcome: str

  def holdsCapacity: bool = phase != "cancelled"
  def leaseValid(a: int): bool = leaseHolder == a and not(leaseLost)

  action initWith(adapter: bool): bool = all {
    phase' = "admitted", version' = 0, casCount' = 0, lastAppliedEv' = -1,
    lineage' = Set(), headHash' = 0, ackKeys' = Set(), receiptKeys' = Set(),
    chargeId' = 0, chargeKeys' = Set(), charges' = 0,
    adapterOk' = adapter,
    leaseHolder' = 1, leaseLost' = false, dispatchOwner' = 0,
    permitHash' = 0, permitUsed' = false, handoffs' = 0, handoffActor' = 0,
    reservationHeld' = false, successorVerified' = false,
    dispatchedEver' = false, reopened' = false, aged' = false, escalated' = false,
    sent' = Set(), steward_sent' = Set(), minedHash' = 0, minedOk' = false, deep' = false,
    lastOutcome' = "init",
  }

  action init = initWith(true)

  // Sampled initial states include the unsupported adapter (review R5).
  action initAny = {
    nondet adapter = Set(true, false).oneOf()
    initWith(adapter)
  }

  action keepAttempt = all {
    phase' = phase, version' = version, casCount' = casCount, lastAppliedEv' = lastAppliedEv,
    lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
    chargeId' = chargeId, dispatchOwner' = dispatchOwner,
    reservationHeld' = reservationHeld, dispatchedEver' = dispatchedEver, reopened' = reopened,
  }
  action keepPermit = all {
    permitHash' = permitHash, permitUsed' = permitUsed, handoffs' = handoffs,
    handoffActor' = handoffActor,
  }
  action keepAccounting = all { chargeKeys' = chargeKeys, charges' = charges }
  action keepOps = all {
    adapterOk' = adapterOk, aged' = aged, escalated' = escalated,
    leaseHolder' = leaseHolder, leaseLost' = leaseLost, successorVerified' = successorVerified,
  }
  action keepChain = all {
    sent' = sent, steward_sent' = steward_sent, minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
  }

  action casLost(outcome: str): bool = all {
    keepAttempt, keepPermit, keepAccounting, keepOps, keepChain,
    lastOutcome' = outcome,
  }

  action bump(ev: int): bool = all {
    version' = version + 1, casCount' = casCount + 1, lastAppliedEv' = ev,
  }

  // --- Guards ---
  def t1Ok(ev: int): bool = ev == version and phase == "admitted"
  def t2Ok(ev: int, a: int): bool =
    ev == version and phase == "prepared" and adapterOk and leaseValid(a) and reservationHeld
  def t3Ok(ev: int): bool = ev == version and phase == "prepared" and handoffs == 0
  def t4Ok(ev: int, h: int): bool =
    ev == version and phase == "dispatch_committed"
    and lineage.contains(h) and sent.contains(h) and not(ackKeys.contains(h))
  def t5Ok(ev: int): bool =
    ev == version and DISPATCHED.contains(phase) and lineage.contains(minedHash) and deep
  def t6Ok(ev: int, pred: int, a: int): bool =
    ev == version and DISPATCHED.contains(phase) and pred == headHash and headHash == 1
    and a == dispatchOwner and successorVerified
  def handoffOk(a: int): bool =
    DISPATCHED.contains(phase) and permitHash != 0 and not(permitUsed)
    and a == dispatchOwner and leaseValid(a)

  action t1Prepare(ev: int): bool =
    if (t1Ok(ev)) all {
      phase' = "prepared", bump(ev),
      lineage' = Set(1), headHash' = 1, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = true, dispatchedEver' = dispatchedEver, reopened' = reopened,
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = "T1:prepared",
    } else casLost("T1:cas_lost")

  action t2CommitDispatch(ev: int, a: int): bool =
    if (t2Ok(ev, a)) all {
      phase' = "dispatch_committed", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = 1, dispatchOwner' = a,
      reservationHeld' = reservationHeld, dispatchedEver' = true, reopened' = reopened,
      permitHash' = headHash, permitUsed' = false, handoffs' = handoffs, handoffActor' = handoffActor,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T2:dispatch_committed",
    } else casLost(
      if (ev == version and phase == "prepared" and not(adapterOk)) "T2_adapter_disabled:cas_lost"
      else if (ev == version and phase == "prepared" and not(leaseValid(a))) "T2_no_lease:cas_lost"
      else "T2:cas_lost")

  action t3Cancel(ev: int): bool =
    if (t3Ok(ev)) all {
      phase' = "cancelled", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = false, dispatchedEver' = dispatchedEver, reopened' = true,
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = "T3:cancelled",
    } else casLost("T3:cas_lost")

  action t4Ack(ev: int, h: int): bool =
    if (t4Ok(ev, h)) all {
      phase' = "acknowledged", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys.union(Set(h)), receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = reservationHeld, dispatchedEver' = dispatchedEver, reopened' = reopened,
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = "T4:acknowledged",
    } else casLost("T4:cas_lost")

  // Proposed extension (Q8): successor ACK while acknowledged records
  // evidence and the version, without a phase change.
  action t4SuccessorAck(ev: int): bool =
    if (ev == version and phase == "acknowledged" and headHash == 2 and sent.contains(2) and not(ackKeys.contains(2))) all {
      phase' = phase, bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys.union(Set(2)), receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = reservationHeld, dispatchedEver' = dispatchedEver, reopened' = reopened,
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = "T4x:successor_ack",
    } else casLost("T4x:cas_lost")

  action t5Reconcile(ev: int): bool =
    if (t5Ok(ev)) all {
      phase' = if (minedOk) "confirmed" else "reverted", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys,
      receiptKeys' = receiptKeys.union(Set(minedHash)),
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = reservationHeld, dispatchedEver' = dispatchedEver, reopened' = reopened,
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = if (minedOk) "T5:confirmed" else "T5:reverted",
    } else casLost("T5:cas_lost")

  action t6Replace(ev: int, pred: int, a: int): bool =
    if (t6Ok(ev, pred, a)) all {
      phase' = phase, bump(ev),
      lineage' = lineage.union(Set(2)), headHash' = 2, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchOwner' = dispatchOwner,
      reservationHeld' = reservationHeld, dispatchedEver' = dispatchedEver, reopened' = reopened,
      // A lineage update never mints a new handoff permit.
      keepPermit, keepAccounting, keepOps, keepChain,
      lastOutcome' = "T6:lineage_extended",
    } else casLost(
      if (ev == version and DISPATCHED.contains(phase) and a != dispatchOwner) "T6_unauthorized:cas_lost"
      else if (ev == version and DISPATCHED.contains(phase) and not(successorVerified)) "T6_unverified:cas_lost"
      else "T6:cas_lost")

  // The T2 owner hands the bound bytes to the provider, once.
  action handoff(a: int): bool =
    if (handoffOk(a)) all {
      keepAttempt, keepAccounting, keepOps,
      permitHash' = permitHash, permitUsed' = true, handoffs' = handoffs + 1, handoffActor' = a,
      sent' = sent.union(Set(permitHash)), steward_sent' = steward_sent.union(Set(permitHash)),
      minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
      lastOutcome' = "handoff",
    } else casLost(
      if (DISPATCHED.contains(phase) and a != dispatchOwner) "handoff_foreign:refused"
      else if (DISPATCHED.contains(phase) and permitUsed) "handoff_reused:refused"
      else "handoff:refused")

  // Unsupported write (in no schedule): a handoff that bypasses the guard
  // and is performed by an actor other than the T2 owner.
  action forgeForeignHandoff(a: int): bool = all {
    DISPATCHED.contains(phase), a != dispatchOwner, not(permitUsed),
    keepAttempt, keepAccounting, keepOps,
    permitHash' = permitHash, permitUsed' = true, handoffs' = handoffs + 1, handoffActor' = a,
    sent' = sent.union(Set(permitHash)), steward_sent' = steward_sent.union(Set(permitHash)),
    minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    lastOutcome' = "forged_foreign_handoff",
  }

  // The provider/operator verifies and sends a successor externally.
  action verifySuccessor = all {
    DISPATCHED.contains(phase), not(successorVerified), permitUsed,
    keepAttempt, keepPermit, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = aged, escalated' = escalated,
    leaseHolder' = leaseHolder, leaseLost' = leaseLost, successorVerified' = true,
    lastOutcome' = "successor_verified",
  }
  action successorSentExternally = all {
    lineage.contains(2), not(sent.contains(2)),
    keepAttempt, keepPermit, keepAccounting, keepOps,
    sent' = sent.union(Set(2)), steward_sent' = steward_sent,
    minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    lastOutcome' = "successor_sent",
  }

  action loseLease = all {
    not(leaseLost),
    keepAttempt, keepPermit, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = aged, escalated' = escalated,
    leaseHolder' = leaseHolder, leaseLost' = true, successorVerified' = successorVerified,
    lastOutcome' = "lease_lost",
  }

  action chargeDrain = {
    val owed = chargeId != 0
    val fresh = owed and not(chargeKeys.contains(chargeId))
    all {
      keepAttempt, keepPermit, keepOps, keepChain,
      chargeKeys' = if (fresh) chargeKeys.union(Set(chargeId)) else chargeKeys,
      charges' = if (fresh) charges + 1 else charges,
      lastOutcome' = if (not(owed)) "charge_not_owed" else if (fresh) "charged" else "already_charged",
    }
  }

  action age = all {
    DISPATCHED.contains(phase), not(deep), not(aged),
    keepAttempt, keepPermit, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = true, escalated' = escalated,
    leaseHolder' = leaseHolder, leaseLost' = leaseLost, successorVerified' = successorVerified,
    lastOutcome' = "aged",
  }

  action escalate = all {
    aged, not(escalated), DISPATCHED.contains(phase),
    keepAttempt, keepPermit, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = aged, escalated' = true,
    leaseHolder' = leaseHolder, leaseLost' = leaseLost, successorVerified' = successorVerified,
    lastOutcome' = "escalated",
  }

  // One nonce: at most one lineage hash mines.
  action mine(h: int, ok: bool): bool = all {
    sent.contains(h), minedHash == 0,
    keepAttempt, keepPermit, keepAccounting, keepOps,
    sent' = sent, steward_sent' = steward_sent, minedHash' = h, minedOk' = ok, deep' = false,
    lastOutcome' = "mined",
  }

  action bury = all {
    minedHash != 0, not(deep),
    keepAttempt, keepPermit, keepAccounting, keepOps,
    sent' = sent, steward_sent' = steward_sent, minedHash' = minedHash, minedOk' = minedOk, deep' = true,
    lastOutcome' = "buried",
  }

  action step = {
    nondet stale = Set(true, false).oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet a = ACTORS.oneOf()
    nondet ok = Set(true, false).oneOf()
    val ev = if (stale) version - 1 else version
    any {
      t1Prepare(ev),
      t2CommitDispatch(ev, a),
      t3Cancel(ev),
      t4Ack(ev, h),
      t4SuccessorAck(ev),
      t5Reconcile(ev),
      t6Replace(ev, h, a),
      handoff(a),
      verifySuccessor,
      successorSentExternally,
      loseLease,
      chargeDrain,
      age,
      escalate,
      mine(h, ok),
      bury,
    }
  }

  // Progress-biased schedule (`--step=progressStep`): commands carry the
  // current version and the lease holder acts, so simulation reaches
  // confirmed/reverted through replacement lineage. Checked against `inv`.
  action progressStep = {
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    any {
      t1Prepare(version),
      t2CommitDispatch(version, leaseHolder),
      t3Cancel(version),
      t4Ack(version, h),
      t4SuccessorAck(version),
      t5Reconcile(version),
      t6Replace(version, 1, dispatchOwner),
      handoff(dispatchOwner),
      verifySuccessor,
      successorSentExternally,
      chargeDrain,
      age,
      escalate,
      mine(h, ok),
      bury,
    }
  }

  // --- Safety ---
  val noDoubleCharge = charges <= 1 and chargeKeys.size() <= 1
  val chargeOnlyAfterT2 = charges > 0 implies (dispatchedEver and chargeKeys == Set(chargeId))
  val noReopenWithoutProof =
    reopened implies (not(dispatchedEver) and sent == Set() and charges == 0 and not(reservationHeld))
  val ackNeverMined =
    (phase == "confirmed" implies (lineage.contains(minedHash) and minedOk and deep and receiptKeys == Set(minedHash)))
    and (phase == "reverted" implies (lineage.contains(minedHash) and not(minedOk) and deep))
    and ackKeys.subseteq(lineage.intersect(sent))
    and receiptKeys.size() <= 1
  val replacementSingleIdentity =
    (chargeId == 0 or chargeId == 1)
    and (lineage.contains(2) implies (lineage.contains(1) and chargeId == 1 and successorVerified))
    and chargeKeys.subseteq(Set(1))
  // Dispatch ownership: Steward hands off at most once, only the hash bound at
  // T2, only by the T2 owner (the recorded handoff actor equals the recorded
  // dispatch owner); a replacement never grants a Steward send.
  val dispatchOwnership =
    handoffs <= 1
    and steward_sent.subseteq(Set(1))
    and (handoffs > 0 implies (dispatchedEver and dispatchOwner != 0 and permitHash == 1))
    and (dispatchedEver implies dispatchOwner != 0)
    and (handoffs > 0 implies handoffActor == dispatchOwner)
    and (handoffs == 0 implies handoffActor == 0)
  val casMonotonic = version == casCount and (casCount > 0 implies lastAppliedEv == version - 1)
  val escalationNotRelease = escalated implies (holdsCapacity and not(reopened) and dispatchedEver)
  val onlySupportedDispatch = dispatchedEver implies adapterOk

  val inv =
    noDoubleCharge and chargeOnlyAfterT2 and noReopenWithoutProof and ackNeverMined
    and replacementSingleIdentity and dispatchOwnership and casMonotonic
    and escalationNotRelease and onlySupportedDispatch

  // --- Reachability witnesses ---
  run t1t2t4t5ReachableTest = init
    .then(t1Prepare(0)).expect(phase == "prepared" and version == 1 and reservationHeld and inv)
    .then(t2CommitDispatch(1, 1)).expect(phase == "dispatch_committed" and dispatchOwner == 1 and permitHash == 1 and inv)
    .then(chargeDrain).expect(lastOutcome == "charged" and charges == 1 and inv)
    .then(handoff(1)).expect(handoffs == 1 and permitUsed and inv)
    .then(t4Ack(2, 1)).expect(phase == "acknowledged" and ackKeys == Set(1) and minedHash == 0 and inv)
    .then(mine(1, true)).then(bury)
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:confirmed" and receiptKeys == Set(1) and charges == 1 and inv)

  run t3CancelReachableTest = init
    .then(t1Prepare(0))
    .then(t3Cancel(1)).expect(phase == "cancelled" and reopened and not(reservationHeld) and charges == 0 and inv)
    .then(chargeDrain).expect(lastOutcome == "charge_not_owed" and inv)

  run t5RevertReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1))
    .then(mine(1, false)).then(bury)
    .then(t5Reconcile(2)).expect(phase == "reverted" and not(reopened) and inv)

  run t6ReplacementLineageReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1)).then(chargeDrain)
    .then(t4Ack(2, 1)).then(verifySuccessor)
    .then(t6Replace(3, 1, 1)).expect(phase == "acknowledged" and lineage == Set(1, 2) and headHash == 2 and chargeId == 1 and inv)
    .then(successorSentExternally).then(mine(2, true)).then(bury)
    .then(t5Reconcile(4)).expect(phase == "confirmed" and minedHash == 2 and charges == 1 and handoffs == 1 and inv)

  // The predecessor mines after the replacement: T5 still reconciles it.
  run predecessorReceiptAfterReplacementReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1)).then(verifySuccessor)
    .then(t6Replace(2, 1, 1)).then(successorSentExternally)
    .then(mine(1, true)).then(bury)
    .then(t5Reconcile(3)).expect(phase == "confirmed" and minedHash == 1 and headHash == 2 and inv)

  run agedEscalatedReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1)).then(chargeDrain)
    .then(age).then(escalate)
    .expect(escalated and phase == "dispatch_committed" and holdsCapacity and charges == 1 and inv)

  run successorAckExtensionReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1)).then(t4Ack(2, 1))
    .then(verifySuccessor).then(t6Replace(3, 1, 1)).then(successorSentExternally)
    .then(t4SuccessorAck(4)).expect(lastOutcome == "T4x:successor_ack" and phase == "acknowledged" and ackKeys == Set(1, 2) and inv)

  // --- Adversarial rejection witnesses ---
  run doubleChargeRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1))
    .then(chargeDrain).then(chargeDrain).expect(lastOutcome == "already_charged" and charges == 1 and inv)

  run reopenWithoutProofRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1))
    .then(t3Cancel(1)).expect(lastOutcome == "T3:cas_lost" and not(reopened) and inv)
    .then(t3Cancel(2)).expect(lastOutcome == "T3:cas_lost" and phase == "dispatch_committed" and inv)

  // Reverse race: T3 wins, the stale T2 on the same prepared version loses.
  run cancelThenStaleDispatchRejectTest = init
    .then(t1Prepare(0)).then(t3Cancel(1))
    .then(t2CommitDispatch(1, 1)).expect(lastOutcome == "T2:cas_lost" and phase == "cancelled" and not(dispatchedEver) and inv)
    .then(t2CommitDispatch(2, 1)).expect(lastOutcome == "T2:cas_lost" and phase == "cancelled" and inv)

  run ackAsMinedRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1))
    .then(t4Ack(2, 1)).expect(lastOutcome == "T4:cas_lost" and inv)
    .then(handoff(1)).then(t4Ack(2, 1))
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:cas_lost" and phase == "acknowledged" and inv)
    .then(mine(1, true))
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:cas_lost" and phase == "acknowledged" and inv)

  // ACK non-inheritance with a real predecessor ACK: the successor has no ACK
  // key, T4 proper refuses it from acknowledged, and the charge is reused.
  run replacementDoubleChargeRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1)).then(chargeDrain)
    .then(t4Ack(2, 1)).expect(ackKeys == Set(1))
    .then(verifySuccessor).then(t6Replace(3, 1, 1)).then(successorSentExternally).then(chargeDrain)
    .expect(lastOutcome == "already_charged" and charges == 1 and chargeKeys == Set(1) and not(ackKeys.contains(2)) and inv)
    .then(t4Ack(4, 2)).expect(lastOutcome == "T4:cas_lost" and not(ackKeys.contains(2)) and inv)
    .then(t6Replace(4, 1, 1)).expect(lastOutcome == "T6:cas_lost" and lineage == Set(1, 2) and inv)

  run staleVersionRejectTest = init
    .then(t1Prepare(0))
    .then(t1Prepare(0)).expect(lastOutcome == "T1:cas_lost" and version == 1 and inv)
    .then(t2CommitDispatch(1, 1)).then(handoff(1))
    .then(t4Ack(1, 1)).expect(lastOutcome == "T4:cas_lost" and version == 2 and inv)

  run unsupportedAdapterRejectTest = initWith(false)
    .then(t1Prepare(0))
    .then(t2CommitDispatch(1, 1)).expect(lastOutcome == "T2_adapter_disabled:cas_lost" and not(dispatchedEver) and inv)
    .then(t3Cancel(1)).expect(phase == "cancelled" and inv)

  // Foreign dispatcher: no lease means no T2; a non-owner cannot hand off;
  // the owner cannot hand off twice or after losing the lease.
  run foreignDispatcherRejectTest = init
    .then(t1Prepare(0))
    .then(t2CommitDispatch(1, 2)).expect(lastOutcome == "T2_no_lease:cas_lost" and not(dispatchedEver) and inv)
    .then(t2CommitDispatch(1, 1)).expect(dispatchOwner == 1 and inv)
    .then(handoff(2)).expect(lastOutcome == "handoff_foreign:refused" and handoffs == 0 and handoffActor == 0 and inv)
    .then(handoff(1)).then(handoff(1)).expect(lastOutcome == "handoff_reused:refused" and handoffs == 1 and handoffActor == 1 and inv)
    .then(init).then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(loseLease)
    .then(handoff(1)).expect(lastOutcome == "handoff:refused" and handoffs == 0 and inv)

  // The ownership invariant is independent of the handoff guard: a handoff
  // by a foreign actor that bypasses the guard violates `inv`, and the only
  // conjunct it breaks is the recorded-actor equality.
  run foreignHandoffViolatesOwnershipRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).expect(inv)
    .then(forgeForeignHandoff(2))
    .expect(handoffs == 1 and steward_sent == Set(1) and permitHash == 1 and dispatchOwner == 1
      and handoffActor == 2 and not(dispatchOwnership) and not(inv))

  // Unauthorized or unverified replacement, and no new send after T6.
  run unauthorizedReplacementRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1)).then(handoff(1))
    .then(t6Replace(2, 1, 1)).expect(lastOutcome == "T6_unverified:cas_lost" and lineage == Set(1) and inv)
    .then(verifySuccessor)
    .then(t6Replace(2, 1, 2)).expect(lastOutcome == "T6_unauthorized:cas_lost" and lineage == Set(1) and inv)
    .then(t6Replace(2, 1, 1)).expect(headHash == 2 and inv)
    .then(handoff(1)).expect(lastOutcome == "handoff_reused:refused" and handoffs == 1 and steward_sent == Set(1) and inv)

  // Replacement before any handoff cannot be used to send the successor.
  run replaceBeforeHandoffRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1, 1))
    .expect(not(t6Ok(2, 1, 1)))
    .then(handoff(1)).expect(steward_sent == Set(1) and inv)
}
