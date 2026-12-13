// covered_files: packages/api/src/services/vault-accounting-effects.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/services/transaction-receipt-poller.ts
// last_checked_sha: 5da98315
//
// PLANNED, NOT CURRENT. Target non-Solana spend recovery for #967 / #701,
// Option B of docs/design/701-spend-recovery-state-machine.md (section 5, B1
// transition skeleton T1-T6) with the locked supervisor decisions. None of
// these transitions exists in the code at last_checked_sha, so this module is
// model-only: it is checked by `quint run --invariant=inv` and `quint test`,
// but has no replay adapter and the live replay corpus never generates it.
// The current behavior is `spend_recovery.qnt`. When #967 lands, the
// implementation PR must move each transition below into the live model and
// wire it into replay in the same PR.
//
// One versioned attempt record. Every T-command carries the tenant-scoped
// attempt ID (implicit: one attempt), the expected version `ev`, and the
// source phase; a successful CAS advances the version by one. A loser (stale
// version or wrong phase) changes nothing and re-reads the winner
// (`cas_lost`), it never acts on its snapshot.
//
// - T1 admitted -> prepared: bind hash 1 and nonce owner. No charge.
// - T2 prepared -> dispatch_committed: persist dispatch owner and the single
//   charge identity BEFORE handoff. Only a supported broadcast adapter may
//   dispatch; an unsupported adapter is disabled, never guessed.
// - T3 prepared -> cancelled: proven no handoff. Claims the same prepared
//   version as T2, so T2 and T3 cannot both win. Only T3 reopens capacity.
// - T4 dispatch_committed -> acknowledged: positive provider ACK for a hash in
//   the lineage that was handed off. Consumes the immutable ACK event key
//   for that hash. An ACK is not a receipt. (T4 also accepts an ACK for a
//   successor hash while acknowledged; see DRIFT.md open question Q8.)
// - T5 dispatch_committed | acknowledged -> confirmed | reverted: matching
//   deep receipt for a lineage hash. Consumes the immutable receipt event key.
//   No receipt is never terminal evidence. A revert keeps the conservative
//   charge (open question Q2 decides sponsor/audit/webhook owed on revert).
// - T6 dispatch_committed | acknowledged -> same phase, extended lineage:
//   expected predecessor hash equals the head; the successor (hash 2) is
//   appended, predecessor evidence kept, charge identity unchanged.
// - handoff: only the T2 winner hands the head bytes to the provider.
// - chargeDrain: accounting worker consumes the charge identity once.
// - age / escalate: an ambiguous row without a deep receipt ages and is
//   escalated to an operator queue. Escalation never cancels or releases.
module spend_recovery_planned {
  pure val TERMINAL = Set("confirmed", "reverted", "cancelled")
  pure val DISPATCHED = Set("dispatch_committed", "acknowledged")

  // admitted | prepared | dispatch_committed | acknowledged | confirmed | reverted | cancelled
  var phase: str
  var version: int
  var casCount: int
  // Expected version of the last applied CAS (ghost).
  var lastAppliedEv: int
  // Hash lineage (1 = original, 2 = replacement) and the current head.
  var lineage: Set[int]
  var headHash: int
  // Provider ACK event keys (one per hash) and receipt event keys.
  var ackKeys: Set[int]
  var receiptKeys: Set[int]
  // Charge identity (0 = none, 1 = attempt charge key), set by T2 only.
  var chargeId: int
  var chargeKeys: Set[int]
  var charges: int
  // Broadcast adapter declares the T2 boundary and evidence (fixed at init).
  var adapterOk: bool
  var dispatchedEver: bool
  var handedOffHead: bool
  var reopened: bool
  var aged: bool
  var escalated: bool
  // Ghost chain.
  var sent: Set[int]
  var minedHash: int
  var minedOk: bool
  var deep: bool
  var lastOutcome: str

  def holdsCapacity: bool = phase != "cancelled"

  action initWith(adapter: bool): bool = all {
    phase' = "admitted",
    version' = 0,
    casCount' = 0,
    lastAppliedEv' = -1,
    lineage' = Set(),
    headHash' = 0,
    ackKeys' = Set(),
    receiptKeys' = Set(),
    chargeId' = 0,
    chargeKeys' = Set(),
    charges' = 0,
    adapterOk' = adapter,
    dispatchedEver' = false,
    handedOffHead' = false,
    reopened' = false,
    aged' = false,
    escalated' = false,
    sent' = Set(),
    minedHash' = 0,
    minedOk' = false,
    deep' = false,
    lastOutcome' = "init",
  }

  action init = initWith(true)

  action keepAttempt = all {
    phase' = phase, version' = version, casCount' = casCount, lastAppliedEv' = lastAppliedEv,
    lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
    chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = handedOffHead,
    reopened' = reopened,
  }
  action keepAccounting = all { chargeKeys' = chargeKeys, charges' = charges }
  action keepOps = all { adapterOk' = adapterOk, aged' = aged, escalated' = escalated }
  action keepChain = all { sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = deep }

  // A losing command: nothing changes; the caller re-reads the winner.
  action casLost(outcome: str): bool = all {
    keepAttempt, keepAccounting, keepOps, keepChain,
    lastOutcome' = outcome,
  }

  // Applies one CAS: version + 1, record the expected version.
  action bump(ev: int): bool = all {
    version' = version + 1, casCount' = casCount + 1, lastAppliedEv' = ev,
  }

  // --- Guards (shared by transitions and rejection witnesses) ---
  def t1Ok(ev: int): bool = ev == version and phase == "admitted"
  def t2Ok(ev: int): bool = ev == version and phase == "prepared" and adapterOk
  def t3Ok(ev: int): bool = ev == version and phase == "prepared"
  def t4Ok(ev: int, h: int): bool =
    ev == version and DISPATCHED.contains(phase)
    and lineage.contains(h) and sent.contains(h) and not(ackKeys.contains(h))
  def t5Ok(ev: int): bool =
    ev == version and DISPATCHED.contains(phase)
    and lineage.contains(minedHash) and deep
  def t6Ok(ev: int, pred: int): bool =
    ev == version and DISPATCHED.contains(phase) and pred == headHash and headHash == 1

  action t1Prepare(ev: int): bool =
    if (t1Ok(ev)) all {
      phase' = "prepared", bump(ev),
      lineage' = Set(1), headHash' = 1, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = false,
      reopened' = reopened,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T1:prepared",
    } else casLost("T1:cas_lost")

  action t2CommitDispatch(ev: int): bool =
    if (t2Ok(ev)) all {
      phase' = "dispatch_committed", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = 1, dispatchedEver' = true, handedOffHead' = false,
      reopened' = reopened,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T2:dispatch_committed",
    } else casLost(if (phase == "prepared" and ev == version) "T2_adapter_disabled:cas_lost" else "T2:cas_lost")

  action t3Cancel(ev: int): bool =
    if (t3Ok(ev)) all {
      phase' = "cancelled", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = handedOffHead,
      reopened' = true,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T3:cancelled",
    } else casLost("T3:cas_lost")

  action t4Ack(ev: int, h: int): bool =
    if (t4Ok(ev, h)) all {
      phase' = "acknowledged", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys.union(Set(h)), receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = handedOffHead,
      reopened' = reopened,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T4:acknowledged",
    } else casLost("T4:cas_lost")

  action t5Reconcile(ev: int): bool =
    if (t5Ok(ev)) all {
      phase' = if (minedOk) "confirmed" else "reverted", bump(ev),
      lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys,
      receiptKeys' = receiptKeys.union(Set(minedHash)),
      chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = handedOffHead,
      reopened' = reopened,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = if (minedOk) "T5:confirmed" else "T5:reverted",
    } else casLost("T5:cas_lost")

  action t6Replace(ev: int, pred: int): bool =
    if (t6Ok(ev, pred)) all {
      phase' = phase, bump(ev),
      lineage' = lineage.union(Set(2)), headHash' = 2, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
      chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = false,
      reopened' = reopened,
      keepAccounting, keepOps, keepChain,
      lastOutcome' = "T6:lineage_extended",
    } else casLost("T6:cas_lost")

  // Only the T2 winner hands the current head to the provider, once per hash.
  action handoff = all {
    DISPATCHED.contains(phase), not(handedOffHead),
    phase' = phase, version' = version, casCount' = casCount, lastAppliedEv' = lastAppliedEv,
    lineage' = lineage, headHash' = headHash, ackKeys' = ackKeys, receiptKeys' = receiptKeys,
    chargeId' = chargeId, dispatchedEver' = dispatchedEver, handedOffHead' = true,
    reopened' = reopened,
    keepAccounting, keepOps,
    sent' = sent.union(Set(headHash)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    lastOutcome' = "handoff",
  }

  // Accounting worker: consume the charge identity once. Replays are no-ops.
  action chargeDrain = {
    val owed = chargeId != 0
    val fresh = owed and not(chargeKeys.contains(chargeId))
    all {
      keepAttempt, keepOps, keepChain,
      chargeKeys' = if (fresh) chargeKeys.union(Set(chargeId)) else chargeKeys,
      charges' = if (fresh) charges + 1 else charges,
      lastOutcome' = if (not(owed)) "charge_not_owed" else if (fresh) "charged" else "already_charged",
    }
  }

  action age = all {
    DISPATCHED.contains(phase), not(deep), not(aged),
    keepAttempt, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = true, escalated' = escalated,
    lastOutcome' = "aged",
  }

  action escalate = all {
    aged, not(escalated), DISPATCHED.contains(phase),
    keepAttempt, keepAccounting, keepChain,
    adapterOk' = adapterOk, aged' = aged, escalated' = true,
    lastOutcome' = "escalated",
  }

  // Chain: one nonce, so at most one lineage hash mines.
  action mine(h: int, ok: bool): bool = all {
    sent.contains(h), minedHash == 0,
    keepAttempt, keepAccounting, keepOps,
    sent' = sent, minedHash' = h, minedOk' = ok, deep' = false,
    lastOutcome' = "mined",
  }

  action bury = all {
    minedHash != 0, not(deep),
    keepAttempt, keepAccounting, keepOps,
    sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = true,
    lastOutcome' = "buried",
  }

  action step = {
    // A command may carry the current version or a stale snapshot.
    nondet stale = Set(true, false).oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    val ev = if (stale) version - 1 else version
    any {
      t1Prepare(ev),
      t2CommitDispatch(ev),
      t3Cancel(ev),
      t4Ack(ev, h),
      t5Reconcile(ev),
      t6Replace(ev, h),
      handoff,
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
  // Capacity reopens only through T3, which requires the prepared phase, so no
  // T2 winner ever existed and nothing was handed off.
  val noReopenWithoutProof = reopened implies (not(dispatchedEver) and sent == Set() and charges == 0)
  // An ACK is never a receipt: terminal success needs a deep success receipt
  // for a lineage hash; ACK keys only cover handed-off lineage hashes.
  val ackNeverMined =
    (phase == "confirmed" implies (lineage.contains(minedHash) and minedOk and deep and receiptKeys == Set(minedHash)))
    and (phase == "reverted" implies (lineage.contains(minedHash) and not(minedOk) and deep))
    and ackKeys.subseteq(lineage.intersect(sent))
    and receiptKeys.size() <= 1
  // Replacement extends the lineage without a second accounting identity.
  val replacementSingleIdentity =
    (chargeId == 0 or chargeId == 1)
    and (lineage.contains(2) implies (lineage.contains(1) and chargeId == 1))
    and chargeKeys.subseteq(Set(1))
  // Versioned CAS: the version counts applied CASes and each applied command
  // carried exactly the version it replaced.
  val casMonotonic = version == casCount and (casCount > 0 implies lastAppliedEv == version - 1)
  // Escalation of an aged ambiguous row is not proof of non-dispatch.
  val escalationNotRelease = escalated implies (holdsCapacity and not(reopened) and dispatchedEver)
  val onlySupportedDispatch = dispatchedEver implies adapterOk

  val inv =
    noDoubleCharge
    and chargeOnlyAfterT2
    and noReopenWithoutProof
    and ackNeverMined
    and replacementSingleIdentity
    and casMonotonic
    and escalationNotRelease
    and onlySupportedDispatch

  // --- Reachability witnesses ---
  run t1t2t4t5ReachableTest = init
    .then(t1Prepare(0)).expect(phase == "prepared" and version == 1 and inv)
    .then(t2CommitDispatch(1)).expect(phase == "dispatch_committed" and chargeId == 1 and inv)
    .then(chargeDrain).expect(lastOutcome == "charged" and charges == 1 and inv)
    .then(handoff)
    .then(t4Ack(2, 1)).expect(phase == "acknowledged" and ackKeys == Set(1) and minedHash == 0 and inv)
    .then(mine(1, true)).then(bury)
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:confirmed" and receiptKeys == Set(1) and charges == 1 and inv)

  run t3CancelReachableTest = init
    .then(t1Prepare(0))
    .then(t3Cancel(1)).expect(phase == "cancelled" and reopened and charges == 0 and inv)
    .then(chargeDrain).expect(lastOutcome == "charge_not_owed" and inv)

  run t5RevertReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1)).then(handoff)
    .then(mine(1, false)).then(bury)
    .then(t5Reconcile(2)).expect(phase == "reverted" and not(reopened) and inv)

  run t6ReplacementLineageReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1)).then(handoff).then(chargeDrain)
    .then(t4Ack(2, 1))
    .then(t6Replace(3, 1)).expect(phase == "acknowledged" and lineage == Set(1, 2) and headHash == 2 and chargeId == 1 and inv)
    .then(handoff).then(mine(2, true)).then(bury)
    .then(t5Reconcile(4)).expect(phase == "confirmed" and minedHash == 2 and charges == 1 and inv)

  run agedEscalatedReachableTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1)).then(handoff).then(chargeDrain)
    .then(age).then(escalate)
    .expect(escalated and phase == "dispatch_committed" and holdsCapacity and charges == 1 and inv)

  // --- Adversarial rejection witnesses ---
  run doubleChargeRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1))
    .then(chargeDrain).then(chargeDrain).expect(lastOutcome == "already_charged" and charges == 1 and inv)

  // T2 wins, the racing T3 loses on the same prepared version.
  run reopenWithoutProofRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1))
    .then(t3Cancel(1)).expect(lastOutcome == "T3:cas_lost" and not(reopened) and inv)
    .then(t3Cancel(2)).expect(lastOutcome == "T3:cas_lost" and phase == "dispatch_committed" and inv)

  // An ACK cannot reconcile: no receipt means T5 loses; and an ACK for an
  // unsent hash is refused.
  run ackAsMinedRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1))
    .then(t4Ack(2, 1)).expect(lastOutcome == "T4:cas_lost" and inv)
    .then(handoff).then(t4Ack(2, 1))
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:cas_lost" and phase == "acknowledged" and inv)
    .then(mine(1, true))
    .then(t5Reconcile(3)).expect(lastOutcome == "T5:cas_lost" and phase == "acknowledged" and inv)

  // A successor ACK does not inherit the predecessor ACK, and the replacement
  // reuses the charge identity.
  run replacementDoubleChargeRejectTest = init
    .then(t1Prepare(0)).then(t2CommitDispatch(1)).then(handoff).then(chargeDrain)
    .then(t6Replace(2, 1)).then(chargeDrain)
    .expect(lastOutcome == "already_charged" and charges == 1 and chargeKeys == Set(1) and not(ackKeys.contains(2)) and inv)
    .then(t6Replace(3, 1)).expect(lastOutcome == "T6:cas_lost" and lineage == Set(1, 2) and inv)

  run staleVersionRejectTest = init
    .then(t1Prepare(0))
    .then(t1Prepare(0)).expect(lastOutcome == "T1:cas_lost" and version == 1 and inv)
    .then(t2CommitDispatch(1)).then(handoff)
    .then(t4Ack(1, 1)).expect(lastOutcome == "T4:cas_lost" and version == 2 and inv)

  run unsupportedAdapterRejectTest = initWith(false)
    .then(t1Prepare(0))
    .then(t2CommitDispatch(1)).expect(lastOutcome == "T2_adapter_disabled:cas_lost" and not(dispatchedEver) and inv)
    .then(t3Cancel(1)).expect(phase == "cancelled" and inv)
}
