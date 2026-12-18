// covered_files: docs/design/701-spend-recovery-state-machine.md, packages/db/src/spend-attempt.ts, packages/db/src/schema.ts, packages/db/drizzle/0133_spend_attempts.sql, packages/db/drizzle/0137_spend_attempt_nonce.sql, packages/db/drizzle/0138_spend_attempt_ack.sql, packages/db/drizzle/0139_spend_attempt_receipt.sql, packages/vault/src/evm-nonce-manager.ts, packages/db/drizzle/0140_spend_attempt_link.sql, packages/api/src/routes/vault.ts
// last_checked_sha: 90d7bbbf0d
// drift_reviewed: schema.ts adds only audit_events.hmac_kid (0141). No spend attempt schema changes.
// drift_reviewed: Agent-before-transaction lock order, deletion and retention are real-PG obligations; link parity unchanged.
// drift_reviewed: 0140 links at T1; both legacy relabel surfaces refuse even after T3 or settlement. No T6 or Q2.
// drift_reviewed: r1: writers snapshot commands before awaits; identity text and unbindable numbers are refused before SQL (outside modeled CAS inputs); duplicate identity adds block hash and status.
// drift_reviewed: 0139 receipt columns, tenant-scoped key, settled CHECK pins 3/4 and freeze; writer reasons match the T5 model.
// drift_reviewed: T5 settles only the original signed_hash; the nonce stays bound (consumed), no accounting or events (Q2).
// drift_reviewed: Malformed ACK text is rejected before SQL, outside the modeled CAS inputs.
// drift_reviewed: 0138 stores scoped T4 evidence on the attempt; version 3 remains bound and charged.
// drift_reviewed: Legacy drop of an unbound mint clears provenance like raw drop; T1 then gets nonce_unavailable.
// drift_reviewed: Legacy confirm can delete pre-T1 provenance; both helpers refuse bound slots; no change to T1-T3 or planned T4-T6.
// drift_reviewed: 0137 pins allocator identity, provenance and state; admission is rechecked after RPC; replay fixes the pending nonce.
// B1 durable writer, not the /sign path. Two admitted contenders in A; B has
// no such id. Resource 2 belongs to a different prepared attempt in A.
// The admission binds lease holder 1 and reservation 1. Evidence abstracts
// reservation/hash/lease matching and the trusted no-handoff assertion.
module spend_attempt {
  type Row = { phase: str, version: int, owner: int, charged: bool }
  // T5 receipt identity: tenant-scoped event key (0 = blank), block height,
  // block hash (varied independently of height) and outcome. Depth is not identity.
  // The guard also checks the lineage hash ("unknown" proof) and depth
  // ("shallow" proof). Tenant A's other attempt consumed key 3; B used key 1.
  type Receipt = { key: int, block: int, blockHash: int, ok: bool }
  pure val noReceipt = { key: 0, block: 0, blockHash: 0, ok: false }
  pure val SETTLED = Set("confirmed", "reverted")
  pure val receiptsTaken = Set(("A", 3), ("B", 1))
  pure def receiptOf(proof: str): Receipt =
    if (proof == "revert") { key: 1, block: 1, blockHash: 1, ok: false }
    else if (proof == "fork") { key: 2, block: 2, blockHash: 2, ok: true }
    // Same key and outcome as "ok": only the height, or only the hash, moved.
    else if (proof == "reorg") { key: 1, block: 2, blockHash: 1, ok: true }
    else if (proof == "rehash") { key: 1, block: 1, blockHash: 2, ok: true }
    else if (proof == "taken") { key: 3, block: 1, blockHash: 1, ok: true }
    else if (proof == "invalid") { key: 0, block: 1, blockHash: 1, ok: true }
    else { key: 1, block: 1, blockHash: 1, ok: true }
  var receipt: Receipt
  var priorReceipt: Receipt
  // Positive provider evidence attests handoff of hash 1 (the only signed
  // hash); 2 is a neighbor hash. Scope consumed keys by tenant and provider.
  // Each adapter uses its own number for both provider and key.
  pure val consumed = Set(("A", 3, 3), ("B", 1, 1))
  pure def eventKey(proof: str): int = if (proof == "taken") 3 else if (proof == "second") 2 else 1
  var ackKey: int
  var priorAck: int
  var ackHash: int
  var row: Row
  var prior: Row
  var seen: Row
  var reservations: Set[int]
  type Key = { wallet: str, chain: int, nonce: int }
  pure val slot = { wallet: "a", chain: 1, nonce: 7 }
  pure val legacy = { wallet: "a", chain: 1, nonce: 9 }
  // Provenance of slot: 1 initially, 0 on release, 3 on reallocation.
  var mintedFor: int
  var priorMint: int
  pure val neighbor = { wallet: "a", chain: 1, nonce: 8 }
  pure val outside = { wallet: "b", chain: 1, nonce: 7 }
  // Attempt 2 remains prepared throughout. Attempt 3 races 1 for slot.
  var claims: int -> Key
  var allocator: Key -> str
  var priorAllocator: Key -> str
  var priorClaims: int -> Key
  var rival: Row
  var dispatchWins: Set[int]
  var cancelWins: Set[int]
  var command: str
  var expected: int
  var foreign: bool
  var evidence: str
  var result: str
  var reason: str
  var expired: bool
  var permit: bool
  // Primary T1 opts into a link to an existing signed transaction. A
  // replacement before T1 invalidates its expected hash. T3 keeps the link.
  var txHash: int
  var priorHash: int
  var signedHash: int

  pure val admitted = { phase: "admitted", version: 0, owner: 0, charged: false }
  pure val missing = { phase: "missing", version: -1, owner: 0, charged: false }
  action init = all {
    ackKey' = 0, priorAck' = 0, ackHash' = 0, receipt' = noReceipt, priorReceipt' = noReceipt,
    txHash' = 1, priorHash' = 1, signedHash' = 0,
    row' = admitted, prior' = admitted, seen' = admitted,
    reservations' = Set(1, 2), rival' = admitted,
    mintedFor' = 1, priorMint' = 1,
    claims' = Map(2 -> neighbor), priorClaims' = Map(2 -> neighbor),
    allocator' = Map(slot -> "allocated", neighbor -> "bound", legacy -> "allocated", outside -> "allocated"),
    priorAllocator' = Map(slot -> "allocated", neighbor -> "bound", legacy -> "allocated", outside -> "allocated"),
    dispatchWins' = Set(), cancelWins' = Set(),
    command' = "init", expected' = 0, foreign' = false, evidence' = "ok",
    reason' = "none", expired' = false, result' = "init", permit' = false,
  }

  action applyCas(op: str, ev: int, other: bool, proof: str): bool = {
    val t4 = op == "T4"
    // T5 is the reconciler: a matching receipt at the required depth settles
    // either dispatched phase. Settled rows are absorbing.
    val t5 = op == "T5"
    val rcpt = receiptOf(proof)
    val deep = proof != "shallow"
    val hash = if (proof == "unknown") 2 else 1
    val event = eventKey(proof)
    val provider = if (proof == "invalid") 0 else event
    val taken = consumed.contains(("A", provider, event))
    val retry = t4 and row.phase == "acknowledged" and ackKey == event and provider == ackKey and hash == ackHash
    val source = if (t4) "dispatch_committed" else if (op == "T1") "admitted" else "prepared"
    val racing = op == "race"
    val remove = op == "legacyConfirm" and allocator.get(slot) == "allocated"
    // Explicit legacy drop abandons an unbound mint like raw drop: the slot
    // becomes dropped with provenance cleared, so T1 can no longer bind it.
    val abandon = op == "legacyDrop" and allocator.get(slot) == "allocated"
    val refusal = (op == "legacyConfirm" or op == "legacyDrop") and not(remove or abandon)
    val relabel = op == "relabel"
    val probe = relabel or remove or abandon or refusal or op == "drop" or op == "reclaim"
    val dropping = op == "drop" or abandon
    val available = if (op == "drop") "allocated" else "dropped"
    val move = remove or abandon or (probe and not(relabel) and not(refusal) and allocator.get(slot) == available)
    val current = if (racing) rival else row
    val sources = if (t5) Set("dispatch_committed", "acknowledged") else Set(source)
    val matches = (if (racing) current.phase == "admitted" else sources.contains(current.phase))
      and ev == current.version
    val bind = op == "T1" or racing
    val key = if (proof == "cross") outside else if (proof == "legacy") legacy else slot
    val mismatch = op == "T1" and matches and not(other) and txHash != 1 and proof != "nonce"
    val denied = not(mismatch) and bind and matches and not(other) and Set("ok", "cross", "legacy").contains(proof)
      and (key.wallet != "a" or allocator.get(key) != "allocated" or key == legacy
        or mintedFor != (if (racing) 3 else 1))
    // Expiry models time crossing the deadline before T2 acquires its lock.
    val pastDeadline = expired or proof == "expired"
    val win = not(mismatch) and not(other) and not(denied) and not(probe) and matches
      and (if (t4) hash == 1 and not(taken) and provider != 0
        else if (t5) rcpt.key != 0 and hash == 1 and deep and not(receiptsTaken.contains(("A", rcpt.key)))
        else Set("ok", "expired", "cross", "legacy").contains(proof))
      and (op != "T2" or not(pastDeadline))
    val dispatch = win and op == "T2"
    val cancel = win and op == "T3"
    val ack = t4 and win
    val settle = t5 and win
    // Classify the fresh row: an exact duplicate is idempotent, anything else
    // on a settled row conflicts; only then version, evidence, hash, depth.
    val t5Reason = if (SETTLED.contains(row.phase)) (if (rcpt == receipt and hash == 1) "already_reconciled" else "receipt_conflict")
      else if (not(matches)) "stale" else if (rcpt.key == 0) "evidence" else if (hash != 1) "hash_unknown"
      else if (not(deep)) "insufficient_depth" else "receipt_conflict"
    val target = if (settle) (if (rcpt.ok) "confirmed" else "reverted") else if (ack) "acknowledged" else if (dispatch) "dispatch_committed" else if (cancel) "cancelled" else "prepared"
    val nextRow = if (win and not(racing)) { phase: target, version: row.version + 1,
      owner: if (dispatch) 1 else row.owner, charged: dispatch or row.charged } else row
    val contender = if (racing and win) { ...admitted, phase: "prepared", version: 1 } else rival
    val holder = if (racing) row else rival
    all {
      priorHash' = txHash, txHash' = if (relabel and signedHash == 0) 2 else txHash,
      signedHash' = if (win and op == "T1") 1 else signedHash,
      priorReceipt' = receipt, receipt' = if (settle) rcpt else receipt,
      priorAck' = ackKey, ackKey' = if (ack) event else ackKey, ackHash' = if (ack) hash else ackHash,
      priorMint' = mintedFor,
      mintedFor' = if (remove or cancel or (move and dropping)) 0 else if (move) 3 else mintedFor,
      rival' = contender, priorAllocator' = allocator, priorClaims' = claims,
      command' = op, expected' = ev, foreign' = other, evidence' = proof,
      expired' = pastDeadline,
      reason' = if (mismatch) "tx_mismatch" else if (relabel or win or other or move or refusal) "none" else if (t5) t5Reason else if (denied and key == slot and allocator.get(slot) == "bound") "nonce_taken"
        else if (denied or probe) "nonce_unavailable" else if (matches and t4 and hash != 1) "hash_unknown"
        else if (matches and t4 and taken) "ack_taken" else if (matches) "evidence"
        else if (retry) "already_acknowledged" else "stale",
      prior' = row, row' = nextRow, permit' = dispatch,
      result' = if (relabel) (if (signedHash == 0) "replaced" else "linked") else if (refusal) "attempt_bound" else if (move) "moved" else if (win) "won" else if (other) "missing" else "conflict",
      seen' = if (other) missing else if (denied and key == slot and allocator.get(slot) == "bound") holder
        else if (racing) contender else nextRow,
      dispatchWins' = if (dispatch) dispatchWins.union(Set(ev)) else dispatchWins,
      cancelWins' = if (cancel) cancelWins.union(Set(ev)) else cancelWins,
      reservations' = if (cancel) reservations.exclude(Set(1)) else reservations,
      claims' = if (cancel) claims.keys().exclude(Set(1)).mapBy(i => claims.get(i)) else if (win and bind)
        claims.put(if (racing) 3 else 1, key) else claims,
      allocator' = if (remove) allocator.set(slot, "absent") else if (move) allocator.set(slot, if (dropping) "dropped" else "allocated") else
        if (cancel) allocator.set(claims.get(1), "dropped") else
        if (win and bind) allocator.set(key, "bound") else allocator,
    }
  }
  action legacyRelabel = applyCas("relabel", 0, false, "ok")
  action prepare = applyCas("T1", 0, false, "ok")
  action commit = applyCas("T2", 1, false, "ok")
  action cancel = applyCas("T3", 1, false, "ok")
  action acknowledge = applyCas("T4", 2, false, "ok")
  action reconcile(ev: int, proof: str): bool = applyCas("T5", ev, false, proof)
  action race = applyCas("race", 0, false, "ok")
  action drop = applyCas("drop", 0, false, "ok")
  action reclaim = applyCas("reclaim", 0, false, "ok")
  // Separate from raw SQL drop above: exercise the typed helper boundary.
  action legacyConfirm = all { Set("allocated", "bound").contains(allocator.get(slot)), applyCas("legacyConfirm", 0, false, "ok") }
  action legacyDrop = all { Set("allocated", "bound").contains(allocator.get(slot)), applyCas("legacyDrop", 0, false, "ok") }
  action step = {
    nondet op = Set("T1", "T2", "T3", "T4", "T5").oneOf()
    nondet ev = Set(0, 1, 2, 3).oneOf()
    nondet rp = Set("ok", "revert", "shallow", "unknown", "fork", "reorg", "rehash", "taken", "invalid").oneOf()
    any { legacyRelabel, acknowledge, applyCas("T4", 2, false, "second"), applyCas("T4", 2, false, "unknown"),
      applyCas("T4", 2, false, "taken"), applyCas("T1", 0, false, "legacy"), prepare, commit, cancel, race, drop, reclaim, legacyConfirm, legacyDrop, applyCas("T1", 0, false, "cross"), applyCas(op, ev, false, "ok"),
      applyCas("T1", 0, false, "nonce"), applyCas("T1", 0, false, "handoff"),
      applyCas("T2", 1, false, "lease"), applyCas("T2", 1, false, "expired"),
      applyCas(op, row.version, true, "ok"), applyCas(op, row.version, false, "invalid"),
      reconcile(row.version, rp), reconcile(ev, rp) }
  }

  val acknowledged = row.phase == "acknowledged"
  val committed = row.phase == "dispatch_committed" or acknowledged
  val settled = SETTLED.contains(row.phase)
  val dispatched = committed or settled
  val sourcePhase = if (command == "T4") "dispatch_committed" else if (command == "T1") "admitted" else "prepared"
  val sourcePhases = if (command == "T5") Set("dispatch_committed", "acknowledged") else Set(sourcePhase)
  val duplicate = receiptOf(evidence) == priorReceipt and evidence != "unknown"
  val cancelled = row.phase == "cancelled"
  val legacyProbe = command == "legacyConfirm" or command == "legacyDrop"
  val primary = command != "relabel" and not(legacyProbe) and command != "race" and command != "drop" and command != "reclaim"
  // A settled transaction consumed its nonce on chain: the binding is never
  // released, so the allocator, legacy helpers and rivals keep refusing it.
  val live = row.phase == "prepared" or dispatched
  val inv = and {
    (reason == "tx_mismatch") == (command == "T1" and prior.phase == "admitted" and expected == 0
      and not(foreign) and priorHash != 1 and evidence != "nonce"),
    (signedHash != 0) == (live or cancelled),
    (live or cancelled) implies (signedHash == 1 and txHash == signedHash),
    command == "relabel" implies (row == prior and claims == priorClaims and allocator == priorAllocator
      and mintedFor == priorMint and (if (live or cancelled) result == "linked" and txHash == priorHash
        else result == "replaced" and txHash == 2)),
    if (acknowledged) Set(1, 2).contains(ackKey) else if (settled) Set(0, 1, 2).contains(ackKey) else ackKey == 0,
    (reason == "already_acknowledged") == (command == "T4" and not(foreign) and prior.phase == "acknowledged" and priorAck == eventKey(evidence)
      and not(Set("invalid", "unknown").contains(evidence))),
    (ackKey != 0) implies not(consumed.contains(("A", ackKey, ackKey))),
    ackHash == (if (ackKey != 0) 1 else 0),
    (priorAck != 0) implies (ackKey == priorAck and (row == prior or (command == "T5" and result == "won"))),
    (ackKey != priorAck) == (command == "T4" and result == "won"),
    (command == "T4" and result == "won") implies
      (ackKey == (if (evidence == "second") 2 else 1) and acknowledged and prior.phase == "dispatch_committed"),
    command == "T4" implies (not(permit) and row.charged == prior.charged and claims == priorClaims and allocator == priorAllocator),
    (command == "T4" and Set("unknown", "taken", "invalid").contains(evidence)) implies result != "won",
    (command == "T3" and Set("dispatch_committed", "acknowledged", "confirmed", "reverted").contains(prior.phase)) implies result != "won",
    settled == (receipt.key != 0),
    settled implies (not(receiptsTaken.contains(("A", receipt.key))) and (row.phase == "confirmed") == receipt.ok),
    SETTLED.contains(prior.phase) implies (row == prior and receipt == priorReceipt),
    (priorReceipt.key != 0) implies receipt == priorReceipt,
    (receipt != priorReceipt) == (command == "T5" and result == "won"),
    (command == "T5" and result == "won") implies (Set("dispatch_committed", "acknowledged").contains(prior.phase)
      and not(foreign) and Set("ok", "revert", "fork", "reorg", "rehash").contains(evidence) and priorReceipt == noReceipt),
    command == "T5" implies (not(permit) and row.owner == prior.owner and row.charged == prior.charged
      and claims == priorClaims and allocator == priorAllocator and mintedFor == priorMint and ackKey == priorAck),
    (reason == "already_reconciled") == (command == "T5" and not(foreign) and priorReceipt.key != 0 and duplicate),
    (reason == "receipt_conflict") == (command == "T5" and not(foreign) and (if (priorReceipt.key != 0) not(duplicate)
      else evidence == "taken" and sourcePhases.contains(prior.phase) and prior.version == expected)),
    (reason == "insufficient_depth") == (command == "T5" and not(foreign) and evidence == "shallow" and priorReceipt.key == 0
      and sourcePhases.contains(prior.phase) and prior.version == expected),
    (command == "T5" and reason == "hash_unknown") == (command == "T5" and not(foreign) and evidence == "unknown"
      and priorReceipt.key == 0 and sourcePhases.contains(prior.phase) and prior.version == expected),
    (legacyProbe and priorAllocator.get(slot) == "bound") == (result == "attempt_bound"),
    (result == "attempt_bound") implies (mintedFor == priorMint and allocator == priorAllocator and claims == priorClaims),
    (command == "legacyConfirm" and priorAllocator.get(slot) == "allocated") implies
      (result == "moved" and allocator == priorAllocator.set(slot, "absent") and claims == priorClaims),
    (command == "legacyDrop" and priorAllocator.get(slot) == "allocated") implies
      (result == "moved" and allocator == priorAllocator.set(slot, "dropped") and mintedFor == 0 and claims == priorClaims),
    allocator.get(legacy) == "allocated",
    live implies mintedFor == 1, rival.phase == "prepared" implies mintedFor == 3,
    Set("dropped", "absent").contains(allocator.get(slot)) == (mintedFor == 0),
    (result == "won" and (command == "T1" or command == "race")) implies
      priorMint == (if (command == "race") 3 else 1),
    claims.keys().forall(i => claims.keys().forall(j => i == j or claims.get(i) != claims.get(j))),
    claims.keys().forall(i => allocator.get(claims.get(i)) == "bound"),
    (allocator.get(slot) == "bound") == (live or rival.phase == "prepared"),
    (result == "won" and (command == "race" or command == "T1")) implies
      (priorAllocator.get(slot) == "allocated" and evidence == "ok"),
    (result == "won" and command == "race") implies (rival.phase == "prepared" and claims.get(3) == slot),
    claims.keys().contains(1) == live, live implies claims.get(1) == slot,
    claims.keys().contains(3) == (rival.phase == "prepared"),
    rival.version == (if (rival.phase == "prepared") 1 else 0),
    claims.keys().contains(3) implies claims.get(3) == slot,
    claims.get(2) == neighbor, allocator.get(outside) == "allocated",
    result == "moved" implies priorAllocator.get(slot) != "bound",
    prior.phase == "dispatch_committed" implies (dispatched and claims.get(1) == priorClaims.get(1)),
    (command == "T3" and result == "won") implies
      (allocator == priorAllocator.set(priorClaims.get(1), "dropped") and claims == priorClaims.keys().exclude(Set(1)).mapBy(i => priorClaims.get(i))),
    (result != "won" and result != "moved") implies (allocator == priorAllocator and claims == priorClaims),
    row.version == prior.version + (if (primary and result == "won") 1 else 0),
    (primary and result == "won") implies (prior.version == expected and not(foreign) and (evidence == "ok"
      or (command == "T4" and evidence == "second") or (command == "T5" and Set("revert", "fork", "reorg", "rehash").contains(evidence)))),
    (primary and result == "won") implies sourcePhases.contains(prior.phase),
    row.version == (if (row.phase == "admitted") 0 else if (row.phase == "prepared") 1 else if (acknowledged) 3
      else if (settled) (if (ackKey != 0) 4 else 3) else 2),
    permit implies not(expired),
    (reason != "none") == (result == "conflict"),
    (primary and Set("nonce_taken", "nonce_unavailable").contains(reason)) implies (command == "T1" and prior.phase == "admitted" and expected == 0
      and (Set("cross", "legacy").contains(evidence) or (evidence == "ok" and (priorMint != 1 or priorAllocator.get(slot) != "allocated")))),
    (command == "T5" and reason == "evidence") == (command == "T5" and not(foreign) and evidence == "invalid"
      and priorReceipt.key == 0 and sourcePhases.contains(prior.phase) and prior.version == expected),
    command != "T5" implies (reason == "evidence") == (primary and result == "conflict" and reason != "tx_mismatch" and not(Set("ok", "cross", "legacy").contains(evidence) and command == "T1") and seen.version == expected
      and seen.phase == sourcePhase and not(Set("unknown", "taken").contains(evidence))),
    dispatchWins.intersect(cancelWins) == Set(),
    dispatchWins == (if (dispatched) Set(1) else Set()),
    cancelWins == (if (cancelled) Set(1) else Set()),
    row.owner == (if (dispatched) 1 else 0), row.charged == dispatched,
    permit == (result == "won" and command == "T2" and committed),
    reservations == (if (cancelled) Set(2) else Set(1, 2)),
    not(primary) implies row == prior,
    result != "won" implies (row == prior and not(permit)),
    (primary and reason != "nonce_taken") implies seen == (if (foreign) missing else row),
  }

  run relabelReachableTest = init.then(legacyRelabel).expect(result == "replaced" and inv)
    .then(prepare).expect(reason == "tx_mismatch" and inv)
  run relabelRejectTest = init.then(prepare).then(legacyRelabel).expect(result == "linked" and inv)
    .then(commit).then(legacyRelabel).expect(result == "linked" and inv)
    .then(acknowledge).then(legacyRelabel).expect(result == "linked" and inv)
    .then(reconcile(3, "ok")).then(legacyRelabel).expect(result == "linked" and inv)
  run revertedRelabelRejectTest = init.then(prepare).then(commit).then(reconcile(2, "revert"))
    .then(legacyRelabel).expect(result == "linked" and inv)
  run cancelledRelabelRejectTest = init.then(prepare).then(cancel).then(legacyRelabel).expect(result == "linked" and inv)
  run earlyAckRejectTest = init.then(prepare).then(applyCas("T4", 1, false, "ok"))
    .expect(reason == "stale" and inv).then(cancel).then(acknowledge).expect(cancelled and reason == "stale" and inv)
  run badAckRejectTest = init.then(prepare).then(commit)
    .then(applyCas("T4", 2, true, "ok")).expect(result == "missing" and inv)
    .then(applyCas("T4", 1, false, "ok")).expect(reason == "stale" and inv)
    .then(applyCas("T4", 2, false, "invalid")).expect(reason == "evidence" and inv)
    .then(applyCas("T4", 2, false, "unknown")).expect(reason == "hash_unknown" and inv)
    .then(applyCas("T4", 2, false, "taken")).expect(reason == "ack_taken" and inv)
  // T5: both outcomes from both dispatched phases; settled rows absorb.
  run confirmFromDispatchReachableTest = init.then(prepare).then(commit).then(reconcile(2, "ok"))
    .expect(row.phase == "confirmed" and row.version == 3 and receipt.key == 1 and row.charged and inv)
    .then(reconcile(3, "ok")).expect(reason == "already_reconciled" and inv)
    .then(reconcile(3, "shallow")).expect(reason == "already_reconciled" and inv)
  run revertFromDispatchReachableTest = init.then(prepare).then(commit).then(reconcile(2, "revert"))
    .expect(row.phase == "reverted" and not(receipt.ok) and allocator.get(slot) == "bound" and inv)
  run confirmFromAckReachableTest = init.then(prepare).then(commit).then(acknowledge).then(reconcile(3, "ok"))
    .expect(row.phase == "confirmed" and row.version == 4 and ackKey == 1 and inv)
    .then(acknowledge).expect(reason == "stale" and inv)
  run revertFromAckReachableTest = init.then(prepare).then(commit).then(acknowledge).then(reconcile(3, "revert"))
    .expect(row.phase == "reverted" and row.version == 4 and inv)
  run settledNonceRejectTest = init.then(prepare).then(commit).then(reconcile(2, "revert"))
    .then(cancel).expect(reason == "stale" and inv)
    .then(applyCas("T3", 3, false, "ok")).expect(reason == "stale" and inv)
    .then(drop).expect(reason == "nonce_unavailable" and inv)
    .then(reclaim).expect(reason == "nonce_unavailable" and inv)
    .then(legacyConfirm).expect(result == "attempt_bound" and inv)
    .then(legacyDrop).expect(result == "attempt_bound" and inv)
    .then(race).expect(reason == "nonce_taken" and rival == admitted and inv)
  run receiptRejectTest = init.then(prepare).then(reconcile(1, "ok")).expect(reason == "stale" and inv)
    .then(commit).then(applyCas("T5", 2, true, "ok")).expect(result == "missing" and inv)
    .then(reconcile(1, "ok")).expect(reason == "stale" and inv)
    .then(reconcile(2, "unknown")).expect(reason == "hash_unknown" and inv)
    .then(reconcile(2, "shallow")).expect(reason == "insufficient_depth" and inv)
    .then(reconcile(2, "invalid")).expect(reason == "evidence" and inv)
    .then(reconcile(2, "taken")).expect(reason == "receipt_conflict" and row.phase == "dispatch_committed" and inv)
    .then(reconcile(2, "ok")).expect(row.phase == "confirmed" and inv)
  run cancelledReceiptRejectTest = init.then(prepare).then(cancel).then(reconcile(2, "ok"))
    .expect(reason == "stale" and cancelled and receipt == noReceipt and inv)
  run receiptRaceRejectTest = init.then(prepare).then(commit).then(reconcile(2, "revert"))
    .then(reconcile(2, "ok")).expect(reason == "receipt_conflict" and row.phase == "reverted" and inv)
    .then(reconcile(3, "reorg")).expect(reason == "receipt_conflict" and inv)
    .then(reconcile(3, "fork")).expect(reason == "receipt_conflict" and inv)
    .then(reconcile(3, "unknown")).expect(reason == "receipt_conflict" and inv)
  // From a confirmed receipt, the same key and outcome at another height, or
  // the same height under another hash, is a reorg conflict, never a duplicate.
  run reorgRejectTest = init.then(prepare).then(commit).then(reconcile(2, "ok"))
    .then(reconcile(3, "reorg")).expect(reason == "receipt_conflict" and receipt.block == 1 and inv)
    .then(reconcile(3, "rehash")).expect(reason == "receipt_conflict" and receipt.blockHash == 1 and inv)
    .then(reconcile(3, "ok")).expect(reason == "already_reconciled" and inv)
  run ackAfterReceiptRejectTest = init.then(prepare).then(commit).then(reconcile(2, "ok"))
    .then(acknowledge).expect(reason == "stale" and ackKey == 0 and row.version == 3 and inv)
  run tenantScopedAckReachableTest = init.then(prepare).then(commit).then(acknowledge)
    .expect(consumed.contains(("B", 1, 1)) and ackKey == 1 and result == "won" and inv)
  run ackReachableTest = init.then(prepare).then(commit).then(acknowledge).expect(ackKey == 1 and inv)
    .then(acknowledge).expect(reason == "already_acknowledged" and inv)
    .then(applyCas("T4", 3, false, "ok")).expect(reason == "already_acknowledged" and inv)
    .then(applyCas("T4", 2, false, "unknown")).expect(reason == "stale" and inv)
    .then(applyCas("T4", 2, false, "invalid")).expect(reason == "stale" and inv)
    .then(applyCas("T3", 3, false, "ok")).expect(reason == "stale" and inv)
    .then(legacyDrop).expect(result == "attempt_bound" and inv)
    .then(legacyConfirm).expect(result == "attempt_bound" and inv)
  run ackRaceRejectTest = init.then(prepare).then(commit).then(applyCas("T4", 2, false, "second"))
    .expect(ackKey == 2 and inv).then(acknowledge).expect(reason == "stale" and ackKey == 2 and inv)
  run primaryFirstRejectTest = init.then(prepare).then(race).expect(reason == "nonce_taken" and claims.get(1) == slot and inv)
  run rivalFirstRejectTest = init.then(drop).then(reclaim).then(race).then(prepare).expect(reason == "nonce_taken" and claims.get(3) == slot and inv)
  run legacyAllocationRejectTest = init.then(applyCas("T1", 0, false, "legacy"))
    .expect(reason == "nonce_unavailable" and row == admitted and inv)
  run foreignAllocationRejectTest = init.then(race).expect(reason == "nonce_unavailable" and rival == admitted and inv)
    .then(prepare).expect(live and inv)
  run crossTenantRejectTest = init.then(applyCas("T1", 0, false, "cross")).expect(reason == "nonce_unavailable" and inv)
  run legacyBoundRejectTest = init.then(prepare).then(legacyConfirm).expect(result == "attempt_bound" and inv)
    .then(commit).then(legacyDrop).expect(result == "attempt_bound" and committed and inv)
  run legacyAbandonRejectTest = init.then(legacyConfirm).expect(result == "moved" and allocator.get(slot) == "absent" and inv)
    .then(prepare).expect(reason == "nonce_unavailable" and row == admitted and inv)
  // Drop-based pre-T1 abandonment: the mint is gone, T1 cannot bind it, and
  // only a fresh mint (here the rival's gap reclaim) can bind the slot again.
  run legacyDropAbandonRejectTest = init.then(legacyDrop)
    .expect(result == "moved" and allocator.get(slot) == "dropped" and mintedFor == 0 and inv)
    .then(prepare).expect(reason == "nonce_unavailable" and row == admitted and inv)
    .then(reclaim).expect(result == "moved" and mintedFor == 3 and inv)
    .then(prepare).expect(reason == "nonce_unavailable" and row == admitted and inv)
    .then(race).expect(result == "won" and claims.get(3) == slot and inv)
  run reclaimRejectTest = init.then(prepare).then(drop).expect(reason == "nonce_unavailable" and inv)
    .then(commit).then(drop).expect(reason == "nonce_unavailable" and committed and inv)
    .then(reclaim).expect(reason == "nonce_unavailable" and committed and inv)
  run reuseReachableTest = init.then(prepare).then(cancel).then(reclaim).then(race)
    .expect(cancelled and claims.get(3) == slot and inv)
  run wrongReleaseRejectTest = init.then(prepare).then(cancel)
    .expect(allocator.get(neighbor) == "bound" and allocator.get(slot) == "dropped" and inv)
    .then(race).expect(reason == "nonce_unavailable" and inv)
  run prepareReachableTest = init.then(prepare).expect(row.phase == "prepared" and inv)
  run dispatchReachableTest = init.then(prepare).then(commit).expect(permit and inv)
  run cancelReachableTest = init.then(prepare).then(cancel).expect(cancelled and inv)
  run staleRejectTest = init.then(prepare).then(applyCas("T2", 0, false, "ok"))
    .expect(result == "conflict" and reason == "stale" and seen.version == 1 and inv)
  run foreignRejectTest = init.then(applyCas("T1", 0, true, "ok"))
    .expect(result == "missing" and inv)
  run cancelLosesRejectTest = init.then(prepare).then(commit).then(cancel)
    .expect(result == "conflict" and seen.owner == 1 and inv)
    .then(applyCas("T3", 2, false, "ok")).expect(result == "conflict" and committed and inv)
  run dispatchLosesRejectTest = init.then(prepare).then(cancel).then(commit)
    .expect(result == "conflict" and seen.phase == "cancelled" and inv)
  run sameOwnerRetryRejectTest = init.then(prepare).then(commit).then(commit)
    .expect(result == "conflict" and seen.owner == 1 and not(permit) and inv)
  run nonceRejectTest = init.then(applyCas("T1", 0, false, "nonce"))
    .expect(result == "conflict" and inv)
    .then(applyCas("T1", 0, false, "handoff")).expect(result == "conflict" and inv)
  run expiredLeaseRejectTest = init.then(prepare).then(applyCas("T2", 1, false, "expired"))
    .expect(reason == "evidence" and expired and not(permit) and inv)
    .then(commit).expect(reason == "evidence" and inv)
    .then(cancel).expect(cancelled and inv)
  run evidenceRejectTest = init.then(applyCas("T1", 0, false, "invalid"))
    .expect(result == "conflict" and inv).then(prepare)
    .then(applyCas("T2", 1, false, "invalid")).expect(result == "conflict" and inv)
    .then(applyCas("T2", 1, false, "lease")).expect(result == "conflict" and inv)
    .then(applyCas("T3", 1, false, "invalid")).expect(result == "conflict" and inv)
}
