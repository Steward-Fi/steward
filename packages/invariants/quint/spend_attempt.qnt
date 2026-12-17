// covered_files: docs/design/701-spend-recovery-state-machine.md, packages/db/src/spend-attempt.ts, packages/db/src/schema.ts, packages/db/drizzle/0133_spend_attempts.sql, packages/db/drizzle/0137_spend_attempt_nonce.sql, packages/vault/src/evm-nonce-manager.ts
// last_checked_sha: 1e7cfe92
// drift_reviewed: Legacy confirm can delete pre-T1 provenance; both helpers refuse bound slots; no change to T1-T3 or planned T4-T6.
// drift_reviewed: 0137 pins allocator identity, provenance and state; admission is rechecked after RPC; replay fixes the pending nonce.
// B1 durable writer, not the /sign path. Two admitted contenders in A; B has
// no such id. Resource 2 belongs to a different prepared attempt in A.
// The admission binds lease holder 1 and reservation 1. Evidence abstracts
// reservation/hash/lease matching and the trusted no-handoff assertion.
module spend_attempt {
  type Row = { phase: str, version: int, owner: int, charged: bool }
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

  pure val admitted = { phase: "admitted", version: 0, owner: 0, charged: false }
  pure val missing = { phase: "missing", version: -1, owner: 0, charged: false }
  action init = all {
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
    val source = if (op == "T1") "admitted" else "prepared"
    val racing = op == "race"
    val remove = op == "legacyConfirm" and allocator.get(slot) == "allocated"
    val refusal = (op == "legacyConfirm" or op == "legacyDrop") and not(remove)
    val probe = remove or refusal or op == "drop" or op == "reclaim"
    val available = if (op == "drop") "allocated" else "dropped"
    val move = remove or (probe and not(refusal) and allocator.get(slot) == available)
    val current = if (racing) rival else row
    val matches = current.phase == (if (racing) "admitted" else source) and ev == current.version
    val bind = op == "T1" or racing
    val key = if (proof == "cross") outside else if (proof == "legacy") legacy else slot
    val denied = bind and matches and not(other) and Set("ok", "cross", "legacy").contains(proof)
      and (key.wallet != "a" or allocator.get(key) != "allocated" or key == legacy
        or mintedFor != (if (racing) 3 else 1))
    // Expiry models time crossing the deadline before T2 acquires its lock.
    val pastDeadline = expired or proof == "expired"
    val win = not(other) and not(denied) and not(probe) and matches and Set("ok", "expired", "cross", "legacy").contains(proof)
      and (op != "T2" or not(pastDeadline))
    val dispatch = win and op == "T2"
    val cancel = win and op == "T3"
    val target = if (dispatch) "dispatch_committed" else if (cancel) "cancelled" else "prepared"
    val nextRow = if (win and not(racing)) { phase: target, version: row.version + 1,
      owner: if (dispatch) 1 else 0, charged: dispatch } else row
    val contender = if (racing and win) { ...admitted, phase: "prepared", version: 1 } else rival
    val holder = if (racing) row else rival
    all {
      priorMint' = mintedFor,
      mintedFor' = if (remove or cancel or (move and op == "drop")) 0 else if (move) 3 else mintedFor,
      rival' = contender, priorAllocator' = allocator, priorClaims' = claims,
      command' = op, expected' = ev, foreign' = other, evidence' = proof,
      expired' = pastDeadline,
      reason' = if (win or other or move or refusal) "none" else if (denied and key == slot and allocator.get(slot) == "bound") "nonce_taken"
        else if (denied or probe) "nonce_unavailable" else if (matches) "evidence" else "stale",
      prior' = row, row' = nextRow, permit' = dispatch,
      result' = if (refusal) "attempt_bound" else if (move) "moved" else if (win) "won" else if (other) "missing" else "conflict",
      seen' = if (other) missing else if (denied and key == slot and allocator.get(slot) == "bound") holder
        else if (racing) contender else nextRow,
      dispatchWins' = if (dispatch) dispatchWins.union(Set(ev)) else dispatchWins,
      cancelWins' = if (cancel) cancelWins.union(Set(ev)) else cancelWins,
      reservations' = if (cancel) reservations.exclude(Set(1)) else reservations,
      claims' = if (cancel) claims.keys().exclude(Set(1)).mapBy(i => claims.get(i)) else if (win and bind)
        claims.put(if (racing) 3 else 1, key) else claims,
      allocator' = if (remove) allocator.set(slot, "absent") else if (move) allocator.set(slot, if (op == "drop") "dropped" else "allocated") else
        if (cancel) allocator.set(claims.get(1), "dropped") else
        if (win and bind) allocator.set(key, "bound") else allocator,
    }
  }
  action prepare = applyCas("T1", 0, false, "ok")
  action commit = applyCas("T2", 1, false, "ok")
  action cancel = applyCas("T3", 1, false, "ok")
  action race = applyCas("race", 0, false, "ok")
  action drop = applyCas("drop", 0, false, "ok")
  action reclaim = applyCas("reclaim", 0, false, "ok")
  // Separate from raw SQL drop above: exercise the typed helper boundary.
  action legacyConfirm = all { Set("allocated", "bound").contains(allocator.get(slot)), applyCas("legacyConfirm", 0, false, "ok") }
  action legacyDrop = all { allocator.get(slot) == "bound", applyCas("legacyDrop", 0, false, "ok") }
  action step = {
    nondet op = Set("T1", "T2", "T3").oneOf()
    nondet ev = Set(0, 1, 2).oneOf()
    any { applyCas("T1", 0, false, "legacy"), prepare, commit, cancel, race, drop, reclaim, legacyConfirm, legacyDrop, applyCas("T1", 0, false, "cross"), applyCas(op, ev, false, "ok"),
      applyCas("T1", 0, false, "nonce"), applyCas("T1", 0, false, "handoff"),
      applyCas("T2", 1, false, "lease"), applyCas("T2", 1, false, "expired"),
      applyCas(op, row.version, true, "ok"), applyCas(op, row.version, false, "invalid") }
  }

  val committed = row.phase == "dispatch_committed"
  val cancelled = row.phase == "cancelled"
  val legacyProbe = command == "legacyConfirm" or command == "legacyDrop"
  val primary = not(legacyProbe) and command != "race" and command != "drop" and command != "reclaim"
  val live = row.phase == "prepared" or committed
  val inv = and {
    (legacyProbe and priorAllocator.get(slot) == "bound") == (result == "attempt_bound"),
    (result == "attempt_bound") implies (mintedFor == priorMint and allocator == priorAllocator and claims == priorClaims),
    (command == "legacyConfirm" and priorAllocator.get(slot) == "allocated") implies
      (result == "moved" and allocator == priorAllocator.set(slot, "absent") and claims == priorClaims),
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
    prior.phase == "dispatch_committed" implies (committed and claims.get(1) == priorClaims.get(1)),
    (command == "T3" and result == "won") implies
      (allocator == priorAllocator.set(priorClaims.get(1), "dropped") and claims == priorClaims.keys().exclude(Set(1)).mapBy(i => priorClaims.get(i))),
    (result != "won" and result != "moved") implies (allocator == priorAllocator and claims == priorClaims),
    row.version == prior.version + (if (primary and result == "won") 1 else 0),
    (primary and result == "won") implies (prior.version == expected and not(foreign) and evidence == "ok"),
    (primary and result == "won") implies (prior.phase == (if (command == "T1") "admitted" else "prepared")),
    row.version == (if (row.phase == "admitted") 0 else if (row.phase == "prepared") 1 else 2),
    permit implies not(expired),
    (reason != "none") == (result == "conflict"),
    (primary and Set("nonce_taken", "nonce_unavailable").contains(reason)) implies (command == "T1" and prior.phase == "admitted" and expected == 0
      and (Set("cross", "legacy").contains(evidence) or (evidence == "ok" and (priorMint != 1 or priorAllocator.get(slot) != "allocated")))),
    (reason == "evidence") == (primary and result == "conflict" and not(Set("ok", "cross", "legacy").contains(evidence) and command == "T1") and seen.version == expected
      and seen.phase == (if (command == "T1") "admitted" else "prepared")),
    dispatchWins.intersect(cancelWins) == Set(),
    dispatchWins == (if (committed) Set(1) else Set()),
    cancelWins == (if (cancelled) Set(1) else Set()),
    row.owner == (if (committed) 1 else 0), row.charged == committed,
    permit == (result == "won" and command == "T2" and committed),
    reservations == (if (cancelled) Set(2) else Set(1, 2)),
    not(primary) implies row == prior,
    result != "won" implies (row == prior and not(permit)),
    (primary and reason != "nonce_taken") implies seen == (if (foreign) missing else row),
  }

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
