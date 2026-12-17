// covered_files: docs/design/701-spend-recovery-state-machine.md, packages/db/src/spend-attempt.ts, packages/db/src/schema.ts, packages/db/drizzle/0133_spend_attempts.sql
// last_checked_sha: 99cad888
// drift_reviewed: B1 tenant deletion guard documented; outside the modeled attempt transitions.
// B1 durable writer, not the /sign path. One admitted row, tenant A; B has
// no such id. Resource 2 belongs to a different prepared attempt in A.
// The admission binds lease holder 1 and reservation 1. Evidence abstracts
// reservation/hash/lease matching and the trusted no-handoff assertion.
module spend_attempt {
  type Row = { phase: str, version: int, owner: int, charged: bool }
  var row: Row
  var prior: Row
  var seen: Row
  var reservations: Set[int]
  var nonceMarkers: Set[int]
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
    reservations' = Set(1, 2), nonceMarkers' = Set(2),
    dispatchWins' = Set(), cancelWins' = Set(),
    command' = "init", expected' = 0, foreign' = false, evidence' = "ok",
    reason' = "none", expired' = false, result' = "init", permit' = false,
  }

  action applyCas(op: str, ev: int, other: bool, proof: str): bool = {
    val source = if (op == "T1") "admitted" else "prepared"
    val matches = row.phase == source and ev == row.version
    // Expiry models time crossing the deadline before T2 acquires its lock.
    val pastDeadline = expired or proof == "expired"
    val win = not(other) and matches and (proof == "ok" or proof == "expired")
      and (op != "T2" or not(pastDeadline))
    val dispatch = win and op == "T2"
    val cancel = win and op == "T3"
    val target = if (dispatch) "dispatch_committed" else if (cancel) "cancelled" else "prepared"
    val nextRow = if (win) { phase: target, version: row.version + 1,
      owner: if (dispatch) 1 else 0, charged: dispatch } else row
    all {
      command' = op, expected' = ev, foreign' = other, evidence' = proof,
      expired' = pastDeadline,
      reason' = if (win or other) "none" else if (matches) "evidence" else "stale",
      prior' = row, row' = nextRow, permit' = dispatch,
      result' = if (win) "won" else if (other) "missing" else "conflict",
      seen' = if (other) missing else nextRow,
      dispatchWins' = if (dispatch) dispatchWins.union(Set(ev)) else dispatchWins,
      cancelWins' = if (cancel) cancelWins.union(Set(ev)) else cancelWins,
      reservations' = if (cancel) reservations.exclude(Set(1)) else reservations,
      nonceMarkers' = if (cancel) nonceMarkers.exclude(Set(1)) else
        if (win and op == "T1") nonceMarkers.union(Set(1)) else nonceMarkers,
    }
  }
  action prepare = applyCas("T1", 0, false, "ok")
  action commit = applyCas("T2", 1, false, "ok")
  action cancel = applyCas("T3", 1, false, "ok")
  action step = {
    nondet op = Set("T1", "T2", "T3").oneOf()
    nondet ev = Set(0, 1, 2).oneOf()
    any { prepare, commit, cancel, applyCas(op, ev, false, "ok"),
      applyCas("T1", 0, false, "nonce"), applyCas("T1", 0, false, "handoff"),
      applyCas("T2", 1, false, "lease"), applyCas("T2", 1, false, "expired"),
      applyCas(op, row.version, true, "ok"), applyCas(op, row.version, false, "invalid") }
  }

  val committed = row.phase == "dispatch_committed"
  val cancelled = row.phase == "cancelled"
  val inv = and {
    row.version == prior.version + (if (result == "won") 1 else 0),
    result == "won" implies (prior.version == expected and not(foreign) and evidence == "ok"),
    result == "won" implies (prior.phase == (if (command == "T1") "admitted" else "prepared")),
    row.version == (if (row.phase == "admitted") 0 else if (row.phase == "prepared") 1 else 2),
    permit implies not(expired),
    (reason != "none") == (result == "conflict"),
    (reason == "evidence") == (result == "conflict" and seen.version == expected
      and seen.phase == (if (command == "T1") "admitted" else "prepared")),
    dispatchWins.intersect(cancelWins) == Set(),
    dispatchWins == (if (committed) Set(1) else Set()),
    cancelWins == (if (cancelled) Set(1) else Set()),
    row.owner == (if (committed) 1 else 0), row.charged == committed,
    permit == (result == "won" and command == "T2" and committed),
    reservations == (if (cancelled) Set(2) else Set(1, 2)),
    nonceMarkers == (if (cancelled or row.phase == "admitted") Set(2) else Set(1, 2)),
    result != "won" implies (row == prior and not(permit)),
    seen == (if (foreign) missing else row),
  }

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
