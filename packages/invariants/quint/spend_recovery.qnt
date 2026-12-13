// covered_files: packages/api/src/services/vault-accounting-effects.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/services/transaction-receipt-poller.ts, packages/redis/src/spend-tracker.ts, packages/redis/src/aggregation-tracker.ts, packages/api/src/middleware/redis-enforcement.ts, packages/api/src/middleware/redis.ts, packages/api/src/services/context.ts, packages/api/src/services/tenant-job.ts, packages/api/src/app.ts, packages/db/src/client.ts, packages/db/src/tenant-rls-context.ts
// last_checked_sha: b182a534
//
// Protocol: non-Solana spend recovery for ONE direct EVM `/sign` broadcast row
// (local EVM signer, no venue), as the code at last_checked_sha implements it
// (#967 / #701). CURRENT behavior. Scope is direct `/sign` only: transfer,
// approval, intent (`routes/intents.ts:648-669,778-807`), external custody and
// Solana producers are out of scope (DRIFT.md "Spend recovery model").
// The Option B target (T1-T6) is `spend_recovery_planned.qnt`.
//
// Transaction visibility (review R1)
// - `/vault/*` runs under tenantAuth (`app.ts:217`), which wraps the handler in
//   ONE tenant RLS transaction (`context.ts:968-995`, `tenant-rls-context.ts`)
//   and binds `getDb()` to it (`db/client.ts:1151-1156`). The /sign anchor
//   insert (`routes/vault.ts:3242`), the checkpoint upsert
//   (`vault.ts:1549-1630`, via the same handle at `:2912`), the route terminal
//   write (`routes/vault.ts:3333-3376` accepted, `:3478-3501` unknown) are all
//   request-private until the request commits. The RPC happens INSIDE that
//   transaction (`local-evm-broadcast.ts:69`).
// - So the model keeps the request's view (`priv`) separate from the
//   committed row (`row`). Other writers (poller, /replace, /lifecycle,
//   accounting from another request) only see `row`. `commit` publishes
//   `priv`; `rollback` discards it. A rollback after the bytes were handed off
//   loses the anchor entirely (FINDING S7).
// - Redis writes from `complete` inside the request are NOT rolled back.
// - Poller (`tenant-job.ts`) and /replace, /lifecycle each run their own
//   tenant transaction and commit as one unit, modeled as one step.
//
// Committed row: `status`, `hash` (0 none, 1 prepared, 2 replacement),
// `env` (accounting envelope: none | pending | complete).
// Redis (`spend-tracker.ts:118-128`, `aggregation-tracker.ts:122-136`):
// `redisCharges` counts spend bucket increments; `redisMarker` is the SET NX
// event marker for the one event key `vault:<txId>`. The marker never expires
// in this model (32-day TTL, `spend-tracker.ts:49`; see DRIFT.md).
//
// Transitions (file:line at last_checked_sha)
// - admit / admitSignedOnly: request-private anchor (`routes/vault.ts:3242`).
// - checkpoint: request-private outcome_unknown + prepared hash
//   (`local-evm-broadcast.ts:60`, `vault.ts:1549-1630` upsert, no status CAS).
//   checkpointFail: request-private catch marks approved failed
//   (`routes/vault.ts:3545-3556`), then commits.
// - send: the single mutating RPC inside the request transaction.
// - respond(k): accepted -> broadcast, lost/refused -> outcome_unknown.
//   Request-private terminal write rebuilds the payload with a pending
//   envelope (`routes/vault.ts:3345`, `:3486`).
// - completeInRequest: the route's accounting call (`routes/vault.ts:3393`)
//   sees the request-private row, so Redis is debited before commit.
// - commit / rollback: end of the request transaction.
// - complete: `completeNonSolanaAccountingEffects` from another request
//   (replay `routes/vault.ts:2861`, lifecycle `:7099`, `:7320`) on the
//   committed row (`vault-accounting-effects.ts:66-188`). crashAfterSpend: the
//   injected fault after the spend write releases the claim to pending.
// - poll: receipt poller on the committed row (`transaction-receipt-poller.ts`
//   no receipt :524, hash binding :539, depth :563, promote :570, finalize via
//   live merge and status/hash CAS). racedPoll: /replace commits between the
//   poller's candidate SELECT (:630) and its CAS (FINDING S6).
// - replace: /replace on committed broadcast (`routes/vault.ts:7413-7550`),
//   payload derived from the live locked row (S4 fixed at this sha).
// - operatorBroadcast: /lifecycle `transaction.broadcasted` from signed stages
//   from the live row (`routes/vault.ts:7195`) and completes (`:7320`).
//
// `inv` holds on `step` and `raceStep`. `gapStep` adds the current-code
// divergences and is checked against `invCurrentCode`, which is `inv` with one
// narrow, named exemption per divergence. `staleCompleteRebuild` (S5) and
// rollback-after-handoff (S7) are in gapStep; see DRIFT.md for S1-S7.
module spend_recovery {
  type Row = { status: str, hash: int, env: str }

  pure val NONE: Row = { status: "none", hash: 0, env: "none" }
  pure val HELD = Set("approved", "signed", "outcome_unknown", "broadcast", "confirmed")
  pure val ACCOUNTABLE = Set("outcome_unknown", "broadcast", "confirmed")
  pure val RESPONSES = Set("accepted", "lost", "refused")

  pure def statusRank(s: str): int =
    if (s == "none") 0
    else if (s == "approved" or s == "signed") 1
    else if (s == "outcome_unknown") 2
    else if (s == "broadcast") 3
    else 4

  pure def envRank(e: str): int = if (e == "none") 0 else if (e == "pending") 1 else 2

  // A write from `a` to `b` that moves status, envelope or hash backwards.
  pure def regression(a: Row, b: Row): bool =
    statusRank(b.status) < statusRank(a.status)
    or (statusRank(a.status) == 4 and b.status != a.status)
    or envRank(b.env) < envRank(a.env)
    or b.hash < a.hash

  // Committed row and the open request's private view.
  var row: Row
  var priv: Row
  var reqOpen: bool
  var redisCharges: int
  var redisMarker: bool
  // none | awaiting (checkpoint written, RPC not called) | sent
  var inflight: str
  // Ghost chain.
  var sent: Set[int]
  var minedHash: int
  var minedOk: bool
  var deep: bool
  // Per-step ghosts (reset every step): the committed row before this step,
  // the write label, the charge delta and the row it was charged against.
  var prevRow: Row
  var prevPriv: Row
  var writeKind: str
  var chargedNow: bool
  var chargedRow: Row
  // Monotone ghosts.
  var checkpointedEver: bool
  // The committed confirmed status came from an operator relabel (S3) and
  // has not changed since.
  var labeledConfirm: bool
  var released: str
  var lastOutcome: str

  // --- Shared guards (used by transitions and rejection witnesses) ---
  def respondNext(k: str): str = if (k == "accepted") "broadcast" else "outcome_unknown"
  def respondEnabled(k: str): bool =
    reqOpen
    and (if (k == "refused") inflight == "awaiting" else inflight == "sent")
  def checkpointFailEnabled: bool = reqOpen and priv.status == "approved" and inflight == "none"
  def replaceEnabled: bool = not(reqOpen) and row.status == "broadcast" and row.hash == 1

  // Effect of one accounting run on a row, as `complete` decides it.
  pure def claimable(r: Row): bool = ACCOUNTABLE.contains(r.status) and r.env == "pending"

  action init = all {
    row' = NONE, priv' = NONE, reqOpen' = false,
    redisCharges' = 0, redisMarker' = false, inflight' = "none",
    sent' = Set(), minedHash' = 0, minedOk' = false, deep' = false,
    prevRow' = NONE, prevPriv' = NONE, writeKind' = "init", chargedNow' = false, chargedRow' = NONE,
    checkpointedEver' = false, released' = "none", labeledConfirm' = false, lastOutcome' = "init",
  }

  action keepChain = all { sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = deep }
  action noCharge = all {
    redisCharges' = redisCharges, redisMarker' = redisMarker,
    chargedNow' = false, chargedRow' = NONE,
  }
  action stepGhost(kind: str): bool = all { prevRow' = row, prevPriv' = priv, writeKind' = kind }

  // Charge against row `r` if claimable. Redis NX dedups on the marker.
  action chargeAgainst(r: Row): bool = all {
    redisCharges' = if (claimable(r) and not(redisMarker)) redisCharges + 1 else redisCharges,
    redisMarker' = if (claimable(r)) true else redisMarker,
    chargedNow' = if (claimable(r)) not(redisMarker) else false,
    chargedRow' = r,
  }

  // --- Request-private /sign path ---
  action admitImpl(signedOnly: bool): bool = all {
    row.status == "none", not(reqOpen),
    row' = row,
    priv' = if (signedOnly) { status: "signed", hash: 0, env: "none" }
            else { status: "approved", hash: 0, env: "pending" },
    reqOpen' = true, inflight' = "none",
    noCharge, keepChain, stepGhost("private"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = if (signedOnly) "signed_only" else "admitted",
  }
  action admit: bool = admitImpl(false)
  action admitSignedOnly: bool = admitImpl(true)

  action checkpoint = all {
    reqOpen, priv.status == "approved", inflight == "none",
    row' = row, priv' = { ...priv, status: "outcome_unknown", hash: 1 },
    reqOpen' = true, inflight' = "awaiting",
    noCharge, keepChain, stepGhost("private"),
    checkpointedEver' = true, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "checkpointed",
  }

  // Checkpoint write failed before any RPC: the route catch fails the
  // approved row in the request, which then commits.
  action checkpointFail = all {
    checkpointFailEnabled,
    row' = { ...priv, status: "failed" }, priv' = NONE,
    reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("commit"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = "pre_checkpoint",
    lastOutcome' = "checkpoint_failed",
  }

  action send = all {
    reqOpen, inflight == "awaiting",
    row' = row, priv' = priv, reqOpen' = true, inflight' = "sent",
    noCharge,
    sent' = sent.union(Set(1)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    stepGhost("private"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "sent",
  }

  // Route terminal write (request-private): rebuilt payload, prepared hash.
  action respond(k: str): bool = all {
    respondEnabled(k),
    row' = row,
    priv' = { status: respondNext(k), hash: 1, env: "pending" },
    reqOpen' = true, inflight' = "none",
    noCharge, keepChain, stepGhost("private"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = if (k == "accepted") "accepted" else if (k == "lost") "outcome_unknown_lost" else "outcome_unknown_refused",
  }

  // The route's own accounting call reads the request-private row.
  action completeInRequest = all {
    reqOpen, inflight == "none", ACCOUNTABLE.contains(priv.status),
    row' = row,
    priv' = if (claimable(priv)) { ...priv, env: "complete" } else priv,
    reqOpen' = true, inflight' = "none",
    chargeAgainst(priv), keepChain, stepGhost("private"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = if (claimable(priv)) "completed_in_request" else "already_complete",
  }

  // Commit the request. The terminal write has no status predicate (S1), so
  // in `step`/`raceStep` no other writer can have changed the committed row
  // since the request started (the row is invisible until now).
  action commit = all {
    reqOpen, inflight == "none", priv.status != "approved", row.status == "none",
    row' = priv, priv' = NONE, reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("commit"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = false, released' = released,
    lastOutcome' = "committed",
  }

  // Request rolled back before any handoff (e.g. a pre-RPC error that is not
  // caught): nothing becomes visible.
  action rollbackBeforeSend = all {
    reqOpen, inflight != "sent", not(sent.contains(1)), row.status == "none",
    row' = row, priv' = NONE, reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("rollback"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = "rolled_back_unsent",
    lastOutcome' = "rolled_back",
  }

  // FINDING S7 (gapStep): request rolled back AFTER the bytes were handed off
  // (process crash, connection loss, uncaught error after send). The anchor,
  // checkpoint and terminal write are lost; Redis debits from
  // completeInRequest remain.
  action rollbackAfterSend = all {
    reqOpen, sent.contains(1), row.status == "none",
    row' = row, priv' = NONE, reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("rollback_after_send"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = "rolled_back_sent",
    lastOutcome' = "rolled_back_after_send",
  }

  // --- Other writers on the committed row ---
  // Runs in another request on the committed row, so it may interleave with
  // an open /sign request (it cannot see that request's private row).
  action complete = all {
    row' = if (claimable(row)) { ...row, env: "complete" } else row,
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    chargeAgainst(row), keepChain, stepGhost("complete"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' =
      if (not(ACCOUNTABLE.contains(row.status))) "not_accountable"
      else if (row.env == "none") "legacy_skip"
      else if (row.env == "complete") "already_complete"
      else if (redisMarker) "completed_marker_hit"
      else "completed",
  }

  // Fault injected after the spend write: claim released to pending.
  action crashAfterSpend = all {
    claimable(row),
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    chargeAgainst(row), keepChain, stepGhost("complete"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "fault_released",
  }

  action mine(h: int, ok: bool): bool = all {
    sent.contains(h), minedHash == 0,
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, stepGhost("chain"),
    sent' = sent, minedHash' = h, minedOk' = ok, deep' = false,
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "mined",
  }

  action bury = all {
    minedHash != 0, not(deep),
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, stepGhost("chain"),
    sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = true,
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "buried",
  }

  action poll = {
    val candidate = (row.status == "broadcast" or row.status == "outcome_unknown") and row.hash != 0
    val hasReceipt = candidate and minedHash == row.hash
    val finalize = hasReceipt and deep
    val promote = hasReceipt and not(deep) and row.status == "outcome_unknown"
    val nextStatus =
      if (finalize) (if (minedOk) "confirmed" else "failed")
      else if (promote) "broadcast"
      else row.status
    all {
      row' = { ...row, status: nextStatus },
      priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
      noCharge, keepChain, stepGhost("poll"),
      checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm,
      released' = if (finalize and not(minedOk)) "receipt_revert" else released,
      lastOutcome' =
        if (not(candidate)) "poll_skip"
        else if (finalize and minedOk) "poll_confirmed"
        else if (finalize) "poll_reverted"
        else if (promote) "poll_promoted"
        else if (hasReceipt) "poll_shallow_broadcast"
        else "poll_no_receipt",
    }
  }

  // /replace from broadcast: new hash from the live locked row (S4 fixed).
  action replaceImpl(fromSigned: bool): bool = all {
    not(reqOpen),
    if (fromSigned) row.status == "signed" else replaceEnabled,
    row' = { ...row, status: "broadcast", hash: 2 },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge,
    sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    stepGhost(if (fromSigned) "replace_signed" else "replace"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "replaced",
  }
  action replace: bool = replaceImpl(false)

  // The poller selected the row while the predecessor had a deep receipt,
  // then /replace committed before the poller's status/hash CAS. The CAS
  // loses and the predecessor can never be reconciled (S6, liveness).
  action racedPoll = all {
    replaceEnabled, minedHash == 1, deep,
    row' = { ...row, hash: 2 },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge,
    sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    stepGhost("replace"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "poll_cas_lost",
  }

  // /lifecycle broadcasted from signed: stages from the live row, completes.
  action operatorBroadcast = all {
    not(reqOpen), row.status == "signed",
    val staged = { status: "broadcast", hash: 1, env: "pending" }
    all {
      row' = { ...staged, env: "complete" },
      priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
      chargeAgainst(staged),
      sent' = sent.union(Set(1)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
      stepGhost("operator_broadcast"),
      checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
      lastOutcome' = "operator_broadcast",
    },
  }

  // FINDING S3 (gapStep): /lifecycle relabels with no receipt.
  action operatorRelabel(k: str): bool = all {
    not(reqOpen),
    if (k == "failed") (row.status == "broadcast" or row.status == "outcome_unknown")
    else row.status == "broadcast",
    row' = { ...row, status: k },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain,
    stepGhost(if (k == "failed") "operator_failed" else "operator_confirmed"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = (k == "confirmed"),
    released' = if (k == "failed") "operator" else released,
    lastOutcome' = if (k == "failed") "operator_failed" else "operator_confirmed",
  }

  // FINDING S1 (gapStep, latent): the request's unguarded terminal write
  // commits over a committed row another writer advanced. Needs the anchor to
  // have been committed independently first, which the direct /sign path does
  // not do at this sha (the anchor is request-private); see DRIFT.md.
  action lateCommit = all {
    reqOpen, inflight == "none", priv.status != "approved",
    row.status != "none",
    row' = priv, priv' = NONE, reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("late_commit"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = false, released' = released,
    lastOutcome' = "late_committed",
  }

  // Latent precondition for S1/S5: some producer commits the checkpoint
  // independently while its request stays open (not the case for direct /sign
  // at this sha). Publishes priv to row without closing the request.
  action independentCheckpoint = all {
    reqOpen, inflight == "awaiting", row.status == "none",
    row' = priv, priv' = priv, reqOpen' = true, inflight' = inflight,
    noCharge, keepChain, stepGhost("commit"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "independent_checkpoint",
  }

  action step = {
    nondet k = RESPONSES.oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    any {
      admit, admitSignedOnly, checkpoint, checkpointFail, send, respond(k),
      completeInRequest, commit, rollbackBeforeSend,
      complete, crashAfterSpend, mine(h, ok), bury, poll, replace, racedPoll,
      operatorBroadcast,
    }
  }

  // Replay-focused schedule: one send, receipts, accounting faults and the
  // replace race (`--step=raceStep`).
  action raceStep = {
    nondet k = RESPONSES.oneOf()
    nondet ok = Set(true, false).oneOf()
    any {
      admit, checkpoint, send, respond(k), completeInRequest, commit,
      complete, crashAfterSpend, mine(1, ok), bury, poll, racedPoll,
    }
  }

  // Current-code divergences (`--step=gapStep`): S1/S5 latent ordering, S2,
  // S3, S7. Checked against `invCurrentCode`.
  action gapStep = {
    nondet k = RESPONSES.oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    nondet r = Set("failed", "confirmed").oneOf()
    any {
      admit, admitSignedOnly, checkpoint, checkpointFail, send, respond(k),
      completeInRequest, commit, rollbackBeforeSend, rollbackAfterSend,
      independentCheckpoint, lateCommit,
      complete, crashAfterSpend, mine(h, ok), bury, poll, replace, racedPoll,
      replaceImpl(true), operatorBroadcast, operatorRelabel(r),
    }
  }

  // --- Safety (state and per-step) ---
  val noDoubleCharge = redisCharges <= 1
  // A charge in this step was against an accountable row with the envelope.
  val chargeEligible = chargedNow implies claimable(chargedRow)
  // Capacity reopens only with evidence.
  val noReopenWithoutProof =
    (not(HELD.contains(row.status)) and row.status != "none")
      implies (released == "pre_checkpoint" or released == "receipt_revert")
  // Committed confirmed needs a deep success receipt for the row's hash.
  val ackNeverMined = row.status == "confirmed" implies (minedHash == row.hash and minedOk and deep)
  // Every committed accountable row carries the envelope (charge identity).
  val chargeIdentity = ACCOUNTABLE.contains(row.status) implies row.env != "none"
  // No committed write moves status, envelope or hash backwards.
  val casMonotonic = not(regression(prevRow, row))
  // A row that was handed off is never lost (S7 breaks this).
  val sentRowDurable = (sent.contains(1) and not(reqOpen)) implies row.status != "none"

  val inv =
    noDoubleCharge and chargeEligible and noReopenWithoutProof and ackNeverMined
    and chargeIdentity and casMonotonic and sentRowDurable

  // --- Narrow exemptions, one per divergence ---
  // S1 / S5: only the request's late commit may regress, and only by
  // writing exactly its own request-private row with the prepared hash
  // (`prevPriv` is the private row it published).
  def s1s5Exempt: bool =
    writeKind == "late_commit" and row == prevPriv and row.hash == 1
  // S2: only a replacement from signed may produce an accountable row with
  // no envelope, and the row keeps the replacement hash.
  def s2Exempt: bool = ACCOUNTABLE.contains(row.status) and row.env == "none" and row.hash == 2
  // S3: only the operator relabel may reach failed or confirmed without
  // evidence, and only as the label it wrote.
  def s3FailExempt: bool = released == "operator" and row.status == "failed"
  def s3ConfirmExempt: bool = row.status == "confirmed" and labeledConfirm
  // S7: a rollback after send loses the row; the committed row stays none.
  def s7Exempt: bool = released == "rolled_back_sent" and row == NONE

  val invCurrentCode =
    noDoubleCharge
    and chargeEligible
    and (noReopenWithoutProof or s3FailExempt)
    and (ackNeverMined or s3ConfirmExempt)
    and (chargeIdentity or s2Exempt)
    and (casMonotonic or s1s5Exempt)
    and (sentRowDurable or s7Exempt)

  // Each exemption is load-bearing: dropping it makes the matching gap
  // witness violate (asserted in the `s*GapTest` runs below).
  val invNoS1S5Exempt =
    noDoubleCharge and chargeEligible and (noReopenWithoutProof or s3FailExempt)
    and (ackNeverMined or s3ConfirmExempt) and (chargeIdentity or s2Exempt)
    and casMonotonic and (sentRowDurable or s7Exempt)
  val invNoS2Exempt =
    noDoubleCharge and chargeEligible and (noReopenWithoutProof or s3FailExempt)
    and (ackNeverMined or s3ConfirmExempt) and chargeIdentity
    and (casMonotonic or s1s5Exempt) and (sentRowDurable or s7Exempt)
  val invNoS3FailExempt =
    noDoubleCharge and chargeEligible and noReopenWithoutProof
    and (ackNeverMined or s3ConfirmExempt) and (chargeIdentity or s2Exempt)
    and (casMonotonic or s1s5Exempt) and (sentRowDurable or s7Exempt)
  val invNoS3ConfirmExempt =
    noDoubleCharge and chargeEligible and (noReopenWithoutProof or s3FailExempt)
    and ackNeverMined and (chargeIdentity or s2Exempt)
    and (casMonotonic or s1s5Exempt) and (sentRowDurable or s7Exempt)
  val invNoS7Exempt =
    noDoubleCharge and chargeEligible and (noReopenWithoutProof or s3FailExempt)
    and (ackNeverMined or s3ConfirmExempt) and (chargeIdentity or s2Exempt)
    and (casMonotonic or s1s5Exempt) and sentRowDurable

  // Unsupported writes (in no schedule). Used only by the tests that show a
  // permitted divergence does not excuse an unrelated violation.
  action forgeRelease = all {
    not(reqOpen), HELD.contains(row.status),
    row' = { ...row, status: "failed" },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = false, released' = "forged",
    lastOutcome' = "forged_release",
  }
  action forgeRegress = all {
    not(reqOpen), row.status == "broadcast",
    row' = { ...row, status: "outcome_unknown" },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "forged_regress",
  }
  action forgeCharge = all {
    not(reqOpen), row.status == "signed",
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    redisCharges' = redisCharges + 1, redisMarker' = true,
    chargedNow' = true, chargedRow' = row,
    keepChain, stepGhost("forged"),
    checkpointedEver' = checkpointedEver, labeledConfirm' = labeledConfirm, released' = released,
    lastOutcome' = "forged_charge",
  }

  // --- Reachability witnesses ---
  run acceptedConfirmedReachableTest = init
    .then(admit).then(checkpoint).expect(priv.status == "outcome_unknown" and row.status == "none" and inv)
    .then(send).then(respond("accepted")).expect(priv.status == "broadcast" and inv)
    .then(completeInRequest).expect(lastOutcome == "completed_in_request" and redisCharges == 1 and inv)
    .then(commit).expect(row.status == "broadcast" and row.env == "complete" and inv)
    .then(mine(1, true)).then(poll).expect(lastOutcome == "poll_shallow_broadcast" and row.status == "broadcast" and inv)
    .then(bury).then(poll).expect(lastOutcome == "poll_confirmed" and row.status == "confirmed" and inv)

  run ambiguousChargedReachableTest = init
    .then(admit).then(checkpoint)
    .then(respond("refused")).expect(lastOutcome == "outcome_unknown_refused" and inflight == "none" and inv)
    .then(commit).then(complete).expect(lastOutcome == "completed" and redisCharges == 1 and inv)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "outcome_unknown" and inv)

  run lostThenReceiptReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("lost")).then(commit)
    .then(mine(1, true)).then(poll).expect(lastOutcome == "poll_promoted" and row.status == "broadcast" and inv)
    .then(bury).then(poll).expect(row.status == "confirmed" and inv)

  run revertReleasesWithEvidenceReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest).then(commit)
    .then(mine(1, false)).then(bury).then(poll)
    .expect(lastOutcome == "poll_reverted" and row.status == "failed" and released == "receipt_revert" and redisCharges == 1 and inv)

  run faultRetryReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(crashAfterSpend).expect(row.env == "pending" and redisCharges == 1 and inv)
    .then(complete).expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and row.env == "complete" and inv)

  run replaceReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest).then(commit)
    .then(replace).expect(row.hash == 2 and row.env == "complete" and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)
    .then(mine(2, true)).then(bury).then(poll).expect(row.status == "confirmed" and inv)

  run signedOperatorBroadcastReachableTest = init
    .then(admitSignedOnly).then(commit).expect(row.status == "signed" and row.env == "none" and inv)
    .then(complete).expect(lastOutcome == "not_accountable" and redisCharges == 0 and inv)
    .then(operatorBroadcast).expect(row.env == "complete" and redisCharges == 1 and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)

  run checkpointFailReachableTest = init
    .then(admit).then(checkpointFail)
    .expect(row.status == "failed" and released == "pre_checkpoint" and redisCharges == 0 and inv)

  run rollbackBeforeSendReachableTest = init
    .then(admit).then(checkpoint).then(rollbackBeforeSend)
    .expect(row.status == "none" and redisCharges == 0 and inv)

  // --- Adversarial rejection witnesses ---
  run doubleChargeRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("lost")).then(commit)
    .then(crashAfterSpend).then(crashAfterSpend).expect(redisCharges == 1 and inv)
    .then(complete).then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)

  // Invisible in-flight row: other writers cannot act on it, and a refused
  // response cannot fail the checkpointed row.
  run reopenWithoutProofRejectTest = init
    .then(admit).then(checkpoint).then(poll).expect(lastOutcome == "poll_skip" and row.status == "none" and inv)
    .then(complete).expect(lastOutcome == "not_accountable" and redisCharges == 0 and inv)
    .then(respond("refused")).then(commit).then(poll).then(poll)
    .expect(row.status == "outcome_unknown" and HELD.contains(row.status) and not(checkpointFailEnabled) and inv)

  run ackAsMinedRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "broadcast" and inv)
    .then(mine(1, true)).then(poll).expect(lastOutcome == "poll_shallow_broadcast" and row.status == "broadcast" and inv)
    .then(replace).then(bury).then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "broadcast" and inv)

  run replacementDoubleChargeRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(crashAfterSpend).then(replace).then(complete)
    .expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and inv)

  run staleCasRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(mine(1, true)).then(bury).then(poll).expect(row.status == "confirmed" and inv)
    .expect(not(respondEnabled("accepted")) and not(replaceEnabled))

  // --- Divergence witnesses (gapStep) ---
  run s1LateCommitGapTest = init
    .then(admit).then(checkpoint).then(independentCheckpoint).then(send)
    .then(mine(1, true)).then(bury).then(poll).expect(row.status == "confirmed")
    .then(respond("accepted")).then(lateCommit)
    .expect(row.status == "broadcast" and not(casMonotonic) and s1s5Exempt and not(inv) and invCurrentCode)

  run s5LateCompleteResetGapTest = init
    .then(admit).then(checkpoint).then(independentCheckpoint).then(send)
    .then(complete).expect(row.env == "complete" and redisCharges == 1)
    .then(respond("accepted")).then(lateCommit)
    .expect(row.env == "pending" and not(casMonotonic) and not(inv) and invCurrentCode)
    .then(complete).expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and invCurrentCode)

  run s2ReplaceSignedGapTest = init
    .then(admitSignedOnly).then(commit).then(replaceImpl(true))
    .expect(row.status == "broadcast" and row.env == "none" and not(inv) and invCurrentCode)
    .then(complete).expect(lastOutcome == "legacy_skip" and redisCharges == 0 and invCurrentCode)

  run s3OperatorFailGapTest = init
    .then(admit).then(checkpoint).then(respond("refused")).then(commit)
    .then(operatorRelabel("failed"))
    .expect(row.status == "failed" and released == "operator" and not(inv) and invCurrentCode)

  run s3OperatorConfirmGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(operatorRelabel("confirmed"))
    .expect(row.status == "confirmed" and minedHash == 0 and not(inv) and invCurrentCode)

  run s6RacedPollStuckGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest).then(commit)
    .then(mine(1, true)).then(bury)
    .then(racedPoll).expect(lastOutcome == "poll_cas_lost" and row.hash == 2 and inv)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "broadcast" and inv)

  run s7RollbackAfterSendGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .then(rollbackAfterSend)
    .expect(row.status == "none" and redisCharges == 1 and sent.contains(1) and not(inv) and invCurrentCode)

  // --- Exemptions are load-bearing (review R2) ---
  // Each divergence state satisfies invCurrentCode but violates it with its
  // own exemption removed.
  run exemptionsLoadBearingTest = init
    .then(admit).then(checkpoint).then(independentCheckpoint).then(send)
    .then(mine(1, true)).then(bury).then(poll)
    .then(respond("accepted")).then(lateCommit)
    .expect(invCurrentCode and not(invNoS1S5Exempt))
    .then(init).then(admitSignedOnly).then(commit).then(replaceImpl(true))
    .expect(invCurrentCode and not(invNoS2Exempt))
    .then(init).then(admit).then(checkpoint).then(respond("refused")).then(commit).then(operatorRelabel("failed"))
    .expect(invCurrentCode and not(invNoS3FailExempt))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit).then(operatorRelabel("confirmed"))
    .expect(invCurrentCode and not(invNoS3ConfirmExempt))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(rollbackAfterSend)
    .expect(invCurrentCode and not(invNoS7Exempt))

  // A permitted divergence does not excuse an unrelated violation: after S2
  // and after an S3 relabel, a forged release, regression or charge still
  // fails invCurrentCode.
  run unrelatedViolationStillFailsRejectTest = init
    .then(admitSignedOnly).then(commit).expect(inv)
    .then(replaceImpl(true)).expect(invCurrentCode and not(inv))
    .then(forgeRelease).expect(not(invCurrentCode))
    .then(init).then(admitSignedOnly).then(commit).then(replaceImpl(true)).expect(invCurrentCode)
    .then(forgeRegress).expect(not(invCurrentCode))
    .then(init).then(admitSignedOnly).then(commit).expect(invCurrentCode)
    .then(forgeCharge).expect(not(chargeEligible) and not(invCurrentCode))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(operatorRelabel("failed")).expect(invCurrentCode)
    // A later forged regression of an unrelated committed row still fails.
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(forgeRegress).expect(not(casMonotonic) and not(invCurrentCode))
}
