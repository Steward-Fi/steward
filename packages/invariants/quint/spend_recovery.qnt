// covered_files: packages/api/src/services/vault-accounting-effects.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/services/transaction-receipt-poller.ts, packages/redis/src/spend-tracker.ts, packages/api/src/services/context.ts
// last_checked_sha: 5da98315
//
// Protocol: non-Solana spend recovery for one direct EVM transaction row, as
// the code at last_checked_sha implements it (#967 / #701). This is CURRENT
// behavior. The Option B target (T1-T6) is `spend_recovery_planned.qnt`.
//
// Stores and their authority
// - Transaction row: `status`, `hash`, and the accounting envelope `env`
//   (`recoveryEffectsState`, absent = "none"). The event key is `vault:<txId>`
//   and is written once by `stageNonSolanaAccountingEffects`.
// - Redis spend buckets: `redisCharges` counts bucket increments for this row.
//   `redisMarker` is the `spend:<agent>:event:<eventId>` SET NX marker that
//   makes the increment idempotent (spend-tracker.ts RECORD_IDEMPOTENT_SPEND_LUA).
// - DB spend ledger (`getTransactionStats`): the row counts while its status
//   is approved, signed, broadcast, confirmed or outcome_unknown.
// - Ghost chain: `sent` (hashes handed to an RPC or reported sent), `minedHash`,
//   `minedOk` (success or revert) and `deep` (enough confirmations).
//
// Transitions (file:line at last_checked_sha)
// - admit: direct /sign stages the envelope on the approved anchor
//   (vault.ts:3157-3183). admitSignedOnly: signed artifact, no envelope.
// - checkpoint: local EVM broadcast persists outcome_unknown + hash before the
//   RPC (local-evm-broadcast.ts:59, vault.ts K:2628 recordSignedTransaction).
//   checkpointFail: the checkpoint threw, the nonce is released, the guarded
//   route catch marks the approved row failed (local-evm-broadcast.ts:61,
//   routes/vault.ts:3462).
// - send / respond: one mutating RPC. accepted -> finalize writes broadcast
//   (vault.ts K:2672). lost or refused -> ExternalBroadcastOutcomeUnknownError,
//   row stays outcome_unknown (local-evm-broadcast.ts:68-74, routes/vault.ts:3394).
//   The code cannot tell a refused (unsent) RPC from a lost response, so both
//   stay ambiguous and are conservatively charged.
// - complete: `completeNonSolanaAccountingEffects` (vault-accounting-effects.ts:66).
//   Eligible statuses broadcast/confirmed/outcome_unknown; legacy rows without
//   an envelope return true without a charge; claim, Redis spend (NX), then
//   complete. crashAfterSpend: the deterministic fault after the spend write
//   releases the claim to pending (vault-accounting-effects.ts:143, :178).
// - poll: receipt poller (transaction-receipt-poller.ts:455-505). No receipt
//   leaves outcome_unknown alone; a shallow receipt promotes outcome_unknown to
//   broadcast; a deep receipt finalizes confirmed or failed. Never charges.
// - replace: /transactions/:txId/replace (routes/vault.ts:7139). From
//   broadcast in `step`. Copies the payload snapshot, so the event key stays.
// - operatorBroadcast: /lifecycle transaction.broadcasted from signed stages
//   the envelope and completes accounting (routes/vault.ts:6931, :7042).
// - The route also calls `complete` right after a respond; the model keeps it
//   a separate step because that call can fail (Redis outage -> 503, row
//   stays pending) and be retried later by replay.
//
// Scope of `inv`: `step` runs every transition above without overlapping
// writers. `gapStep` adds the current divergences and is checked against
// `invCurrentCode`, which is weaker than `inv` exactly by the findings in
// DRIFT.md ("Spend recovery model at 5da98315"):
// - FINDING S1 (lateFinalize, lateUnknown): unguarded route and vault writes
//   regress a status the poller already advanced (vault.ts K:1386-1410 upsert,
//   routes/vault.ts:3256-3290 and :3394-3416 have no status predicate).
// - FINDING S2 (replaceSigned): /replace and lifecycle transaction.replaced
//   promote a signed row to broadcast without staging an envelope, so the
//   broadcast row has no charge identity (routes/vault.ts:7243-7256, :6963-6976).
// - FINDING S3 (operatorFail, operatorConfirm): /lifecycle relabels
//   outcome_unknown or broadcast as failed, or broadcast as confirmed, with no
//   receipt evidence (routes/vault.ts:6956, :6944).
// - FINDING S4 (staleReplace, model-only): /replace writes a payload snapshot
//   read before a concurrent accounting completion, so the envelope regresses
//   complete -> pending (routes/vault.ts:7250). Redis NX still blocks a second
//   charge while the marker lives (spend-tracker.ts:119, 32-day TTL).
// - FINDING S5 (respondImpl late after complete): the route's terminal write
//   rebuilds the payload, so an accounting completion by another writer
//   between checkpoint and that write (e.g. /lifecycle completes accountable
//   rows first, routes/vault.ts:6845) is reset to pending.
// - FINDING S6 (racedPoll, liveness): /replace has no chain evidence and the
//   poller only tracks the row's current hash. A replace that races (or
//   follows) the mining of the predecessor leaves the row broadcast with a
//   hash that can never mine (transaction-receipt-poller.ts:284-300,
//   routes/vault.ts:7243). `inv` still holds; the row is never reconciled.
module spend_recovery {
  pure val VALUE = 40
  pure val HELD = Set("approved", "signed", "outcome_unknown", "broadcast", "confirmed")
  pure val ACCOUNTABLE = Set("outcome_unknown", "broadcast", "confirmed")
  pure val RESPONSES = Set("accepted", "lost", "refused")

  pure def statusRank(s: str): int =
    if (s == "none") 0
    else if (s == "approved" or s == "signed") 1
    else if (s == "outcome_unknown") 2
    else if (s == "broadcast") 3
    else 4

  pure def envRank(e: str): int =
    if (e == "none") 0 else if (e == "pending") 1 else 2

  var status: str
  // 0 = none, 1 = original prepared hash, 2 = replacement hash
  var hash: int
  // none | pending | complete
  var env: str
  var redisCharges: int
  var redisMarker: bool
  // none | awaiting (checkpoint committed, RPC not yet called) | sent
  var inflight: str
  // Ghost chain.
  var sent: Set[int]
  var minedHash: int
  var minedOk: bool
  var deep: bool
  // Ghost history.
  var checkpointed: bool
  var released: str
  var regressed: bool
  var unstagedEver: bool
  var relabeled: bool
  // Payload carries lifecycleOriginStatus = "signed" (set by /replace).
  var originSigned: bool
  var lastOutcome: str

  def held: bool = HELD.contains(status)

  // Write a new status/env/hash and record a regression (FINDING S1, S4, S5).
  def regresses(s2: str, e2: str, h2: int): bool =
    (statusRank(s2) < statusRank(status))
    or (statusRank(status) == 4 and s2 != status)
    or (envRank(e2) < envRank(env))
    or (h2 < hash)

  // Shared guards, so rejection witnesses check the same predicate the
  // transition uses.
  def checkpointFailEnabled: bool = status == "approved" and inflight == "none"
  def respondNext(k: str): str = if (k == "accepted") "broadcast" else "outcome_unknown"
  def respondEnabled(k: str, late: bool): bool = {
    val ok =
      if (k == "accepted") inflight == "sent"
      else if (k == "lost") inflight == "sent"
      else inflight == "awaiting"
    ok and (if (late) true else not(regresses(respondNext(k), "pending", 1)))
  }
  def replaceEnabled(fromSigned: bool): bool =
    status == (if (fromSigned) "signed" else "broadcast") and hash != 2

  action init = all {
    status' = "none",
    hash' = 0,
    env' = "none",
    redisCharges' = 0,
    redisMarker' = false,
    inflight' = "none",
    sent' = Set(),
    minedHash' = 0,
    minedOk' = false,
    deep' = false,
    checkpointed' = false,
    released' = "none",
    regressed' = false,
    unstagedEver' = false,
    relabeled' = false,
    originSigned' = false,
    lastOutcome' = "init",
  }

  action unchangedChain = all { sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = deep }
  action unchangedRedis = all { redisCharges' = redisCharges, redisMarker' = redisMarker }
  action unchangedGhost = all {
    checkpointed' = checkpointed, released' = released, regressed' = regressed,
    unstagedEver' = unstagedEver, relabeled' = relabeled, originSigned' = originSigned,
  }

  // Direct /sign admission: approved anchor with the staged envelope.
  action admit = all {
    status == "none",
    status' = "approved", hash' = hash, env' = "pending", inflight' = inflight,
    unchangedRedis, unchangedChain, unchangedGhost,
    lastOutcome' = "admitted",
  }

  // Signed-only artifact: no envelope, no charge (shouldAccount=false).
  action admitSignedOnly = all {
    status == "none",
    status' = "signed", hash' = hash, env' = "none", inflight' = inflight,
    unchangedRedis, unchangedChain, unchangedGhost,
    lastOutcome' = "signed_only",
  }

  // Pre-RPC checkpoint: outcome_unknown + hash. The envelope stays pending.
  action checkpoint = all {
    status == "approved", inflight == "none", env == "pending",
    status' = "outcome_unknown", hash' = 1, env' = env, inflight' = "awaiting",
    unchangedRedis, unchangedChain,
    checkpointed' = true, released' = released, regressed' = regressed,
    unstagedEver' = unstagedEver, relabeled' = relabeled, originSigned' = originSigned,
    lastOutcome' = "checkpointed",
  }

  // The checkpoint write failed before any RPC: nonce released, the guarded
  // catch fails the approved row. Proof of no handoff: no hash was committed.
  action checkpointFail = all {
    checkpointFailEnabled,
    status' = "failed", hash' = hash, env' = env, inflight' = inflight,
    unchangedRedis, unchangedChain,
    checkpointed' = checkpointed, released' = "pre_checkpoint", regressed' = regressed,
    unstagedEver' = unstagedEver, relabeled' = relabeled, originSigned' = originSigned,
    lastOutcome' = "checkpoint_failed",
  }

  // The single mutating RPC hands the bytes over.
  action send = all {
    inflight == "awaiting",
    status' = status, hash' = hash, env' = env, inflight' = "sent",
    unchangedRedis,
    sent' = sent.union(Set(hash)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    unchangedGhost,
    lastOutcome' = "sent",
  }

  // RPC response and the route's terminal write. Both route writes rebuild
  // the payload from scratch (`stageNonSolanaAccountingEffects` on a fresh
  // `transactionActionPayload`, so the envelope is pending again) and write
  // the prepared hash, with no status predicate (routes/vault.ts:3256-3290,
  // :3394-3416). `late` allows the write after another writer advanced the
  // row (FINDING S1, S5, gapStep only).
  action respondImpl(k: str, late: bool): bool = {
    val nextStatus = respondNext(k)
    all {
      respondEnabled(k, late),
      status' = nextStatus, hash' = 1, env' = "pending", inflight' = "none",
      unchangedRedis, unchangedChain,
      checkpointed' = checkpointed, released' = released,
      regressed' = if (regresses(nextStatus, "pending", 1)) true else regressed,
      unstagedEver' = unstagedEver, relabeled' = relabeled, originSigned' = originSigned,
      lastOutcome' = if (k == "accepted") "accepted" else "outcome_unknown",
    }
  }

  action respond(k: str): bool = respondImpl(k, false)

  // completeNonSolanaAccountingEffects.
  action complete = {
    val eligible = ACCOUNTABLE.contains(status)
    val claim = eligible and env == "pending"
    all {
      status' = status, hash' = hash,
      env' = if (claim) "complete" else env,
      inflight' = inflight,
      redisCharges' = if (claim and not(redisMarker)) redisCharges + 1 else redisCharges,
      redisMarker' = if (claim) true else redisMarker,
      unchangedChain, unchangedGhost,
      lastOutcome' =
        if (not(eligible)) "not_accountable"
        else if (env == "none") "legacy_skip"
        else if (env == "complete") "already_complete"
        else if (redisMarker) "completed_marker_hit"
        else "completed",
    }
  }

  // Fault after the Redis spend write: the claim is released to pending.
  action crashAfterSpend = all {
    ACCOUNTABLE.contains(status), env == "pending",
    status' = status, hash' = hash, env' = "pending", inflight' = inflight,
    redisCharges' = if (redisMarker) redisCharges else redisCharges + 1,
    redisMarker' = true,
    unchangedChain, unchangedGhost,
    lastOutcome' = "fault_released",
  }

  // Chain: a sent hash mines (success or revert); later it gets deep.
  action mine(h: int, ok: bool): bool = all {
    sent.contains(h), minedHash == 0,
    status' = status, hash' = hash, env' = env, inflight' = inflight,
    unchangedRedis,
    sent' = sent, minedHash' = h, minedOk' = ok, deep' = false,
    unchangedGhost,
    lastOutcome' = "mined",
  }

  action bury = all {
    minedHash != 0, not(deep),
    status' = status, hash' = hash, env' = env, inflight' = inflight,
    unchangedRedis,
    sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = true,
    unchangedGhost,
    lastOutcome' = "buried",
  }

  // Receipt poller over the row's current hash.
  action poll = {
    val candidate = (status == "broadcast" or status == "outcome_unknown") and hash != 0
    val hasReceipt = candidate and minedHash == hash
    val finalize = hasReceipt and deep
    val promote = hasReceipt and not(deep) and status == "outcome_unknown"
    val nextStatus =
      if (finalize) (if (minedOk) "confirmed" else "failed")
      else if (promote) "broadcast"
      else status
    all {
      status' = nextStatus, hash' = hash, env' = env, inflight' = inflight,
      unchangedRedis, unchangedChain,
      checkpointed' = checkpointed,
      released' = if (finalize and not(minedOk)) "receipt_revert" else released,
      regressed' = regressed, unstagedEver' = unstagedEver, relabeled' = relabeled,
      originSigned' = originSigned,
      lastOutcome' =
        if (not(candidate)) "poll_skip"
        else if (finalize and minedOk) "poll_confirmed"
        else if (finalize) "poll_reverted"
        else if (promote) "poll_promoted"
        else "poll_no_receipt",
    }
  }

  // /replace from broadcast: new hash, payload snapshot (event key kept).
  // The replacement is reported sent by the caller.
  action replaceImpl(fromSigned: bool): bool = {
    all {
      replaceEnabled(fromSigned),
      status' = "broadcast", hash' = 2, env' = env, inflight' = inflight,
      unchangedRedis,
      sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
      checkpointed' = checkpointed, released' = released, regressed' = regressed,
      unstagedEver' = if (env == "none") true else unstagedEver,
      relabeled' = relabeled,
      originSigned' = if (fromSigned) true else originSigned,
      lastOutcome' = "replaced",
    }
  }

  action replace: bool = replaceImpl(false)

  // /lifecycle transaction.broadcasted from signed: stages the envelope, then
  // the route completes accounting in the same request (routes/vault.ts:7042).
  action operatorBroadcast = all {
    status == "signed",
    status' = "broadcast", hash' = 1, env' = "complete", inflight' = inflight,
    redisCharges' = if (redisMarker) redisCharges else redisCharges + 1,
    redisMarker' = true,
    sent' = sent.union(Set(1)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    unchangedGhost,
    lastOutcome' = "operator_broadcast",
  }

  // FINDING S3: operator relabels with no receipt evidence. /lifecycle first
  // completes accounting for accountable rows (routes/vault.ts:6845).
  action operatorRelabel(k: str): bool = {
    val ok =
      if (k == "failed") (status == "broadcast" or status == "outcome_unknown")
      else status == "broadcast"
    val claim = env == "pending"
    all {
      ok, if (k == "failed") not(originSigned) else true,
      status' = k, hash' = hash,
      env' = if (claim) "complete" else env,
      inflight' = inflight,
      redisCharges' = if (claim and not(redisMarker)) redisCharges + 1 else redisCharges,
      redisMarker' = if (claim) true else redisMarker,
      unchangedChain,
      checkpointed' = checkpointed,
      released' = if (k == "failed") "operator" else released,
      regressed' = regressed, unstagedEver' = unstagedEver, relabeled' = true,
      originSigned' = originSigned,
      lastOutcome' = if (k == "failed") "operator_failed" else "operator_confirmed",
    }
  }

  // FINDING S4 (model-only): a replace snapshot read while env was pending is
  // written after a concurrent completion.
  action staleReplace = all {
    status == "broadcast", hash != 2, env == "complete",
    status' = "broadcast", hash' = 2, env' = "pending", inflight' = inflight,
    unchangedRedis,
    sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    checkpointed' = checkpointed, released' = released, regressed' = true,
    unstagedEver' = unstagedEver, relabeled' = relabeled, originSigned' = originSigned,
    lastOutcome' = "stale_replaced",
  }

  // The poller reads a broadcast row whose hash has a deep receipt, then a
  // /replace commits a new hash before the poller's status/hash CAS. The CAS
  // loses; the row keeps the replacement hash. The mined predecessor is no
  // longer the row's hash, so no later poll can reconcile it (FINDING S6).
  action racedPoll = all {
    status == "broadcast", hash == 1, minedHash == 1, deep, replaceEnabled(false),
    status' = status, hash' = 2, env' = env, inflight' = inflight,
    unchangedRedis,
    sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    unchangedGhost,
    lastOutcome' = "poll_cas_lost",
  }

  action step = {
    nondet k = RESPONSES.oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    any {
      admit,
      admitSignedOnly,
      checkpoint,
      checkpointFail,
      send,
      respond(k),
      all { inflight == "none", complete },
      all { inflight == "none", crashAfterSpend },
      mine(h, ok),
      bury,
      poll,
      all { inflight == "none", replace },
      all { inflight == "none", racedPoll },
      operatorBroadcast,
    }
  }

  // Replay-focused schedule: one accepted or ambiguous send, then receipts,
  // replacement races and retries (`--step=raceStep`). Checked against `inv`.
  action raceStep = {
    nondet k = RESPONSES.oneOf()
    nondet ok = Set(true, false).oneOf()
    any {
      admit,
      checkpoint,
      send,
      respond(k),
      all { inflight == "none", complete },
      all { inflight == "none", crashAfterSpend },
      mine(1, ok),
      bury,
      poll,
      all { inflight == "none", racedPoll },
    }
  }

  // Current-code schedules: adds FINDING S1-S3 (`--step=gapStep`). Checked
  // against `invCurrentCode`.
  action gapStep = {
    nondet k = RESPONSES.oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    nondet r = Set("failed", "confirmed").oneOf()
    any {
      admit,
      admitSignedOnly,
      checkpoint,
      checkpointFail,
      send,
      respondImpl(k, true),
      complete,
      crashAfterSpend,
      mine(h, ok),
      bury,
      poll,
      replace,
      replaceImpl(true),
      racedPoll,
      operatorBroadcast,
      operatorRelabel(r),
    }
  }

  // --- Safety ---
  // One charge per obligation identity (the event key never changes).
  val noDoubleCharge = redisCharges <= 1
  // Only an accountable row is ever charged.
  val chargeOnlyAccountable = redisCharges > 0 implies (checkpointed or env != "none")
  // Capacity reopens only with evidence: before any hash was committed, or a
  // mined revert receipt for the exact hash.
  val noReopenWithoutProof =
    not(held) and status != "none"
      implies (released == "pre_checkpoint" or released == "receipt_revert")
  // An RPC ACK is never mined: confirmed needs a deep success receipt for the
  // row's current hash.
  val ackNeverMined = status == "confirmed" implies (minedHash == hash and minedOk and deep)
  // A replacement keeps the single accounting identity, and every accountable
  // row produced by a producer carries it.
  val chargeIdentity = ACCOUNTABLE.contains(status) implies env != "none"
  // Status and envelope never move backwards.
  val casMonotonic = not(regressed)

  val inv =
    noDoubleCharge
    and chargeOnlyAccountable
    and noReopenWithoutProof
    and ackNeverMined
    and chargeIdentity
    and casMonotonic

  // What the current code guarantees on every schedule (`gapStep`). Weaker
  // than `inv` exactly by FINDING S1-S3; the double-charge bound is unchanged.
  val invCurrentCode =
    noDoubleCharge
    and chargeOnlyAccountable
    and (relabeled or noReopenWithoutProof)
    and (relabeled or ackNeverMined)
    and (unstagedEver or chargeIdentity)
    and (regressed or relabeled or casMonotonic)

  // --- Reachability witnesses ---
  run acceptedConfirmedReachableTest = init
    .then(admit).then(checkpoint).expect(status == "outcome_unknown" and held and inv)
    .then(send).then(respond("accepted")).expect(status == "broadcast" and redisCharges == 0 and inv)
    .then(complete).expect(lastOutcome == "completed" and redisCharges == 1 and env == "complete" and inv)
    .then(mine(1, true)).then(poll).expect(status == "broadcast" and inv)
    .then(bury).then(poll).expect(lastOutcome == "poll_confirmed" and status == "confirmed" and inv)

  run ambiguousChargedReachableTest = init
    .then(admit).then(checkpoint)
    .then(respond("refused")).expect(status == "outcome_unknown" and inflight == "none" and inv)
    .then(complete).expect(lastOutcome == "completed" and redisCharges == 1 and held and inv)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and status == "outcome_unknown" and inv)

  run lostThenReceiptReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("lost"))
    .then(mine(1, true)).then(poll).expect(lastOutcome == "poll_promoted" and status == "broadcast" and inv)
    .then(bury).then(poll).expect(status == "confirmed" and inv)

  run revertReleasesWithEvidenceReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(complete)
    .then(mine(1, false)).then(bury).then(poll)
    .expect(lastOutcome == "poll_reverted" and status == "failed" and released == "receipt_revert" and redisCharges == 1 and inv)

  run faultRetryReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted"))
    .then(crashAfterSpend).expect(env == "pending" and redisCharges == 1 and inv)
    .then(complete).expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and env == "complete" and inv)

  run replaceReachableTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(complete)
    .then(replace).expect(hash == 2 and env == "complete" and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)
    .then(mine(2, true)).then(bury).then(poll).expect(status == "confirmed" and inv)

  run signedOperatorBroadcastReachableTest = init
    .then(admitSignedOnly).expect(status == "signed" and env == "none" and inv)
    .then(complete).expect(lastOutcome == "not_accountable" and redisCharges == 0 and inv)
    .then(operatorBroadcast).expect(env == "complete" and redisCharges == 1 and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)

  run checkpointFailReachableTest = init
    .then(admit).then(checkpointFail)
    .expect(status == "failed" and released == "pre_checkpoint" and redisCharges == 0 and inv)

  // --- Adversarial rejection witnesses ---
  // Double charge: replay, fault retry and replacement all hit one identity.
  run doubleChargeRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("lost"))
    .then(crashAfterSpend).then(crashAfterSpend).expect(redisCharges == 1 and inv)
    .then(complete).then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)

  // Reopen without proof: a missing receipt never fails an ambiguous row, and
  // the guarded catch cannot fail a checkpointed row.
  run reopenWithoutProofRejectTest = init
    .then(admit).then(checkpoint).then(respond("refused")).then(poll).then(poll)
    .expect(status == "outcome_unknown" and held and inv)
    .expect(not(checkpointFailEnabled) and not(respondEnabled("refused", false)))

  // ACK treated as mined: an accepted RPC is broadcast, a shallow receipt is
  // not final, and a receipt for another hash is not evidence.
  run ackAsMinedRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted"))
    .then(poll).expect(status == "broadcast" and inv)
    .then(mine(1, true)).then(poll).expect(status == "broadcast" and inv)
    .then(replace).then(bury).then(poll).expect(lastOutcome == "poll_no_receipt" and status == "broadcast" and inv)

  // Replacement double charge: the replacement reuses the event key.
  run replacementDoubleChargeRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted"))
    .then(crashAfterSpend).then(replace).then(complete)
    .expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and inv)

  // Stale CAS: a replace is refused once the row is no longer broadcast, and a
  // response for a row the poller finalized is refused on `step`.
  run staleCasRejectTest = init
    .then(admit).then(checkpoint).then(send)
    .then(mine(1, true)).then(bury).then(poll).expect(status == "confirmed" and inv)
    .expect(not(respondEnabled("accepted", false)) and not(replaceEnabled(false)))

  // --- Divergence witnesses (current code, FINDING S1-S4) ---
  run lateFinalizeGapTest = init
    .then(admit).then(checkpoint).then(send)
    .then(mine(1, true)).then(bury).then(poll).expect(status == "confirmed")
    .then(respondImpl("accepted", true))
    .expect(status == "broadcast" and regressed and not(inv) and invCurrentCode)

  run replaceSignedGapTest = init
    .then(admitSignedOnly).then(replaceImpl(true))
    .expect(status == "broadcast" and env == "none" and not(inv) and invCurrentCode)
    .then(complete).expect(lastOutcome == "legacy_skip" and redisCharges == 0 and invCurrentCode)

  run operatorFailGapTest = init
    .then(admit).then(checkpoint).then(respond("refused"))
    .then(operatorRelabel("failed"))
    .expect(status == "failed" and released == "operator" and not(inv) and invCurrentCode)

  run operatorConfirmGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted"))
    .then(operatorRelabel("confirmed"))
    .expect(status == "confirmed" and minedHash == 0 and not(inv) and invCurrentCode)

  run staleReplaceGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(complete)
    .then(staleReplace).expect(env == "pending" and not(inv) and noDoubleCharge)
    .then(complete).expect(lastOutcome == "completed_marker_hit" and redisCharges == 1)

  run lateCompleteResetGapTest = init
    .then(admit).then(checkpoint).then(send).then(complete)
    .expect(env == "complete" and redisCharges == 1)
    .then(respondImpl("accepted", true))
    .expect(env == "pending" and regressed and not(inv) and invCurrentCode)
    .then(complete).expect(lastOutcome == "completed_marker_hit" and redisCharges == 1 and invCurrentCode)

  run racedPollStuckGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(complete)
    .then(mine(1, true)).then(bury)
    .then(racedPoll).expect(lastOutcome == "poll_cas_lost" and hash == 2 and inv)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and status == "broadcast" and inv)
}
