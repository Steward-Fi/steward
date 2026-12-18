// drift_reviewed_s3b_poller: last covered poller or tenant-context change: slice 3b total: per-row units, outbox before audit, monotonic cursor, deferred tenant-context side effects; status/hash CAS, live JSONB merge, hash binding, depth and promote unchanged (DRIFT.md slice 3b poller section)
// covered_files: packages/api/src/services/vault-accounting-effects.ts, packages/api/src/routes/vault.ts, packages/vault/src/vault.ts, packages/vault/src/local-evm-broadcast.ts, packages/api/src/services/transaction-receipt-poller.ts, packages/redis/src/spend-tracker.ts, packages/redis/src/aggregation-tracker.ts, packages/api/src/middleware/redis-enforcement.ts, packages/api/src/middleware/redis.ts, packages/api/src/services/context.ts, packages/api/src/services/tenant-job.ts, packages/api/src/services/execution-authorization.ts, packages/api/src/app.ts, packages/db/src/client.ts, packages/db/src/tenant-rls-context.ts
// last_checked_sha: 61bca96d3c
// drift_reviewed: S1 guards linked transactions only; direct legacy /sign produces unlinked rows. Status/hash CAS and accounting unchanged.
// drift_reviewed: app.ts maps revocation outages to 503; context.ts rethrows RevocationUnavailableError. No spend-recovery transition or transaction scoping changed.
// drift_reviewed: s3b routes/vault.ts typed WebhookConfigBusyError import + busy return in the Solana-only completeSolanaRecoveryEffects; non-Solana /sign, accounting, /lifecycle and /replace paths unchanged (slice 3b review)
// drift_reviewed: locked lifecycle preflight rejects confirmed and hash-conflicting failures before accounting; see DRIFT.md.
//
// Protocol: non-Solana spend recovery for ONE direct EVM `/sign` broadcast row
// (local EVM signer, no venue), at last_checked_sha plus the lifecycle guards above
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
//   `priv`; a rollback discards it together with the row IDENTITY.
// - Redis writes from `complete` inside the request are NOT rolled back.
//
// Attempt identity (review r2 finding 2, FINDING S7)
// - Every admission mints a fresh transaction id (`routes/vault.ts:3134`,
//   `crypto.randomUUID()`); the accounting event key is `vault:<txId>`
//   (`vault-accounting-effects.ts:38,51`). `txId` counts admissions; the
//   Redis marker/charge, the prepared hash and the chain ghosts below belong
//   to the CURRENT id only.
// - A rollback removes the anchor and the execution-authorization nonce that
//   backs the idempotency lookup (`routes/vault.ts:2818-2854`, minted and
//   consumed on the request handle, `execution-authorization.ts:160-163,
//   196-213,227-243`). Nothing of the attempt survives in PostgreSQL, so the
//   same request can be admitted again under a NEW id with fresh evidence.
// - What does survive is outside PostgreSQL: bytes already handed to the RPC
//   (`lostSent`) and the Redis debit and marker of the rolled-back id
//   (`orphanDebits`). Both are ledger entries with no row. No invariant
//   refers to a row surviving a rollback.
// - Scope bound: at most MAX_ATTEMPTS admissions per trace.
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
//   (replay `routes/vault.ts:2861`, lifecycle `:7111`, `:7331`) on the
//   committed row (`vault-accounting-effects.ts:66-188`). crashAfterSpend: the
//   injected fault after the spend write releases the claim to pending.
// - poll: receipt poller on the committed row (`transaction-receipt-poller.ts`
//   no receipt :524, hash binding :539, depth :563, promote :570, finalize via
//   live merge and status/hash CAS). racedPoll: /replace commits between the
//   poller's candidate SELECT (:630) and its CAS (FINDING S6).
// - replace: /replace on committed broadcast (`routes/vault.ts:7424-7561`),
//   payload derived from the live locked row (S4 fixed at this sha).
// - operatorBroadcast: /lifecycle `transaction.broadcasted` from signed stages
//   from the live row (`routes/vault.ts:7206`) and completes (`:7331`).
// - operatorRelabel: /lifecycle `transaction.failed` / `transaction.confirmed`
//   in handler order (review r2 finding 1):
//   1. signed-origin guard (`routes/vault.ts:7075-7089`): a failure relabel of
//      a `signed` row or a row stamped `lifecycleOriginStatus=signed` (written
//      by /replace from signed, `:7546-7549`) is refused with 409, before any
//      accounting.
//   2. failure from confirmed or with a conflicting supplied hash is a
//      409 before accounting, audit or mutation (`:7095-7103`).
//   3. mandatory accounting completion (`:7105-7114`) for broadcast,
//      confirmed and outcome_unknown rows. A false return is a 503 with no
//      relabel (`operatorRelabelBlocked`).
//   4. confirmation only from broadcast (`:7129-7134`, 409 AFTER step 3).
//   5. authorization audit, then status/hash CAS (`:7265-7316`).
//
// `inv` holds on `step` and `raceStep`. `gapStep` adds the current-code
// divergences and is checked against `invCurrentCode`, which is `inv` with one
// narrow, named exemption per divergence. `driftStep` is the replayed subset
// of `gapStep` (S2, S3, S7 on the real handlers; no latent S1/S5 ordering) and
// `readmitStep` is its S7 / lifecycle-ordering subset.
// See DRIFT.md for S1-S7.
module spend_recovery {
  // `signedOrigin` is the payload stamp `lifecycleOriginStatus == "signed"`.
  type Row = { status: str, hash: int, env: str, signedOrigin: bool }

  pure val NONE: Row = { status: "none", hash: 0, env: "none", signedOrigin: false }
  pure val HELD = Set("approved", "signed", "outcome_unknown", "broadcast", "confirmed")
  pure val ACCOUNTABLE = Set("outcome_unknown", "broadcast", "confirmed")
  pure val RESPONSES = Set("accepted", "lost", "refused")
  pure val MAX_ATTEMPTS = 3
  // An id no admission ever mints (used by a forged write only).
  pure val FOREIGN_ID = 99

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
  // Current transaction id: the number of admissions so far (0 before the
  // first). Everything below up to `deep` is evidence for THIS id only.
  var txId: int
  var redisCharges: int
  var redisMarker: bool
  // none | awaiting (checkpoint written, RPC not called) | sent
  var inflight: str
  // Ghost chain for the current id's hashes.
  var sent: Set[int]
  var minedHash: int
  var minedOk: bool
  var deep: bool
  // Ledger entries with no row: ids whose request rolled back.
  // `rolledBack`: every id discarded by a rollback write.
  // `lostSent`: rolled-back ids whose bytes had been handed to the RPC.
  // `orphanDebits`: rolled-back ids whose Redis debit and marker remain.
  var rolledBack: Set[int]
  var lostSent: Set[int]
  var orphanDebits: Set[int]
  // Per-step ghosts (reset every step): the committed row before this step,
  // the write label, the charge delta and the row it was charged against.
  var prevRow: Row
  var prevPriv: Row
  var writeKind: str
  var chargedNow: bool
  var chargedRow: Row
  // The committed confirmed status came from an operator relabel (S3) and
  // has not changed since.
  var labeledConfirm: bool
  // The committed row is the unstaged lineage created by a replacement from
  // signed (S2) and no other writer has rewritten it since.
  var s2Lineage: bool
  var released: str
  var lastOutcome: str

  // --- Shared guards (used by transitions and rejection witnesses) ---
  def respondNext(k: str): str = if (k == "accepted") "broadcast" else "outcome_unknown"
  def respondEnabled(k: str): bool =
    reqOpen
    and (if (k == "refused") inflight == "awaiting" else inflight == "sent")
  def checkpointFailEnabled: bool = reqOpen and priv.status == "approved" and inflight == "none"
  def replaceEnabled: bool = not(reqOpen) and row.status == "broadcast" and row.hash == 1
  def admitEnabled: bool = row.status == "none" and not(reqOpen) and txId < MAX_ATTEMPTS
  // /lifecycle signed-origin guard (`routes/vault.ts:7075-7089`).
  def signedOriginRow: bool = row.status == "signed" or row.signedOrigin

  // Effect of one accounting run on a row, as `complete` decides it.
  pure def claimable(r: Row): bool = ACCOUNTABLE.contains(r.status) and r.env == "pending"

  val totalDebits = redisCharges + orphanDebits.size()

  action init = all {
    row' = NONE, priv' = NONE, reqOpen' = false, txId' = 0,
    redisCharges' = 0, redisMarker' = false, inflight' = "none",
    sent' = Set(), minedHash' = 0, minedOk' = false, deep' = false,
    rolledBack' = Set(), lostSent' = Set(), orphanDebits' = Set(),
    prevRow' = NONE, prevPriv' = NONE, writeKind' = "init", chargedNow' = false, chargedRow' = NONE,
    released' = "none", labeledConfirm' = false, s2Lineage' = false, lastOutcome' = "init",
  }

  action keepChain = all { sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = deep }
  action noCharge = all {
    redisCharges' = redisCharges, redisMarker' = redisMarker,
    chargedNow' = false, chargedRow' = NONE,
  }
  action stepGhost(kind: str): bool = all { prevRow' = row, prevPriv' = priv, writeKind' = kind }
  // Identity, rollback ledger and the sticky ghosts. Only admission changes
  // the id and only a rollback changes the ledger.
  action keepLedger = all {
    txId' = txId, rolledBack' = rolledBack, lostSent' = lostSent, orphanDebits' = orphanDebits,
  }
  action other(lc: bool, rel: str, s2: bool): bool = all {
    keepLedger, labeledConfirm' = lc, released' = rel, s2Lineage' = s2,
  }
  action keepOther = other(labeledConfirm, released, s2Lineage)

  // Charge against row `r` if claimable. Redis NX dedups on the marker of
  // the current id.
  action chargeAgainst(r: Row): bool = all {
    redisCharges' = if (claimable(r) and not(redisMarker)) redisCharges + 1 else redisCharges,
    redisMarker' = if (claimable(r)) true else redisMarker,
    chargedNow' = if (claimable(r)) not(redisMarker) else false,
    chargedRow' = r,
  }

  // --- Request-private /sign path ---
  // Admission mints a FRESH id (`routes/vault.ts:3134`). After a rollback the
  // previous id is gone from PostgreSQL, so this is also the readmission.
  action admitImpl(signedOnly: bool): bool = all {
    admitEnabled,
    row' = row,
    priv' = if (signedOnly) { status: "signed", hash: 0, env: "none", signedOrigin: false }
            else { status: "approved", hash: 0, env: "pending", signedOrigin: false },
    reqOpen' = true, inflight' = "none",
    txId' = txId + 1, rolledBack' = rolledBack, lostSent' = lostSent, orphanDebits' = orphanDebits,
    noCharge, keepChain, stepGhost("admit"),
    labeledConfirm' = labeledConfirm, released' = released, s2Lineage' = s2Lineage,
    lastOutcome' = if (signedOnly) "signed_only" else "admitted",
  }
  action admit: bool = admitImpl(false)
  action admitSignedOnly: bool = admitImpl(true)

  action checkpoint = all {
    reqOpen, priv.status == "approved", inflight == "none",
    row' = row, priv' = { ...priv, status: "outcome_unknown", hash: 1 },
    reqOpen' = true, inflight' = "awaiting",
    noCharge, keepChain, stepGhost("private"), keepOther,
    lastOutcome' = "checkpointed",
  }

  // Checkpoint write failed before any RPC: the route catch fails the
  // approved row in the request, which then commits.
  action checkpointFail = all {
    checkpointFailEnabled,
    row' = { ...priv, status: "failed" }, priv' = NONE,
    reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("commit"),
    other(labeledConfirm, "pre_checkpoint", s2Lineage),
    lastOutcome' = "checkpoint_failed",
  }

  action send = all {
    reqOpen, inflight == "awaiting",
    row' = row, priv' = priv, reqOpen' = true, inflight' = "sent",
    noCharge,
    sent' = sent.union(Set(1)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    stepGhost("private"), keepOther,
    lastOutcome' = "sent",
  }

  // Route terminal write (request-private): rebuilt payload, prepared hash.
  action respond(k: str): bool = all {
    respondEnabled(k),
    row' = row,
    priv' = { status: respondNext(k), hash: 1, env: "pending", signedOrigin: false },
    reqOpen' = true, inflight' = "none",
    noCharge, keepChain, stepGhost("private"), keepOther,
    lastOutcome' = if (k == "accepted") "accepted" else if (k == "lost") "outcome_unknown_lost" else "outcome_unknown_refused",
  }

  // The route's own accounting call reads the request-private row. A commit
  // without this step abstracts a pre-debit accounting outage (the 503
  // path), not the normal success path.
  action completeInRequest = all {
    reqOpen, inflight == "none", ACCOUNTABLE.contains(priv.status),
    row' = row,
    priv' = if (claimable(priv)) { ...priv, env: "complete" } else priv,
    reqOpen' = true, inflight' = "none",
    chargeAgainst(priv), keepChain, stepGhost("private"), keepOther,
    lastOutcome' = if (claimable(priv)) "completed_in_request" else "already_complete",
  }

  // Commit the request. The terminal write has no status predicate (S1), so
  // in `step`/`raceStep` no other writer can have changed the committed row
  // since the request started (the row is invisible until now).
  action commit = all {
    reqOpen, inflight == "none", priv.status != "approved", row.status == "none",
    row' = priv, priv' = NONE, reqOpen' = false, inflight' = "none",
    noCharge, keepChain, stepGhost("commit"),
    other(false, released, s2Lineage),
    lastOutcome' = "committed",
  }

  // End of a request transaction that never commits. PostgreSQL forgets the
  // anchor, checkpoint, terminal write and idempotency nonce, so the row
  // identity is DISCARDED: the current id's Redis and chain evidence leaves
  // the live variables and, where it has an external effect, stays in the
  // ledger (`lostSent`, `orphanDebits`). The next admission starts clean.
  action rollbackImpl(kind: str, outcome: str): bool = all {
    reqOpen, row.status == "none",
    row' = row, priv' = NONE, reqOpen' = false, inflight' = "none",
    redisCharges' = 0, redisMarker' = false, chargedNow' = false, chargedRow' = NONE,
    sent' = Set(), minedHash' = 0, minedOk' = false, deep' = false,
    txId' = txId,
    rolledBack' = rolledBack.union(Set(txId)),
    lostSent' = if (sent.contains(1)) lostSent.union(Set(txId)) else lostSent,
    orphanDebits' = if (redisMarker) orphanDebits.union(Set(txId)) else orphanDebits,
    stepGhost(kind),
    labeledConfirm' = labeledConfirm, released' = released, s2Lineage' = s2Lineage,
    lastOutcome' = outcome,
  }

  // Rollback with no external effect (a pre-RPC error that is not caught):
  // nothing was handed off and Redis was not debited.
  action rollbackBeforeSend = all {
    not(sent.contains(1)), not(redisMarker),
    rollbackImpl("rollback", "rolled_back"),
  }

  // FINDING S7 (gapStep, driftStep): the request rolls back AFTER the bytes
  // were handed off (process or DB-session failure before PostgreSQL
  // receives COMMIT). With `completeInRequest` before it this is the window
  // after RPC acceptance and the Redis debit
  // (`vault-accounting-effects.ts:131-170`): the anchor and the idempotency
  // record are lost, the debit is kept. Without it the crash is earlier and
  // leaves neither row nor debit, only the handed-off bytes.
  action rollbackAfterSend = all {
    sent.contains(1),
    rollbackImpl("rollback_lost", "rolled_back_after_send"),
  }

  // FINDING S7, unsent variant: the RPC refused the bytes, the request still
  // debited Redis for the outcome_unknown row, then rolled back.
  action rollbackAfterDebit = all {
    not(sent.contains(1)), redisMarker,
    rollbackImpl("rollback_lost", "rolled_back_after_debit"),
  }

  // --- Other writers on the committed row ---
  // Runs in another request on the committed row, so it may interleave with
  // an open /sign request (it cannot see that request's private row).
  action complete = all {
    row' = if (claimable(row)) { ...row, env: "complete" } else row,
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    chargeAgainst(row), keepChain, stepGhost("complete"), keepOther,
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
    chargeAgainst(row), keepChain, stepGhost("complete"), keepOther,
    lastOutcome' = "fault_released",
  }

  action mine(h: int, ok: bool): bool = all {
    sent.contains(h), minedHash == 0,
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, stepGhost("chain"),
    sent' = sent, minedHash' = h, minedOk' = ok, deep' = false,
    keepOther,
    lastOutcome' = "mined",
  }

  action bury = all {
    minedHash != 0, not(deep),
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, stepGhost("chain"),
    sent' = sent, minedHash' = minedHash, minedOk' = minedOk, deep' = true,
    keepOther,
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
      other(labeledConfirm, if (finalize and not(minedOk)) "receipt_revert" else released, s2Lineage),
      lastOutcome' =
        if (not(candidate)) "poll_skip"
        else if (finalize and minedOk) "poll_confirmed"
        else if (finalize) "poll_reverted"
        else if (promote) "poll_promoted"
        else if (hasReceipt) "poll_shallow_broadcast"
        else "poll_no_receipt",
    }
  }

  // /replace: new hash from the live locked row (S4 fixed). It stamps
  // `lifecycleOriginStatus` with the source status if not already set
  // (`routes/vault.ts:7546-7549`), so a replacement from signed marks the
  // row signed-origin. From signed it stages no envelope (FINDING S2) and is
  // the ONLY writer that starts the unstaged lineage.
  action replaceImpl(fromSigned: bool): bool = all {
    not(reqOpen),
    if (fromSigned) row.status == "signed" else replaceEnabled,
    row' = { ...row, status: "broadcast", hash: 2, signedOrigin: row.signedOrigin or fromSigned },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge,
    sent' = sent.union(Set(2)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
    stepGhost(if (fromSigned) "replace_signed" else "replace"),
    other(labeledConfirm, released, if (fromSigned) true else s2Lineage),
    lastOutcome' = if (fromSigned) "replaced_signed" else "replaced",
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
    stepGhost("replace"), keepOther,
    lastOutcome' = "poll_cas_lost",
  }

  // /lifecycle broadcasted from signed: stages from the live row, completes.
  // Non-Solana `broadcasted` does not stamp the origin.
  action operatorBroadcast = all {
    not(reqOpen), row.status == "signed",
    val staged = { ...row, status: "broadcast", hash: 1, env: "pending" }
    all {
      row' = { ...staged, env: "complete" },
      priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
      chargeAgainst(staged),
      sent' = sent.union(Set(1)), minedHash' = minedHash, minedOk' = minedOk, deep' = deep,
      stepGhost("operator_broadcast"), keepOther,
      lastOutcome' = "operator_broadcast",
    },
  }

  // /lifecycle `transaction.failed` / `transaction.confirmed`, in handler
  // order (see the header). FINDING S3: the write needs no receipt.
  // - early refusal: 409 before accounting or either lifecycle audit.
  // - suppliedHash: 0 omits the hash. Exercise both hash identities on
  //   failures of rows with a known hash; confirmation is sent without one.
  // - otherwise the accounting completion runs FIRST and here succeeds: a
  //   pending envelope is completed and Redis is debited (or the marker
  //   hits). A legacy or complete row passes without a debit.
  // - rejectSource: confirmed from a non-broadcast row is a 409, but only
  //   after the completion above already took effect.
  // - noop: failed on an already failed row writes the same status (200).
  action operatorRelabel(k: str, suppliedHash: int): bool = {
    val failure = k == "failed"
    val rejectSigned = failure and signedOriginRow
    val rejectConfirmed = failure and row.status == "confirmed"
    val rejectHash = failure and suppliedHash != 0 and row.hash != 0 and suppliedHash != row.hash
    val early = rejectSigned or rejectConfirmed or rejectHash
    val rejectSource = k == "confirmed" and row.status != "broadcast"
    val noop = failure and row.status == "failed"
    val written = not(early) and not(rejectSource) and not(noop)
    val accounted = if (not(early) and claimable(row)) { ...row, env: "complete" } else row
    all {
      not(reqOpen), row.status != "none",
      suppliedHash == 0 or (failure and row.hash != 0),
      row' = if (written) { ...accounted, status: k } else accounted,
      priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
      if (early) noCharge else chargeAgainst(row),
      keepChain,
      stepGhost(
        if (early or rejectSource) "operator_rejected"
        else if (noop) "operator_failed_noop"
        else if (k == "failed") "operator_failed"
        else "operator_confirmed"
      ),
      other(
        if (written) k == "confirmed" else labeledConfirm,
        if (written and k == "failed") "operator" else released,
        s2Lineage
      ),
      lastOutcome' =
        if (rejectSigned) "operator_failed_signed_origin"
        else if (rejectConfirmed) "operator_failed_confirmed"
        else if (rejectHash) "operator_failed_hash_conflict"
        else if (rejectSource) "operator_confirm_rejected"
        else if (noop) "operator_failed_noop"
        else if (k == "failed") "operator_failed"
        else "operator_confirmed",
    }
  }

  // The mandatory completion fails (injected fault after the spend write):
  // 503 and NO relabel (`routes/vault.ts:7111-7113`). The Redis debit stays.
  action operatorRelabelBlocked(k: str): bool = all {
    not(reqOpen), claimable(row), not(k == "failed" and (signedOriginRow or row.status == "confirmed")),
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    chargeAgainst(row), keepChain, stepGhost("complete"), keepOther,
    lastOutcome' = "operator_accounting_pending",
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
    other(false, released, false),
    lastOutcome' = "late_committed",
  }

  // Latent precondition for S1/S5: some producer commits the checkpoint
  // independently while its request stays open (not the case for direct /sign
  // at this sha). Publishes priv to row without closing the request.
  action independentCheckpoint = all {
    reqOpen, inflight == "awaiting", row.status == "none",
    row' = priv, priv' = priv, reqOpen' = true, inflight' = inflight,
    noCharge, keepChain, stepGhost("commit"), keepOther,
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
    nondet suppliedHash = Set(0, 1, 2).oneOf()
    any {
      admit, admitSignedOnly, checkpoint, checkpointFail, send, respond(k),
      completeInRequest, commit, rollbackBeforeSend, rollbackAfterSend, rollbackAfterDebit,
      independentCheckpoint, lateCommit,
      complete, crashAfterSpend, mine(h, ok), bury, poll, replace, racedPoll,
      replaceImpl(true), operatorBroadcast, operatorRelabel(r, if (r == "failed") suppliedHash else 0), operatorRelabelBlocked(r),
    }
  }

  // The divergences the code at this sha really exhibits on the mounted
  // handlers, without the latent S1/S5 precondition (`--step=driftStep`):
  // S2, S3 and S7. Replayed live and checked against `invCurrentCode`.
  action driftStep = {
    nondet k = RESPONSES.oneOf()
    nondet h = Set(1, 2).oneOf()
    nondet ok = Set(true, false).oneOf()
    nondet r = Set("failed", "confirmed").oneOf()
    nondet suppliedHash = Set(0, 1, 2).oneOf()
    any {
      admit, admitSignedOnly, checkpoint, send, respond(k),
      completeInRequest, commit, rollbackBeforeSend, rollbackAfterSend, rollbackAfterDebit,
      complete, mine(h, ok), bury, poll, replace,
      replaceImpl(true), operatorBroadcast, operatorRelabel(r, if (r == "failed") suppliedHash else 0), operatorRelabelBlocked(r),
    }
  }

  // Replay-focused S7 and lifecycle-ordering schedule
  // (`--step=readmitStep`): a subset of `driftStep` biased to rollback after
  // handoff or debit, readmission under a fresh id and the blocked relabel.
  action readmitStep = {
    nondet k = RESPONSES.oneOf()
    nondet ok = Set(true, false).oneOf()
    nondet r = Set("failed", "confirmed").oneOf()
    nondet suppliedHash = Set(0, 1, 2).oneOf()
    any {
      admit, checkpoint, send, respond(k), completeInRequest, commit,
      rollbackAfterSend, rollbackAfterDebit,
      mine(1, ok), bury, poll, operatorRelabel(r, if (r == "failed") suppliedHash else 0), operatorRelabelBlocked(r),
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
  // Bytes handed to the RPC always keep a row (S7 breaks this). Stated on
  // the ledger, not on a surviving row.
  val sentRowDurable = lostSent == Set()
  // A Redis debit always keeps a row (S7 breaks this).
  val debitHasRow = orphanDebits == Set()
  // An operator relabel is written only after the accounting completion, so
  // it never leaves a pending envelope behind.
  val relabelAccounted =
    (writeKind == "operator_failed" or writeKind == "operator_confirmed") implies row.env != "pending"
  // An early failure refusal never reaches accounting or the authorized
  // write. The adapter checks lifecycle audit absence on the live handler.
  val failureRefusalInert =
    Set("operator_failed_signed_origin", "operator_failed_confirmed", "operator_failed_hash_conflict")
      .contains(lastOutcome) implies and {
        row == prevRow, writeKind == "operator_rejected", not(chargedNow), chargedRow == NONE,
      }
  // A rolled-back id is never live again, and an admission starts with no
  // Redis or chain evidence. Never exempted.
  val freshIdentity = and {
    rolledBack.contains(txId) implies (not(reqOpen) and row == NONE),
    writeKind == "admit" implies and {
      not(rolledBack.contains(txId)),
      redisCharges == 0, not(redisMarker), sent == Set(), minedHash == 0,
    },
  }

  // `inv` with a switch per named exemption. `inv` passes false for all.
  def invWith(
    eS1S5: bool, eS2: bool, eS3Fail: bool, eS3Confirm: bool, eS7: bool
  ): bool = and {
    noDoubleCharge,
    chargeEligible,
    noReopenWithoutProof or eS3Fail,
    ackNeverMined or eS3Confirm,
    chargeIdentity or eS2,
    casMonotonic or eS1S5,
    sentRowDurable or eS7,
    debitHasRow or eS7,
    relabelAccounted, failureRefusalInert,
    freshIdentity,
  }

  val inv = invWith(false, false, false, false, false)

  // --- Narrow exemptions, one per divergence ---
  // S1 / S5: only the request's late commit may regress, and only by
  // writing exactly its own request-private row with the prepared hash
  // (`prevPriv` is the private row it published).
  def s1s5Exempt: bool =
    writeKind == "late_commit" and row == prevPriv and row.hash == 1
  // S2: only the lineage started by a replacement from signed, while no
  // other writer has rewritten it: accountable, no envelope, the
  // replacement hash and the signed-origin stamp that write leaves.
  def s2Exempt: bool =
    s2Lineage and ACCOUNTABLE.contains(row.status) and row.env == "none" and row.hash == 2
    and row.signedOrigin
  // S3 after the mandatory completion and the signed-origin guard. What
  // stays divergent is the evidence-free STATUS only:
  // - failed with no receipt, never on a signed-origin row, never with a
  //   pending envelope;
  def s3FailExempt: bool =
    released == "operator" and row.status == "failed" and not(row.signedOrigin)
    and row.env != "pending"
  // - confirmed with no receipt, as the label it wrote, never pending;
  def s3ConfirmExempt: bool =
    row.status == "confirmed" and labeledConfirm and row.env != "pending"
  // S7: only ids discarded by a rollback write may be in the ledger.
  def s7Exempt: bool = lostSent.subseteq(rolledBack) and orphanDebits.subseteq(rolledBack)

  val invCurrentCode =
    invWith(s1s5Exempt, s2Exempt, s3FailExempt, s3ConfirmExempt, s7Exempt)

  // Each exemption is load-bearing: dropping it makes the matching gap
  // witness violate (asserted in `exemptionsLoadBearingTest`).
  val invNoS1S5Exempt =
    invWith(false, s2Exempt, s3FailExempt, s3ConfirmExempt, s7Exempt)
  val invNoS2Exempt =
    invWith(s1s5Exempt, false, s3FailExempt, s3ConfirmExempt, s7Exempt)
  val invNoS3FailExempt =
    invWith(s1s5Exempt, s2Exempt, false, s3ConfirmExempt, s7Exempt)
  val invNoS3ConfirmExempt =
    invWith(s1s5Exempt, s2Exempt, s3FailExempt, false, s7Exempt)
  val invNoS7Exempt =
    invWith(s1s5Exempt, s2Exempt, s3FailExempt, s3ConfirmExempt, false)

  // Unsupported writes (in no schedule). Used only by the tests that show a
  // permitted divergence does not excuse an unrelated violation.
  action forgeRelease = all {
    not(reqOpen), HELD.contains(row.status),
    row' = { ...row, status: "failed" },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    other(false, "forged", false),
    lastOutcome' = "forged_release",
  }
  action forgeRegress = all {
    not(reqOpen), row.status == "broadcast",
    row' = { ...row, status: "outcome_unknown" },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    other(labeledConfirm, released, false),
    lastOutcome' = "forged_regress",
  }
  // A debit against a row the worker would not charge.
  action forgeCharge = all {
    not(reqOpen), row.status != "none", not(claimable(row)),
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    redisCharges' = redisCharges + 1, redisMarker' = true,
    chargedNow' = true, chargedRow' = row,
    keepChain, stepGhost("forged"), keepOther,
    lastOutcome' = "forged_charge",
  }
  // Review r2 finding 3: a non-replacement writer produces the S2 shape
  // (signed -> broadcast, replacement hash, no envelope, even the stamp).
  action forgeUnstaged = all {
    not(reqOpen), row.status == "signed",
    row' = { ...row, status: "broadcast", hash: 2, signedOrigin: true },
    priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    other(labeledConfirm, released, false),
    lastOutcome' = "forged_unstaged",
  }
  // A debit with no row under an id that no rollback discarded.
  action forgeOrphan = all {
    row' = row, priv' = priv, reqOpen' = reqOpen, inflight' = inflight,
    noCharge, keepChain, stepGhost("forged"),
    txId' = txId, rolledBack' = rolledBack, lostSent' = lostSent,
    orphanDebits' = orphanDebits.union(Set(FOREIGN_ID)),
    labeledConfirm' = labeledConfirm, released' = released, s2Lineage' = s2Lineage,
    lastOutcome' = "forged_orphan",
  }
  // Readmission that REUSES the rolled-back id and inherits its marker.
  action forgeReadmitReuse = all {
    not(reqOpen), row.status == "none", rolledBack.contains(txId),
    row' = row,
    priv' = { status: "approved", hash: 0, env: "pending", signedOrigin: false },
    reqOpen' = true, inflight' = "none",
    redisCharges' = if (orphanDebits.contains(txId)) 1 else 0,
    redisMarker' = orphanDebits.contains(txId),
    chargedNow' = false, chargedRow' = NONE,
    keepChain, stepGhost("admit"), keepOther,
    lastOutcome' = "forged_readmit_reuse",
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
    .then(replace).expect(row.hash == 2 and row.env == "complete" and not(row.signedOrigin) and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)
    .then(mine(2, true)).then(bury).then(poll).expect(row.status == "confirmed" and inv)

  run signedOperatorBroadcastReachableTest = init
    .then(admitSignedOnly).then(commit).expect(row.status == "signed" and row.env == "none" and inv)
    .then(complete).expect(lastOutcome == "not_accountable" and redisCharges == 0 and inv)
    .then(operatorBroadcast).expect(row.env == "complete" and redisCharges == 1 and not(row.signedOrigin) and inv)
    .then(complete).expect(lastOutcome == "already_complete" and redisCharges == 1 and inv)

  run checkpointFailReachableTest = init
    .then(admit).then(checkpointFail)
    .expect(row.status == "failed" and released == "pre_checkpoint" and redisCharges == 0 and inv)
    .expect(not(admitEnabled))

  // A clean rollback leaves no ledger entry, and the readmission is a new
  // id with its own evidence.
  run rollbackBeforeSendReachableTest = init
    .then(admit).expect(txId == 1 and inv)
    .then(checkpoint).then(rollbackBeforeSend)
    .expect(row == NONE and rolledBack == Set(1) and lostSent == Set() and orphanDebits == Set() and inv)
    .then(admit).expect(txId == 2 and sent == Set() and not(redisMarker) and inv)
    .then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .expect(lastOutcome == "completed_in_request" and redisCharges == 1 and inv)
    .then(commit).expect(row.status == "broadcast" and totalDebits == 1 and inv)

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
    .expect(not(respondEnabled("accepted")) and not(replaceEnabled) and not(admitEnabled))

  // /lifecycle refuses a failure relabel of a signed-origin row (409) before
  // any accounting: on a signed row, and on the row a replacement from
  // signed stamped. The same row still accepts the confirmed relabel.
  run signedOriginFailureRejectTest = init
    .then(admitSignedOnly).then(commit)
    .then(operatorRelabel("failed", 0))
    .expect(lastOutcome == "operator_failed_signed_origin" and row.status == "signed" and inv)
    .then(replaceImpl(true)).expect(row.signedOrigin and row.status == "broadcast" and invCurrentCode)
    .then(operatorRelabel("failed", 0))
    .expect(lastOutcome == "operator_failed_signed_origin" and row.status == "broadcast" and row.hash == 2
      and released == "none" and redisCharges == 0 and invCurrentCode)
    .then(operatorRelabel("confirmed", 0))
    .expect(lastOutcome == "operator_confirmed" and row.status == "confirmed" and row.env == "none"
      and redisCharges == 0 and invCurrentCode)

  // The mandatory completion gates the relabel: a failed completion is a
  // 503 with the debit kept and no relabel; a rejected confirmation has
  // still completed the accounting.
  run relabelCompletionOrderRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("lost")).then(commit)
    .then(operatorRelabelBlocked("failed"))
    .expect(lastOutcome == "operator_accounting_pending" and row.status == "outcome_unknown"
      and row.env == "pending" and redisCharges == 1 and inv)
    .then(operatorRelabel("confirmed", 0))
    .expect(lastOutcome == "operator_confirm_rejected" and row.status == "outcome_unknown"
      and row.env == "complete" and redisCharges == 1 and inv)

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
    .expect(row.status == "broadcast" and row.env == "none" and s2Lineage and not(inv) and invCurrentCode)
    .then(complete).expect(lastOutcome == "legacy_skip" and redisCharges == 0 and invCurrentCode)

  // S3: the pending row is completed and debited BEFORE the relabel; only
  // the evidence-free status remains divergent.
  run s3OperatorFailGapTest = init
    .then(admit).then(checkpoint).then(respond("refused")).then(commit)
    .expect(row.env == "pending" and redisCharges == 0 and inv)
    .then(operatorRelabel("failed", 0))
    .expect(lastOutcome == "operator_failed" and row.status == "failed" and released == "operator"
      and row.env == "complete" and redisCharges == 1 and redisMarker
      and relabelAccounted and not(noReopenWithoutProof) and not(inv) and invCurrentCode)

  run s3OperatorConfirmGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .expect(row.env == "pending" and redisCharges == 0 and inv)
    .then(operatorRelabel("confirmed", 0))
    .expect(lastOutcome == "operator_confirmed" and row.status == "confirmed" and minedHash == 0
      and row.env == "complete" and redisCharges == 1 and redisMarker
      and relabelAccounted and not(ackNeverMined) and not(inv) and invCurrentCode)

  // S3 fixed: a deep success cannot be relabeled, even if completion is
  // still pending. Confirmed takes precedence over a conflicting hash.
  run s3OperatorFlipConfirmedRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(mine(1, true)).then(bury).then(poll).expect(row.status == "confirmed" and inv)
    .then(operatorRelabel("failed", 0))
    .expect(lastOutcome == "operator_failed_confirmed" and row == prevRow and minedOk and deep
      and row.env == "pending" and redisCharges == 0 and casMonotonic and inv)
    .then(complete).then(operatorRelabel("failed", 2))
    .expect(lastOutcome == "operator_failed_confirmed" and row == prevRow
      and row.env == "complete" and redisCharges == 1 and inv)

  run s3FailureHashConflictRejectTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(operatorRelabel("failed", 2))
    .expect(lastOutcome == "operator_failed_hash_conflict" and row == prevRow and row.hash == 1
      and row.env == "pending" and redisCharges == 0 and inv)
    .then(replace).then(operatorRelabel("failed", 1))
    .expect(lastOutcome == "operator_failed_hash_conflict" and row == prevRow and row.hash == 2 and inv)
    .then(operatorRelabel("failed", 2))
    .expect(lastOutcome == "operator_failed" and row.status == "failed" and not(inv) and invCurrentCode)
    .then(operatorRelabel("failed", 0))
    .expect(lastOutcome == "operator_failed_noop" and row.status == "failed" and invCurrentCode)

  run s6RacedPollStuckGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest).then(commit)
    .then(mine(1, true)).then(bury)
    .then(racedPoll).expect(lastOutcome == "poll_cas_lost" and row.hash == 2 and inv)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "broadcast" and inv)

  // S7: RPC accepted, Redis debited, then the request never commits. No
  // row, the handed-off bytes and the debit remain as ledger entries.
  run s7RollbackAfterSendGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .expect(redisCharges == 1 and inv)
    .then(rollbackAfterSend)
    .expect(row == NONE and not(reqOpen) and lostSent == Set(1) and orphanDebits == Set(1)
      and redisCharges == 0 and not(redisMarker) and sent == Set() and totalDebits == 1
      and not(sentRowDurable) and not(debitHasRow) and not(inv) and invCurrentCode)

  // S7, earlier crash: handed off, no response processed, no debit.
  run s7RollbackInFlightGapTest = init
    .then(admit).then(checkpoint).then(send)
    .then(rollbackAfterSend)
    .expect(row == NONE and lostSent == Set(1) and orphanDebits == Set() and totalDebits == 0
      and not(inv) and invCurrentCode)

  // S7, unsent: refused by the RPC, debited as outcome_unknown, rolled back.
  run s7OrphanDebitUnsentGapTest = init
    .then(admit).then(checkpoint).then(respond("refused")).then(completeInRequest)
    .then(rollbackAfterDebit)
    .expect(row == NONE and lostSent == Set() and orphanDebits == Set(1) and totalDebits == 1
      and sentRowDurable and not(debitHasRow) and not(inv) and invCurrentCode)

  // S7 end to end (review r2 finding 2): rollback, then readmission of the
  // same request. The idempotency record went with the rollback, so the
  // readmission is a NEW id: it sends again, is charged again under its own
  // marker and commits, while the first attempt's debit and handed-off
  // bytes are still visible with no row. The new row confirms only on its
  // own receipt.
  run s7ReadmitFreshIdentityGapTest = init
    .then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .then(rollbackAfterSend).expect(orphanDebits == Set(1) and lostSent == Set(1) and invCurrentCode)
    .then(admit)
    .expect(txId == 2 and redisCharges == 0 and not(redisMarker) and sent == Set() and minedHash == 0
      and freshIdentity and invCurrentCode)
    .then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .expect(lastOutcome == "completed_in_request" and chargedNow and redisCharges == 1
      and orphanDebits == Set(1) and totalDebits == 2 and invCurrentCode)
    .then(commit)
    .expect(row.status == "broadcast" and row.env == "complete" and lostSent == Set(1)
      and orphanDebits == Set(1) and totalDebits == 2 and not(inv) and invCurrentCode)
    .then(poll).expect(lastOutcome == "poll_no_receipt" and row.status == "broadcast")
    .then(mine(1, true)).then(bury).then(poll)
    .expect(lastOutcome == "poll_confirmed" and row.status == "confirmed" and totalDebits == 2 and invCurrentCode)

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
    .then(init).then(admit).then(checkpoint).then(respond("refused")).then(commit).then(operatorRelabel("failed", 0))
    .expect(invCurrentCode and not(invNoS3FailExempt))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit).then(operatorRelabel("confirmed", 0))
    .expect(invCurrentCode and not(invNoS3ConfirmExempt))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(rollbackAfterSend)
    .expect(invCurrentCode and not(invNoS7Exempt))
    .then(init).then(admit).then(checkpoint).then(respond("refused")).then(completeInRequest).then(rollbackAfterDebit)
    .expect(invCurrentCode and not(invNoS7Exempt))

  // A permitted divergence does not excuse an unrelated violation. Every
  // forged write below is applied to the divergence state itself (the
  // `init` calls only separate the scenarios).
  run unrelatedViolationStillFailsRejectTest = init
    // S2 state, then an unsupported release / regression.
    .then(admitSignedOnly).then(commit).expect(inv)
    .then(replaceImpl(true)).expect(invCurrentCode and not(inv))
    .then(forgeRelease).expect(not(noReopenWithoutProof) and not(invCurrentCode))
    .then(init).then(admitSignedOnly).then(commit).then(replaceImpl(true)).expect(invCurrentCode)
    .then(forgeRegress).expect(not(casMonotonic) and not(invCurrentCode))
    // The S2 shape written by anything but the replacement from signed.
    .then(init).then(admitSignedOnly).then(commit).expect(inv)
    .then(forgeUnstaged)
    .expect(row.status == "broadcast" and row.hash == 2 and row.env == "none" and casMonotonic
      and not(chargeIdentity) and not(s2Exempt) and not(invCurrentCode))
    // S3 failed state (kept), then a debit against the relabeled row.
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(operatorRelabel("failed", 0)).expect(row.status == "failed" and invCurrentCode and not(inv))
    .then(forgeCharge).expect(row.status == "failed" and not(chargeEligible) and not(invCurrentCode))
    // S3 confirmed state (kept), then an unsupported release of it.
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(commit)
    .then(operatorRelabel("confirmed", 0)).expect(row.status == "confirmed" and invCurrentCode and not(inv))
    .then(forgeRelease)
    .expect(released == "forged" and not(noReopenWithoutProof) and not(casMonotonic) and not(invCurrentCode))
    // S7 state (kept), then a debit with no row under an id that was never
    // rolled back, and a readmission that reuses the rolled-back id.
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .then(rollbackAfterSend).expect(invCurrentCode and not(inv))
    .then(forgeOrphan).expect(not(s7Exempt) and not(invCurrentCode))
    .then(init).then(admit).then(checkpoint).then(send).then(respond("accepted")).then(completeInRequest)
    .then(rollbackAfterSend).expect(invCurrentCode)
    .then(forgeReadmitReuse)
    .expect(redisMarker and s7Exempt and not(freshIdentity) and not(invCurrentCode))
}
