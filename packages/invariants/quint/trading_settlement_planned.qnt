// covered_files: packages/plugin-trading/src/routes/trade.ts, packages/plugin-trading/src/routes/trade-recovery.ts, packages/trade-sessions/src/index.ts, packages/venue-hyperliquid/src/index.ts
// last_checked_sha: cd57d0447c
// drift_reviewed: #765 D7. Lease writes and expiry checks use database time. The clock source is not modeled.
// drift_reviewed: HYPERLIQUID_FETCH_TIMEOUT_MS is now validated at load to an integer from 1000 to 20000 ms, so the HL venue call stays at least 10 s inside the 30 s recovery lease. Timeouts and leases are not modelled; no transition changed.
// drift_reviewed: #765 Polymarket loser parity r1. T6 checkpoints before its winner-only cancel diagnostic; lookup evidence needs the matching order hash and a LIVE or MATCHED status. Polymarket stays unmodelled; covered by unit and real-PG tests.
// drift_reviewed: #765 Polymarket loser parity. The Polymarket route now uses the slice C loser read for T6/T9/T13b and bounds its order POST below the lease. Polymarket is not modelled or replayed; real-PG tests cover it.
// drift_reviewed: #765 slice C. D5/D7 are live in trading_session_policy; this target already abstracts reconcile as atomic and does not model leases or HTTP losers. Late rejection release remains a separate planned fix.
// drift_reviewed: #765 slice A ships D1 (bare err and other unlisted bodies are unknown, held ambiguous) and D1b (lookup evidence requires a matching cloid). D1 is now live in trading_session_policy.qnt and replayed; this module's `venue(bareErr)` -> `unknown` already matches it, and no other planned transition changed.
// drift_reviewed: #765 slice A r1. A singleton status carrying more than one of error/filled/resting, or a blank error, is unknown (held ambiguous), not a rejection. In the model this is one more raw body under the unknown kinds (`bareErr`/`okEmpty`); no transition changed.
//
// PLANNED, NOT CURRENT. Target settlement transitions locked for #968
// (docs/design/765-trade-settlement-state-machine.md, D1, D3b, D6). None of
// these transitions exists in the code at last_checked_sha, so this module is
// model-only: it is checked by `quint run --invariant=inv` and `quint test`,
// but has no replay adapter and the live replay corpus never generates it.
// The current behavior is `trading_session_policy.qnt`. When #968 lands, the
// implementation PR must move each transition below into the live model and
// wire it into replay in the same PR.
//
// Planned transitions:
// - D6: reserve in the journal transaction and keep `prepared` as the
//   safe-to-abort phase. `submitStart` (`prepared -> submitting`, CAS) and
//   `abort` (`prepared -> aborted`, CAS, releases once) compete; whichever
//   wins first, the other is refused. Nothing aborts after submission wins.
// - D1 (LIVE since #765 slice A, kept here for composition with D6): a bare
//   `{status:"err"}` with no `statuses` is `unknown` (ambiguous, spend held),
//   not an accepted result. Only a documented rejection releases.
// - Release of an unknown outcome needs definitive proof of non-dispatch
//   (`releaseUnknownWithProof`), separate from the submitted-only reconcile.
//   Evidence is consistent per order: whether the venue received the order is
//   fixed at submit (`venueSaw`), a sighting is monotone, an ordinary lookup
//   miss is inconclusive (design T15) and never proof, and proof is only
//   possible when the venue did not receive the order and was never sighted.
// - D3 (FINDING T1): revocation decisions read SQL, so a stale active cache
//   entry (`staleCacheWrite`) cannot start a submission.
// - Settlement CAS (FINDING T2): a direct result releases spend only in the
//   same transaction as its own token checkpoint; once reconcile claims the
//   row, a late direct rejection releases nothing.
// - D3b: whoever moves a row to `submitted` while the session is revoked
//   (direct route or reconciliation) records the after-revoke audit.
module trading_settlement_planned {
  pure val ORDERS = 0.to(1)
  pure val NOTIONAL = 40
  pure val VENUE_KINDS = Set("filled", "rejected", "bareErr", "thrown")
  pure val HOLDS_SPEND = Set("prepared", "submitting", "ambiguous", "submitted")

  var active: bool
  // A stale cache entry still shows the session active (FINDING T1).
  var cacheStale: bool
  var reserved: int
  // none | prepared | submitting | ambiguous | submitted | rejected | aborted | released
  var row: int -> str
  // Ghost, immutable once submitted: the venue received the order.
  var venueSaw: int -> bool
  // Evidence per order: none | sighted | proven_absent. Monotone: sighted is
  // terminal, proven_absent only from none and only if the venue did not see it.
  var evidence: int -> str
  // The direct call is outstanding (consumed once).
  var pending: int -> bool
  var releases: int -> int
  var submitsAfterRevoke: int
  var submittedAfterRevoke: int -> bool
  var afterRevokeAudit: int -> bool
  var lastOutcome: str

  pure def held(r: int -> str): int =
    ORDERS.fold(0, (acc, o) => if (HOLDS_SPEND.contains(r.get(o))) acc + NOTIONAL else acc)

  pure def releasedOnlyIfUnsent(r: int -> str, saw: int -> bool): bool =
    ORDERS.forall(o => (r.get(o) == "aborted" or r.get(o) == "released") implies not(saw.get(o)))

  action keep(
    stale: bool, r: int -> str, res: int, saw: int -> bool, ev: int -> str, pend: int -> bool,
    rel: int -> int, sub: int, sar: int -> bool, aud: int -> bool, out: str,
  ): bool = all {
    active' = active,
    cacheStale' = stale,
    reserved' = res,
    row' = r,
    venueSaw' = saw,
    evidence' = ev,
    pending' = pend,
    releases' = rel,
    submitsAfterRevoke' = sub,
    submittedAfterRevoke' = sar,
    afterRevokeAudit' = aud,
    lastOutcome' = out,
  }

  action init = all {
    active' = true,
    cacheStale' = false,
    reserved' = 0,
    row' = ORDERS.mapBy(_ => "none"),
    venueSaw' = ORDERS.mapBy(_ => false),
    evidence' = ORDERS.mapBy(_ => "none"),
    pending' = ORDERS.mapBy(_ => false),
    releases' = ORDERS.mapBy(_ => 0),
    submitsAfterRevoke' = 0,
    submittedAfterRevoke' = ORDERS.mapBy(_ => false),
    afterRevokeAudit' = ORDERS.mapBy(_ => false),
    lastOutcome' = "init",
  }

  // D6: reservation and `prepared` row in one transaction.
  action prepare(o: int): bool = {
    val ok = row.get(o) == "none" and active
    keep(cacheStale,
      if (ok) row.set(o, "prepared") else row,
      if (ok) reserved + NOTIONAL else reserved,
      venueSaw, evidence, pending, releases, submitsAfterRevoke, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "prepared" else "prepare_refused")
  }

  // D6 + D3: journal-first submit CAS, guarded by an authoritative SQL read
  // (the stale cache is ignored). `reached` fixes whether the POST reaches
  // the venue.
  action submitStart(o: int, reached: bool): bool = {
    val ok = row.get(o) == "prepared" and active
    keep(cacheStale,
      if (ok) row.set(o, "submitting") else row,
      reserved,
      if (ok) venueSaw.set(o, reached) else venueSaw,
      evidence,
      if (ok) pending.set(o, true) else pending,
      releases,
      if (ok and not(active)) submitsAfterRevoke + 1 else submitsAfterRevoke,
      submittedAfterRevoke, afterRevokeAudit,
      if (ok) "submitting" else "submit_refused")
  }

  // D6: competing abort CAS. Releases exactly once, only from `prepared`.
  action abort(o: int): bool = {
    val ok = row.get(o) == "prepared"
    keep(cacheStale,
      if (ok) row.set(o, "aborted") else row,
      if (ok) reserved - NOTIONAL else reserved,
      venueSaw, evidence, pending,
      if (ok) releases.set(o, releases.get(o) + 1) else releases,
      submitsAfterRevoke, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "aborted" else "abort_refused")
  }

  // D1 + D3b + settlement CAS: three-way classification; effects apply only
  // when this request still owns the row (token CAS in the same transaction).
  // A rejection the venue sent implies it received the order, but a
  // definitive rejection is settled, so its row is not released by proof.
  action venue(o: int, kind: str): bool = {
    val mine = pending.get(o)
    val owns = mine and row.get(o) == "submitting"
    val accepted = owns and kind == "filled" and venueSaw.get(o)
    val rejected = owns and kind == "rejected"
    val unknown = owns and (kind == "bareErr" or kind == "thrown" or (kind == "filled" and not(venueSaw.get(o))))
    val afterRevoke = accepted and not(active)
    keep(cacheStale,
      if (accepted) row.set(o, "submitted")
      else if (rejected) row.set(o, "rejected")
      else if (unknown) row.set(o, "ambiguous")
      else row,
      if (rejected) reserved - NOTIONAL else reserved,
      venueSaw, evidence,
      if (mine) pending.set(o, false) else pending,
      if (rejected) releases.set(o, releases.get(o) + 1) else releases,
      submitsAfterRevoke,
      if (afterRevoke) submittedAfterRevoke.set(o, true) else submittedAfterRevoke,
      if (afterRevoke) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      if (not(mine)) "venue_noop"
      else if (not(owns)) "late_result_ignored"
      else if (unknown) "unknown"
      else if (rejected) "rejected"
      else "submitted")
  }

  // Venue lookup. A sighting is recorded when the venue saw the order; a miss
  // when it did not is inconclusive and changes nothing (design T15).
  action lookup(o: int): bool = {
    val open = row.get(o) == "ambiguous" or row.get(o) == "submitting"
    val sight = open and venueSaw.get(o)
    keep(cacheStale, row, reserved, venueSaw,
      if (sight) evidence.set(o, "sighted") else evidence,
      pending, releases, submitsAfterRevoke, submittedAfterRevoke, afterRevokeAudit,
      if (sight) "sighted" else if (open) "lookup_inconclusive" else "lookup_noop")
  }

  // Definitive, contract-backed proof that the order was never received.
  // Only possible for an unsighted order the venue did not receive.
  action proveNotSent(o: int): bool = {
    val ok = row.get(o) == "ambiguous" and evidence.get(o) == "none" and not(venueSaw.get(o))
    keep(cacheStale, row, reserved, venueSaw,
      if (ok) evidence.set(o, "proven_absent") else evidence,
      pending, releases, submitsAfterRevoke, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "proven_not_sent" else "proof_refused")
  }

  // Release an unknown outcome only with consistent proof of non-dispatch.
  action releaseUnknownWithProof(o: int): bool = {
    val ok = row.get(o) == "ambiguous" and evidence.get(o) == "proven_absent"
    keep(cacheStale,
      if (ok) row.set(o, "released") else row,
      if (ok) reserved - NOTIONAL else reserved,
      venueSaw, evidence, pending,
      if (ok) releases.set(o, releases.get(o) + 1) else releases,
      submitsAfterRevoke, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "released_with_proof" else "release_refused")
  }

  // Reconcile to submitted on a sighting, recording the after-revoke audit
  // (D3b). Required in #968 after D5.
  action reconcile(o: int): bool = {
    val ok = (row.get(o) == "submitting" or row.get(o) == "ambiguous") and evidence.get(o) == "sighted"
    val afterRevoke = ok and not(active)
    keep(cacheStale,
      if (ok) row.set(o, "submitted") else row,
      reserved, venueSaw, evidence, pending, releases, submitsAfterRevoke,
      if (afterRevoke) submittedAfterRevoke.set(o, true) else submittedAfterRevoke,
      if (afterRevoke) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      if (ok) "reconciled" else "reconcile_noop")
  }

  action revoke: bool = all {
    active' = false,
    cacheStale' = false,
    reserved' = reserved,
    row' = row,
    venueSaw' = venueSaw,
    evidence' = evidence,
    pending' = pending,
    releases' = releases,
    submitsAfterRevoke' = submitsAfterRevoke,
    submittedAfterRevoke' = submittedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    lastOutcome' = "revoked",
  }

  // FINDING T1 schedule: a stale active entry after revoke. Under D3 no
  // safety decision reads it.
  action staleCacheWrite: bool = all {
    not(active),
    keep(true, row, reserved, venueSaw, evidence, pending, releases, submitsAfterRevoke,
      submittedAfterRevoke, afterRevokeAudit, "stale_cache_active"),
  }

  action step = {
    nondet o = ORDERS.oneOf()
    nondet k = VENUE_KINDS.oneOf()
    nondet reached = Set(true, false).oneOf()
    any {
      prepare(o),
      submitStart(o, reached),
      abort(o),
      venue(o, k),
      lookup(o),
      proveNotSent(o),
      releaseUnknownWithProof(o),
      reconcile(o),
      revoke,
      staleCacheWrite,
    }
  }

  // Safety (target): the ledger holds every unreleased order; nothing is
  // released twice; nothing the venue received is released or aborted;
  // evidence never contradicts the venue; no submission starts after revoke
  // even with a stale cache; every submission recorded after revoke is
  // audited, on both the direct and the reconcile path.
  val inv =
    reserved == held(row)
    and ORDERS.forall(o => releases.get(o) <= 1)
    and releasedOnlyIfUnsent(row, venueSaw)
    and ORDERS.forall(o => evidence.get(o) == "proven_absent" implies not(venueSaw.get(o)))
    and ORDERS.forall(o => evidence.get(o) == "sighted" implies venueSaw.get(o))
    and submitsAfterRevoke == 0
    and ORDERS.forall(o => submittedAfterRevoke.get(o) implies afterRevokeAudit.get(o))

  // D6: abort wins the race, then the submit CAS is refused.
  run abortWinsReachableTest = init
    .then(prepare(0)).expect(reserved == 40 and inv)
    .then(abort(0)).expect(row.get(0) == "aborted" and reserved == 0 and inv)
    .then(submitStart(0, true)).expect(lastOutcome == "submit_refused" and not(venueSaw.get(0)) and inv)

  // Bare err is unknown; release only after definitive proof of non-dispatch.
  run unknownReleasedWithProofReachableTest = init
    .then(prepare(0))
    .then(submitStart(0, false))
    .then(venue(0, "bareErr")).expect(lastOutcome == "unknown" and reserved == 40 and inv)
    .then(lookup(0)).expect(lastOutcome == "lookup_inconclusive" and evidence.get(0) == "none" and inv)
    .then(proveNotSent(0))
    .then(releaseUnknownWithProof(0)).expect(row.get(0) == "released" and reserved == 0 and inv)

  // D3b: reconciliation after revoke writes the audit.
  run reconcileAfterRevokeReachableTest = init
    .then(prepare(0))
    .then(submitStart(0, true))
    .then(venue(0, "thrown"))
    .then(revoke)
    .then(lookup(0))
    .then(reconcile(0)).expect(submittedAfterRevoke.get(0) and afterRevokeAudit.get(0) and inv)

  // D6: submission wins, then abort is refused and the spend is held.
  run submitWinsRejectTest = init
    .then(prepare(0))
    .then(submitStart(0, true))
    .then(abort(0)).expect(lastOutcome == "abort_refused" and reserved == 40 and inv)

  // Unknown outcome without proof cannot be released, and an ordinary lookup
  // miss is not proof.
  run unknownReleaseRejectTest = init
    .then(prepare(0))
    .then(submitStart(0, false))
    .then(venue(0, "thrown"))
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)
    .then(lookup(0))
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)

  // Contradictory evidence (r1 P2): sighted then a proof attempt, and a proof
  // attempt for an order the venue received. Neither releases.
  run contradictoryEvidenceRejectTest = init
    .then(prepare(0))
    .then(submitStart(0, true))
    .then(venue(0, "thrown"))
    .then(lookup(0)).expect(evidence.get(0) == "sighted" and inv)
    .then(proveNotSent(0)).expect(lastOutcome == "proof_refused" and evidence.get(0) == "sighted" and inv)
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)
    .then(init)
    .then(prepare(0))
    .then(submitStart(0, true))
    .then(venue(0, "thrown"))
    .then(proveNotSent(0)).expect(lastOutcome == "proof_refused" and evidence.get(0) == "none" and inv)
    .then(lookup(0))
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)

  // FINDING T1 fixed by D3: a stale active cache cannot start a submission.
  run staleCacheRejectTest = init
    .then(prepare(0))
    .then(revoke)
    .then(staleCacheWrite)
    .then(submitStart(0, true)).expect(lastOutcome == "submit_refused" and submitsAfterRevoke == 0 and inv)

  // FINDING T2 fixed by the settlement CAS: a late rejection after reconcile
  // releases nothing.
  run lateRejectionRejectTest = init
    .then(prepare(0))
    .then(submitStart(0, true))
    .then(lookup(0))
    .then(reconcile(0))
    .then(venue(0, "rejected")).expect(
      lastOutcome == "late_result_ignored" and row.get(0) == "submitted" and reserved == 40 and inv)
}
