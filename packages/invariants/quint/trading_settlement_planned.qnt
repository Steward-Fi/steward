// covered_files: packages/plugin-trading/src/routes/trade.ts, packages/plugin-trading/src/routes/trade-recovery.ts, packages/trade-sessions/src/index.ts
// last_checked_sha: 46d79a64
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
// - D1: a bare `{status:"err"}` with no `statuses` is `unknown` (ambiguous,
//   spend held), not an accepted result. Only a documented rejection releases.
// - Release of an unknown outcome needs proof of non-dispatch
//   (`releaseUnknownWithProof`), separate from the submitted-only reconcile.
// - D3b: whoever moves a row to `submitted` while the session is revoked
//   (direct route or reconciliation) records the after-revoke audit.
module trading_settlement_planned {
  pure val ORDERS = 0.to(1)
  pure val NOTIONAL = 40
  pure val VENUE_KINDS = Set("filled", "rejected", "bareErr", "thrown")
  pure val HOLDS_SPEND = Set("prepared", "submitting", "ambiguous", "submitted")

  var active: bool
  var reserved: int
  // none | prepared | submitting | ambiguous | submitted | rejected | aborted | released
  var row: int -> str
  // Ghost: the venue may have received this order.
  var mayHaveSent: int -> bool
  // Ghost: the venue lookup proved the order was never received.
  var provenNotSent: int -> bool
  var releases: int -> int
  var submittedAfterRevoke: int -> bool
  var afterRevokeAudit: int -> bool
  var lastOutcome: str

  pure def held(r: int -> str): int =
    ORDERS.fold(0, (acc, o) => if (HOLDS_SPEND.contains(r.get(o))) acc + NOTIONAL else acc)

  pure def releasedOnlyIfUnsent(r: int -> str, sent: int -> bool): bool =
    ORDERS.forall(o => (r.get(o) == "aborted" or r.get(o) == "released") implies not(sent.get(o)))

  action unchangedExcept(
    r: int -> str, res: int, sent: int -> bool, proof: int -> bool,
    rel: int -> int, sar: int -> bool, aud: int -> bool, out: str,
  ): bool = all {
    active' = active,
    reserved' = res,
    row' = r,
    mayHaveSent' = sent,
    provenNotSent' = proof,
    releases' = rel,
    submittedAfterRevoke' = sar,
    afterRevokeAudit' = aud,
    lastOutcome' = out,
  }

  action init = all {
    active' = true,
    reserved' = 0,
    row' = ORDERS.mapBy(_ => "none"),
    mayHaveSent' = ORDERS.mapBy(_ => false),
    provenNotSent' = ORDERS.mapBy(_ => false),
    releases' = ORDERS.mapBy(_ => 0),
    submittedAfterRevoke' = ORDERS.mapBy(_ => false),
    afterRevokeAudit' = ORDERS.mapBy(_ => false),
    lastOutcome' = "init",
  }

  // D6: reservation and `prepared` row in one transaction.
  action prepare(o: int): bool = {
    val ok = row.get(o) == "none" and active
    unchangedExcept(
      if (ok) row.set(o, "prepared") else row,
      if (ok) reserved + NOTIONAL else reserved,
      mayHaveSent, provenNotSent, releases, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "prepared" else "prepare_refused")
  }

  // D6: journal-first submit CAS, guarded by an authoritative active read (D3).
  action submitStart(o: int): bool = {
    val ok = row.get(o) == "prepared" and active
    unchangedExcept(
      if (ok) row.set(o, "submitting") else row,
      reserved,
      if (ok) mayHaveSent.set(o, true) else mayHaveSent,
      provenNotSent, releases, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "submitting" else "submit_refused")
  }

  // D6: competing abort CAS. Releases exactly once, only from `prepared`.
  action abort(o: int): bool = {
    val ok = row.get(o) == "prepared"
    unchangedExcept(
      if (ok) row.set(o, "aborted") else row,
      if (ok) reserved - NOTIONAL else reserved,
      mayHaveSent, provenNotSent,
      if (ok) releases.set(o, releases.get(o) + 1) else releases,
      submittedAfterRevoke, afterRevokeAudit,
      if (ok) "aborted" else "abort_refused")
  }

  // D1 + D3b: explicit three-way classification of the direct result.
  action venue(o: int, kind: str): bool = {
    val inFlight = row.get(o) == "submitting"
    val accepted = inFlight and kind == "filled"
    val rejected = inFlight and kind == "rejected"
    val unknown = inFlight and (kind == "bareErr" or kind == "thrown")
    val afterRevoke = accepted and not(active)
    unchangedExcept(
      if (accepted) row.set(o, "submitted")
      else if (rejected) row.set(o, "rejected")
      else if (unknown) row.set(o, "ambiguous")
      else row,
      if (rejected) reserved - NOTIONAL else reserved,
      mayHaveSent, provenNotSent,
      if (rejected) releases.set(o, releases.get(o) + 1) else releases,
      if (afterRevoke) submittedAfterRevoke.set(o, true) else submittedAfterRevoke,
      if (afterRevoke) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      if (not(inFlight)) "venue_noop" else if (unknown) "unknown" else if (rejected) "rejected" else "submitted")
  }

  // Venue lookup proves the order was never received (evidence only).
  action proveNotSent(o: int, venueSawIt: bool): bool = {
    val ok = row.get(o) == "ambiguous" and not(venueSawIt)
    unchangedExcept(
      row, reserved,
      if (ok) mayHaveSent.set(o, false) else mayHaveSent,
      if (ok) provenNotSent.set(o, true) else provenNotSent,
      releases, submittedAfterRevoke, afterRevokeAudit,
      if (ok) "proven_not_sent" else "proof_noop")
  }

  // Release an unknown outcome only with proof of non-dispatch.
  action releaseUnknownWithProof(o: int): bool = {
    val ok = row.get(o) == "ambiguous" and provenNotSent.get(o)
    unchangedExcept(
      if (ok) row.set(o, "released") else row,
      if (ok) reserved - NOTIONAL else reserved,
      mayHaveSent, provenNotSent,
      if (ok) releases.set(o, releases.get(o) + 1) else releases,
      submittedAfterRevoke, afterRevokeAudit,
      if (ok) "released_with_proof" else "release_refused")
  }

  // Reconcile to submitted, recording the after-revoke audit (D3b).
  action reconcile(o: int): bool = {
    val ok = (row.get(o) == "submitting" or row.get(o) == "ambiguous") and not(provenNotSent.get(o))
    val afterRevoke = ok and not(active)
    unchangedExcept(
      if (ok) row.set(o, "submitted") else row,
      reserved, mayHaveSent, provenNotSent, releases,
      if (afterRevoke) submittedAfterRevoke.set(o, true) else submittedAfterRevoke,
      if (afterRevoke) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      if (ok) "reconciled" else "reconcile_noop")
  }

  action revoke: bool = all {
    active' = false,
    reserved' = reserved,
    row' = row,
    mayHaveSent' = mayHaveSent,
    provenNotSent' = provenNotSent,
    releases' = releases,
    submittedAfterRevoke' = submittedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    lastOutcome' = "revoked",
  }

  action step = {
    nondet o = ORDERS.oneOf()
    nondet k = VENUE_KINDS.oneOf()
    nondet seen = Set(true, false).oneOf()
    any {
      prepare(o),
      submitStart(o),
      abort(o),
      venue(o, k),
      proveNotSent(o, seen),
      releaseUnknownWithProof(o),
      reconcile(o),
      revoke,
    }
  }

  // Safety (target): the ledger holds every possibly-sent order, nothing is
  // released twice, nothing that may have been sent is released or aborted,
  // and every submission recorded after revoke has its audit, on both the
  // direct and the reconcile path.
  val inv =
    reserved == held(row)
    and ORDERS.forall(o => releases.get(o) <= 1)
    and releasedOnlyIfUnsent(row, mayHaveSent)
    and ORDERS.forall(o => submittedAfterRevoke.get(o) implies afterRevokeAudit.get(o))

  // D6: abort wins the race, then the submit CAS is refused.
  run abortWinsReachableTest = init
    .then(prepare(0)).expect(reserved == 40 and inv)
    .then(abort(0)).expect(row.get(0) == "aborted" and reserved == 0 and inv)
    .then(submitStart(0)).expect(lastOutcome == "submit_refused" and not(mayHaveSent.get(0)) and inv)

  // Bare err is unknown; release only after proof of non-dispatch.
  run unknownReleasedWithProofReachableTest = init
    .then(prepare(0))
    .then(submitStart(0))
    .then(venue(0, "bareErr")).expect(lastOutcome == "unknown" and reserved == 40 and inv)
    .then(proveNotSent(0, false))
    .then(releaseUnknownWithProof(0)).expect(row.get(0) == "released" and reserved == 0 and inv)

  // D3b: reconciliation after revoke writes the audit.
  run reconcileAfterRevokeReachableTest = init
    .then(prepare(0))
    .then(submitStart(0))
    .then(venue(0, "thrown"))
    .then(revoke)
    .then(reconcile(0)).expect(submittedAfterRevoke.get(0) and afterRevokeAudit.get(0) and inv)

  // D6: submission wins, then abort is refused and the spend is held.
  run submitWinsRejectTest = init
    .then(prepare(0))
    .then(submitStart(0))
    .then(abort(0)).expect(lastOutcome == "abort_refused" and reserved == 40 and inv)

  // Unknown outcome without proof cannot be released; a release after the
  // venue saw the order is refused too.
  run unknownReleaseRejectTest = init
    .then(prepare(0))
    .then(submitStart(0))
    .then(venue(0, "thrown"))
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)
    .then(proveNotSent(0, true))
    .then(releaseUnknownWithProof(0)).expect(lastOutcome == "release_refused" and reserved == 40 and inv)
}
