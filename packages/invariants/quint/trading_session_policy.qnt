// covered_files: packages/trade-sessions/src/index.ts, packages/policy-engine/src/evaluators.ts, packages/plugin-trading/src/routes/trade.ts, packages/plugin-trading/src/routes/trade-recovery.ts
// last_checked_sha: 46d79a64
//
// Protocol: auto-trading session authority with a rolling multi-asset USD cap,
// and trade settlement as the order routes implement it today (#968 / #765).
//
// Admission and reservation
// - An order is admitted only while the session is active and unexpired (the
//   submission fence, `withActiveSubmissionFence`), the asset is allowlisted,
//   the notional is within the per-order cap, and the reserved spend plus the
//   notional stays within the rolling daily cap.
// - Spend is reserved atomically (`reserveSpend`, check and add in one
//   conditional UPDATE), so concurrent orders never jointly overshoot the cap.
//
// Settlement (current behavior, replayed)
// - `dispatch` is the last pre-POST activity re-check (`activeAfterSign` /
//   `activeAfterBuild`). It releases the reservation when the session is no
//   longer active or has expired, otherwise it starts the submission (the
//   journal's `prepared -> submitting` checkpoint). The submission start is
//   linearized at this re-check; a revoke that lands between the re-check and
//   the POST is an in-flight revoke.
// - `preDispatchFail`: a failure before any venue call releases the spend.
// - `venue` is the outcome of an in-flight submission:
//     filled                 -> keeps the spend (commit), `submitted` row
//     rejected               -> definitive post-dispatch rejection, releases
//     notAttempted           -> Polymarket throw before any POST, releases
//     thrown                 -> possible send, `ambiguous`, keeps the spend
//     resting, bareErr       -> any other returned result, `submitted`, keeps
//   For filled and other returned results the route re-checks the session
//   after submit and writes a `trade.order.submitted-after-revoke` audit when
//   it is no longer active.
// - `reconcile` is the stale-claim CAS (`checkpointReconciledTradeResult`):
//   it moves a `submitting` or `ambiguous` row to `submitted` and never
//   releases. A second reconcile finds no claimable row.
// - `revoke` and `expire` are enabled at any time, including while an order
//   is in flight.
// - `releaseSpend` clamps the ledger at zero.
//
// Planned #968 behavior (bare err as unknown, D6 `prepared -> aborted`,
// release of an unknown outcome with proof of non-dispatch, after-revoke audit
// on reconciliation) lives in `trading_settlement_planned.qnt` and is never
// reached by the live replay.
module trading_session_policy {
  pure val ORDERS = 0.to(2)
  pure val ASSETS = 0.to(2)
  pure val NOTIONALS = Set(20, 40, 60)
  pure val PER_ORDER_CAP = 50
  pure val DAILY_CAP = 100

  // Venue outcomes the current routes distinguish.
  pure val VENUE_KINDS = Set("filled", "resting", "bareErr", "rejected", "notAttempted", "thrown")

  // Orders whose reservation is still held by the ledger.
  pure val HOLDS_SPEND = Set("reserved", "submitting", "ambiguous", "submitted", "filled")

  // Allowlisted assets: 0 and 1 (multi-asset). Asset 2 is not allowlisted.
  pure def allowed(asset: int): bool = asset == 0 or asset == 1

  // `releaseSpend`: greatest(dailySpendUsd - amount, 0).
  pure def clampRelease(ledger: int, amount: int): int =
    if (ledger >= amount) ledger - amount else 0

  var active: bool
  var expired: bool
  var reserved: int
  // none | rejected | reserved | submitting | ambiguous | submitted | filled | released
  var orderState: int -> str
  var orderNotional: int -> int
  // Ghost: submissions that started (passed the pre-POST re-check) while the
  // session was revoked. The route must keep this at zero.
  var submitsAfterRevoke: int
  // Ghost: the direct route observed an accepted venue result (filled or any
  // other returned result) while the session was revoked.
  var acceptedAfterRevoke: int -> bool
  // Route effect: a `trade.order.submitted-after-revoke` audit was written.
  var afterRevokeAudit: int -> bool
  // Ghost: reconciliation moved an order to submitted while revoked. Today no
  // after-revoke audit is written on this path (design I6(b), planned D3b).
  var reconciledAfterRevoke: int -> bool
  var lastOutcome: str

  pure def heldSpend(st: int -> str, nt: int -> int): int =
    ORDERS.fold(0, (acc, o) => if (HOLDS_SPEND.contains(st.get(o))) acc + nt.get(o) else acc)

  // Invariant components, parameterized so the reject witnesses can show that
  // each one distinguishes a bad state from the reachable one.
  pure def ledgerConserved(ledger: int, st: int -> str, nt: int -> int): bool =
    ledger == heldSpend(st, nt)

  pure def fillsAudited(accepted: int -> bool, audit: int -> bool): bool =
    ORDERS.forall(o => accepted.get(o) implies audit.get(o))

  def noSubmitAfterRevoke: bool = submitsAfterRevoke == 0

  action init = all {
    active' = true,
    expired' = false,
    reserved' = 0,
    orderState' = ORDERS.mapBy(_ => "none"),
    orderNotional' = ORDERS.mapBy(_ => 0),
    submitsAfterRevoke' = 0,
    acceptedAfterRevoke' = ORDERS.mapBy(_ => false),
    afterRevokeAudit' = ORDERS.mapBy(_ => false),
    reconciledAfterRevoke' = ORDERS.mapBy(_ => false),
    lastOutcome' = "init",
  }

  // Fence plus atomic reservation.
  action reserve(o: int, asset: int, notional: int): bool = {
    val fresh = orderState.get(o) == "none"
    val sessionOk = active and not(expired)
    val assetOk = allowed(asset)
    val perOrderOk = notional > 0 and notional <= PER_ORDER_CAP
    val capOk = reserved + notional <= DAILY_CAP
    val ok = fresh and sessionOk and assetOk and perOrderOk and capOk
    all {
      active' = active,
      expired' = expired,
      reserved' = if (ok) reserved + notional else reserved,
      orderState' = if (ok) orderState.set(o, "reserved") else if (fresh) orderState.set(o, "rejected") else orderState,
      orderNotional' = if (ok) orderNotional.set(o, notional) else orderNotional,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lastOutcome' =
        if (not(fresh)) "duplicate_order"
        else if (not(sessionOk)) "session-not-active"
        else if (not(assetOk)) "asset-not-allowed"
        else if (not(perOrderOk)) "per-order-cap-exceeded"
        else if (not(capOk)) "daily-cap-exceeded"
        else "reserved",
    }
  }

  // Pre-POST activity re-check, then the `submitting` checkpoint.
  action dispatch(o: int): bool = {
    val pending = orderState.get(o) == "reserved"
    val live = active and not(expired)
    val start = pending and live
    val abort = pending and not(live)
    all {
      active' = active,
      expired' = expired,
      reserved' = if (abort) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' =
        if (start) orderState.set(o, "submitting")
        else if (abort) orderState.set(o, "released")
        else orderState,
      orderNotional' = orderNotional,
      submitsAfterRevoke' = if (start and not(active)) submitsAfterRevoke + 1 else submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lastOutcome' = if (start) "submitting" else if (abort) "revoked-before-submit" else "dispatch_noop",
    }
  }

  // Leverage, signing, order identity or journal conflict failure before any
  // venue call.
  action preDispatchFail(o: int): bool = {
    val pending = orderState.get(o) == "reserved"
    all {
      active' = active,
      expired' = expired,
      reserved' = if (pending) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' = if (pending) orderState.set(o, "released") else orderState,
      orderNotional' = orderNotional,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lastOutcome' = if (pending) "pre-dispatch-failed" else "prefail_noop",
    }
  }

  // Outcome of an in-flight submission, observed by the direct route.
  action venue(o: int, kind: str): bool = {
    val inFlight = orderState.get(o) == "submitting"
    val releases = inFlight and (kind == "rejected" or kind == "notAttempted")
    val accepted = inFlight and (kind == "filled" or kind == "resting" or kind == "bareErr")
    val unknown = inFlight and kind == "thrown"
    // Post-submit re-check: `getActive` is null when revoked or expired.
    val audit = accepted and (not(active) or expired)
    all {
      active' = active,
      expired' = expired,
      reserved' = if (releases) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' =
        if (releases) orderState.set(o, "released")
        else if (unknown) orderState.set(o, "ambiguous")
        else if (accepted and kind == "filled") orderState.set(o, "filled")
        else if (accepted) orderState.set(o, "submitted")
        else orderState,
      orderNotional' = orderNotional,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = if (accepted and not(active)) acceptedAfterRevoke.set(o, true) else acceptedAfterRevoke,
      afterRevokeAudit' = if (audit) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lastOutcome' =
        if (not(inFlight)) "venue_noop"
        else if (kind == "rejected") "rejected"
        else if (kind == "notAttempted") "pre-dispatch-failed"
        else if (kind == "thrown") "ambiguous"
        else if (kind == "filled" and audit) "filled_after_revoke"
        else if (kind == "filled") "filled"
        else if (audit) "submitted_after_revoke"
        else "submitted",
    }
  }

  // Stale-claim reconcile CAS: submitting or ambiguous -> submitted, spend kept.
  action reconcile(o: int): bool = {
    val claimable = orderState.get(o) == "submitting" or orderState.get(o) == "ambiguous"
    all {
      active' = active,
      expired' = expired,
      reserved' = reserved,
      orderState' = if (claimable) orderState.set(o, "submitted") else orderState,
      orderNotional' = orderNotional,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' =
        if (claimable and not(active)) reconciledAfterRevoke.set(o, true) else reconciledAfterRevoke,
      lastOutcome' = if (claimable) "reconciled" else "reconcile_noop",
    }
  }

  action revoke: bool = all {
    active' = false,
    expired' = expired,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    submitsAfterRevoke' = submitsAfterRevoke,
    acceptedAfterRevoke' = acceptedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    reconciledAfterRevoke' = reconciledAfterRevoke,
    lastOutcome' = "revoked",
  }

  action expire: bool = all {
    active' = active,
    expired' = true,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    submitsAfterRevoke' = submitsAfterRevoke,
    acceptedAfterRevoke' = acceptedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    reconciledAfterRevoke' = reconciledAfterRevoke,
    lastOutcome' = "expired",
  }

  action step = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = NOTIONALS.oneOf()
    nondet k = VENUE_KINDS.oneOf()
    any {
      reserve(o, a, n),
      dispatch(o),
      preDispatchFail(o),
      venue(o, k),
      reconcile(o),
      revoke,
      expire,
    }
  }

  // Order-focused step (no kill switch / expiry): only enabled transitions,
  // so traces reach the rolling-cap, settlement and reconcile paths
  // (`--step=orderStep`).
  action orderStep = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = NOTIONALS.oneOf()
    nondet k = VENUE_KINDS.oneOf()
    any {
      all { orderState.get(o) == "none", reserve(o, a, n) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { orderState.get(o) == "reserved", preDispatchFail(o) },
      all { orderState.get(o) == "submitting", venue(o, k) },
      all { orderState.get(o) == "submitting" or orderState.get(o) == "ambiguous", reconcile(o) },
    }
  }

  // Kill-switch step: only enabled order transitions plus revoke and expiry,
  // so traces reach revoke and expiry while an order is in flight
  // (`--step=inFlightStep`).
  action inFlightStep = {
    nondet o = ORDERS.oneOf()
    nondet a = Set(0, 1).oneOf()
    nondet n = Set(20, 40).oneOf()
    nondet k = VENUE_KINDS.oneOf()
    any {
      all { orderState.get(o) == "none", reserve(o, a, n) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { orderState.get(o) == "submitting", venue(o, k) },
      all { orderState.get(o) == "submitting" or orderState.get(o) == "ambiguous", reconcile(o) },
      all { active, revoke },
      all { not(expired), expire },
    }
  }

  // Safety:
  // - the ledger equals the notionals of orders that still hold spend
  //   (reserved, in flight, ambiguous, submitted, filled), so an unknown
  //   outcome never reopens capacity and the zero clamp is never engaged;
  // - the ledger never exceeds the rolling cap;
  // - no committed fill exceeds the per-order cap;
  // - no submission starts after revoke;
  // - every accepted result the route observes after revoke has its
  //   `submitted-after-revoke` audit.
  val inv =
    ledgerConserved(reserved, orderState, orderNotional)
    and reserved <= DAILY_CAP
    and ORDERS.forall(o => orderState.get(o) == "filled" implies orderNotional.get(o) <= PER_ORDER_CAP)
    and noSubmitAfterRevoke
    and fillsAudited(acceptedAfterRevoke, afterRevokeAudit)

  run tradingSessionReachableTest = init
    .then(reserve(0, 0, 40)).expect(reserved == 40 and inv)
    .then(reserve(1, 1, 40)).expect(reserved == 80 and inv)
    .then(dispatch(0)).expect(orderState.get(0) == "submitting" and inv)
    .then(venue(0, "filled")).expect(orderState.get(0) == "filled" and reserved == 80 and inv)
    .then(dispatch(1))
    .then(venue(1, "rejected")).expect(orderState.get(1) == "released" and reserved == 40 and inv)
    .then(reserve(2, 1, 40)).expect(reserved == 80 and inv)
    .then(preDispatchFail(2)).expect(orderState.get(2) == "released" and reserved == 40 and inv)

  // Unknown outcome (thrown after a possible send) keeps the spend and is
  // reconciled to submitted without a release.
  run unknownReconciledReachableTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(venue(0, "thrown")).expect(orderState.get(0) == "ambiguous" and reserved == 40 and inv)
    .then(reconcile(0)).expect(lastOutcome == "reconciled" and orderState.get(0) == "submitted" and reserved == 40 and inv)

  // A bare `{status:"err"}` is checkpointed as submitted and keeps its spend.
  run bareErrSubmittedReachableTest = init
    .then(reserve(0, 0, 20))
    .then(dispatch(0))
    .then(venue(0, "bareErr")).expect(lastOutcome == "submitted" and orderState.get(0) == "submitted" and reserved == 20 and inv)

  // Revoke while the order is in flight: the fill lands and is audited.
  run revokeInFlightReachableTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(revoke).expect(orderState.get(0) == "submitting" and not(active) and inv)
    .then(venue(0, "filled")).expect(
      lastOutcome == "filled_after_revoke"
      and acceptedAfterRevoke.get(0) and afterRevokeAudit.get(0)
      and reserved == 40 and inv)

  // Expiry while in flight: the post-submit re-check also audits it.
  run expireInFlightReachableTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(expire)
    .then(venue(0, "resting")).expect(
      lastOutcome == "submitted_after_revoke" and afterRevokeAudit.get(0)
      and not(acceptedAfterRevoke.get(0)) and inv)

  // Adversarial rejection: unlisted asset, per-order overshoot, concurrent orders
  // that would jointly overshoot the daily cap, and reserve after revoke.
  run tradingSessionRejectTest = init
    .then(reserve(0, 2, 20)).expect(lastOutcome == "asset-not-allowed" and reserved == 0 and inv)
    .then(init)
    .then(reserve(0, 0, 60)).expect(lastOutcome == "per-order-cap-exceeded" and reserved == 0 and inv)
    .then(init)
    .then(reserve(0, 0, 40))
    .then(reserve(1, 1, 40))
    .then(reserve(2, 0, 40)).expect(lastOutcome == "daily-cap-exceeded" and reserved == 80 and inv)
    .then(init)
    .then(revoke)
    .then(reserve(0, 0, 20)).expect(lastOutcome == "session-not-active" and reserved == 0 and inv)
    .then(init)
    .then(expire)
    .then(reserve(0, 0, 20)).expect(lastOutcome == "session-not-active" and reserved == 0 and inv)

  // Submit after revoke (or expiry) is refused at the pre-POST re-check and
  // the reservation is released.
  run submitAfterRevokeRejectTest = init
    .then(reserve(0, 0, 40))
    .then(revoke)
    .then(dispatch(0)).expect(
      lastOutcome == "revoked-before-submit" and orderState.get(0) == "released"
      and reserved == 0 and submitsAfterRevoke == 0 and inv)
    .then(init)
    .then(reserve(0, 0, 40))
    .then(expire)
    .then(dispatch(0)).expect(lastOutcome == "revoked-before-submit" and reserved == 0 and inv)

  // An ambiguous outcome cannot be released: no current transition releases it,
  // and a ledger that dropped its notional would violate conservation.
  run ambiguousReleaseRejectTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(venue(0, "thrown"))
    .then(preDispatchFail(0)).expect(lastOutcome == "prefail_noop" and reserved == 40 and inv)
    .then(venue(0, "rejected")).expect(lastOutcome == "venue_noop" and reserved == 40 and inv)
    .then(dispatch(0)).expect(
      lastOutcome == "dispatch_noop" and orderState.get(0) == "ambiguous" and reserved == 40 and inv
      and not(ledgerConserved(clampRelease(reserved, 40), orderState, orderNotional)))

  // A second reconcile finds no claimable row and changes nothing.
  run doubleReconcileRejectTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(venue(0, "thrown"))
    .then(reconcile(0)).expect(lastOutcome == "reconciled" and inv)
    .then(reconcile(0)).expect(lastOutcome == "reconcile_noop" and orderState.get(0) == "submitted" and reserved == 40 and inv)

  // A fill observed after revoke without its audit is rejected by `inv`.
  run unauditedFillRejectTest = init
    .then(reserve(0, 0, 40))
    .then(dispatch(0))
    .then(revoke)
    .then(venue(0, "filled")).expect(
      inv and acceptedAfterRevoke.get(0)
      and not(fillsAudited(acceptedAfterRevoke, afterRevokeAudit.set(0, false))))
}
