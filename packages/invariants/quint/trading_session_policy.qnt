// covered_files: packages/trade-sessions/src/index.ts, packages/policy-engine/src/evaluators.ts, packages/policy-engine/src/trade-order.ts, packages/plugin-trading/src/routes/trade.ts, packages/plugin-trading/src/routes/trade-recovery.ts, packages/venue-hyperliquid/src/index.ts
// last_checked_sha: cd57d0447c
// drift_reviewed: #765 D7. Lease writes and expiry checks use database time. The clock source is not modeled.
// drift_reviewed: HYPERLIQUID_FETCH_TIMEOUT_MS is now validated at load to an integer from 1000 to 20000 ms, so the HL venue call stays at least 10 s inside the 30 s recovery lease. Timeouts and leases are not modelled; no transition changed.
// drift_reviewed: #765 Polymarket loser parity r1. T6 checkpoints before its winner-only cancel diagnostic; lookup evidence needs the matching order hash and a LIVE or MATCHED status. Polymarket stays unmodelled; covered by unit and real-PG tests.
// drift_reviewed: #765 Polymarket loser parity. The Polymarket route now uses the slice C loser read for T6/T9/T13b and bounds its order POST below the lease. Polymarket is not modelled or replayed; real-PG tests cover it.
// drift_reviewed: #765 slice C. D5/D7: atomic reconcile and live lease refusal, T6/T9 and T13b loser reads, replay and mutants. T7 late rejection remains FINDING T2.
// drift_reviewed: #765 slice A (v6-1 fixed). `normalizeOrderResult` classifies by allow-list with an explicit `kind`; the route holds `unknown` (bare err, `statuses:[{}]`, any unlisted body) as ambiguous; `hyperliquidOrderStatusEvidence` requires a matching cloid (lookup side, outside the venue transition). Model and replay updated.
// drift_reviewed: #765 slice A r1. A singleton status carrying more than one of error/filled/resting, or a blank error, is unknown (held ambiguous), not a rejection. In the model this is one more raw body under the unknown kinds (`bareErr`/`okEmpty`); no transition changed.
//
// Protocol: auto-trading session authority with a rolling multi-asset USD cap,
// and trade settlement as the order routes implement it today (#968 / #765).
//
// Authority split
// - `active`/`expired` are authoritative (SQL row and clock). The fence and
//   `reserveSpend` read SQL.
// - Route activity checks (`getActive`: admission, the pre-POST re-check and
//   the post-submit re-check) are cache-first. `cacheStale` models a Redis
//   entry that still shows the session active after revoke: a post-commit
//   `writeRedis` of an earlier active snapshot that lands after revoke's
//   `deleteRedis`, or a failed delete. Staleness is bounded by session expiry
//   (`refreshExpiry` turns an expired snapshot inactive). Only `gapStep`
//   enables `staleCacheWrite`.
//
// Settlement (current behavior)
// - `reserve`: cache-first admission (`getActive`, then `evaluateTradeOrder`),
//   then the SQL fence and the atomic `reserveSpend`.
// - `dispatch`: pre-POST re-check; release when not observed live, otherwise
//   the `submitting` checkpoint and an outstanding direct venue call.
// - `venue` consumes the outstanding direct call exactly once:
//     filled, resting          -> keep spend, `submitted` checkpoint, post-submit
//                                 re-check audits `submitted-after-revoke`
//     rejected, notAttempted   -> release, `rejected` checkpoint
//     thrown, bareErr, okEmpty -> keep spend, `ambiguous` checkpoint (D1: the
//                                 outcome is unknown, no submitted audit)
//   If reconcile already claimed the row, the checkpoint CAS misses but the
//   route effects before it (release, audit) still happen ("late" results).
//   T6/T9 losers read the journal instead of completing idempotency.
// - `reconcile`: stale-claim CAS, `submitting`/`ambiguous` -> `submitted`, no
//   release, no after-revoke audit.
// - `revoke`, `expire`: at any time, including in flight.
// - `releaseSpend` clamps at zero.
//
// Scope of `inv`: `step`, `orderStep` and `inFlightStep` run with a coherent
// cache and no late rejection after reconcile. Under those schedules `inv`
// holds. `gapStep` adds the two current divergences (stale cache, late
// rejection after reconcile) and is checked against `invCurrentCode`, the
// weaker guarantee the code actually gives; see DRIFT.md FINDING T1 and T2.
// The planned fixes are in `trading_settlement_planned.qnt`.
module trading_session_policy {
  pure val ORDERS = 0.to(2)
  pure val ASSETS = 0.to(2)
  pure val NOTIONALS = Set(20, 40, 60)
  pure val PER_ORDER_CAP = 50
  pure val DAILY_CAP = 100

  // Venue outcomes the current routes distinguish. The mapping from the raw
  // Hyperliquid response is `normalizeOrderResult` (venue-hyperliquid), by
  // allow-list (#765 slice A, design D1): a single `statuses[0].error` is
  // `rejected`; a single `filled`/`resting` status with a venue oid is
  // accepted under that name; a bare HTTP 200 `{status:"err"}` with no
  // statuses (`bareErr`) and every other HTTP 200 body, for example
  // `statuses:[{}]` (`okEmpty`), is unknown; a non-2xx or a transport failure
  // throws (`thrown`). The route holds every unknown outcome as `ambiguous`.
  pure val VENUE_KINDS = Set("filled", "resting", "bareErr", "okEmpty", "rejected", "notAttempted", "thrown")
  // `okEmpty` is model-identical to `bareErr` (both unknown). The kill-switch
  // schedules sample this set so their seeded coverage of in-flight revoke and
  // expiry is unchanged; `step` and `orderStep` sample every kind.
  pure val KILL_SWITCH_VENUE_KINDS = VENUE_KINDS.exclude(Set("okEmpty"))

  // Orders whose reservation is still held by the ledger.
  pure val HOLDS_SPEND = Set("reserved", "submitting", "ambiguous", "submitted", "filled")

  pure def allowed(asset: int): bool = asset == 0 or asset == 1

  // `releaseSpend`: greatest(dailySpendUsd - amount, 0).
  pure def clampRelease(ledger: int, amount: int): int =
    if (ledger >= amount) ledger - amount else 0

  pure def isRelease(kind: str): bool = kind == "rejected" or kind == "notAttempted"
  pure def isAccepted(kind: str): bool = kind == "filled" or kind == "resting"
  // Unknown outcome: the order may have been placed. Spend held, `ambiguous`.
  pure def isUnknown(kind: str): bool = kind == "thrown" or kind == "bareErr" or kind == "okEmpty"

  // Authoritative session state (SQL row, clock).
  var active: bool
  var expired: bool
  // The cache still shows the session active after revoke (FINDING T1).
  var cacheStale: bool
  // dailySpendUsd carried by the stale cache entry.
  var staleSpend: int
  // Ghost: a stale active cache entry existed at some point (latched).
  var staleEver: bool
  // dailySpendUsd in the most recent active snapshot written to the cache
  // (`writeRedis` after `createSession`, `reserveSpend`, or a `releaseSpend`
  // while the session is active and unexpired).
  var cacheSpend: int
  var reserved: int
  // none | rejected | reserved | submitting | ambiguous | submitted | filled | released
  var orderState: int -> str
  var orderNotional: int -> int
  // A recovery row exists for the order.
  var journaled: int -> bool
  // The direct route's venue call is outstanding; its result is consumed once.
  var pending: int -> bool
  // Ghost: submissions started while the session was revoked.
  var submitsAfterRevoke: int
  // Ghost: the direct route received an accepted result while revoked.
  var acceptedAfterRevoke: int -> bool
  // Route effect: `trade.order.submitted-after-revoke` audit written.
  var afterRevokeAudit: int -> bool
  // Ghost: reconciliation moved an order to submitted while revoked (I6(b)).
  var reconciledAfterRevoke: int -> bool
  // Ghost: a late direct rejection released spend after reconcile had already
  // checkpointed the row as submitted (FINDING T2).
  var lateReleased: int -> bool
  // D5/D7: observable outcome of the last contended Hyperliquid checkpoint.
  // stored = 0 means no idempotency completion by the loser.
  type Cas = { path: str, claimed: bool, status: int, stored: int }
  var lastCas: Cas
  var lastOutcome: str

  pure def loserStatus(state: str): int =
    if (state == "submitted" or state == "filled") 200
    else if (state == "released") 400 else 409

  pure def stableCas(c: Cas): bool =
    c.stored == 0 and (c.path == "none"
      or (c.path == "live" and not(c.claimed) and c.status == 409)
      or (c.path == "race" and c.claimed and c.status == 200)
      or (c.path == "direct" and not(c.claimed) and c.status == 200))

  pure def heldSpend(st: int -> str, nt: int -> int): int =
    ORDERS.fold(0, (acc, o) => if (HOLDS_SPEND.contains(st.get(o))) acc + nt.get(o) else acc)

  pure def lateReleasedSpend(late: int -> bool, nt: int -> int): int =
    ORDERS.fold(0, (acc, o) => if (late.get(o)) acc + nt.get(o) else acc)

  pure def ledgerConserved(ledger: int, st: int -> str, nt: int -> int): bool =
    ledger == heldSpend(st, nt)

  pure def fillsAudited(accepted: int -> bool, audit: int -> bool): bool =
    ORDERS.forall(o => accepted.get(o) implies audit.get(o))

  def noSubmitAfterRevoke: bool = submitsAfterRevoke == 0

  // Cache-first `getActive`: SQL or a stale active entry, unless expired
  // (`refreshExpiry` turns an expired snapshot inactive, and the Redis TTL is
  // the remaining session lifetime).
  def observedLive: bool = (active or cacheStale) and not(expired)

  // A direct result that would release spend after reconcile claimed its row.
  def lateRelease(o: int, kind: str): bool =
    pending.get(o) and orderState.get(o) != "submitting" and isRelease(kind)

  action init = all {
    active' = true,
    expired' = false,
    cacheStale' = false,
    staleSpend' = 0,
    staleEver' = false,
    cacheSpend' = 0,
    reserved' = 0,
    orderState' = ORDERS.mapBy(_ => "none"),
    orderNotional' = ORDERS.mapBy(_ => 0),
    journaled' = ORDERS.mapBy(_ => false),
    pending' = ORDERS.mapBy(_ => false),
    submitsAfterRevoke' = 0,
    acceptedAfterRevoke' = ORDERS.mapBy(_ => false),
    afterRevokeAudit' = ORDERS.mapBy(_ => false),
    reconciledAfterRevoke' = ORDERS.mapBy(_ => false),
    lateReleased' = ORDERS.mapBy(_ => false),
    lastCas' = { path: "none", claimed: false, status: 0, stored: 0 },
    lastOutcome' = "init",
  }

  // Route admission: cache-first `getActive`, then `evaluateTradeOrder` on
  // that snapshot (venue, asset, leverage, per-order cap, daily cap against
  // the snapshot's spend). Holds no spend. Price resolution I/O separates it
  // from the fence, so revoke or expiry can land in between.
  action admit(o: int, asset: int, notional: int): bool = {
    val fresh = orderState.get(o) == "none"
    val seenLive = observedLive
    val assetOk = allowed(asset)
    val perOrderOk = notional > 0 and notional <= PER_ORDER_CAP
    val policySpend = if (cacheStale) staleSpend else reserved
    val policyCapOk = policySpend + notional <= DAILY_CAP
    val ok = fresh and seenLive and assetOk and perOrderOk and policyCapOk
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = cacheSpend,
      reserved' = reserved,
      orderState' = if (ok) orderState.set(o, "admitted") else if (fresh) orderState.set(o, "rejected") else orderState,
      orderNotional' = if (ok) orderNotional.set(o, notional) else orderNotional,
      journaled' = journaled,
      pending' = pending,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lateReleased' = lateReleased,
      lastCas' = lastCas,
      lastOutcome' =
        if (not(fresh)) "duplicate_order"
        else if (not(seenLive)) "session-not-active"
        else if (not(assetOk)) "asset-not-allowed"
        else if (not(perOrderOk)) "per-order-cap-exceeded"
        else if (not(policyCapOk)) "daily-cap-exceeded"
        else "admitted",
    }
  }

  // SQL fence (active and unexpired under the advisory lock), then the atomic
  // conditional `reserveSpend` (active, unexpired, aggregate cap).
  action fence(o: int): bool = {
    val ready = orderState.get(o) == "admitted"
    val fenceOk = active and not(expired)
    val capOk = reserved + orderNotional.get(o) <= DAILY_CAP
    val ok = ready and fenceOk and capOk
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = if (ok) reserved + orderNotional.get(o) else cacheSpend,
      reserved' = if (ok) reserved + orderNotional.get(o) else reserved,
      orderState' = if (ok) orderState.set(o, "reserved") else if (ready) orderState.set(o, "rejected") else orderState,
      orderNotional' = if (ready and not(ok)) orderNotional.set(o, 0) else orderNotional,
      journaled' = journaled,
      pending' = pending,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lateReleased' = lateReleased,
      lastCas' = lastCas,
      lastOutcome' =
        if (not(ready)) "fence_noop"
        else if (not(fenceOk)) "session-not-active"
        else if (not(capOk)) "daily-cap-exceeded"
        else "reserved",
    }
  }

  // Pre-POST activity re-check (cache-first), then the journal row and the
  // `submitting` checkpoint; the direct venue call becomes outstanding.
  action dispatch(o: int): bool = {
    val ready = orderState.get(o) == "reserved"
    val start = ready and observedLive
    val abort = ready and not(observedLive)
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = cacheSpend,
      reserved' = if (abort) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' =
        if (start) orderState.set(o, "submitting")
        else if (abort) orderState.set(o, "released")
        else orderState,
      orderNotional' = orderNotional,
      journaled' = if (start) journaled.set(o, true) else journaled,
      pending' = if (start) pending.set(o, true) else pending,
      submitsAfterRevoke' = if (start and not(active)) submitsAfterRevoke + 1 else submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lateReleased' = lateReleased,
      lastCas' = lastCas,
      lastOutcome' = if (start) "submitting" else if (abort) "revoked-before-submit" else "dispatch_noop",
    }
  }

  // Leverage, signing, order identity or journal conflict failure before any
  // venue call.
  action preDispatchFail(o: int): bool = {
    val ready = orderState.get(o) == "reserved"
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = if (ready and active and not(expired)) clampRelease(reserved, orderNotional.get(o)) else cacheSpend,
      reserved' = if (ready) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' = if (ready) orderState.set(o, "released") else orderState,
      orderNotional' = orderNotional,
      journaled' = journaled,
      pending' = pending,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lateReleased' = lateReleased,
      lastCas' = lastCas,
      lastOutcome' = if (ready) "pre-dispatch-failed" else "prefail_noop",
    }
  }

  // The direct route consumes its venue result exactly once. Release and the
  // post-submit audit happen before the token checkpoint CAS; if reconcile
  // already claimed the row the CAS misses and nothing is rolled back.
  action venue(o: int, kind: str): bool = {
    val mine = pending.get(o)
    val rowOwned = mine and orderState.get(o) == "submitting"
    val late = mine and not(rowOwned)
    val releases = mine and isRelease(kind)
    val accepted = mine and isAccepted(kind)
    val audit = accepted and not(observedLive)
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = if (releases and active and not(expired)) clampRelease(reserved, orderNotional.get(o)) else cacheSpend,
      reserved' = if (releases) clampRelease(reserved, orderNotional.get(o)) else reserved,
      orderState' =
        if (rowOwned and releases) orderState.set(o, "released")
        else if (rowOwned and isUnknown(kind)) orderState.set(o, "ambiguous")
        else if (rowOwned and kind == "filled") orderState.set(o, "filled")
        else if (rowOwned and accepted) orderState.set(o, "submitted")
        else orderState,
      orderNotional' = orderNotional,
      journaled' = journaled,
      pending' = if (mine) pending.set(o, false) else pending,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = if (accepted and not(active)) acceptedAfterRevoke.set(o, true) else acceptedAfterRevoke,
      afterRevokeAudit' = if (audit) afterRevokeAudit.set(o, true) else afterRevokeAudit,
      reconciledAfterRevoke' = reconciledAfterRevoke,
      lateReleased' = if (late and releases) lateReleased.set(o, true) else lateReleased,
      lastCas' = if (late and not(releases))
        { path: "direct", claimed: rowOwned, status: loserStatus(orderState.get(o)), stored: 0 }
        else lastCas,
      lastOutcome' =
        if (not(mine)) "venue_noop"
        else if (late and releases) "late_rejected"
        else if (late and isUnknown(kind)) "late_ambiguous"
        else if (late and audit and not(active)) "late_accepted_after_revoke"
        else if (late and audit) "late_accepted_after_expiry"
        else if (late) "late_accepted"
        else if (kind == "rejected") "rejected"
        else if (kind == "notAttempted") "pre-dispatch-failed"
        else if (isUnknown(kind)) "ambiguous"
        else if (audit and not(active) and kind == "filled") "filled_after_revoke"
        else if (audit and not(active)) "submitted_after_revoke"
        else if (audit) "submitted_after_expiry"
        else if (kind == "filled") "filled"
        else "submitted",
    }
  }

  // Time abstraction: aged means past the lease refreshed at dispatch, not
  // time since insert. Ambiguous releases the lease. Model two accepted
  // lookups by their linearization: the loser observes the post-CAS row,
  // never a separate claim. No release and no after-revoke audit here.
  action reconcile(o: int, aged: bool): bool = {
    val prior = orderState.get(o)
    val unresolved = prior == "submitting" or prior == "ambiguous"
    val live = prior == "submitting" and not(aged)
    val claimable = unresolved and not(live)
    val visible = if (claimable) "submitted" else prior
    all {
      active' = active,
      expired' = expired,
      cacheStale' = cacheStale,
      staleSpend' = staleSpend,
      staleEver' = staleEver,
      cacheSpend' = cacheSpend,
      reserved' = reserved,
      orderState' = orderState.set(o, visible),
      orderNotional' = orderNotional,
      journaled' = journaled,
      pending' = pending,
      submitsAfterRevoke' = submitsAfterRevoke,
      acceptedAfterRevoke' = acceptedAfterRevoke,
      afterRevokeAudit' = afterRevokeAudit,
      reconciledAfterRevoke' =
        if (claimable and not(active)) reconciledAfterRevoke.set(o, true) else reconciledAfterRevoke,
      lateReleased' = lateReleased,
      lastCas' = if (unresolved)
        { path: if (live) "live" else "race", claimed: claimable, status: loserStatus(visible), stored: 0 }
        else lastCas,
      lastOutcome' =
        if (live) "lease_live"
        else if (claimable) "reconciled"
        else if (journaled.get(o)) "reconcile_lost"
        else "reconcile_noop",
    }
  }

  // `revokeSession`: SQL status, then `deleteRedis`.
  action revoke: bool = all {
    active' = false,
    expired' = expired,
    cacheStale' = false,
    staleSpend' = staleSpend,
    staleEver' = staleEver,
    cacheSpend' = cacheSpend,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    journaled' = journaled,
    pending' = pending,
    submitsAfterRevoke' = submitsAfterRevoke,
    acceptedAfterRevoke' = acceptedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    reconciledAfterRevoke' = reconciledAfterRevoke,
    lateReleased' = lateReleased,
    lastCas' = lastCas,
    lastOutcome' = "revoked",
  }

  action expire: bool = all {
    active' = active,
    expired' = true,
    cacheStale' = false,
    staleSpend' = staleSpend,
    staleEver' = staleEver,
    cacheSpend' = cacheSpend,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    journaled' = journaled,
    pending' = pending,
    submitsAfterRevoke' = submitsAfterRevoke,
    acceptedAfterRevoke' = acceptedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    reconciledAfterRevoke' = reconciledAfterRevoke,
    lateReleased' = lateReleased,
    lastCas' = lastCas,
    lastOutcome' = "expired",
  }

  // FINDING T1: a delayed `writeRedis` of an earlier active snapshot (for
  // example `reserveSpend`'s post-commit setex) lands after revoke's
  // `deleteRedis`, or the delete failed. Bounded by expiry.
  action staleCacheWrite: bool = all {
    not(active),
    not(expired),
    not(cacheStale),
    active' = active,
    expired' = expired,
    cacheStale' = true,
    staleSpend' = cacheSpend,
    staleEver' = true,
    cacheSpend' = cacheSpend,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    journaled' = journaled,
    pending' = pending,
    submitsAfterRevoke' = submitsAfterRevoke,
    acceptedAfterRevoke' = acceptedAfterRevoke,
    afterRevokeAudit' = afterRevokeAudit,
    reconciledAfterRevoke' = reconciledAfterRevoke,
    lateReleased' = lateReleased,
    lastCas' = lastCas,
    lastOutcome' = "stale_cache_active",
  }

  // Coherent schedules: no stale cache, no late rejection after reconcile.
  action step = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = NOTIONALS.oneOf()
    nondet k = VENUE_KINDS.oneOf()
    nondet aged = Set(true, false).oneOf()
    any {
      admit(o, a, n),
      fence(o),
      dispatch(o),
      preDispatchFail(o),
      all { not(lateRelease(o, k)), venue(o, k) },
      reconcile(o, aged),
      revoke,
      expire,
    }
  }

  // Order-focused step (no kill switch / expiry), enabled transitions only
  // (`--step=orderStep`).
  action orderStep = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = Set(40, 60).oneOf()
    nondet k = VENUE_KINDS.oneOf()
    nondet aged = Set(true, false).oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { orderState.get(o) == "reserved", preDispatchFail(o) },
      all { pending.get(o), not(lateRelease(o, k)), venue(o, k) },
      all { journaled.get(o), reconcile(o, aged) },
    }
  }

  // Kill-switch step: revoke and expiry while orders are in flight, and late
  // accepted results after reconcile (`--step=inFlightStep`).
  action inFlightStep = {
    nondet o = Set(0, 1).oneOf()
    nondet a = Set(0, 1).oneOf()
    nondet n = Set(20, 40).oneOf()
    nondet k = KILL_SWITCH_VENUE_KINDS.oneOf()
    nondet aged = Set(true, false).oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { pending.get(o), not(lateRelease(o, k)), venue(o, k) },
      all { journaled.get(o), reconcile(o, aged) },
      all { active, revoke },
      all { not(expired), expire },
    }
  }

  // Focus on revoke between dispatch and a direct acceptance. Either the
  // direct route or an aged-lease reconcile can publish the first checkpoint.
  action revokeRaceStep = {
    nondet o = Set(0).oneOf()
    nondet a = Set(0).oneOf()
    nondet n = Set(40).oneOf()
    nondet k = Set("filled", "resting").oneOf()
    nondet aged = Set(true).oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { pending.get(o), active, revoke },
      all { not(active), orderState.get(o) == "submitting", reconcile(o, aged) },
      all { not(active), pending.get(o), venue(o, k) },
    }
  }

  // Rolling-cap step: admission and reservation only, so the cap refusals
  // (route policy and SQL `reserveSpend`) are reached (`--step=capStep`).
  action capStep = {
    nondet o = ORDERS.oneOf()
    nondet a = Set(0, 1).oneOf()
    nondet n = Set(40).oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
    }
  }

  // Expiry while orders are in flight, without revoke, so expiry-audited
  // results are reached separately from revoke-audited ones
  // (`--step=expiryStep`).
  action expiryStep = {
    nondet o = Set(0).oneOf()
    nondet a = Set(0).oneOf()
    nondet n = Set(40).oneOf()
    nondet k = KILL_SWITCH_VENUE_KINDS.oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { pending.get(o), not(lateRelease(o, k)), venue(o, k) },
      all { not(expired), orderState.get(o) == "submitting", expire },
    }
  }

  // Current-code schedules: adds the stale cache and late rejections after
  // reconcile (`--step=gapStep`). Checked against `invCurrentCode`.
  action gapStep = {
    nondet o = Set(0).oneOf()
    nondet a = Set(0).oneOf()
    nondet n = Set(40).oneOf()
    nondet k = KILL_SWITCH_VENUE_KINDS.oneOf()
    nondet aged = Set(true, false).oneOf()
    any {
      all { orderState.get(o) == "none", admit(o, a, n) },
      all { orderState.get(o) == "admitted", fence(o) },
      all { orderState.get(o) == "reserved", dispatch(o) },
      all { pending.get(o), venue(o, k) },
      all { journaled.get(o), reconcile(o, aged) },
      all { active, revoke },
      all { not(expired), expire },
      staleCacheWrite,
    }
  }

  // Safety on coherent schedules (`step`, `orderStep`, `inFlightStep`):
  // - the ledger equals the notionals of orders that still hold spend, so an
  //   unknown outcome never reopens capacity and the zero clamp is unengaged;
  // - the ledger never exceeds the rolling cap;
  // - no committed fill exceeds the per-order cap;
  // - no submission starts after revoke;
  // - every accepted result the route observes after revoke is audited.
  val inv =
    ledgerConserved(reserved, orderState, orderNotional)
    and stableCas(lastCas)
    and reserved <= DAILY_CAP
    and ORDERS.forall(o => orderState.get(o) == "filled" implies orderNotional.get(o) <= PER_ORDER_CAP)
    and noSubmitAfterRevoke
    and fillsAudited(acceptedAfterRevoke, afterRevokeAudit)

  // What the current code guarantees on every schedule (`gapStep`). Weaker
  // than `inv` exactly by FINDING T1 and T2:
  // - the ledger equals held spend minus late-released notionals (T2), and
  //   never exceeds the cap;
  // - no submission after revoke and no missing audit unless the cache
  //   reported the session active after revoke (T1).
  val invCurrentCode =
    reserved == heldSpend(orderState, orderNotional) - lateReleasedSpend(lateReleased, orderNotional)
    and stableCas(lastCas)
    and reserved <= DAILY_CAP
    and ORDERS.forall(o => orderState.get(o) == "filled" implies orderNotional.get(o) <= PER_ORDER_CAP)
    and (staleEver or noSubmitAfterRevoke)
    and (staleEver or fillsAudited(acceptedAfterRevoke, afterRevokeAudit))

  run tradingSessionReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0)).expect(reserved == 40 and inv)
    .then(admit(1, 1, 40)).then(fence(1)).expect(reserved == 80 and inv)
    .then(dispatch(0)).expect(orderState.get(0) == "submitting" and inv)
    .then(venue(0, "filled")).expect(orderState.get(0) == "filled" and reserved == 80 and inv)
    .then(dispatch(1))
    .then(venue(1, "rejected")).expect(orderState.get(1) == "released" and reserved == 40 and inv)
    .then(admit(2, 1, 40)).then(fence(2)).expect(reserved == 80 and inv)
    .then(preDispatchFail(2)).expect(orderState.get(2) == "released" and reserved == 40 and inv)

  // Unknown outcome (thrown after a possible send) keeps the spend and is
  // reconciled to submitted without a release.
  run unknownReconciledReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "thrown")).expect(orderState.get(0) == "ambiguous" and reserved == 40 and inv)
    .then(reconcile(0, true)).expect(lastOutcome == "reconciled" and orderState.get(0) == "submitted" and reserved == 40 and inv)

  // D1 (v6-1 fixed): a bare `{status:"err"}` and an `ok` body with an empty
  // status are unknown outcomes: `ambiguous`, spend kept, never `submitted` by
  // the direct route; only a later reconcile can prove acceptance.
  run bareErrAmbiguousReachableTest = init
    .then(admit(0, 0, 20)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "bareErr")).expect(lastOutcome == "ambiguous" and orderState.get(0) == "ambiguous" and reserved == 20 and inv)
    .then(reconcile(0, true)).expect(lastOutcome == "reconciled" and orderState.get(0) == "submitted" and reserved == 20 and inv)
    .then(init)
    .then(admit(0, 0, 20)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "okEmpty")).expect(lastOutcome == "ambiguous" and orderState.get(0) == "ambiguous" and reserved == 20 and inv)

  // Adversarial: the bare err is neither released (that would be a rejection)
  // nor checkpointed submitted (that would be an acceptance).
  run bareErrNotSettledRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "bareErr")).expect(
      orderState.get(0) != "submitted" and orderState.get(0) != "released"
      and reserved == 40 and not(afterRevokeAudit.get(0)) and inv
      and not(ledgerConserved(clampRelease(reserved, 40), orderState, orderNotional)))

  // Revoke while the order is in flight: the fill lands and is audited.
  run revokeInFlightReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(revoke).expect(orderState.get(0) == "submitting" and not(active) and inv)
    .then(venue(0, "filled")).expect(
      lastOutcome == "filled_after_revoke"
      and acceptedAfterRevoke.get(0) and afterRevokeAudit.get(0)
      and reserved == 40 and inv)

  // Expiry while in flight: the post-submit re-check also audits it.
  run expireInFlightReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(expire)
    .then(venue(0, "resting")).expect(
      lastOutcome == "submitted_after_expiry" and afterRevokeAudit.get(0)
      and not(acceptedAfterRevoke.get(0)) and inv)

  // Adversarial rejection: unlisted asset, per-order overshoot, concurrent orders
  // that would jointly overshoot the daily cap, and reserve after revoke.
  run tradingSessionRejectTest = init
    .then(admit(0, 2, 20)).expect(lastOutcome == "asset-not-allowed" and reserved == 0 and inv)
    .then(init)
    .then(admit(0, 0, 60)).expect(lastOutcome == "per-order-cap-exceeded" and reserved == 0 and inv)
    .then(init)
    .then(admit(0, 0, 40)).then(fence(0))
    .then(admit(1, 1, 40)).then(fence(1))
    .then(admit(2, 0, 40)).expect(lastOutcome == "daily-cap-exceeded" and reserved == 80 and inv)
    .then(init)
    .then(revoke)
    .then(admit(0, 0, 20)).expect(lastOutcome == "session-not-active" and reserved == 0 and inv)
    .then(init)
    .then(expire)
    .then(admit(0, 0, 20)).expect(lastOutcome == "session-not-active" and reserved == 0 and inv)

  // Revoke between admission and the fence: the SQL fence refuses and holds
  // no spend.
  run fenceAfterRevokeRejectTest = init
    .then(admit(0, 0, 40)).expect(lastOutcome == "admitted" and reserved == 0 and inv)
    .then(revoke)
    .then(fence(0)).expect(lastOutcome == "session-not-active" and orderState.get(0) == "rejected" and reserved == 0 and inv)

  // Submit after revoke (or expiry) is refused at the pre-POST re-check and
  // the reservation is released.
  run submitAfterRevokeRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(revoke)
    .then(dispatch(0)).expect(
      lastOutcome == "revoked-before-submit" and orderState.get(0) == "released"
      and reserved == 0 and submitsAfterRevoke == 0 and inv)
    .then(init)
    .then(admit(0, 0, 40)).then(fence(0))
    .then(expire)
    .then(dispatch(0)).expect(lastOutcome == "revoked-before-submit" and reserved == 0 and inv)

  // An ambiguous outcome cannot be released: no current transition releases it,
  // and a ledger that dropped its notional would violate conservation.
  run ambiguousReleaseRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "thrown"))
    .then(preDispatchFail(0)).expect(lastOutcome == "prefail_noop" and reserved == 40 and inv)
    .then(venue(0, "rejected")).expect(lastOutcome == "venue_noop" and reserved == 40 and inv)
    .then(dispatch(0)).expect(
      lastOutcome == "dispatch_noop" and orderState.get(0) == "ambiguous" and reserved == 40 and inv
      and not(ledgerConserved(clampRelease(reserved, 40), orderState, orderNotional)))

  run leaseAndLateThrowReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0)).then(dispatch(0))
    .then(reconcile(0, false)).expect(lastOutcome == "lease_live" and lastCas.status == 409
      and orderState.get(0) == "submitting" and inv)
    .then(reconcile(0, true)).expect(lastCas.status == 200 and lastCas.claimed and inv)
    .then(venue(0, "thrown")).expect(lastCas.path == "direct" and lastCas.status == 200
      and lastCas.stored == 0 and reserved == 40 and inv)

  run staleLoserRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0)).then(dispatch(0))
    .then(reconcile(0, true)).expect(inv and not(stableCas(lastCas.with("status", 409))))
    .then(venue(0, "bareErr")).expect(inv and not(stableCas(lastCas.with("stored", 502))))

  // A second reconcile finds no claimable row and changes nothing.
  run doubleReconcileRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(venue(0, "thrown"))
    .then(reconcile(0, true)).expect(lastOutcome == "reconciled" and inv)
    .then(reconcile(0, true)).expect(lastOutcome == "reconcile_lost" and orderState.get(0) == "submitted" and reserved == 40 and inv)

  // A fill observed after revoke without its audit is rejected by `inv`.
  run unauditedFillRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(revoke)
    .then(venue(0, "filled")).expect(
      inv and acceptedAfterRevoke.get(0)
      and not(fillsAudited(acceptedAfterRevoke, afterRevokeAudit.set(0, false))))

  // Late accepted result after reconcile (P1 r1): the direct route still runs
  // its post-submit re-check and writes the audit, then loses the checkpoint.
  run lateAcceptedAfterReconcileReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(revoke)
    .then(reconcile(0, true)).expect(reconciledAfterRevoke.get(0) and pending.get(0) and inv)
    .then(venue(0, "filled")).expect(
      lastOutcome == "late_accepted_after_revoke" and afterRevokeAudit.get(0)
      and lastCas.path == "direct" and lastCas.status == 200 and lastCas.stored == 0
      and orderState.get(0) == "submitted" and not(pending.get(0)) and reserved == 40 and inv)
    .then(venue(0, "filled")).expect(lastOutcome == "venue_noop" and inv)

  // FINDING T2: a late direct rejection after reconcile releases spend that
  // the submitted row still holds. Reachable in the current code; it breaks
  // `inv` (conservation) and is accounted for by `invCurrentCode`.
  run lateRejectionAfterReconcileReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(dispatch(0))
    .then(reconcile(0, true))
    .then(venue(0, "rejected")).expect(
      lastOutcome == "late_rejected" and orderState.get(0) == "submitted"
      and reserved == 0 and lateReleased.get(0)
      and not(inv) and invCurrentCode)

  // FINDING T1: a stale active cache after revoke lets the pre-POST re-check
  // pass, so a submission starts after revoke, and the post-submit re-check
  // skips the audit. Breaks `inv`; accounted for by `invCurrentCode`.
  run staleCacheSubmitReachableTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(revoke)
    .then(staleCacheWrite)
    .then(dispatch(0)).expect(
      lastOutcome == "submitting" and submitsAfterRevoke == 1 and not(inv) and invCurrentCode)
    .then(venue(0, "filled")).expect(
      lastOutcome == "filled" and acceptedAfterRevoke.get(0) and not(afterRevokeAudit.get(0))
      and invCurrentCode)

  // With a coherent cache the same schedule is refused; a stale entry is
  // bounded by expiry (the expired snapshot is inactive); and a stale entry
  // passes cache-first admission but the SQL fence still refuses new spend.
  run staleCacheRejectTest = init
    .then(admit(0, 0, 40)).then(fence(0))
    .then(revoke)
    .then(dispatch(0)).expect(lastOutcome == "revoked-before-submit" and submitsAfterRevoke == 0 and inv)
    .then(init)
    .then(admit(0, 0, 40)).then(fence(0))
    .then(revoke)
    .then(staleCacheWrite)
    .then(expire)
    .then(dispatch(0)).expect(lastOutcome == "revoked-before-submit" and reserved == 0 and invCurrentCode)
    .then(init)
    .then(revoke)
    .then(staleCacheWrite)
    .then(admit(0, 0, 20)).expect(lastOutcome == "admitted" and invCurrentCode)
    .then(fence(0)).expect(lastOutcome == "session-not-active" and reserved == 0 and invCurrentCode)
}
