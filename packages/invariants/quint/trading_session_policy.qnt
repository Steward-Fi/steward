// covered_files: packages/trade-sessions/src/index.ts, packages/policy-engine/src/evaluators.ts, packages/plugin-trading/src/routes/trade.ts, packages/plugin-trading/src/routes/trade-recovery.ts
// last_checked_sha: 9172115c
//
// Protocol: auto-trading session authority with a rolling multi-asset USD cap.
//
// - An order is admitted only while the session is active, unexpired, the asset
//   is allowlisted, the notional is within the per-order cap, and the reserved
//   spend plus the notional stays within the rolling daily cap.
// - Spend is reserved atomically (check and add in one step, as the conditional
//   UPDATE does), so two concurrent orders can never jointly overshoot the cap.
// - A failed venue submission releases its reservation; a filled one commits it.
// - The emergency kill switch (revoke) dominates: no order reserves or fills
//   after revocation.
module trading_session_policy {
  pure val ORDERS = 0.to(2)
  pure val ASSETS = 0.to(2)
  pure val NOTIONALS = Set(20, 40, 60)
  pure val PER_ORDER_CAP = 50
  pure val DAILY_CAP = 100

  // Allowlisted assets: 0 and 1 (multi-asset). Asset 2 is not allowlisted.
  pure def allowed(asset: int): bool = asset == 0 or asset == 1

  var active: bool
  var expired: bool
  var reserved: int
  var orderState: int -> str
  var orderNotional: int -> int
  var fillsAfterRevoke: int
  var lastOutcome: str

  def committedPlusPending: int =
    ORDERS.fold(0, (acc, o) =>
      if (orderState.get(o) == "reserved" or orderState.get(o) == "filled") acc + orderNotional.get(o)
      else acc)

  action init = all {
    active' = true,
    expired' = false,
    reserved' = 0,
    orderState' = ORDERS.mapBy(_ => "none"),
    orderNotional' = ORDERS.mapBy(_ => 0),
    fillsAfterRevoke' = 0,
    lastOutcome' = "init",
  }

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
      fillsAfterRevoke' = fillsAfterRevoke,
      lastOutcome' =
        if (not(fresh)) "duplicate_order"
        else if (not(sessionOk)) "session-not-active"
        else if (not(assetOk)) "asset-not-allowed"
        else if (not(perOrderOk)) "per-order-cap-exceeded"
        else if (not(capOk)) "daily-cap-exceeded"
        else "reserved",
    }
  }

  // Venue outcome. A fill is re-checked against the session being active.
  action settle(o: int, filled: bool): bool = {
    val pending = orderState.get(o) == "reserved"
    val fillOk = pending and filled and active and not(expired)
    val release = pending and not(fillOk)
    all {
      active' = active,
      expired' = expired,
      reserved' = if (release) reserved - orderNotional.get(o) else reserved,
      orderState' =
        if (fillOk) orderState.set(o, "filled")
        else if (release) orderState.set(o, "released")
        else orderState,
      orderNotional' = orderNotional,
      fillsAfterRevoke' = if (fillOk and not(active)) fillsAfterRevoke + 1 else fillsAfterRevoke,
      lastOutcome' = if (fillOk) "filled" else if (release) "released" else "settle_noop",
    }
  }

  action revoke: bool = all {
    active' = false,
    expired' = expired,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    fillsAfterRevoke' = fillsAfterRevoke,
    lastOutcome' = "revoked",
  }

  action expire: bool = all {
    active' = active,
    expired' = true,
    reserved' = reserved,
    orderState' = orderState,
    orderNotional' = orderNotional,
    fillsAfterRevoke' = fillsAfterRevoke,
    lastOutcome' = "expired",
  }

  action step = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = NOTIONALS.oneOf()
    nondet f = Set(true, false).oneOf()
    any {
      reserve(o, a, n),
      settle(o, f),
      revoke,
      expire,
    }
  }

  // Order-focused step (no kill switch / expiry): drives traces deep into the
  // rolling-cap and settlement paths for model-based replay (`--step=orderStep`).
  action orderStep = {
    nondet o = ORDERS.oneOf()
    nondet a = ASSETS.oneOf()
    nondet n = NOTIONALS.oneOf()
    nondet f = Set(true, false).oneOf()
    any {
      reserve(o, a, n),
      settle(o, f),
    }
  }

  // Safety: the reservation ledger equals reserved+filled notionals (conservation),
  // never exceeds the rolling cap, no order exceeds the per-order cap, and nothing
  // fills after the kill switch.
  val inv =
    reserved == committedPlusPending
    and reserved <= DAILY_CAP
    and fillsAfterRevoke == 0
    and ORDERS.forall(o => orderState.get(o) == "filled" implies orderNotional.get(o) <= PER_ORDER_CAP)

  run tradingSessionReachableTest = init
    .then(reserve(0, 0, 40)).expect(reserved == 40 and inv)
    .then(reserve(1, 1, 40)).expect(reserved == 80 and inv)
    .then(settle(0, true)).expect(orderState.get(0) == "filled" and inv)
    .then(settle(1, false)).expect(orderState.get(1) == "released" and reserved == 40 and inv)
    .then(reserve(2, 1, 40)).expect(reserved == 80 and inv)

  // Adversarial rejection: unlisted asset, per-order overshoot, concurrent orders
  // that would jointly overshoot the daily cap, and any reserve or fill after revoke.
  run tradingSessionRejectTest = init
    .then(reserve(0, 2, 20)).expect(lastOutcome == "asset-not-allowed" and reserved == 0 and inv)
    .then(init)
    .then(reserve(0, 0, 60)).expect(lastOutcome == "per-order-cap-exceeded" and reserved == 0 and inv)
    .then(init)
    .then(reserve(0, 0, 40))
    .then(reserve(1, 1, 40))
    .then(reserve(2, 0, 40)).expect(lastOutcome == "daily-cap-exceeded" and reserved == 80 and inv)
    .then(revoke)
    .then(settle(0, true)).expect(orderState.get(0) == "released" and fillsAfterRevoke == 0 and inv)
    .then(init)
    .then(revoke)
    .then(reserve(0, 0, 20)).expect(lastOutcome == "session-not-active" and reserved == 0 and inv)
}
