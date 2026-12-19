// covered_files: packages/proxy/src/middleware/auth.ts, packages/plugin-capabilities/src/invoke.ts, packages/plugin-capabilities/src/store.ts
// last_checked_sha: 013101e458
// drift_reviewed: transaction driver follows the installed embedded override, not env flags; admission and dispatch unchanged.
//
// Protocol: zero-readback credential proxy for capability invocations.
//
// - A request is admitted only with a v2 signature bound to the target host.
// - The capability grant must belong to the calling agent and be unexpired.
// - Quota is reserved atomically and only for requests that are actually
//   dispatched upstream; every deny leaves quota untouched.
// - The stored secret is injected by the proxy at dispatch time and is never
//   returned to the agent (no readback path exists in the protocol).
module credential_proxy_capability {
  pure val AGENTS = 0.to(1)
  pure val HOSTS = 0.to(1)
  pure val QUOTA = 2

  // Agent 0 holds a grant for host 0 only.
  pure def grantHost(a: int): int = if (a == 0) 0 else -1

  var now: int
  var grantExpiry: int -> int
  var used: int -> int
  var dispatched: int -> int
  var denied: int
  var secretsReturned: int
  var lastOutcome: str

  action init = all {
    now' = 0,
    grantExpiry' = AGENTS.mapBy(a => if (a == 0) 3 else 0),
    used' = AGENTS.mapBy(_ => 0),
    dispatched' = AGENTS.mapBy(_ => 0),
    denied' = 0,
    secretsReturned' = 0,
    lastOutcome' = "init",
  }

  // sigVersion: 1 or 2; signedHost: host the signature covers; target: requested host.
  action invoke(a: int, sigVersion: int, signedHost: int, target: int): bool = {
    val sigOk = sigVersion == 2 and signedHost == target
    val grantOk = grantHost(a) == target and now < grantExpiry.get(a)
    val quotaOk = used.get(a) < QUOTA
    val ok = sigOk and grantOk and quotaOk
    all {
      now' = now,
      grantExpiry' = grantExpiry,
      used' = if (ok) used.setBy(a, n => n + 1) else used,
      dispatched' = if (ok) dispatched.setBy(a, n => n + 1) else dispatched,
      denied' = if (ok) denied else denied + 1,
      secretsReturned' = secretsReturned,
      lastOutcome' =
        if (not(sigOk)) "signature_rejected"
        else if (not(grantOk)) "grant_rejected"
        else if (not(quotaOk)) "quota_exhausted"
        else "dispatched",
    }
  }

  // An agent asking for the secret value itself is always refused.
  action readSecret(a: int): bool = all {
    now' = now,
    grantExpiry' = grantExpiry,
    used' = used,
    dispatched' = dispatched,
    denied' = denied + 1,
    secretsReturned' = secretsReturned,
    lastOutcome' = "readback_denied",
  }

  action tick: bool = all {
    now' = now + 1,
    grantExpiry' = grantExpiry,
    used' = used,
    dispatched' = dispatched,
    denied' = denied,
    secretsReturned' = secretsReturned,
    lastOutcome' = "tick",
  }

  action step = {
    nondet a = AGENTS.oneOf()
    nondet v = Set(1, 2).oneOf()
    nondet sh = HOSTS.oneOf()
    nondet th = HOSTS.oneOf()
    any {
      invoke(a, v, sh, th),
      readSecret(a),
      all { now < 6, tick },
    }
  }

  // Invoke-focused step (no clock advance): drives traces deep into the
  // dispatch and quota-exhaustion paths for model-based replay (`--step=invokeStep`).
  action invokeStep = {
    nondet a = AGENTS.oneOf()
    nondet v = Set(1, 2).oneOf()
    nondet sh = HOSTS.oneOf()
    nondet th = HOSTS.oneOf()
    invoke(a, v, sh, th)
  }

  // Safety: quota consumed equals dispatches (denies never consume), never above
  // the cap, only granted agents ever dispatch, and no secret is ever returned.
  val inv = secretsReturned == 0 and AGENTS.forall(a =>
    used.get(a) == dispatched.get(a)
    and used.get(a) <= QUOTA
    and (dispatched.get(a) > 0 implies grantHost(a) >= 0)
  )

  run credentialProxyReachableTest = init
    .then(invoke(0, 2, 0, 0)).expect(dispatched.get(0) == 1 and used.get(0) == 1 and inv)
    .then(invoke(0, 2, 0, 0)).expect(dispatched.get(0) == 2 and used.get(0) == 2 and inv)

  // Adversarial rejection: v1 signature, signature for another host, foreign
  // agent, expired grant, quota exhaustion, and secret readback. None consume quota.
  run credentialProxyRejectTest = init
    .then(invoke(0, 1, 0, 0)).expect(lastOutcome == "signature_rejected" and used.get(0) == 0 and inv)
    .then(invoke(0, 2, 1, 0)).expect(lastOutcome == "signature_rejected" and used.get(0) == 0 and inv)
    .then(invoke(1, 2, 0, 0)).expect(lastOutcome == "grant_rejected" and used.get(1) == 0 and inv)
    .then(readSecret(0)).expect(lastOutcome == "readback_denied" and secretsReturned == 0 and inv)
    .then(invoke(0, 2, 0, 0))
    .then(invoke(0, 2, 0, 0))
    .then(invoke(0, 2, 0, 0)).expect(lastOutcome == "quota_exhausted" and used.get(0) == 2 and inv)
    .then(init)
    .then(tick).then(tick).then(tick)
    .then(invoke(0, 2, 0, 0)).expect(lastOutcome == "grant_rejected" and used.get(0) == 0 and inv)
}
