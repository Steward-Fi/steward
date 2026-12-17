// covered_files: packages/policy-engine/src/engine.ts, packages/policy-engine/src/manual-approval.ts, packages/policy-engine/src/evaluators.ts, packages/api/src/routes/vault.ts
// last_checked_sha: 129ab4eb
// drift_reviewed: Legacy linked-row refusal only; pending approval checks and policy evaluation unchanged.
// drift_reviewed: s3b routes/vault.ts typed WebhookConfigBusyError import + Solana busy return; EVM quorum/claim/permit/consume/policy-eval unchanged (slice 3b review)
// drift_reviewed: locked-row lifecycle failed-relabel source and hash guards; no change to EVM quorum/claim/permit/consume/policy-eval
//
// Protocol: policy evaluation and the manual-approval queue for a native EVM
// transfer with an address allowlist and a base-unit auto-approve threshold.
//
// - Fail closed: an empty (or fully disabled) policy set is a deny, never an allow.
// - A hard policy failure (destination not allowlisted) is a deny that cannot be
//   upgraded to "needs manual approval".
// - Only a soft failure (value above the auto-approve threshold) is queued.
// - Approval is bound to the exact request digest and re-evaluates the CURRENT
//   policy set under the approval lock; a hard failure at approval time denies.
// - An authorization is consumed exactly once by execution.
module policy_approval_lifecycle {
  pure val REQUESTS = 0.to(1)
  pure val DESTS = 0.to(1)
  pure val VALUES = Set(1, 5)
  pure val THRESHOLD = 2

  type Grant = { allowlisted: bool, policiesOn: bool, digestBound: bool }

  pure val NO_GRANT: Grant = { allowlisted: false, policiesOn: false, digestBound: false }

  pure def digestOf(dest: int, value: int): int = dest * 10 + value

  // Mirrors PolicyEngine.evaluate for an approved-addresses whitelist plus an
  // auto-approve-threshold rule.
  pure def verdict(on: bool, allow: Set[int], dest: int, value: int): str =
    if (not(on)) "NACK"
    else if (not(allow.contains(dest))) "NACK"
    else if (value <= THRESHOLD) "ALLOW"
    else "NEEDS_MANUAL"

  var status: int -> str
  var reqDest: int -> int
  var reqValue: int -> int
  var allowlist: Set[int]
  var policiesOn: bool
  var execCount: int -> int
  var grant: int -> Grant
  var lastOutcome: str

  action init = all {
    status' = REQUESTS.mapBy(_ => "none"),
    reqDest' = REQUESTS.mapBy(_ => 0),
    reqValue' = REQUESTS.mapBy(_ => 0),
    allowlist' = Set(0),
    policiesOn' = true,
    execCount' = REQUESTS.mapBy(_ => 0),
    grant' = REQUESTS.mapBy(_ => NO_GRANT),
    lastOutcome' = "init",
  }

  action submit(r: int, d: int, v: int): bool = {
    val fresh = status.get(r) == "none"
    val vd = verdict(policiesOn, allowlist, d, v)
    val nextStatus =
      if (not(fresh)) status.get(r)
      else if (vd == "ALLOW") "authorized"
      else if (vd == "NEEDS_MANUAL") "queued"
      else "denied"
    all {
      status' = status.set(r, nextStatus),
      reqDest' = if (fresh) reqDest.set(r, d) else reqDest,
      reqValue' = if (fresh) reqValue.set(r, v) else reqValue,
      allowlist' = allowlist,
      policiesOn' = policiesOn,
      execCount' = execCount,
      grant' =
        if (fresh and vd == "ALLOW")
          grant.set(r, { allowlisted: true, policiesOn: true, digestBound: true })
        else grant,
      lastOutcome' = if (not(fresh)) "duplicate" else vd,
    }
  }

  action approve(r: int, presented: int): bool = {
    val queued = status.get(r) == "queued"
    val digestOk = presented == digestOf(reqDest.get(r), reqValue.get(r))
    val re = verdict(policiesOn, allowlist, reqDest.get(r), reqValue.get(r))
    val reOk = re != "NACK"
    val ok = queued and digestOk and reOk
    all {
      status' =
        if (ok) status.set(r, "authorized")
        else if (queued and digestOk) status.set(r, "denied")
        else status,
      reqDest' = reqDest,
      reqValue' = reqValue,
      allowlist' = allowlist,
      policiesOn' = policiesOn,
      execCount' = execCount,
      grant' =
        if (ok)
          grant.set(r, {
            allowlisted: allowlist.contains(reqDest.get(r)),
            policiesOn: policiesOn,
            digestBound: digestOk,
          })
        else grant,
      lastOutcome' =
        if (not(queued)) "not_queued"
        else if (not(digestOk)) "digest_mismatch"
        else if (not(reOk)) "reeval_denied"
        else "approved",
    }
  }

  action execute(r: int): bool = {
    val ok = status.get(r) == "authorized"
    all {
      status' = if (ok) status.set(r, "executed") else status,
      reqDest' = reqDest,
      reqValue' = reqValue,
      allowlist' = allowlist,
      policiesOn' = policiesOn,
      execCount' = if (ok) execCount.setBy(r, c => c + 1) else execCount,
      grant' = grant,
      lastOutcome' =
        if (ok) "executed"
        else if (status.get(r) == "executed") "already_executed"
        else "execute_denied",
    }
  }

  action setAllowlisted(d: int, on: bool): bool = all {
    status' = status,
    reqDest' = reqDest,
    reqValue' = reqValue,
    allowlist' = if (on) allowlist.union(Set(d)) else allowlist.exclude(Set(d)),
    policiesOn' = policiesOn,
    execCount' = execCount,
    grant' = grant,
    lastOutcome' = "policy_changed",
  }

  action setPolicies(on: bool): bool = all {
    status' = status,
    reqDest' = reqDest,
    reqValue' = reqValue,
    allowlist' = allowlist,
    policiesOn' = on,
    execCount' = execCount,
    grant' = grant,
    lastOutcome' = "policy_changed",
  }

  action step = {
    nondet r = REQUESTS.oneOf()
    nondet d = DESTS.oneOf()
    nondet v = VALUES.oneOf()
    nondet on = Set(true, false).oneOf()
    nondet pd = DESTS.oneOf()
    nondet pv = VALUES.oneOf()
    any {
      submit(r, d, v),
      approve(r, digestOf(pd, pv)),
      execute(r),
      setAllowlisted(d, on),
      setPolicies(on),
    }
  }

  // Safety: single-use execution, and every authorization (automatic or manual)
  // was granted while policies were configured, the destination was allowlisted,
  // and the approval was bound to the exact stored request digest.
  val inv = REQUESTS.forall(r =>
    execCount.get(r) <= 1
    and ((execCount.get(r) == 1) == (status.get(r) == "executed"))
    and (Set("authorized", "executed").contains(status.get(r)) implies
      (grant.get(r).allowlisted and grant.get(r).policiesOn and grant.get(r).digestBound))
  )

  // Reachability: a small request auto-approves and executes; a large request is
  // queued, approved against its exact digest, and executes once.
  run policyApprovalReachableTest = init
    .then(submit(0, 0, 1)).expect(status.get(0) == "authorized" and lastOutcome == "ALLOW" and inv)
    .then(execute(0)).expect(status.get(0) == "executed" and execCount.get(0) == 1 and inv)
    .then(submit(1, 0, 5)).expect(status.get(1) == "queued" and lastOutcome == "NEEDS_MANUAL" and inv)
    .then(approve(1, digestOf(0, 5))).expect(status.get(1) == "authorized" and lastOutcome == "approved" and inv)
    .then(execute(1)).expect(status.get(1) == "executed" and execCount.get(1) == 1 and inv)

  // Adversarial rejection: empty policy set denies, hard failure is not queued,
  // digest substitution is rejected, approval re-evaluation denies after the
  // destination is removed, and a consumed authorization cannot execute again.
  run policyApprovalRejectTest = init
    .then(setPolicies(false))
    .then(submit(0, 0, 1)).expect(status.get(0) == "denied" and lastOutcome == "NACK" and inv)
    .then(setPolicies(true))
    .then(submit(1, 1, 5)).expect(status.get(1) == "denied" and lastOutcome == "NACK" and inv)
    .then(execute(1)).expect(execCount.get(1) == 0 and lastOutcome == "execute_denied" and inv)
    .then(init)
    .then(submit(0, 0, 5)).expect(status.get(0) == "queued" and inv)
    .then(approve(0, digestOf(1, 5))).expect(status.get(0) == "queued" and lastOutcome == "digest_mismatch" and inv)
    .then(setAllowlisted(0, false))
    .then(approve(0, digestOf(0, 5))).expect(status.get(0) == "denied" and lastOutcome == "reeval_denied" and inv)
    .then(init)
    .then(submit(1, 0, 1))
    .then(execute(1))
    .then(execute(1)).expect(execCount.get(1) == 1 and lastOutcome == "already_executed" and inv)
}
