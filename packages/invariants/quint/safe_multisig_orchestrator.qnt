// covered_files: packages/api/src/routes/safe.ts, packages/policy-engine/src/signer-independence.ts, packages/vault/src/safe-orchestrator.ts, packages/db/src/schema.ts, packages/auth/src/tenant-switch.ts
// last_checked_sha: 90d7bbbf0d
// drift_reviewed: schema.ts adds only audit_events.hmac_kid (0141). No Safe schema changes.
// drift_reviewed: 0140 adds only attempt links and a transaction index. No Safe schema or nonce changes.
// drift_reviewed: 0139 adds only attempt receipt fields, phases and uniqueness. No Safe schema changes.
// drift_reviewed: 0138 adds only attempt ACK fields, phase and uniqueness. No Safe schema changes.
// drift_reviewed: 0137 changes only spend and inflight nonce bindings; Safe signatures and promotion checks unchanged.
// Sequential route profile. One tenant's Safe, one SafeTx (nonce 7 or 8,
// unique hash for that account), three owners. A is managed, B and C external;
// D can replace C. Policy: distinct physical signers and at least one external.
// A request samples one RPC snapshot; the next request can see another one.
// No broadcast or execution transition: a payload may be fetched repeatedly.
// raceSign is the one concurrent schedule: a second signature commits while
// the first submission's live check runs, before its promotion lock.
module safe_multisig_orchestrator {
  type Store = { owners: Set[str], threshold: int, status: str, required: int, nonce: int,
    signed: List[str], devices: List[str] }
  // For raceSign, input is the submitter, racer the concurrent signer and rpc
  // the racer's snapshot. The submitter's own snapshot is always healthy.
  type Request = { kind: str, actor: str, input: str, rpc: str, racer: str }
  pure val emptyStore: Store = { owners: Set(), threshold: 0, status: "absent",
    required: 0, nonce: 0, signed: List(), devices: List() }
  pure val original = Set("A", "B", "C")
  pure val rotated = Set("A", "B", "D")
  pure def readOnly(k: str): bool = Set("account", "proposal").contains(k)
  pure def openStatus(s: str): bool = s == "ready" or s == "pending"
  pure def distinct(xs: List[str]): bool = xs.indices().forall(i =>
    xs.indices().forall(j => i == j or xs[i] != xs[j]))
  pure def signer(i: str): str = if (i == "alias") "B" else if (i == "spoof" or i == "wrongHash") "A" else i
  pure def device(i: str): str = if (i == "alias") "A" else signer(i)
  // With a fixed domain and transfer, the nonce uniquely names the signed hash.
  // Once proposed, subsequent creation attempts repeat that transaction.
  pure def txNonce(s: Store, q: Request): int =
    if (s.nonce != 0) s.nonce else if (q.input == "next") 8 else 7
  pure def preflight(r: str): str =
    if (r == "offline") "rpc_unavailable"
    else if (r == "rotate") "owners_drift"
    else if (r == "resize") "threshold_drift"
    else if (r == "consumed") "nonce_consumed"
    else "ok"

  var store: Store
  var prior: Store
  var request: Request
  var outcome: str
  action init = all {
    store' = emptyStore, prior' = emptyStore,
    request' = { kind: "init", actor: "", input: "", rpc: "", racer: "" }, outcome' = "init",
  }

  pure def signatureVerdict(s: Store, q: Request): str = {
    val owner = signer(q.input)
    if (not(openStatus(s.status))) "closed"
    else if (q.input == "spoof") "custody"
    else if (not(s.owners.contains(owner))) "nonOwner"
    else if (q.input == "wrongHash") "badSignature"
    else if (s.signed.indices().exists(i => s.signed[i] == owner)) "duplicate"
    // The handler commits the signature even when independence or RPC fails.
    else if (not(distinct(s.devices.append(device(q.input))))) "signer_independence"
    else if (s.signed.length() + 1 < s.threshold) "pending"
    else if (preflight(q.rpc) != "ok") preflight(q.rpc)
    else "ready"
  }

  pure def verdict(s: Store, q: Request): str = {
    val k = q.kind
    val missing = q.actor == "foreign" or s.threshold == 0
    if (q.actor == "key" or q.actor == "member") "forbidden"
    else if (q.actor == "stale" and not(readOnly(k))) "mfa"
    else if (k == "register") {
      if (q.rpc == "offline") "rpc_unavailable"
      else if (q.input == "conflict") "roleConflict"
      else if (s.threshold > 0) "registeredAlready"
      else "registered"
    } else if (Set("account", "refresh", "propose").contains(k) and missing) "noAccount"
    else if (k == "account") "found"
    else if (k == "refresh") {
      if (q.rpc == "offline") "rpc_unavailable"
      else if (q.rpc == "rotate" or q.rpc == "resize") "changed"
      else "unchanged"
    } else if (k == "propose") {
      if (q.input == "delegate") "delegateDenied"
      else if (preflight(q.rpc) != "ok") preflight(q.rpc)
      else if (s.status != "absent") "identical"
      else "created"
    } else if (missing or s.status == "absent") "noProposal"
    else if (k == "proposal") "found"
    else if (k == "sign") signatureVerdict(s, q)
    else if (k == "recheck") {
      if (not(openStatus(s.status))) "closed"
      else if (s.status == "ready") "alreadyReady"
      else if (not(distinct(s.devices))) "signer_independence"
      else if (s.signed.length() < s.threshold) "pending"
      else if (preflight(q.rpc) != "ok") preflight(q.rpc)
      else "ready"
    }
    else if (k == "cancel") { if (openStatus(s.status)) "cancelled" else "closed" }
    else if (s.status != "ready") "notReady"
    else if (preflight(q.rpc) != "ok") preflight(q.rpc)
    else if (q.rpc == "future") "notNext"
    else "payload"
  }

  pure def acceptedSign(v: str): bool = Set("pending", "ready", "signer_independence",
    "rpc_unavailable", "owners_drift", "threshold_drift", "nonce_consumed").contains(v)
  pure def update(s: Store, q: Request, v: str): Store =
    if (v == "registered") { ...s, owners: original, threshold: 2 }
    else if (v == "changed") { ...s,
      owners: if (q.rpc == "rotate") { if (s.owners == original) rotated else original } else s.owners,
      threshold: if (q.rpc == "resize") 5 - s.threshold else s.threshold,
      status: if (openStatus(s.status)) "rejected" else s.status }
    else if (v == "created") { ...s, status: "pending", required: s.threshold, nonce: txNonce(s, q) }
    else if (q.kind == "recheck" and v == "ready") s.with("status", "ready")
    else if (v == "cancelled") s.with("status", "cancelled")
    else if (q.kind == "sign" and acceptedSign(v)) { ...s,
      signed: s.signed.append(signer(q.input)), devices: s.devices.append(device(q.input)),
      status: if (v == "ready") "ready" else "pending" }
    else s

  // A submission that reaches the live check. Its append commits as pending.
  pure def raceable(s: Store, i: str): bool =
    signatureVerdict(s, { kind: "sign", actor: "owner", input: i, rpc: "ok", racer: "" }) == "ready"
  // The submitter promotes only the set it evaluated. If the racer promoted its
  // own evaluated superset, the submitter observes ready. Any other change
  // withholds promotion and leaves the committed signatures pending.
  pure def raceResult(s: Store, i: str, j: str, r: str): (str, Store) = {
    val appended = update(s, { kind: "sign", actor: "owner", input: i, rpc: "ok", racer: "" }, "pending")
    val qb = { kind: "sign", actor: "owner", input: j, rpc: r, racer: "" }
    val raced = update(appended, qb, verdict(appended, qb))
    if (raced.status == "ready") ("ready", raced)
    else if (raced.signed != appended.signed) ("signatures_changed", raced)
    else ("ready", appended.with("status", "ready"))
  }
  action raceSign(i: str, j: str, r: str): bool = {
    val result = raceResult(store, i, j, r)
    all {
      raceable(store, i),
      prior' = store, outcome' = result._1, store' = result._2,
      request' = { kind: "raceSign", actor: "owner", input: i, rpc: r, racer: j },
    }
  }

  action call(k: str, actor: str, input: str, rpc: str): bool = {
    val q = { kind: k, actor: actor, input: input, rpc: rpc, racer: "" }
    val v = verdict(store, q)
    all {
      // Only the home tenant registers. Discovery uses the original fixture.
      k != "register" or (actor != "foreign" and Set("ok", "offline").contains(rpc)),
      prior' = store, request' = q, outcome' = v, store' = update(store, q, v),
    }
  }
  action normal(k: str): bool = call(k, "owner", "ok", "ok")
  action sign(i: str, r: str): bool = call("sign", "owner", i, r)
  action recheckReadiness(actor: str, rpc: str): bool = call("recheck", actor, "ok", rpc)
  action step = {
    nondet kind = Set("register", "account", "refresh", "propose", "proposal", "sign", "recheck", "cancel", "payload").oneOf()
    nondet actor = Set("owner", "admin", "key", "member", "foreign", "stale").oneOf()
    nondet rpc = Set("ok", "offline", "resize", "rotate", "consumed", "future").oneOf()
    nondet who = Set("A", "B", "C", "D", "alias", "spoof", "wrongHash").oneOf()
    nondet racer = Set("A", "B", "C", "D", "alias", "spoof", "wrongHash").oneOf()
    nondet special = Set(true, false).oneOf()
    nondet focus = 0.to(3).oneOf()
    val k = if (focus == 0) kind else if (store.threshold == 0) "register"
      else if (store.status == "absent") "propose" else if (focus == 1) kind else "sign"
    val arg = if (k == "sign") who else if (special and focus == 0 and k == "register") "conflict"
      else if (special and focus == 0 and k == "propose") "delegate"
      else if (k == "propose" and special and store.status == "absent") "next" else "ok"
    if (k == "sign" and focus == 2 and special and raceable(store, arg))
      raceSign(arg, racer, if (rpc == "offline") "offline" else "ok")
    else call(k, if (focus == 0) actor else "owner", arg,
      if (focus == 3 or (k == "register" and rpc != "offline")) "ok" else rpc)
  }

  val invAccess = (Set("key", "member").contains(request.actor) implies outcome == "forbidden" and store == prior)
    and (request.actor == "stale" and not(readOnly(request.kind)) implies outcome == "mfa" and store == prior)
    and (request.actor == "foreign" implies Set("noAccount", "noProposal").contains(outcome) and store == prior)
  val invAccount = (store.threshold == 0 implies store == emptyStore)
    and (store.threshold > 0 implies store.threshold <= store.owners.size())
    and (openStatus(store.status) implies store.required == store.threshold and store.required > 0)
  val invBinding = (store.status == "absent" implies store.nonce == 0 and store.signed == List())
    and (store.status != "absent" implies Set(7, 8).contains(store.nonce) and store.threshold > 0)
    and (prior.status != "absent" implies store.nonce == prior.nonce and store.required == prior.required)
    and (outcome == "created" implies store.nonce == (if (request.input == "next") 8 else 7))
  val invInert = not(Set("registered", "created", "changed", "cancelled").contains(outcome)
    or (request.kind == "sign" and acceptedSign(outcome))
    or (request.kind == "recheck" and outcome == "ready") or request.kind == "raceSign") implies store == prior
  val invRecheck = request.kind == "recheck" implies
    (outcome == "ready" implies prior.status == "pending" and store == prior.with("status", "ready"))
    and (outcome == "alreadyReady" implies prior.status == "ready")
  val invRefresh = outcome == "changed" implies
    (prior.owners != store.owners or prior.threshold != store.threshold)
    and (openStatus(prior.status) implies store.status == "rejected")
  val invAppend = request.kind == "sign" and acceptedSign(outcome) implies
    openStatus(prior.status) and store.signed == prior.signed.append(signer(request.input))
    and store.status == (if (outcome == "ready") "ready" else "pending")
  val invSigners = distinct(store.signed) and store.signed.length() == store.devices.length()
    and (openStatus(store.status) implies store.signed.indices().forall(i => store.owners.contains(store.signed[i])))
  val invReady = store.status == "ready" implies distinct(store.devices)
    and store.signed.length() >= store.required and store.signed.indices().exists(i => store.signed[i] != "A")
  val invPreflight = Set("ready", "created").contains(outcome) and request.kind != "raceSign"
    implies Set("ok", "future").contains(request.rpc)
  // The submitter's own append always commits, and at most the racer's append
  // follows it. A ready outcome is either the submitter's evaluated set (the
  // racer appended nothing) or exactly both appends, which only the racer can
  // promote: its own live preflight succeeded and the full set is independent.
  pure def raceAllowed(p: Store, q: Request, s: Store, o: str): bool = {
    val own = p.signed.append(signer(q.input))
    val both = own.append(signer(q.racer))
    openStatus(p.status) and (s.signed == own or s.signed == both)
      and (o == "ready" implies s.status == "ready"
        and (s.signed == own or (preflight(q.rpc) == "ok" and distinct(s.devices))))
      and (o == "signatures_changed" implies s.status == "pending" and s.signed == both)
  }
  val invRace = request.kind == "raceSign" implies raceAllowed(prior, request, store, outcome)
  val invPayload = request.kind == "payload" implies store == prior
    and (outcome == "payload" implies prior.status == "ready" and request.rpc == "ok")
  val invTerminal = Set("cancelled", "rejected").contains(prior.status) implies
    store.status == prior.status and store.signed == prior.signed and store.required == prior.required
  val inv = invAccess and invBinding and invInert and invAccount and invRefresh and invAppend and invSigners and invReady
    and invPreflight and invPayload and invTerminal and invRecheck and invRace

  run recheckReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "ok")).expect(outcome == "ready" and inv)
    .then(sign("C", "offline")).expect(outcome == "rpc_unavailable" and store.status == "pending"
      and store.signed.length() == 3 and inv)
    .then(recheckReadiness("owner", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(recheckReadiness("admin", "ok")).expect(outcome == "ready" and inv)
    .then(recheckReadiness("owner", "offline")).expect(outcome == "alreadyReady" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)
    .then(normal("cancel")).expect(outcome == "cancelled" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "closed" and inv)

  run raceReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    // The racer evaluated and promoted the full set first.
    .then(raceSign("C", "B", "ok")).expect(outcome == "ready" and store.signed == ["A", "C", "B"] and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)

  run raceRejectedRacerReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    // A rejected racer appends nothing, so the evaluated set is promoted.
    .then(raceSign("B", "A", "ok")).expect(outcome == "ready" and store.signed == ["A", "B"] and inv)

  run raceRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    // The racer reuses A's device. Promoting here would make ready unindependent.
    .then(raceSign("C", "alias", "ok")).expect(outcome == "signatures_changed"
      and store.status == "pending" and store.signed == ["A", "C", "B"] and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "signer_independence" and inv)

  run raceRecheckRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    // The racer's own live check fails: nobody evaluated the full set yet.
    .then(raceSign("C", "B", "offline")).expect(outcome == "signatures_changed"
      and store.status == "pending" and store.signed == ["A", "C", "B"] and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)
    // Only a re-check over all three signatures promotes.
    .then(recheckReadiness("owner", "ok")).expect(outcome == "ready" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)

  // The offline-racer schedule that seeded simulation does not reach. Both
  // appends are independent, so invReady alone would accept promoting them.
  // The real model withholds promotion, and invRace must reject the variant
  // that reports ready with the same stored set.
  run raceOfflineRacerRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(raceSign("C", "B", "offline")).expect(outcome == "signatures_changed"
      and store.status == "pending" and store.signed == ["A", "C", "B"]
      and distinct(store.devices) and invRace and inv
      and not(raceAllowed(prior, request, store.with("status", "ready"), "ready")))

  run recheckRejectTest = init
    .then(recheckReadiness("owner", "ok")).expect(outcome == "noProposal" and inv)
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(recheckReadiness("key", "ok")).expect(outcome == "forbidden" and inv)
    .then(recheckReadiness("member", "ok")).expect(outcome == "forbidden" and inv)
    .then(recheckReadiness("stale", "ok")).expect(outcome == "mfa" and inv)
    .then(recheckReadiness("foreign", "ok")).expect(outcome == "noProposal" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "pending" and inv)
    .then(sign("alias", "ok")).expect(outcome == "signer_independence" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "signer_independence" and inv)
    .then(call("refresh", "owner", "ok", "resize")).expect(outcome == "changed" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "closed" and inv)

  run missingRejectTest = init
    .then(normal("account")).expect(outcome == "noAccount" and inv)
    .then(normal("refresh")).expect(outcome == "noAccount" and inv)
    .then(normal("proposal")).expect(outcome == "noProposal" and inv)
    .then(normal("payload")).expect(outcome == "noProposal" and inv)
    .then(normal("cancel")).expect(outcome == "noProposal" and inv)

  run accessRejectTest = init
    .then(call("register", "key", "ok", "ok")).expect(outcome == "forbidden" and inv)
    .then(call("register", "member", "ok", "ok")).expect(outcome == "forbidden" and inv)
    .then(call("register", "stale", "ok", "ok")).expect(outcome == "mfa" and inv)
    .then(call("register", "owner", "ok", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(call("register", "owner", "conflict", "ok")).expect(outcome == "roleConflict" and inv)
    .then(call("register", "admin", "ok", "ok")).expect(outcome == "registered" and inv)
    .then(normal("register")).expect(outcome == "registeredAlready" and inv)
    .then(call("account", "stale", "ok", "ok")).expect(outcome == "found" and inv)
    .then(call("account", "foreign", "ok", "ok")).expect(outcome == "noAccount" and inv)
    .then(call("propose", "foreign", "ok", "ok")).expect(outcome == "noAccount" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(call("proposal", "foreign", "ok", "ok")).expect(outcome == "noProposal" and inv)
    .then(call("proposal", "stale", "ok", "ok")).expect(outcome == "found" and inv)
    .then(call("sign", "foreign", "A", "ok")).expect(outcome == "noProposal" and inv)
    .then(call("account", "key", "ok", "ok")).expect(outcome == "forbidden" and inv)
    .then(call("proposal", "member", "ok", "ok")).expect(outcome == "forbidden" and inv)
    .then(call("refresh", "stale", "ok", "ok")).expect(outcome == "mfa" and inv)
    .then(call("propose", "stale", "ok", "ok")).expect(outcome == "mfa" and inv)
    .then(call("sign", "stale", "A", "ok")).expect(outcome == "mfa" and inv)
    .then(call("cancel", "stale", "ok", "ok")).expect(outcome == "mfa" and inv)
    .then(call("payload", "stale", "ok", "ok")).expect(outcome == "mfa" and inv)
    .then(call("cancel", "member", "ok", "ok")).expect(outcome == "forbidden" and inv)

  run payloadReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)
    .then(sign("A", "ok")).expect(outcome == "duplicate" and inv)
    .then(sign("B", "ok")).expect(outcome == "ready" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)
    .then(call("payload", "owner", "ok", "consumed")).expect(outcome == "nonce_consumed" and inv)
    .then(call("payload", "owner", "ok", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(call("payload", "owner", "ok", "rotate")).expect(outcome == "owners_drift" and inv)
    .then(call("payload", "owner", "ok", "resize")).expect(outcome == "threshold_drift" and inv)
    .then(normal("cancel")).expect(outcome == "cancelled" and inv)
    .then(normal("cancel")).expect(outcome == "closed" and inv)
    .then(sign("C", "ok")).expect(outcome == "closed" and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)

  run bindingRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(normal("propose")).expect(outcome == "identical" and inv)
    .then(sign("D", "ok")).expect(outcome == "nonOwner" and inv)
    .then(sign("spoof", "ok")).expect(outcome == "custody" and inv)
    .then(sign("wrongHash", "ok")).expect(outcome == "badSignature" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("alias", "ok")).expect(outcome == "signer_independence" and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)

  run proposalRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(call("propose", "owner", "delegate", "ok")).expect(outcome == "delegateDenied" and inv)
    .then(call("propose", "owner", "ok", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(call("propose", "owner", "ok", "rotate")).expect(outcome == "owners_drift" and inv)
    .then(call("propose", "owner", "ok", "resize")).expect(outcome == "threshold_drift" and inv)
    .then(call("propose", "owner", "ok", "consumed")).expect(outcome == "nonce_consumed" and inv)
    .then(call("propose", "owner", "ok", "future")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "future")).expect(outcome == "ready" and inv)
    .then(call("payload", "owner", "ok", "future")).expect(outcome == "notNext" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)

  run refreshReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "ok")).expect(outcome == "ready" and inv)
    .then(normal("refresh")).expect(outcome == "unchanged" and inv)
    .then(call("refresh", "owner", "ok", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(call("refresh", "owner", "ok", "rotate")).expect(outcome == "changed" and inv)
    .then(sign("C", "ok")).expect(outcome == "closed" and inv)
    .then(normal("cancel")).expect(outcome == "closed" and inv)

  run thresholdReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(call("refresh", "owner", "ok", "rotate")).expect(outcome == "changed" and inv)
    .then(call("refresh", "owner", "ok", "resize")).expect(outcome == "changed" and inv)
    .then(call("propose", "owner", "next", "ok")).expect(outcome == "created" and store.nonce == 8 and inv)
    .then(normal("propose")).expect(outcome == "identical" and inv)
    .then(sign("C", "ok")).expect(outcome == "nonOwner" and inv)
    .then(sign("D", "ok")).expect(outcome == "pending" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(recheckReadiness("owner", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "ok")).expect(outcome == "ready" and inv)
    .then(normal("payload")).expect(outcome == "payload" and inv)
    .then(call("refresh", "owner", "ok", "resize")).expect(outcome == "changed" and inv)

  run demotionReachableTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "ok")).expect(outcome == "ready" and inv)
    .then(sign("C", "consumed")).expect(outcome == "nonce_consumed" and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)
    .then(call("refresh", "owner", "ok", "resize")).expect(outcome == "changed" and inv)

  run readinessRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "offline")).expect(outcome == "rpc_unavailable" and inv)
    .then(sign("C", "rotate")).expect(outcome == "owners_drift" and inv)
    .then(normal("cancel")).expect(outcome == "cancelled" and inv)
    .then(call("refresh", "owner", "ok", "rotate")).expect(outcome == "changed" and inv)

  run thresholdRejectTest = init
    .then(normal("register")).expect(outcome == "registered" and inv)
    .then(normal("propose")).expect(outcome == "created" and inv)
    .then(sign("A", "ok")).expect(outcome == "pending" and inv)
    .then(sign("B", "resize")).expect(outcome == "threshold_drift" and inv)
    .then(normal("payload")).expect(outcome == "notReady" and inv)
}
