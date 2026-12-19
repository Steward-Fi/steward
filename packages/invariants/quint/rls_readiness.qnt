// covered_files: packages/api/src/rls-readiness.ts, packages/db/src/rls-readiness.ts
// last_checked_sha: 1e54808bbd
// drift_reviewed: include the empty environment; proxy timeout and config codes add no gate transitions.
// drift_reviewed: proxy migration config sub-codes (mode required, mode invalid, schema required) are refusal labels only; decision order and gate transitions unchanged.
// RLS deployment readiness gate shared by Bun startup and Workers. One env
// policy decides skip, refuse, or check: the embedded PGlite override skips;
// an explicit development or test NODE_ENV skips; otherwise PGlite env flags
// without the override refuse, and anything else runs the catalog check
// (assertRlsDeploymentSafety, abstracted as `safe`). Checks are cached per
// authority key (driver, URL, roles, migration mode): concurrent callers
// share one in-flight check, a failed check is evicted (back to unchecked),
// success is sticky, and at most `cap` auths are held; a new key past the cap
// is refused (capExhausted), never served.
module rls_readiness {
  pure val auths = Set(1, 2, 3)
  pure val cap = 2
  pure val envs = Set("production", "staging", "unset", "", "development", "test")

  type Event = { op: str, a: int, k: int, outcome: str, served: int }
  // Each flag turns one production rule off (faulty steps only).
  type Fault = {
    prodOnly: bool, pgliteSkips: bool, sharedKey: bool,
    serveEarly: bool, duplicate: bool, failAsReady: bool,
  }
  pure val correct: Fault = {
    prodOnly: false, pgliteSkips: false, sharedKey: false,
    serveEarly: false, duplicate: false, failAsReady: false,
  }

  var nodeEnv: str
  var override: bool
  var pgliteMode: bool
  var safe: int -> bool // catalog truth per authority
  var st: int -> str // per key: "unchecked" | "checking" | "ready"
  var inflight: int -> int // assertReady calls started and not settled
  var waiting: int -> int // callers parked on the in-flight check
  var checker: int -> int // authority whose catalog the key's check reads
  var lastOk: int -> bool // the key's last settled check passed
  var okFor: int -> bool // the authority's own catalog check passed
  var event: Event

  pure def enforced(e: str): bool = e != "development" and e != "test"
  pure def held(s: int -> str): int = auths.filter(k => s.get(k) != "unchecked").size()
  pure def isSkip(o: str): bool = o == "skip_embedded" or o == "skip_env"
  pure def decide(e: str, o: bool, p: bool, f: Fault): str =
    if (o) "skip_embedded"
    else if (not(if (f.prodOnly) e == "production" else enforced(e))) "skip_env"
    else if (p) (if (f.pgliteSkips) "skip_embedded" else "refused_pglite")
    else "check"

  action initWith(e: str, o: bool, p: bool, sf: int -> bool): bool = all {
    nodeEnv' = e, override' = o, pgliteMode' = p, safe' = sf,
    st' = auths.mapBy(_ => "unchecked"), inflight' = auths.mapBy(_ => 0),
    waiting' = auths.mapBy(_ => 0), checker' = auths.mapBy(k => k),
    lastOk' = auths.mapBy(_ => false), okFor' = auths.mapBy(_ => false),
    event' = { op: "init", a: 0, k: 0, outcome: "init", served: 0 },
  }
  action init = {
    nondet e = envs.oneOf()
    nondet o = Set(true, false).oneOf()
    nondet p = Set(true, false).oneOf()
    nondet sf = auths.setOfMaps(Set(true, false)).oneOf()
    initWith(e, o, p, sf)
  }

  action keepConfig = all {
    nodeEnv' = nodeEnv, override' = override, pgliteMode' = pgliteMode, safe' = safe,
  }
  action keepGate = all {
    st' = st, inflight' = inflight, waiting' = waiting, checker' = checker,
    lastOk' = lastOk, okFor' = okFor,
  }

  // A caller for authority `a` asks the gate before serving.
  action requestWith(a: int, f: Fault): bool = {
    val d = decide(nodeEnv, override, pgliteMode, f)
    val k = if (f.sharedKey) 1 else a
    def ev(o, n) = { op: "request", a: a, k: k, outcome: o, served: n }
    if (d != "check") all {
      keepConfig, keepGate, event' = ev(d, if (d == "refused_pglite") 0 else 1),
    } else if (st.get(k) == "ready") all {
      keepConfig, keepGate, event' = ev("served", 1),
    } else if (st.get(k) == "checking") all {
      keepConfig,
      st' = st, checker' = checker, lastOk' = lastOk, okFor' = okFor,
      inflight' = if (f.duplicate) inflight.set(k, inflight.get(k) + 1) else inflight,
      waiting' = if (f.serveEarly) waiting else waiting.set(k, waiting.get(k) + 1),
      event' = ev(if (f.duplicate) "started" else "joined", if (f.serveEarly) 1 else 0),
    } else if (held(st) >= cap) all {
      keepConfig, keepGate, event' = ev("cap_exhausted", 0),
    } else all {
      keepConfig, lastOk' = lastOk, okFor' = okFor,
      st' = st.set(k, "checking"), inflight' = inflight.set(k, 1),
      checker' = checker.set(k, a),
      waiting' = if (f.serveEarly) waiting else waiting.set(k, 1),
      event' = ev("started", if (f.serveEarly) 1 else 0),
    }
  }

  // The in-flight catalog check for key `k` settles.
  action completeWith(k: int, failAsReady: bool): bool = all {
    st.get(k) == "checking",
    val a = checker.get(k)
    val ok = safe.get(a)
    all {
      keepConfig, checker' = checker, inflight' = inflight.set(k, 0),
      waiting' = waiting.set(k, 0),
      lastOk' = lastOk.set(k, ok),
      okFor' = if (ok) okFor.set(a, true) else okFor,
      st' = st.set(k, if (ok or failAsReady) "ready" else "unchecked"),
      event' = {
        op: "complete", a: a, k: k, outcome: if (ok) "ready" else "failed",
        served: if (ok or failAsReady) waiting.get(k) else 0,
      },
    },
  }

  // The operator repairs an authority's catalog; the next check can pass.
  action repair(a: int): bool = all {
    not(safe.get(a)),
    nodeEnv' = nodeEnv, override' = override, pgliteMode' = pgliteMode,
    safe' = safe.set(a, true), keepGate,
    event' = { op: "repair", a: a, k: a, outcome: "repair", served: 0 },
  }

  action stepWith(f: Fault): bool = {
    nondet a = auths.oneOf()
    any { requestWith(a, f), completeWith(a, f.failAsReady), repair(a) }
  }
  action step = stepWith(correct)

  // ---- Faulty relations (each must violate its invariant) ----
  action cacheFailureStep = stepWith({ ...correct, failAsReady: true })
  action servePendingStep = stepWith({ ...correct, serveEarly: true })
  action duplicateCheckStep = stepWith({ ...correct, duplicate: true })
  action sharedKeyStep = stepWith({ ...correct, sharedKey: true })
  action unknownEnvStep = stepWith({ ...correct, prodOnly: true })
  action pgliteModeSkipStep = stepWith({ ...correct, pgliteSkips: true })

  // ---- Invariants ----
  // A caller is served only on a skip decision or a ready key.
  val NoServeUnlessReady =
    event.served > 0 implies (isSkip(event.outcome) or st.get(event.k) == "ready")
  // A key is ready only if its last settled check passed.
  val FailureNeverReady = auths.forall(k => st.get(k) == "ready" implies lastOk.get(k))
  // At most one catalog check per key is in flight.
  val ConcurrentShareOne = auths.forall(k => inflight.get(k) <= 1)
  // A checked caller is served only after its own authority's check passed.
  val AuthorityChangeRechecks =
    (event.served > 0 and not(isSkip(event.outcome))) implies okFor.get(event.a)
  // Every NODE_ENV except explicit development or test is enforced.
  val UnknownEnvEnforced = event.outcome == "skip_env" implies not(enforced(nodeEnv))
  // PGlite skips only with the override; PGlite flags alone in an enforced env serve nothing.
  val PgliteBypassOnlyWithOverride =
    (event.outcome == "skip_embedded" implies override) and
    ((pgliteMode and not(override) and enforced(nodeEnv)) implies event.served == 0)
  val CapBounded = held(st) <= cap
  val inv = NoServeUnlessReady and FailureNeverReady and ConcurrentShareOne and
    AuthorityChangeRechecks and UnknownEnvEnforced and PgliteBypassOnlyWithOverride and CapBounded

  // ---- Witnesses (replayed against rls-readiness.ts) ----
  pure val allSafe = auths.mapBy(_ => true)
  pure val unsafe1 = auths.mapBy(k => k != 1)
  run sharedCheckReachableTest = initWith("production", false, false, allSafe)
    .then(requestWith(1, correct)).then(requestWith(1, correct))
    .expect(inv and inflight.get(1) == 1 and waiting.get(1) == 2)
    .then(completeWith(1, false))
    .expect(inv and st.get(1) == "ready" and event.served == 2)
    .then(requestWith(1, correct)).expect(inv and event.outcome == "served")
  run failureRetriesReachableTest = initWith("staging", false, false, unsafe1)
    .then(requestWith(1, correct)).then(requestWith(1, correct)).then(completeWith(1, false))
    .expect(inv and st.get(1) == "unchecked" and event.served == 0)
    .then(repair(1)).then(requestWith(1, correct)).then(completeWith(1, false))
    .expect(inv and st.get(1) == "ready")
  run authorityChangeReachableTest = initWith("unset", false, false, allSafe)
    .then(requestWith(1, correct)).then(completeWith(1, false))
    .then(requestWith(2, correct)).expect(inv and event.outcome == "started")
    .then(requestWith(3, correct)).expect(inv and event.outcome == "cap_exhausted")
    .then(completeWith(2, false)).expect(inv and st.get(2) == "ready")
  run pgliteRefusedRejectTest = initWith("unset", false, true, allSafe)
    .then(requestWith(1, correct)).expect(inv and event.outcome == "refused_pglite")
  run embeddedSkipReachableTest = initWith("production", true, true, allSafe)
    .then(requestWith(1, correct)).expect(inv and event.outcome == "skip_embedded")
  run devSkipReachableTest = initWith("development", false, true, allSafe)
    .then(requestWith(2, correct)).expect(inv and event.outcome == "skip_env")
  // A failed check never reaches ready: completing an unchecked key is rejected.
  run completeUncheckedRejectTest = initWith("production", false, false, unsafe1)
    .expect(inv and st.get(1) == "unchecked").then(completeWith(1, false).fail())
  // Faulty counterexamples (not replayed).
  run cacheFailureCounterexampleTest = initWith("production", false, false, unsafe1)
    .then(requestWith(1, correct)).then(completeWith(1, true)).expect(not(FailureNeverReady))
  run serveEarlyCounterexampleTest = initWith("production", false, false, allSafe)
    .then(requestWith(1, { ...correct, serveEarly: true })).expect(not(NoServeUnlessReady))
  run sharedKeyCounterexampleTest = initWith("production", false, false, auths.mapBy(k => k == 1))
    .then(requestWith(1, correct)).then(completeWith(1, false))
    .then(requestWith(2, { ...correct, sharedKey: true })).expect(not(AuthorityChangeRechecks))
}
