// covered_files: packages/auth/src/jwt.ts, packages/sdk/src/token-verify.ts, packages/api/src/routes/discovery.ts
// last_checked_sha: 57b48156a6
// drift_reviewed: Reject caps below the 900s issuance floor; replay scales each tick to 450s. Error codes and discovery comments do not change transitions.
// drift_reviewed: discovery metadata projects distinct algorithms from the live JWKS; no change to publication, signing, cache TTL or replay observables.
// drift_reviewed: jwt.ts gains STEWARD_IDENTITY_JWT_KEYRING with wall-clock activation and retirement gates, a token lifetime cap and a signer that refuses an unpublishable keyset; discovery.ts takes max-age from IDENTITY_JWKS_MAX_AGE_SECONDS. See DRIFT.md.
// drift_reviewed: r1 review: per-key supersededAt retirement windows, one clock sample for signer and iat/exp, strict timestamps, JWK metadata and RSA bit length, whole-second lifetimes. Transitions unchanged; see DRIFT.md.
// drift_reviewed: r2 review: the handoff-predecessor check is judged per clock sample and lifts at its own floor, so cleanup after the floor is valid; the admission test seam requires NODE_ENV=test. Transitions unchanged; see DRIFT.md.
// Identity/OIDC signing key lifecycle next -> active -> retiring -> removed,
// the published JWKS, issued tokens and verifier caches with rate-limited
// refresh on an unknown kid. One tick is 150 s in the replay.
// `step` is the gated rotation of STEWARD_IDENTITY_JWT_KEYRING: a retiring key
// is removed automatically by `autoTick` once its window closes. The legacy
// STEWARD_IDENTITY_JWT_* variables allow every action without the timing
// gates: `envSwapStep` is that path and keeps only `invCurrentCode`.
// Scope: one ring, one clock and one served JWKS. In a rolling deployment
// publishedAt must mean "served by every replica" and the activation instant
// bounds the last superseded signature on any replica (phased rollout with
// completion barriers); the guarantee holds only for verifiers caching at
// most jwksCacheTtl.
// Publication is a transform of the supplied material: the active key is
// always private (PKCS8) and a staged key may be a pasted private JWK.
// `brokenConfigStep` adds a previous-keys list discovery cannot publish (503):
// I1 fails, and the signer refuses to issue (I6). Replay is RS256 only.
module identity_key_rotation {
  pure val maxTokenTtl = 2
  pure val jwksCacheTtl = 2
  pure val refetchCooldown = 1
  pure val keyIds = Set(1, 2, 3)
  pure val verifierIds = Set(0, 1)
  pure val never = -100

  type Key = { phase: str, publishedAt: int, activatedAt: int, retiredAt: int, privateInput: bool }
  type Token = { kid: int, exp: int }
  type Cache = { keys: Set[int], fetchedAt: int, attempt: int }
  type Event = { op: str, kid: int, verifier: int, exp: int, result: str, fetched: bool }

  var ring: int -> Key
  var jwks: Set[int]
  // JWK members each key contributes to the document ("n" public, "d" private).
  var doc: int -> Set[str]
  // False while the configured previous-keys list fails to publish.
  var available: bool
  var signing: int
  var tokens: Set[Token]
  var caches: int -> Cache
  var clock: int
  var event: Event

  pure val idle = { op: "init", kid: 0, verifier: 0, exp: 0, result: "idle", fetched: false }
  pure val unused = { phase: "unused", publishedAt: never, activatedAt: never, retiredAt: never, privateInput: false }

  // Key 1 has been live longer than any cache TTL before the model starts.
  action init = all {
    ring' = keyIds.mapBy(k => if (k == 1)
      { ...unused, phase: "active", publishedAt: -jwksCacheTtl, activatedAt: 0 } else unused),
    jwks' = Set(1), doc' = keyIds.mapBy(k => if (k == 1) Set("n") else Set()),
    available' = true, signing' = 1, tokens' = Set(),
    caches' = verifierIds.mapBy(_ => { keys: Set(), fetchedAt: never, attempt: never }),
    clock' = 0, event' = idle,
  }

  pure def supplied(r: int -> Key, k: int, s: int): Set[str] =
    if (k == s or r.get(k).privateInput) Set("n", "d") else Set("n")
  // Sanitization strips private members; whatever survives is published.
  pure def publishDoc(r: int -> Key, published: Set[int], s: int, sanitize: bool): int -> Set[str] =
    keyIds.mapBy(k => if (not(published.contains(k))) Set()
      else if (sanitize) supplied(r, k, s).exclude(Set("d")) else supplied(r, k, s))

  action keyChange(r: int -> Key, published: Set[int], s: int, op: str, k: int, sanitize: bool): bool = all {
    ring' = r, jwks' = published, signing' = s, event' = { ...idle, op: op, kid: k, result: "ok" },
    doc' = publishDoc(r, published, s, sanitize), available' = available,
    tokens' = tokens, caches' = caches, clock' = clock,
  }

  // Today: a malformed or 11-entry previous list makes JWKS throw (503) while signing continues.
  action setAvailable(up: bool): bool = all {
    available != up, available' = up,
    event' = { ...idle, op: if (up) "repairConfig" else "breakConfig", result: "ok" },
    ring' = ring, jwks' = jwks, doc' = doc, signing' = signing, tokens' = tokens, caches' = caches, clock' = clock,
  }

  pure def windowEnd(key: Key): int = key.retiredAt + maxTokenTtl + jwksCacheTtl

  // The keyring drops a retiring key from JWKS once its window has closed (auto).
  action advance(auto: bool): bool = {
    val due = if (auto) keyIds.filter(k => ring.get(k).phase == "retiring" and clock + 1 >= windowEnd(ring.get(k)))
      else Set()
    all {
      clock' = clock + 1, event' = { ...idle, op: "tick", result: "ok" },
      ring' = keyIds.mapBy(k => if (due.contains(k)) { ...ring.get(k), phase: "removed" } else ring.get(k)),
      jwks' = jwks.exclude(due), doc' = keyIds.mapBy(k => if (due.contains(k)) Set() else doc.get(k)),
      signing' = signing, available' = available, tokens' = tokens, caches' = caches,
    }
  }
  action tick = advance(false)
  action autoTick = advance(true)

  // Pre-publish an unused key as next (today: add its public key to the
  // previous-keys list). privateInput: the operator pasted a private JWK.
  action stage(k: int, privateInput: bool, sanitize: bool): bool = all {
    ring.get(k).phase == "unused",
    keyChange(ring.set(k, { ...ring.get(k), phase: "next", publishedAt: clock, privateInput: privateInput }),
      jwks.union(Set(k)), signing, "stage", k, sanitize),
  }

  def demoted(r: int -> Key): int -> Key = r.set(signing, { ...r.get(signing), phase: "retiring", retiredAt: clock })

  // I3 gate: a next key signs only after a full cache TTL of publication.
  action activate(k: int, gated: bool): bool = all {
    ring.get(k).phase == "next",
    not(gated) or clock >= ring.get(k).publishedAt + jwksCacheTtl,
    keyChange(demoted(ring).set(k, { ...ring.get(k), phase: "active", activatedAt: clock }), jwks, k, "activate", k, true),
  }

  // Today's untimed env swap: a fresh key is published and signs at once.
  action swap(k: int): bool = all {
    ring.get(k).phase == "unused",
    keyChange(demoted(ring).set(k, { ...unused, phase: "active", publishedAt: clock, activatedAt: clock }),
      jwks.union(Set(k)), k, "swap", k, true),
  }

  // I2 gate: a retiring key stays published until its last token's exp plus a cache TTL.
  action retire(k: int, gated: bool): bool = all {
    ring.get(k).phase == "retiring",
    not(gated) or clock >= windowEnd(ring.get(k)),
    keyChange(ring.set(k, { ...ring.get(k), phase: "removed" }), jwks.exclude(Set(k)), signing, "retire", k, true),
  }

  // The signer resolves the published keyset first and refuses while it cannot
  // be published; `guarded = false` is a faulty signer that skips that check.
  action issueWith(ttl: int, guarded: bool): bool = all {
    1 <= ttl, ttl <= maxTokenTtl, not(guarded) or available,
    tokens' = tokens.union(Set({ kid: signing, exp: clock + ttl })),
    event' = { ...idle, op: "issue", kid: signing, exp: clock + ttl, result: "ok" },
    ring' = ring, jwks' = jwks, signing' = signing, doc' = doc, available' = available, caches' = caches, clock' = clock,
  }

  // SDK verifier: a stale cache is refetched; on a miss a fresh cache is
  // refetched once, at most once per refetchCooldown. No stale fallback.
  action verify(v: int, t: Token): bool = {
    val c = caches.get(v)
    // A failed fetch clears the cache (no stale fallback).
    val got = if (available) { keys: jwks, fetchedAt: clock, attempt: clock }
      else { keys: Set(), fetchedAt: never, attempt: clock }
    val stale = clock - c.fetchedAt >= jwksCacheTtl
    val c1 = if (stale) got else c
    val refetch = not(stale and not(available)) and not(c1.keys.contains(t.kid))
      and clock - c1.attempt >= refetchCooldown
    val c2 = if (refetch) got else c1
    val result = if ((stale or refetch) and not(available)) "jwks_unavailable"
      else if (not(c2.keys.contains(t.kid))) "unknown_kid"
      else if (clock >= t.exp) "expired" else if (refetch) "ok_refreshed" else "ok"
    all {
      tokens.contains(t),
      caches' = caches.set(v, c2),
      event' = { op: "verify", kid: t.kid, verifier: v, exp: t.exp, result: result, fetched: stale or refetch },
      ring' = ring, jwks' = jwks, signing' = signing, doc' = doc, available' = available, tokens' = tokens, clock' = clock,
    }
  }

  action issue(ttl: int): bool = issueWith(ttl, true)

  action verifyAny = all {
    tokens != Set(),
    nondet v = verifierIds.oneOf()
    nondet t = tokens.oneOf()
    verify(v, t),
  }

  action traffic(auto: bool): bool = {
    nondet ttl = 1.to(maxTokenTtl).oneOf()
    any { advance(auto), issue(ttl), verifyAny }
  }

  action rotation(activateGated: bool, retireGated: bool, sanitize: bool): bool = {
    nondet k = keyIds.oneOf()
    nondet p = Set(true, false).oneOf()
    any { traffic(false), stage(k, p, sanitize), activate(k, activateGated), retire(k, retireGated) }
  }

  // The keyring: gated activation, automatic removal after the retirement window.
  action step = {
    nondet k = keyIds.oneOf()
    nondet p = Set(true, false).oneOf()
    any { traffic(true), stage(k, p, true), activate(k, true) }
  }
  // Witness steps: one gate removed each.
  action legacyRetireStep = rotation(true, false, true)
  action earlyActivateStep = rotation(false, true, true)
  // Faulty publisher that skips sanitization (not today's code): violates I5.
  action unsanitizedPublishStep = rotation(true, true, false)
  // Today's code: untimed activation, untimed retirement and the fresh-key swap.
  action envSwapStep = {
    nondet k = keyIds.oneOf()
    any { rotation(false, false, true), swap(k) }
  }
  action brokenConfigStep = {
    nondet up = Set(true, false).oneOf()
    any { envSwapStep, setAvailable(up) }
  }
  // Faulty signer that keeps issuing while JWKS cannot be published: violates I6.
  action unpublishedIssueStep = {
    nondet ttl = 1.to(maxTokenTtl).oneOf()
    any { brokenConfigStep, issueWith(ttl, false) }
  }

  // ---- Invariants ----
  val served = if (available) jwks else Set()
  val I1 = served.contains(signing)
  val I2 = tokens.forall(t => clock < t.exp + jwksCacheTtl implies served.contains(t.kid))
  val I3 = keyIds.forall(k => ring.get(k).activatedAt != never
    implies ring.get(k).publishedAt + jwksCacheTtl <= ring.get(k).activatedAt)
  val I4 = keyIds.filter(k => ring.get(k).phase == "active") == Set(signing)
  val exposed = jwks.filter(k => doc.get(k).contains("d"))
  val I5 = exposed == Set() and jwks.forall(k => ring.get(k).phase != "unused" and doc.get(k) == Set("n"))
    and keyIds.forall(k => jwks.contains(k) or doc.get(k) == Set())
  // Consequence of I2 and I3: no verifier rejects an unexpired token as unknown.
  val validTokenAccepted = (event.op == "verify" and clock < event.exp)
    implies not(Set("unknown_kid", "jwks_unavailable").contains(event.result))
  // I6: a token is only issued while its key set is published.
  val I6 = event.op == "issue" implies available
  val inv = I1 and I2 and I3 and I4 and I5 and I6 and validTokenAccepted
  // The legacy path keeps I1 only while the configured keyset publishes.
  val invCurrentCode = (available implies I1) and I4 and I5 and I6

  // ---- Witnesses (replayed against jwt.ts and the SDK verifier) ----
  run rotationReachableTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 }))
    .expect(inv and event.result == "ok" and event.fetched)
    .then(stage(2, false, true)).then(autoTick).then(verify(0, { kid: 1, exp: 2 }))
    .expect(inv and event.result == "ok" and not(event.fetched))
    .then(autoTick).then(activate(2, true)).then(issue(1)).then(verify(1, { kid: 2, exp: 3 }))
    .expect(inv and event.result == "ok" and signing == 2)
    .then(verify(0, { kid: 2, exp: 3 })).expect(inv and event.result == "ok" and event.fetched)
    .then(autoTick).then(verify(1, { kid: 2, exp: 3 })).expect(inv and event.result == "expired")
    .then(autoTick).then(autoTick).expect(inv and jwks == Set(1, 2))
    .then(autoTick).expect(inv and jwks == Set(2) and ring.get(1).phase == "removed")
  run secondRotationReachableTest = rotationReachableTest
    .then(stage(3, true, true)).then(autoTick).then(autoTick).then(activate(3, true))
    .then(issue(2)).then(verify(0, { kid: 3, exp: 10 }))
    .expect(inv and event.result == "ok" and jwks == Set(2, 3) and signing == 3)
  run activateGateRejectTest = init
    .then(stage(2, false, true)).then(autoTick).expect(inv).then(activate(2, true).fail())
  run retireGateRejectTest = init
    .then(stage(2, false, true)).then(autoTick).then(autoTick).then(activate(2, true))
    .then(autoTick).then(autoTick).then(autoTick).expect(inv and jwks == Set(1, 2))
    .then(retire(1, true).fail())
  run retireAfterWindowReachableTest = init
    .then(stage(2, false, true)).then(autoTick).then(autoTick).then(activate(2, true))
    .then(autoTick).then(autoTick).then(autoTick).then(autoTick)
    .expect(inv and jwks == Set(2) and ring.get(1).phase == "removed")
  run unpublishedIssueRejectTest = init
    .then(issue(2)).expect(inv)
    .then(setAvailable(false)).expect(invCurrentCode and not(I1)).then(issue(2).fail())
  run privateInputRejectTest = init
    .then(stage(2, true, true))
    .expect(inv and ring.get(2).privateInput and doc.get(2) == Set("n") and doc.get(1) == Set("n"))
  run unsanitizedPublishCounterexampleTest = init
    .then(stage(2, true, false))
    .expect(not(I5) and I1 and I4 and exposed == Set(1, 2) and doc.get(2) == Set("n", "d"))
  run brokenConfigCounterexampleTest = init
    .then(issue(2)).then(setAvailable(false)).expect(invCurrentCode and not(I1) and not(inv))
    .then(verify(0, { kid: 1, exp: 2 })).expect(event.result == "jwks_unavailable")
    .then(setAvailable(true)).then(verify(1, { kid: 1, exp: 2 })).expect(inv and event.result == "ok")
  // Faulty signer (the pre-keyring code): signs while JWKS answers 503.
  run unpublishedIssueCounterexampleTest = init
    .then(setAvailable(false)).then(issueWith(2, false)).expect(not(I6) and I4 and I5)
  // Counterexamples (no gate): today's env edits allow each of these.
  run legacyRetireCounterexampleTest = init
    .then(stage(2, false, true)).then(tick).then(tick).then(issue(2)).then(activate(2, true))
    .then(retire(1, false)).expect(invCurrentCode and not(I2))
    .then(verify(1, { kid: 1, exp: 4 }))
    .expect(event.result == "unknown_kid" and not(validTokenAccepted))
  run earlyActivateCounterexampleTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 })).then(stage(2, false, true))
    .then(activate(2, false)).then(issue(2)).then(verify(0, { kid: 2, exp: 2 }))
    .expect(invCurrentCode and I2 and not(I3) and event.result == "unknown_kid")
  run envSwapRefreshTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 })).then(tick).then(swap(2)).then(issue(2))
    .then(verify(0, { kid: 2, exp: 3 }))
    .expect(invCurrentCode and not(I3) and event.result == "ok_refreshed" and event.fetched)
    .then(verify(0, { kid: 2, exp: 3 })).expect(event.result == "ok" and not(event.fetched))
}
