// covered_files: packages/auth/src/jwt.ts, packages/sdk/src/token-verify.ts, packages/api/src/routes/discovery.ts
// last_checked_sha: c3eee4c69b
// Identity/OIDC signing key lifecycle next -> active -> retiring -> removed,
// the published JWKS, issued tokens and verifier caches with rate-limited
// refresh on an unknown kid. One tick is 60 s in the replay.
// `step` is the planned gated rotation (B1b). Every action is also possible
// today by editing STEWARD_IDENTITY_JWT_* env vars, only without the timing
// gates: `envSwapStep` is today's code and keeps only `invCurrentCode`.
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
  // Keys whose private material appears in the published JWKS.
  var exposed: Set[int]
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
    jwks' = Set(1), exposed' = Set(), signing' = 1, tokens' = Set(),
    caches' = verifierIds.mapBy(_ => { keys: Set(), fetchedAt: never, attempt: never }),
    clock' = 0, event' = idle,
  }

  action keyChange(r: int -> Key, published: Set[int], s: int, op: str, k: int): bool = all {
    ring' = r, jwks' = published, signing' = s, event' = { ...idle, op: op, kid: k, result: "ok" },
    exposed' = exposed, tokens' = tokens, caches' = caches, clock' = clock,
  }

  action tick = all {
    clock' = clock + 1, event' = { ...idle, op: "tick", result: "ok" },
    ring' = ring, jwks' = jwks, signing' = signing, exposed' = exposed, tokens' = tokens, caches' = caches,
  }

  // Pre-publish an unused key as next (today: add its public key to the
  // previous-keys list). privateInput: the operator pasted a private JWK.
  action stage(k: int, privateInput: bool): bool = all {
    ring.get(k).phase == "unused",
    keyChange(ring.set(k, { ...ring.get(k), phase: "next", publishedAt: clock, privateInput: privateInput }),
      jwks.union(Set(k)), signing, "stage", k),
  }

  def demoted(r: int -> Key): int -> Key = r.set(signing, { ...r.get(signing), phase: "retiring", retiredAt: clock })

  // I3 gate: a next key signs only after a full cache TTL of publication.
  action activate(k: int, gated: bool): bool = all {
    ring.get(k).phase == "next",
    not(gated) or clock >= ring.get(k).publishedAt + jwksCacheTtl,
    keyChange(demoted(ring).set(k, { ...ring.get(k), phase: "active", activatedAt: clock }), jwks, k, "activate", k),
  }

  // Today's untimed env swap: a fresh key is published and signs at once.
  action swap(k: int): bool = all {
    ring.get(k).phase == "unused",
    keyChange(demoted(ring).set(k, { ...unused, phase: "active", publishedAt: clock, activatedAt: clock }),
      jwks.union(Set(k)), k, "swap", k),
  }

  // I2 gate: a retiring key stays published until its last token's exp plus a cache TTL.
  action retire(k: int, gated: bool): bool = all {
    ring.get(k).phase == "retiring",
    not(gated) or clock >= ring.get(k).retiredAt + maxTokenTtl + jwksCacheTtl,
    keyChange(ring.set(k, { ...ring.get(k), phase: "removed" }), jwks.exclude(Set(k)), signing, "retire", k),
  }

  action issue(ttl: int): bool = all {
    1 <= ttl, ttl <= maxTokenTtl,
    tokens' = tokens.union(Set({ kid: signing, exp: clock + ttl })),
    event' = { ...idle, op: "issue", kid: signing, exp: clock + ttl, result: "ok" },
    ring' = ring, jwks' = jwks, signing' = signing, exposed' = exposed, caches' = caches, clock' = clock,
  }

  // SDK verifier: a stale cache is refetched; on a miss a fresh cache is
  // refetched once, at most once per refetchCooldown. No stale fallback.
  action verify(v: int, t: Token): bool = {
    val c = caches.get(v)
    val stale = clock - c.fetchedAt >= jwksCacheTtl
    val c1 = if (stale) { keys: jwks, fetchedAt: clock, attempt: clock } else c
    val refetch = not(c1.keys.contains(t.kid)) and clock - c1.attempt >= refetchCooldown
    val c2 = if (refetch) { keys: jwks, fetchedAt: clock, attempt: clock } else c1
    val result = if (not(c2.keys.contains(t.kid))) "unknown_kid"
      else if (clock >= t.exp) "expired" else if (refetch) "ok_refreshed" else "ok"
    all {
      tokens.contains(t),
      caches' = caches.set(v, c2),
      event' = { op: "verify", kid: t.kid, verifier: v, exp: t.exp, result: result, fetched: stale or refetch },
      ring' = ring, jwks' = jwks, signing' = signing, exposed' = exposed, tokens' = tokens, clock' = clock,
    }
  }

  action verifyAny = all {
    tokens != Set(),
    nondet v = verifierIds.oneOf()
    nondet t = tokens.oneOf()
    verify(v, t),
  }

  action traffic = {
    nondet ttl = 1.to(maxTokenTtl).oneOf()
    any { tick, issue(ttl), verifyAny }
  }

  action rotation(activateGated: bool, retireGated: bool): bool = {
    nondet k = keyIds.oneOf()
    nondet p = Set(true, false).oneOf()
    any { traffic, stage(k, p), activate(k, activateGated), retire(k, retireGated) }
  }

  action step = rotation(true, true)
  // Witness steps: one gate removed each.
  action legacyRetireStep = rotation(true, false)
  action earlyActivateStep = rotation(false, true)
  // Today's code: untimed activation, untimed retirement and the fresh-key swap.
  action envSwapStep = {
    nondet k = keyIds.oneOf()
    any { rotation(false, false), swap(k) }
  }

  // ---- Invariants ----
  val I1 = jwks.contains(signing)
  val I2 = tokens.forall(t => clock < t.exp + jwksCacheTtl implies jwks.contains(t.kid))
  val I3 = keyIds.forall(k => ring.get(k).activatedAt != never
    implies ring.get(k).publishedAt + jwksCacheTtl <= ring.get(k).activatedAt)
  val I4 = keyIds.filter(k => ring.get(k).phase == "active") == Set(signing)
  val I5 = exposed == Set() and jwks.forall(k => ring.get(k).phase != "unused")
  // Consequence of I2 and I3: no verifier rejects an unexpired token as unknown.
  val validTokenAccepted = (event.op == "verify" and clock < event.exp) implies event.result != "unknown_kid"
  val inv = I1 and I2 and I3 and I4 and I5 and validTokenAccepted
  val invCurrentCode = I1 and I4 and I5

  // ---- Witnesses (replayed against jwt.ts and the SDK verifier) ----
  run rotationReachableTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 }))
    .expect(inv and event.result == "ok" and event.fetched)
    .then(stage(2, false)).then(tick).then(verify(0, { kid: 1, exp: 2 }))
    .expect(inv and event.result == "ok" and not(event.fetched))
    .then(tick).then(activate(2, true)).then(issue(1)).then(verify(1, { kid: 2, exp: 3 }))
    .expect(inv and event.result == "ok" and signing == 2)
    .then(verify(0, { kid: 2, exp: 3 })).expect(inv and event.result == "ok" and event.fetched)
    .then(tick).then(verify(1, { kid: 2, exp: 3 })).expect(inv and event.result == "expired")
    .then(tick).then(tick).then(tick).then(retire(1, true))
    .expect(inv and jwks == Set(2) and ring.get(1).phase == "removed")
  run secondRotationReachableTest = rotationReachableTest
    .then(stage(3, true)).then(tick).then(tick).then(activate(3, true))
    .then(issue(2)).then(verify(0, { kid: 3, exp: 10 }))
    .expect(inv and event.result == "ok" and jwks == Set(2, 3) and signing == 3)
  run activateGateRejectTest = init
    .then(stage(2, false)).then(tick).expect(inv).then(activate(2, true).fail())
  run retireGateRejectTest = init
    .then(stage(2, false)).then(tick).then(tick).then(activate(2, true))
    .then(tick).then(tick).then(tick).expect(inv).then(retire(1, true).fail())
  run retireAfterWindowReachableTest = init
    .then(stage(2, false)).then(tick).then(tick).then(activate(2, true))
    .then(tick).then(tick).then(tick).then(tick).then(retire(1, true)).expect(inv and jwks == Set(2))
  run privateInputRejectTest = init
    .then(stage(2, true)).expect(inv and exposed == Set() and jwks == Set(1, 2))
  // Counterexamples (no gate): today's env edits allow each of these.
  run legacyRetireCounterexampleTest = init
    .then(stage(2, false)).then(tick).then(tick).then(issue(2)).then(activate(2, true))
    .then(retire(1, false)).expect(invCurrentCode and not(I2))
    .then(verify(1, { kid: 1, exp: 4 }))
    .expect(event.result == "unknown_kid" and not(validTokenAccepted))
  run earlyActivateCounterexampleTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 })).then(stage(2, false))
    .then(activate(2, false)).then(issue(2)).then(verify(0, { kid: 2, exp: 2 }))
    .expect(invCurrentCode and I2 and not(I3) and event.result == "unknown_kid")
  run envSwapRefreshTest = init
    .then(issue(2)).then(verify(0, { kid: 1, exp: 2 })).then(tick).then(swap(2)).then(issue(2))
    .then(verify(0, { kid: 2, exp: 3 }))
    .expect(invCurrentCode and not(I3) and event.result == "ok_refreshed" and event.fetched)
    .then(verify(0, { kid: 2, exp: 3 })).expect(event.result == "ok" and not(event.fetched))
}
