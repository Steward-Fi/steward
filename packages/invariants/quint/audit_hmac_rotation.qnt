// covered_files: packages/db/src/audit-hmac-keyring.ts, packages/db/src/audit-chain.ts, packages/api/src/services/audit.ts, packages/db/drizzle/0141_audit_hmac_kid.sql
// last_checked_sha: 90d7bbbf0d
// drift_reviewed: review fixes: one keyring validator (empty vars, dev key on every path, HMAC key-block duplicates), keyed-row canonicalization keeps own __proto__, writer drops reserved metadata keys; MAC model unchanged.
// drift_reviewed: the keyring fault seam now refuses unless NODE_ENV is exactly "test"; sign and verify unchanged.
// Audit HMAC key rotation for one tenant chain. Keys are 1 (`legacy`, the
// STEWARD_AUDIT_HMAC_KEY kid), 2 and 3; kid 0 on a stored row means NULL (a
// row written before kids existed, verified under key 1 with the unbound
// preimage). MACs are abstract and unforgeable: mac(k, prev, body, kid)
// is a record only the holder of key k produces. A DB-write attacker edits
// rows (relabel kid, edit body, drop the tail, swap neighbours) but not the
// app-config keyring nor the chain head row (out-of-band high-water-mark).
// The operator stages verify-only keys, activates one (the previous active
// becomes verify-only), and retires verify-only keys: safely (no stored row
// names it) or unsafely (explicit, history it signed stops verifying).
module audit_hmac_rotation {
  pure val keyIds = Set(1, 2, 3)
  pure val maxLen = 4
  pure val bodies = Set(0, 1)

  // `bound` is false for an unbound (legacy) preimage.
  type Mac = { key: int, prev: int, body: int, kid: int, bound: bool }
  type Row = { body: int, kid: int, prev: int, mac: int }
  type Event = { op: str, kid: int, result: str }

  var ring: int -> str // "absent" | "verify" | "active"
  var macs: List[Mac] // index + 1 is the MAC value; 0 is the genesis hash
  var chain: List[Row] // stored rows
  var honest: List[Row] // rows as written
  var headMac: int
  var tampered: bool
  var event: Event

  action init = all {
    ring' = keyIds.mapBy(k => if (k == 1) "active" else "absent"),
    macs' = [], chain' = [], honest' = [], headMac' = 0, tampered' = false,
    event' = { op: "init", kid: 0, result: "ok" },
  }

  pure def activeKids(r: int -> str): Set[int] = keyIds.filter(k => r.get(k) == "active")
  pure def keyOf(kid: int): int = if (kid == 0) 1 else kid
  pure def macIndex(ms: List[Mac], m: Mac): int =
    ms.indices().fold(-1, (acc, i) => if (acc < 0 and ms[i] == m) i else acc)

  // Verifier relation. `bindKid` and `rejectUnknown` are the code's checks; the
  // faulty steps turn one off.
  pure def rowOk(r: int -> str, ms: List[Mac], row: Row, prev: int, bindKid: bool, rejectUnknown: bool): bool = {
    val present = r.get(keyOf(row.kid)) != "absent"
    val m = { key: keyOf(row.kid), prev: prev, body: row.body, kid: if (bindKid) row.kid else 0, bound: bindKid and row.kid != 0 }
    val i = macIndex(ms, m)
    if (not(present)) not(rejectUnknown)
    else row.prev == prev and i >= 0 and row.mac == i + 1
  }
  pure def verifies(r: int -> str, ms: List[Mac], rows: List[Row], hd: int, bindKid: bool, rejectUnknown: bool): bool = {
    val walk = rows.foldl({ ok: true, prev: 0 }, (acc, row) =>
      { ok: acc.ok and rowOk(r, ms, row, acc.prev, bindKid, rejectUnknown), prev: row.mac })
    walk.ok and walk.prev == hd
  }

  // ---- Operator ----
  action stage(k: int): bool = all {
    ring.get(k) == "absent", k != 1,
    ring' = ring.set(k, "verify"),
    macs' = macs, chain' = chain, honest' = honest, headMac' = headMac, tampered' = tampered,
    event' = { op: "stage", kid: k, result: "ok" },
  }
  action activate(k: int): bool = all {
    ring.get(k) == "verify",
    ring' = keyIds.mapBy(j => if (j == k) "active" else if (ring.get(j) == "active") "verify" else ring.get(j)),
    macs' = macs, chain' = chain, honest' = honest, headMac' = headMac, tampered' = tampered,
    event' = { op: "activate", kid: k, result: "ok" },
  }
  action retire(k: int, safe: bool): bool = all {
    ring.get(k) == "verify",
    not(safe) or honest.indices().forall(i => keyOf(honest[i].kid) != k),
    ring' = ring.set(k, "absent"),
    macs' = macs, chain' = chain, honest' = honest, headMac' = headMac, tampered' = tampered,
    event' = { op: if (safe) "retire" else "unsafeRetire", kid: k, result: "ok" },
  }

  // ---- Writer ----
  // kidSel: the code picks the single active kid; `faultyKid` lets the faulty
  // step sign with a verify-only key. `legacy`: an old-code replica writing a
  // NULL-kid row with the legacy key while the legacy key is still active.
  action appendWith(body: int, kid: int, linkPrev: bool, bindKid: bool): bool = {
    val prev = if (linkPrev or chain.length() == 0) headMac
      else if (keyOf(chain[chain.length() - 1].kid) == keyOf(kid)) headMac else 0
    val m = { key: keyOf(kid), prev: prev, body: body, kid: if (bindKid) kid else 0, bound: bindKid and kid != 0 }
    val ms = macs.append(m)
    val row = { body: body, kid: kid, prev: prev, mac: ms.length() }
    all {
      chain.length() < maxLen, not(tampered), chain == honest,
      ring.get(keyOf(kid)) != "absent",
      macs' = ms, chain' = chain.append(row), honest' = honest.append(row), headMac' = row.mac,
      ring' = ring, tampered' = tampered,
      event' = { op: "append", kid: kid, result: "ok" },
    }
  }
  action sign(body: int): bool = {
    nondet k = activeKids(ring).oneOf()
    appendWith(body, k, true, true)
  }
  action legacyAppend(body: int): bool = all { ring.get(1) == "active", appendWith(body, 0, true, true) }

  // ---- DB-write attacker ----
  action tamper(rows: List[Row], op: str): bool = all {
    rows != chain,
    chain' = rows, tampered' = true,
    ring' = ring, macs' = macs, honest' = honest, headMac' = headMac,
    event' = { op: op, kid: 0, result: "ok" },
  }
  action attack = {
    nondet i = 0.to(maxLen - 1).oneOf()
    nondet kid = Set(0, 1, 2, 3).oneOf()
    nondet body = bodies.oneOf()
    all {
      i < chain.length(),
      any {
        tamper(chain.replaceAt(i, { ...chain[i], kid: kid }), "relabel"),
        tamper(chain.replaceAt(i, { ...chain[i], body: body }), "edit"),
        tamper(chain.slice(0, i), "truncate"),
        all { i + 1 < chain.length(),
          tamper(chain.replaceAt(i, chain[i + 1]).replaceAt(i + 1, chain[i]), "swap") },
      },
    }
  }

  // ---- Verify (the stored chain under the current ring) ----
  action verifyWith(bindKid: bool, rejectUnknown: bool): bool = all {
    ring' = ring, macs' = macs, chain' = chain, honest' = honest, headMac' = headMac, tampered' = tampered,
    event' = { op: "verify", kid: 0,
      result: if (verifies(ring, macs, chain, headMac, bindKid, rejectUnknown)) "valid" else "broken" },
  }

  action operate = {
    nondet k = keyIds.oneOf()
    nondet safe = Set(true, false).oneOf()
    any { stage(k), activate(k), retire(k, safe) }
  }
  action stepWith(bindKid: bool, rejectUnknown: bool): bool = {
    nondet b = bodies.oneOf()
    any { operate, sign(b), legacyAppend(b), attack, verifyWith(bindKid, rejectUnknown) }
  }
  action step = stepWith(true, true)

  // ---- Faulty relations (each must violate its invariant) ----
  // MAC input without the kid: relabelling a legacy-key row between NULL and
  // `legacy` goes unnoticed.
  action unboundStep = {
    nondet b = bodies.oneOf()
    any { operate, all { ring.get(1) == "active", appendWith(b, 1, true, false) }, attack, verifyWith(false, true) }
  }
  action acceptUnknownStep = stepWith(true, false)
  action verifyOnlySignStep = {
    nondet b = bodies.oneOf()
    nondet k = keyIds.oneOf()
    any { operate, all { ring.get(k) == "verify", appendWith(b, k, true, true) }, attack, verifyWith(true, true) }
  }
  // The first row under a new key restarts from the genesis hash.
  action unlinkedRotationStep = {
    nondet b = bodies.oneOf()
    nondet k = activeKids(ring).oneOf()
    any { operate, appendWith(b, k, false, true), attack, verifyWith(true, true) }
  }

  // ---- Invariants ----
  pure def kidsOf(rows: List[Row]): Set[int] = rows.indices().map(i => keyOf(rows[i].kid))
  val ringed = kidsOf(honest).forall(k => ring.get(k) != "absent")
  // I1 at most (exactly) one active signer.
  val I1 = activeKids(ring).size() == 1
  // I2 the untampered chain verifies while every kid it uses is configured.
  val I2 = (not(tampered) and ringed) implies (event.op != "verify" or event.result == "valid")
  // I3 a chain with a row whose kid is not configured never verifies.
  val I3 = (event.op == "verify" and not(kidsOf(chain).forall(k => ring.get(k) != "absent")))
    implies event.result == "broken"
  // I4 every honest row was signed by a key active when it was written.
  val I4 = event.op == "append" implies ring.get(keyOf(event.kid)) == "active"
  // I5 any tamper is detected.
  val I5 = (event.op == "verify" and tampered and chain != honest) implies event.result == "broken"
  val inv = I1 and I2 and I3 and I4 and I5

  // ---- Witnesses (replayed against audit.ts) ----
  run rotationReachableTest = init
    .then(sign(0)).then(legacyAppend(1)).then(stage(2)).then(sign(1))
    .expect(inv and honest[2].kid == 1)
    .then(activate(2)).then(sign(0)).then(verifyWith(true, true))
    .expect(inv and event.result == "valid" and honest[3].kid == 2 and honest[3].prev == honest[2].mac)
  run retireInUseRejectTest = rotationReachableTest
    .expect(inv and ring.get(1) == "verify").then(retire(1, true).fail())
  run retireUnsafeBreaksTest = rotationReachableTest
    .then(retire(1, false)).then(verifyWith(true, true))
    .expect(inv and event.result == "broken")
  run safeRetireTest = init
    .then(stage(2)).then(stage(3)).then(activate(2)).then(sign(0)).then(retire(3, true))
    .then(verifyWith(true, true)).expect(inv and event.result == "valid")
  run relabelDetectedTest = rotationReachableTest
    .then(tamper(chain.replaceAt(3, { ...chain[3], kid: 1 }), "relabel"))
    .then(verifyWith(true, true)).expect(inv and event.result == "broken")
  run legacyRelabelDetectedTest = init
    .then(sign(0)).then(legacyAppend(0))
    .then(tamper(chain.replaceAt(0, { ...chain[0], kid: 0 }), "relabel"))
    .then(verifyWith(true, true)).expect(inv and event.result == "broken")
  run truncateBoundaryDetectedTest = rotationReachableTest
    .then(tamper(chain.slice(0, 3), "truncate"))
    .then(verifyWith(true, true)).expect(inv and event.result == "broken")
  run swapDetectedTest = rotationReachableTest
    .then(tamper(chain.replaceAt(2, chain[3]).replaceAt(3, chain[2]), "swap"))
    .then(verifyWith(true, true)).expect(inv and event.result == "broken")
  run activateUnstagedRejectTest = init
    .expect(inv and ring.get(3) == "absent").then(activate(3).fail())
  // Faulty counterexamples.
  run unboundCounterexampleTest = init
    .then(appendWith(0, 1, true, false))
    .then(tamper(chain.replaceAt(0, { ...chain[0], kid: 0 }), "relabel"))
    .then(verifyWith(false, true)).expect(not(I5))
  run acceptUnknownCounterexampleTest = init
    .then(sign(0)).then(stage(2)).then(activate(2)).then(retire(1, false))
    .then(verifyWith(true, false)).expect(not(I3))
  run verifyOnlyCounterexampleTest = init
    .then(stage(2)).then(appendWith(0, 2, true, true)).expect(not(I4))
  run unlinkedCounterexampleTest = init
    .then(sign(0)).then(stage(2)).then(activate(2)).then(appendWith(1, 2, false, true))
    .then(verifyWith(true, true)).expect(not(I2))
}
