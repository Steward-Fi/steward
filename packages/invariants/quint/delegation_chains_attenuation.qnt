// covered_files: packages/shared/src/delegation.ts, packages/api/src/services/delegation-chains.ts, packages/api/src/routes/delegations.ts, packages/db/drizzle/0129_delegation_chains.sql, packages/db/drizzle/0132_delegation_grantor_type.sql, packages/db/src/audit-chain.ts, packages/api/src/services/context.ts, packages/api/src/app.ts
// last_checked_sha: 90d7bbbf0d
// drift_reviewed: audit-chain.ts redaction drops __proto__/constructor/prototype metadata keys and builds objects without assignment; append order, locks and seq unchanged.
// drift_reviewed: audit-chain.ts now signs with the keyring active kid and stores hmac_kid; append order, locks and seq unchanged.
// drift_reviewed: shared revocation outages now return 503 before admitting a session. See DRIFT.md.
//
// Hierarchical delegation grants (#955): attenuated child creation, use
// (budget reservation, settle, release), cascading revocation and expiry,
// in two tenants with up to four grants and three execution refs.
//
// CURRENT: stepCurrentCode / invCurrentCode, replayed live against the real
// /v2/delegations routes and DelegationChainService (DRIFT.md D1, D2).
// serialStep / invSerialCurrent is the production schedule: every mutation
// holds the per-tenant audit advisory lock for its whole transaction, so each
// action is atomic. stepCurrentCode adds the row-locks-only schedule the
// real-PG race test claims is safe: revoke reads the root tree unlocked
// (revokeBegin) and later locks and cascades over that snapshot (revokeCommit).
// PLANNED: step / inv. A reservation names the operation it authorizes and
// the leaf scope must contain it; revoke rediscovers the tree under lock.
//
// Scaling: per-grant maxDepth is picked from 0..2, so the system ceiling
// MAX_DELEGATION_DEPTH = 8 never binds with four grants (unit tested in
// delegation.test.ts). Resources and hosts are fixed; operations carry the
// subset lattice. Times are hours from a common origin; a timestamp expires
// when it is <= now, matching assertValidDelegationChain.
module delegation_chains_attenuation {
  pure val IDS = Set(1, 2, 3, 4)
  pure val TENANTS = Set("t1", "t2")
  pure val AGENTS = Set("a1", "a2")
  // Only t1 has a legacy agent named like the API key. It only attempts revoke.
  pure val COLLIDING_AGENT = "api-key"
  type Principal = { kind: str, id: str }
  pure val apiKey: Principal = { kind: "api-key", id: "api-key" }
  pure def principal(actor: str): Principal =
    if (actor == "admin") apiKey else { kind: "agent", id: actor }
  pure val OPS = Set("sign", "transfer")
  pure val SCOPES = Set(Set("sign"), Set("transfer"), Set("sign", "transfer"))
  pure val MAX_DEPTH = 8
  pure val MAX_CLOCK = 5
  // Unbounded budget / no expiry / no parent.
  pure val NONE = -1
  // Field omitted in the create request: inherit from the parent.
  pure val OMIT = -2

  type Grant = {
    live: bool, tenant: str, parent: int, root: int, depth: int, maxDepth: int,
    canDelegate: bool, ops: Set[str], grantee: str, minter: Principal,
    budget: int, expiry: int, revoked: bool, reserved: int, spent: int
  }
  type Resv = {
    live: bool, tenant: str, grant: int, chain: Set[int], amount: int,
    status: str, expiry: int
  }
  // The request as issued (the replay adapter is driven from this record).
  type Event = {
    kind: str, code: str, grant: int, ref: int, tenant: str, actor: str,
    op: str, ops: Set[str], grantee: str, budget: int, expiry: int,
    maxDepth: int, canDelegate: bool, amount: int
  }
  type Snap = { grants: int -> Grant, resvs: int -> Resv, clock: int }

  pure val noGrant: Grant = {
    live: false, tenant: "", parent: 0, root: 0, depth: 0, maxDepth: 0,
    canDelegate: false, ops: Set(), grantee: "", minter: { kind: "", id: "" },
    budget: NONE, expiry: NONE, revoked: false, reserved: 0, spent: 0
  }
  pure val noResv: Resv = {
    live: false, tenant: "", grant: 0, chain: Set(), amount: 0, status: "", expiry: NONE
  }
  // Execution refs are tenant-scoped (unique on tenant_id, execution_ref).
  pure def refsFor(t: str): Set[int] = if (t == "t1") Set(1, 2) else Set(3)
  pure val REFS = Set(1, 2, 3)
  pure val emptyGrants: int -> Grant = IDS.mapBy(_ => noGrant)
  pure val emptyResvs: int -> Resv = REFS.mapBy(_ => noResv)
  pure def ev(kind: str, code: str): Event = {
    kind: kind, code: code, grant: 0, ref: 0, tenant: "", actor: "", op: "", ops: Set(),
    grantee: "", budget: NONE, expiry: NONE, maxDepth: 0, canDelegate: false, amount: 0
  }

  var grants: int -> Grant
  var resvs: int -> Resv
  var clock: int
  var nextId: int
  var event: Event
  var pre: Snap
  // Race bookkeeping: the pending revoke target, its unlocked tree snapshot,
  // and (ghost) the grants a stale cascade failed to reach.
  var pending: int
  var snapshot: Set[int]
  var missed: Set[int]

  action init = all {
    grants' = emptyGrants, resvs' = emptyResvs, clock' = 0, nextId' = 1,
    event' = ev("init", "ok"), pre' = { grants: emptyGrants, resvs: emptyResvs, clock: 0 },
    pending' = 0, snapshot' = Set(), missed' = Set()
  }

  // ---------------------------------------------------------------- chain helpers
  pure def expired(e: int, now: int): bool = e != NONE and e <= now

  // Leaf-first ancestor list (the leaf included), bounded and cycle-safe.
  pure def chainList(gs: int -> Grant, g: int): List[int] =
    1.to(6).fold({ cur: g, acc: List() }, (s, _) =>
      if (s.cur <= 0) s
      else if (not(gs.get(s.cur).live)) s
      else if (s.acc.indices().exists(i => s.acc[i] == s.cur)) s
      else { cur: gs.get(s.cur).parent, acc: s.acc.append(s.cur) }).acc
  pure def chainOf(gs: int -> Grant, g: int): Set[int] =
    chainList(gs, g).foldl(Set(), (acc, x) => acc.union(Set(x)))

  // assertValidDelegationChain order: per grant leaf-first, revoked, then expiry.
  pure def chainCode(gs: int -> Grant, g: int, now: int): str =
    chainList(gs, g).foldl("ok", (c, a) =>
      if (c != "ok") c
      else if (gs.get(a).revoked) "ancestor_revoked"
      else if (expired(gs.get(a).expiry, now)) "ancestor_expired"
      else "ok")

  // Declarative liveness oracle used by the invariants (not by the guards).
  pure def chainLive(gs: int -> Grant, g: int, t: str, now: int): bool = and {
    g > 0, gs.get(g).live,
    chainOf(gs, g).forall(a => and {
      gs.get(a).tenant == t, not(gs.get(a).revoked), not(expired(gs.get(a).expiry, now))
    }),
    chainOf(gs, g).exists(a => gs.get(a).parent == 0)
  }

  pure def minExpiry(gs: int -> Grant, ids: Set[int]): int =
    ids.fold(NONE, (m, a) => {
      val e = gs.get(a).expiry
      if (e == NONE) m else if (m == NONE or e < m) e else m
    })

  pure def descendants(gs: int -> Grant, scope: Set[int], target: int): Set[int] =
    1.to(5).fold(Set(target), (acc, _) =>
      acc.union(scope.filter(x => gs.get(x).live and acc.contains(gs.get(x).parent))))

  pure def adjust(gs: int -> Grant, ids: Set[int], dRes: int, dSpent: int): int -> Grant =
    gs.keys().mapBy(x => if (ids.contains(x)) {
      val g = gs.get(x)
      g.with("reserved", g.reserved + dRes).with("spent", g.spent + dSpent)
    } else gs.get(x))

  // `missed` holds only OUTSTANDING orphans: a grant leaves it as soon as it
  // is revoked (by any later cascade), so exemptions never cover repaired state.
  pure def outstanding(m: Set[int], gs: int -> Grant): Set[int] = m.filter(x => not(gs.get(x).revoked))
  action record(e: Event, gs: int -> Grant, rs: int -> Resv, nid: int): bool = all {
    pre' = { grants: grants, resvs: resvs, clock: clock },
    grants' = gs, resvs' = rs, event' = e, nextId' = nid, clock' = clock,
    pending' = pending, snapshot' = snapshot, missed' = outstanding(missed, gs)
  }
  action reject(e: Event): bool = record(e, grants, resvs, nextId)

  // ---------------------------------------------------------------- create
  pure def rootCode(actor: str, expiry: int, maxDepth: int, canDelegate: bool, now: int): str =
    if (actor != "admin") "forbidden"
    else if (expiry != NONE and expiry <= now) "invalid_scope"
    else if (canDelegate and maxDepth == 0) "depth_exceeded"
    else "ok"

  action createRoot(actor: str, t: str, grantee: str, ops: Set[str], budget: int,
                    expiry: int, maxDepth: int, canDelegate: bool): bool = all {
    nextId <= 4,
    val code = rootCode(actor, expiry, maxDepth, canDelegate, clock)
    val e = ev("createRoot", code).with("grant", nextId).with("tenant", t).with("actor", actor).with("ops", ops)
      .with("grantee", grantee).with("budget", budget).with("expiry", expiry).with("maxDepth", maxDepth)
      .with("canDelegate", canDelegate)
    if (code != "ok") reject(e)
    else record(e, grants.set(nextId, noGrant.with("live", true).with("tenant", t)
      .with("root", nextId).with("maxDepth", maxDepth).with("canDelegate", canDelegate)
      .with("ops", ops).with("grantee", grantee).with("minter", principal(actor))
      .with("budget", budget).with("expiry", expiry)), resvs, nextId + 1)
  }

  pure def childCode(gs: int -> Grant, actor: str, t: str, parent: int, ops: Set[str],
                     budget: int, expiry: int, maxDepth: int, canDelegate: bool, now: int): str = {
    val p = gs.get(parent)
    val md = if (maxDepth == OMIT) p.maxDepth else maxDepth
    val ex = if (expiry == OMIT) p.expiry else expiry
    val depth = p.depth + 1
    if (expiry != OMIT and expiry != NONE and expiry <= now) "invalid_scope"
    else if (not(p.live) or p.tenant != t) "not_found"
    else if (chainCode(gs, parent, now) != "ok") chainCode(gs, parent, now)
    else if (actor != "admin" and p.grantee != actor) "not_found"
    else if (not(p.canDelegate)) "delegation_forbidden"
    else if (depth > p.maxDepth or depth > MAX_DEPTH) "depth_exceeded"
    else if (md < depth or md > p.maxDepth) "depth_widened"
    else if (canDelegate and depth >= md) "depth_exceeded"
    else if (not(ops.subseteq(p.ops))) "scope_widened"
    else if (p.expiry != NONE and (ex == NONE or ex > p.expiry)) "expiry_widened"
    else if (p.budget != NONE and (budget == NONE or budget > p.budget)) "budget_widened"
    else "ok"
  }

  action createChild(actor: str, t: str, parent: int, grantee: str, ops: Set[str], budget: int,
                     expiry: int, maxDepth: int, canDelegate: bool): bool = all {
    nextId <= 4,
    val p = grants.get(parent)
    val code = childCode(grants, actor, t, parent, ops, budget, expiry, maxDepth, canDelegate, clock)
    val e = ev("createChild", code).with("grant", nextId).with("ref", parent).with("tenant", t)
      .with("actor", actor).with("ops", ops).with("grantee", grantee).with("budget", budget)
      .with("expiry", expiry).with("maxDepth", maxDepth).with("canDelegate", canDelegate)
    if (code != "ok") reject(e)
    else record(e, grants.set(nextId, noGrant.with("live", true).with("tenant", t)
      .with("parent", parent).with("root", p.root).with("depth", p.depth + 1)
      .with("maxDepth", if (maxDepth == OMIT) p.maxDepth else maxDepth)
      .with("canDelegate", canDelegate).with("ops", ops).with("grantee", grantee)
      .with("minter", principal(actor)).with("budget", budget)
      .with("expiry", if (expiry == OMIT) p.expiry else expiry)), resvs, nextId + 1)
  }

  // ---------------------------------------------------------------- use
  // CURRENT reserveDelegationBudget has no operation argument: `op` is what the
  // caller intends to do with the reservation, ignored unless `planned`.
  pure def reserveCode(gs: int -> Grant, rs: int -> Resv, actor: str, t: str, g: int,
                       ref: int, amount: int, op: str, now: int, planned: bool): str = {
    val leaf = gs.get(g)
    val r = rs.get(ref)
    val chain = chainOf(gs, g)
    if (not(leaf.live) or leaf.tenant != t) "not_found"
    else if (actor != "admin" and leaf.grantee != actor) "not_found"
    else if (r.live and (r.grant != g or r.amount != amount)) "conflict"
    else if (r.live) "replayed"
    else if (chainCode(gs, g, now) != "ok") chainCode(gs, g, now)
    else if (planned and not(leaf.ops.contains(op))) "scope_widened"
    else if (chain.exists(a => gs.get(a).budget != NONE and
      gs.get(a).reserved + gs.get(a).spent + amount > gs.get(a).budget)) "budget_exceeded"
    else "ok"
  }

  action reserve(actor: str, t: str, g: int, ref: int, amount: int, op: str, planned: bool): bool = {
    val code = reserveCode(grants, resvs, actor, t, g, ref, amount, op, clock, planned)
    val chain = chainOf(grants, g)
    val e = ev("reserve", code).with("grant", g).with("ref", ref).with("tenant", t)
      .with("actor", actor).with("op", op).with("amount", amount)
    if (code != "ok") reject(e)
    else record(e, adjust(grants, chain, amount, 0), resvs.set(ref, {
      live: true, tenant: t, grant: g, chain: chain, amount: amount, status: "reserved",
      expiry: minExpiry(grants, chain)
    }), nextId)
  }

  pure def finishCode(gs: int -> Grant, rs: int -> Resv, actor: str, t: str, ref: int,
                      outcome: str, now: int): str = {
    val r = rs.get(ref)
    if (not(r.live) or r.tenant != t) "not_found"
    else if (actor != "admin" and gs.get(r.grant).grantee != actor) "not_found"
    else if (r.status == outcome) "idempotent"
    else if (r.status != "reserved") "conflict"
    else if (outcome == "settled" and expired(r.expiry, now)) "conflict"
    else "ok"
  }

  action finish(actor: str, t: str, ref: int, outcome: str): bool = {
    val code = finishCode(grants, resvs, actor, t, ref, outcome, clock)
    val r = resvs.get(ref)
    val e = ev(outcome, code).with("grant", r.grant).with("ref", ref).with("tenant", t).with("actor", actor)
    if (code != "ok") reject(e)
    else record(e, adjust(grants, r.chain, 0 - r.amount, if (outcome == "settled") r.amount else 0),
      resvs.set(ref, r.with("status", outcome)), nextId)
  }

  // ---------------------------------------------------------------- revoke
  // Direct issuer checks the typed pair (0132). Legacy grant backfill is
  // outside this model; the colliding agent exercises a newly minted root.
  pure def revokeAuth(gs: int -> Grant, actor: str, target: int): bool =
    actor == "admin" or gs.get(target).minter == { kind: "agent", id: actor } or
      chainOf(gs, target).exclude(Set(target)).exists(a =>
        gs.get(a).grantee == actor and not(gs.get(a).revoked))

  // Cascade over `tree` (the rows the revoke locked). Releases every reserved
  // reservation held by a grant in the revoked set.
  pure def cascade(gs: int -> Grant, rs: int -> Resv, tree: Set[int], target: int): Snap = {
    val revSet = descendants(gs, tree, target)
    val revokedGs = gs.keys().mapBy(x => if (revSet.contains(x)) gs.get(x).with("revoked", true) else gs.get(x))
    val pend = rs.keys().filter(k => rs.get(k).live and rs.get(k).status == "reserved" and revSet.contains(rs.get(k).grant))
    val gs2 = pend.fold(revokedGs, (acc, k) => adjust(acc, rs.get(k).chain, 0 - rs.get(k).amount, 0))
    val rs2 = rs.keys().mapBy(k => if (pend.contains(k)) rs.get(k).with("status", "released") else rs.get(k))
    { grants: gs2, resvs: rs2, clock: 0 }
  }
  pure def treeOf(gs: int -> Grant, target: int): Set[int] =
    IDS.filter(x => gs.get(x).live and gs.get(x).root == gs.get(target).root)

  action revoke(actor: str, t: str, target: int): bool = {
    val g = grants.get(target)
    val code = if (not(g.live) or g.tenant != t) "not_found"
      else if (not(revokeAuth(grants, actor, target))) "not_found" else "ok"
    val e = ev("revoke", code).with("grant", target).with("tenant", t).with("actor", actor)
    if (code != "ok") reject(e)
    else {
      val after = cascade(grants, resvs, treeOf(grants, target), target)
      record(e, after.grants, after.resvs, nextId)
    }
  }

  // Row-locks-only schedule: the tenant principal's revoke reads the tree
  // without locks, then other transactions may commit before it locks.
  action revokeBegin(t: str, target: int): bool = all {
    pending == 0, grants.get(target).live, grants.get(target).tenant == t,
    pre' = { grants: grants, resvs: resvs, clock: clock },
    pending' = target, snapshot' = treeOf(grants, target),
    event' = ev("revokeBegin", "ok").with("grant", target).with("tenant", t).with("actor", "admin"),
    grants' = grants, resvs' = resvs, clock' = clock, nextId' = nextId, missed' = missed
  }
  // CURRENT locks and cascades over the stale snapshot; PLANNED rediscovers
  // the tree under lock (to a fixed point), which here is the whole tree.
  action revokeCommit(planned: bool): bool = all {
    pending > 0,
    val tree = if (planned) treeOf(grants, pending) else snapshot
    val after = cascade(grants, resvs, tree, pending)
    val skipped = descendants(grants, treeOf(grants, pending), pending)
      .exclude(descendants(grants, tree, pending)).filter(x => not(grants.get(x).revoked))
    all {
      pre' = { grants: grants, resvs: resvs, clock: clock },
      grants' = after.grants, resvs' = after.resvs,
      event' = ev("revokeCommit", "ok").with("grant", pending).with("tenant", grants.get(pending).tenant)
        .with("actor", "admin"),
      pending' = 0, snapshot' = Set(), missed' = outstanding(missed, after.grants).union(skipped),
      clock' = clock, nextId' = nextId
    }
  }

  action tick: bool = all {
    clock < MAX_CLOCK,
    pre' = { grants: grants, resvs: resvs, clock: clock },
    clock' = clock + 1, event' = ev("tick", "ok"),
    grants' = grants, resvs' = resvs, nextId' = nextId,
    pending' = pending, snapshot' = snapshot, missed' = missed
  }

  // ---------------------------------------------------------------- steps
  // Picks are biased toward the selected grant's tenant and holder (and the
  // reservation's grant) so random traces reach deep chains, settles and
  // cascades; the unbiased values stay in every set for rejection paths.
  action stepCore(planned: bool): bool = {
    nondet g = IDS.oneOf()
    nondet ref = REFS.oneOf()
    nondet who = Set("admin", "holder", "resvHolder", "a1", "a2").oneOf()
    nondet tSel = Set("grant", "grant2", "t1", "t2").oneOf()
    val holder = if (grants.get(g).live) grants.get(g).grantee else "a1"
    val rHolder = if (resvs.get(ref).live) grants.get(resvs.get(ref).grant).grantee else "a2"
    val actor = if (who == "holder") holder else if (who == "resvHolder") rHolder else who
    val t = if (tSel == "t1" or tSel == "t2") tSel
      else if (resvs.get(ref).live and tSel == "grant2") resvs.get(ref).tenant
      else if (grants.get(g).live) grants.get(g).tenant else "t1"
    nondet grantee = AGENTS.oneOf()
    nondet ops = SCOPES.oneOf()
    nondet canDelegate = Set(true, false).oneOf()
    nondet amount = Set(1, 2).oneOf()
    nondet op = OPS.oneOf()
    nondet outcome = Set("settled", "released").oneOf()
    nondet rootBudget = Set(NONE, 2, 3).oneOf()
    nondet rootExpiry = Set(NONE, 2, 4).oneOf()
    nondet rootMaxDepth = Set(0, 1, 2).oneOf()
    nondet childBudget = Set(NONE, 1, 3).oneOf()
    nondet childExpiry = Set(OMIT, NONE, 1, 2, 4).oneOf()
    nondet childMaxDepth = Set(OMIT, 1, 2).oneOf()
    any {
      createRoot(actor, t, grantee, ops, rootBudget, rootExpiry, rootMaxDepth, canDelegate),
      createChild(actor, t, g, grantee, ops, childBudget, childExpiry, childMaxDepth, canDelegate),
      // Reserve on a grant of the actor's choice, from the actor's tenant refs.
      all { refsFor(t).contains(ref), reserve(actor, t, g, ref, amount, op, planned) },
      finish(actor, t, ref, outcome),
      revoke(actor, t, g),
      all {
        t == "t1", grants.get(g).live, grants.get(g).tenant == t, grants.get(g).parent == 0,
        revoke(COLLIDING_AGENT, t, g)
      },
      tick,
    }
  }
  action serialStep = stepCore(false)
  action stepCurrentCode = {
    nondet t = TENANTS.oneOf()
    nondet g = IDS.oneOf()
    any { stepCore(false), revokeBegin(t, g), revokeCommit(false) }
  }
  // Race-focused CURRENT schedule for replay coverage: a delegable root and
  // child, a revoke of the root that begins before the next commit, then
  // random actions in the window and later the stale commit.
  action raceStep = {
    nondet grantee = AGENTS.oneOf()
    nondet canDelegate = Set(true, false).oneOf()
    if (nextId == 1) createRoot("admin", "t1", grantee, Set("sign", "transfer"), 3, 4, 2, true)
    else if (nextId == 2) createChild("admin", "t1", 1, grantee, Set("sign"), 2, OMIT, OMIT, canDelegate)
    else if (nextId == 3 and pending == 0 and not(grants.get(1).revoked)) revokeBegin("t1", 1)
    else if (nextId == 3 and pending > 0) {
      // In the window: the child's holder sub-delegates, or the revoke commits.
      nondet budget = Set(NONE, 1).oneOf()
      any {
        createChild(grants.get(2).grantee, "t1", 2, grantee, Set("sign"), budget, OMIT, OMIT, false),
        revokeCommit(false),
      }
    }
    else any { stepCore(false), revokeCommit(false) }
  }
  // Use-focused CURRENT schedule for replay coverage: the same root and
  // child, then reservations, settles, releases, revokes and time by the
  // grant holders in their own tenant.
  action useStep = {
    nondet g = Set(1, 2, 3).oneOf()
    nondet ref = Set(1, 2).oneOf()
    nondet amount = Set(1, 2).oneOf()
    nondet op = OPS.oneOf()
    nondet outcome = Set("settled", "released").oneOf()
    nondet asAdmin = Set(true, false).oneOf()
    val actor = if (asAdmin or not(grants.get(g).live)) "admin" else grants.get(g).grantee
    val rActor = if (asAdmin or not(resvs.get(ref).live)) "admin" else grants.get(resvs.get(ref).grant).grantee
    if (nextId == 1) createRoot("admin", "t1", "a1", Set("sign", "transfer"), 3, 4, 2, true)
    else if (nextId == 2) createChild("a1", "t1", 1, "a2", Set("sign"), 2, OMIT, OMIT, true)
    else if (nextId == 3) createChild("a2", "t1", 2, "a1", Set("sign"), 1, 2, OMIT, false)
    else any {
      reserve(actor, "t1", g, ref, amount, op, false),
      finish(rActor, "t1", ref, outcome),
      revoke(actor, "t1", g),
      tick,
    }
  }
  action step = {
    nondet t = TENANTS.oneOf()
    nondet g = IDS.oneOf()
    any { stepCore(true), revokeBegin(t, g), revokeCommit(true) }
  }

  // ---------------------------------------------------------------- invariants
  pure def budgetLe(c: Grant, p: Grant): bool = p.budget == NONE or (c.budget != NONE and c.budget <= p.budget)
  pure def expiryLe(c: Grant, p: Grant): bool = p.expiry == NONE or (c.expiry != NONE and c.expiry <= p.expiry)
  pure def liveIds(gs: int -> Grant): Set[int] = IDS.filter(x => gs.get(x).live)

  // Every child is a subset of its parent: operations, budget limit, expiry,
  // depth ceiling and tenant (the target dimension); the parent allowed it.
  val noAmplification = liveIds(grants).forall(x => {
    val c = grants.get(x)
    c.parent == 0 or {
      val p = grants.get(c.parent)
      and {
        p.live, c.ops.subseteq(p.ops), budgetLe(c, p), expiryLe(c, p),
        c.maxDepth <= p.maxDepth, p.canDelegate, c.root == p.root
      }
    }
  })
  // Bounded depth, acyclic links to a root, and every link minted by a tenant
  // principal or the holder (grantee) of the parent.
  val chainBound = liveIds(grants).forall(x => {
    val c = grants.get(x)
    and {
      c.depth <= c.maxDepth, c.maxDepth <= MAX_DEPTH,
      (c.parent == 0) == (c.depth == 0), (c.parent == 0) == (c.root == x), c.parent != x,
      c.parent == 0 or grants.get(c.parent).depth + 1 == c.depth,
      chainOf(grants, x).size() == c.depth + 1, chainOf(grants, x).contains(c.root),
      c.parent == 0 or c.minter == apiKey or c.minter == principal(grants.get(c.parent).grantee),
      c.parent != 0 or c.minter == apiKey,
    }
  })
  pure def revokedAbove(gs: int -> Grant, x: int): bool = chainOf(gs, x).exists(a => gs.get(a).revoked)
  pure def liveReservedUnderRevoked(gs: int -> Grant, rs: int -> Resv): Set[int] =
    REFS.filter(k => rs.get(k).live and rs.get(k).status == "reserved" and
      rs.get(k).chain.exists(a => gs.get(a).revoked))
  // Revoking an ancestor revokes every descendant and releases its holds.
  val revocationCascades = and {
    liveIds(grants).forall(x => revokedAbove(grants, x) implies grants.get(x).revoked),
    liveReservedUnderRevoked(grants, resvs) == Set(),
  }
  pure def isUse(e: Event): bool =
    e.code == "ok" and Set("createChild", "reserve", "settled").contains(e.kind)
  pure def usedGrant(e: Event): int = if (e.kind == "createChild") e.ref else e.grant
  // A successful use is judged against the state it committed on.
  val useRequiresLiveChain = isUse(event) implies
    chainLive(pre.grants, usedGrant(event), event.tenant, pre.clock)
  // No cross-tenant link or reservation, and every success is same-tenant.
  val tenantIsolation = and {
    liveIds(grants).forall(x => chainOf(grants, x).forall(a => grants.get(a).tenant == grants.get(x).tenant)),
    REFS.forall(k => resvs.get(k).live implies and {
      refsFor(resvs.get(k).tenant).contains(k),
      resvs.get(k).chain.forall(a => grants.get(a).tenant == resvs.get(k).tenant),
    }),
    (event.code == "ok" and event.grant > 0 and grants.get(event.grant).live) implies
      grants.get(event.grant).tenant == event.tenant,
  }
  // Shared ancestor budget: counters equal the holds and charges across the
  // subtree and never exceed a bounded limit (the sibling overdraw race).
  val budgetConserved = liveIds(grants).forall(x => {
    val g = grants.get(x)
    val held = REFS.filter(k => resvs.get(k).live and resvs.get(k).chain.contains(x))
    and {
      g.reserved == held.filter(k => resvs.get(k).status == "reserved").fold(0, (s, k) => s + resvs.get(k).amount),
      g.spent == held.filter(k => resvs.get(k).status == "settled").fold(0, (s, k) => s + resvs.get(k).amount),
      g.budget == NONE or g.reserved + g.spent <= g.budget,
    }
  })
  // The authority exercised is inside the exercising grant's scope.
  val createWithinScope = (event.kind == "createChild" and event.code == "ok") implies
    event.ops.subseteq(pre.grants.get(event.ref).ops)
  val reserveWithinScope = (event.kind == "reserve" and event.code == "ok") implies
    pre.grants.get(event.grant).ops.contains(event.op)
  val useWithinScope = createWithinScope and reserveWithinScope

  val inv = noAmplification and chainBound and revocationCascades and useRequiresLiveChain and
    tenantIsolation and budgetConserved and useWithinScope

  // ---------------------------------------------------------------- CURRENT exemptions
  // D1: a reservation authorizes budget only; nothing binds it to an operation
  // in the leaf scope. Exempt exactly a live, in-budget reserve whose intended
  // operation is outside the leaf scope.
  val d1ReserveScopeUnchecked = and {
    event.kind == "reserve", event.code == "ok", not(reserveWithinScope),
    chainLive(pre.grants, event.grant, event.tenant, pre.clock),
  }
  // D2: under row-locks-only, a child committed between revoke discovery and
  // locking is missed: it stays active under a revoked ancestor, any hold it
  // took in the window survives, and that hold can still be settled.
  // Exemptions are judged on the current state: an orphan is an active grant
  // under a revoked ancestor, and it must be an outstanding miss. A hold is
  // exempt only while its own grant is such an orphan. Settlement is exempt
  // only when the settled grant was an outstanding orphan in the pre-state.
  pure def orphansOf(gs: int -> Grant): Set[int] =
    liveIds(gs).filter(x => revokedAbove(gs, x) and not(gs.get(x).revoked))
  val d2Orphans = orphansOf(grants)
  val d2StaleCascade = and {
    d2Orphans.subseteq(missed),
    liveReservedUnderRevoked(grants, resvs).forall(k => d2Orphans.contains(resvs.get(k).grant)),
  }
  val d2SettleOrphan = and {
    event.kind == "settled", event.code == "ok",
    orphansOf(pre.grants).contains(event.grant),
    not(chainLive(pre.grants, event.grant, event.tenant, pre.clock)),
  }
  val invSerialCurrent = noAmplification and chainBound and revocationCascades and
    useRequiresLiveChain and tenantIsolation and budgetConserved and createWithinScope and
    (reserveWithinScope or d1ReserveScopeUnchecked)
  val invCurrentCode = and {
    noAmplification, chainBound, tenantIsolation, budgetConserved, createWithinScope,
    reserveWithinScope or d1ReserveScopeUnchecked,
    revocationCascades or d2StaleCascade,
    useRequiresLiveChain or d2SettleOrphan,
  }
  // The stale cascade is unreachable on the production schedule.
  val serialNeverMisses = missed == Set()

  // ---------------------------------------------------------------- witnesses
  // Root (t1, a1, sign+transfer, budget 3, expiry 4, maxDepth 2, can delegate).
  action rootT1 = createRoot("admin", "t1", "a1", Set("sign", "transfer"), 3, 4, 2, true)
  // Child of 1 held by a2: sign only, budget 2, inherits expiry and maxDepth.
  action childA2 = createChild("a1", "t1", 1, "a2", Set("sign"), 2, OMIT, OMIT, true)
  // Grandchild of 2 held by a1, minted by its parent holder a2.
  action grandA1 = createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)

  run chainUseReachableTest = init.then(rootT1).expect(inv and event.code == "ok")
    .then(childA2).expect(inv and event.code == "ok" and grants.get(2).depth == 1 and grants.get(2).expiry == 4)
    .then(grandA1).expect(inv and grants.get(3).depth == 2 and grants.get(3).minter == principal("a2"))
    .then(reserve("a1", "t1", 3, 1, 1, "sign", true)).expect(inv and event.code == "ok"
      and grants.get(1).reserved == 1 and grants.get(2).reserved == 1 and resvs.get(1).expiry == 4)
    .then(reserve("a1", "t1", 3, 1, 1, "sign", true)).expect(inv and event.code == "replayed")
    .then(finish("a1", "t1", 1, "settled")).expect(inv and event.code == "ok" and grants.get(1).spent == 1)
    .then(finish("a1", "t1", 1, "settled")).expect(inv and event.code == "idempotent")
    .then(reserve("a2", "t1", 2, 2, 1, "sign", true)).expect(inv and event.code == "ok" and grants.get(1).reserved == 1)
    .then(finish("admin", "t1", 2, "released")).expect(inv and grants.get(2).reserved == 0 and grants.get(2).spent == 1)

  run siblingBudgetReachableTest = init.then(rootT1).then(childA2)
    .then(createChild("admin", "t1", 1, "a1", Set("transfer"), 2, 4, 2, false)).expect(inv and event.code == "ok")
    .then(reserve("a2", "t1", 2, 1, 2, "sign", true)).expect(inv and event.code == "ok")
    .then(reserve("a1", "t1", 3, 2, 2, "transfer", true))
    .expect(inv and event.code == "budget_exceeded" and grants.get(1).reserved == 2)

  run collidingAgentRevokeRejectTest = init.then(rootT1)
    .expect(inv and grants.get(1).minter == apiKey and grants.get(1).minter.id == COLLIDING_AGENT)
    .then(revoke(COLLIDING_AGENT, "t1", 1))
    .expect(inv and invCurrentCode and event.code == "not_found" and grants == pre.grants
      and grants.get(1).live and not(grants.get(1).revoked))

  run revokeCascadeReachableTest = init.then(rootT1).then(childA2).then(grandA1)
    .then(reserve("a1", "t1", 3, 1, 1, "sign", true))
    .then(revoke("a1", "t1", 2)).expect(inv and event.code == "ok" and grants.get(2).revoked
      and grants.get(3).revoked and not(grants.get(1).revoked) and resvs.get(1).status == "released"
      and grants.get(1).reserved == 0)
    .then(reserve("admin", "t1", 3, 2, 1, "sign", true)).expect(inv and event.code == "ancestor_revoked")
    .then(finish("a1", "t1", 1, "settled")).expect(inv and event.code == "conflict")
    .then(createChild("admin", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "ancestor_revoked")

  run expiryReachableTest = init.then(rootT1)
    .then(createChild("admin", "t1", 1, "a2", Set("sign"), 1, 2, 1, false)).expect(inv and event.code == "ok")
    .then(reserve("a2", "t1", 2, 1, 1, "sign", true)).expect(inv and resvs.get(1).expiry == 2)
    .then(tick).then(tick).expect(inv and clock == 2)
    .then(reserve("a2", "t1", 2, 2, 1, "sign", true)).expect(inv and event.code == "ancestor_expired")
    .then(finish("a2", "t1", 1, "settled")).expect(inv and event.code == "conflict")
    .then(finish("a2", "t1", 1, "released")).expect(inv and event.code == "ok" and grants.get(1).reserved == 0)
    .then(createChild("admin", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "ancestor_expired")

  // Production schedule: begin and commit with nothing in between.
  run serialRaceReachableTest = init.then(rootT1).then(childA2)
    .then(revokeBegin("t1", 1)).expect(inv and invCurrentCode and pending == 1)
    .then(revokeCommit(false)).expect(inv and grants.get(2).revoked and missed == Set())

  // PLANNED rediscovery closes D2 on the same schedule.
  run plannedRaceReachableTest = init.then(rootT1).then(childA2)
    .then(revokeBegin("t1", 1))
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "ok")
    .then(reserve("a1", "t1", 3, 1, 1, "sign", true)).expect(inv)
    .then(revokeCommit(true)).expect(inv and grants.get(3).revoked and resvs.get(1).status == "released")

  // Load-bearing CURRENT differences: drop either exemption and the matching
  // invCurrentCode assertion fails.
  run d1ScopeReachableTest = init.then(rootT1).then(childA2)
    .then(reserve("a2", "t1", 2, 1, 1, "transfer", false))
    .expect(not(inv) and not(useWithinScope) and invCurrentCode and invSerialCurrent and d1ReserveScopeUnchecked)
    .then(reserve("a2", "t1", 2, 2, 1, "transfer", true)).expect(inv and event.code == "scope_widened")
  run d2StaleCascadeReachableTest = init.then(rootT1).then(childA2)
    .then(revokeBegin("t1", 1)).expect(inv)
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "ok")
    .then(reserve("a1", "t1", 3, 1, 1, "sign", false)).expect(inv)
    .then(revokeCommit(false)).expect(not(inv) and not(revocationCascades) and invCurrentCode
      and not(invSerialCurrent) and d2StaleCascade and missed == Set(3) and grants.get(2).revoked
      and not(grants.get(3).revoked) and resvs.get(1).status == "reserved")
    .then(reserve("a1", "t1", 3, 2, 1, "sign", false)).expect(invCurrentCode and event.code == "ancestor_revoked")
    .then(finish("a1", "t1", 1, "settled")).expect(not(inv) and not(useRequiresLiveChain) and invCurrentCode
      and d2SettleOrphan and grants.get(1).spent == 1)

  // A later full cascade repairs a missed child: the ghost entry retires, the
  // strict invariants hold again without any exemption, and a forced orphan
  // hold or forced orphan settle on the repaired grant is no longer exempt.
  action d2Missed = init.then(rootT1).then(childA2).then(revokeBegin("t1", 1))
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false))
    .then(reserve("a1", "t1", 3, 1, 1, "sign", false)).then(revokeCommit(false))
  run d2RepairReachableTest = d2Missed
    .expect(not(inv) and invCurrentCode and missed == Set(3))
    .then(revoke("admin", "t1", 3)).expect(inv and invCurrentCode and missed == Set()
      and grants.get(3).revoked and resvs.get(1).status == "released" and d2Orphans == Set())
    .then(revoke("admin", "t1", 1)).expect(inv and missed == Set())
  run d2RepairedHoldRejectTest = d2Missed
    .then(revoke("admin", "t1", 3)).expect(inv and missed == Set())
    .then(record(ev("reserve", "ok").with("grant", 3).with("ref", 2).with("tenant", "t1").with("op", "sign"),
      adjust(grants, Set(1, 2, 3), 1, 0), resvs.set(2, { live: true, tenant: "t1", grant: 3, chain: Set(1, 2, 3),
      amount: 1, status: "reserved", expiry: 4 }), nextId))
    .expect(not(revocationCascades) and not(d2StaleCascade) and not(inv) and not(invCurrentCode))
  run d2RepairedSettleRejectTest = d2Missed
    .then(revoke("admin", "t1", 3)).expect(inv and missed == Set())
    .then(record(ev("settled", "ok").with("grant", 3).with("ref", 1).with("tenant", "t1"),
      adjust(grants, Set(1, 2, 3), 0, 1), resvs.set(1, resvs.get(1).with("status", "settled")), nextId))
    .expect(not(useRequiresLiveChain) and not(d2SettleOrphan) and not(inv) and not(invCurrentCode))
  // A healthy sibling's hold under a revoked chain is never covered by another
  // grant's miss: the exemption is per grant, not per tree.
  run d2SiblingHoldRejectTest = d2Missed
    .then(record(ev("reserve", "ok").with("grant", 2).with("ref", 2).with("tenant", "t1").with("op", "sign"),
      adjust(grants, Set(1, 2), 1, 0), resvs.set(2, { live: true, tenant: "t1", grant: 2, chain: Set(1, 2),
      amount: 1, status: "reserved", expiry: 4 }), nextId))
    .expect(missed == Set(3) and not(d2StaleCascade) and not(inv) and not(invCurrentCode))

  // ---------------------------------------------------------------- adversarial
  run wideningRejectTest = init.then(rootT1).then(childA2)
    .then(createChild("a2", "t1", 2, "a1", Set("sign", "transfer"), 1, OMIT, OMIT, false)).expect(inv and event.code == "scope_widened")
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), NONE, OMIT, OMIT, false)).expect(inv and event.code == "budget_widened")
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 3, OMIT, OMIT, false)).expect(inv and event.code == "budget_widened")
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, NONE, OMIT, false)).expect(inv and event.code == "expiry_widened")
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, 1, false)).expect(inv and event.code == "depth_widened")
    .then(createChild("a2", "t1", 2, "a1", Set("sign"), 1, OMIT, 2, true)).expect(inv and event.code == "depth_exceeded")
    .then(createChild("a1", "t1", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "not_found")
    .then(createChild("admin", "t2", 2, "a1", Set("sign"), 1, OMIT, OMIT, false)).expect(inv and event.code == "not_found")
    .then(createRoot("a1", "t1", "a1", Set("sign"), 1, 4, 1, false)).expect(inv and event.code == "forbidden")
    .then(grandA1).then(createChild("a1", "t1", 3, "a2", Set("sign"), 1, OMIT, OMIT, false))
    .expect(inv and event.code == "delegation_forbidden")
  run crossTenantUseRejectTest = init.then(rootT1).then(childA2)
    .then(reserve("admin", "t2", 2, 3, 1, "sign", true)).expect(inv and event.code == "not_found")
    .then(reserve("a1", "t1", 2, 1, 1, "sign", true)).expect(inv and event.code == "not_found")
    .then(revoke("a2", "t1", 1)).expect(inv and event.code == "not_found" and not(grants.get(1).revoked))
    .then(revoke("admin", "t2", 1)).expect(inv and event.code == "not_found")
    .then(reserve("a2", "t1", 2, 1, 1, "sign", true)).then(finish("admin", "t2", 1, "settled"))
    .expect(inv and event.code == "not_found")
  // Forced effects outside both relations, checked against every oracle.
  run forcedWideningRejectTest = init.then(rootT1)
    .then(record(ev("createChild", "ok").with("grant", 2).with("ref", 1).with("tenant", "t1").with("actor", "admin")
      .with("ops", Set("sign")), grants.set(2, grants.get(1).with("parent", 1).with("depth", 1).with("budget", NONE)
      .with("ops", Set("sign"))), resvs, 3))
    .expect(not(noAmplification) and not(inv) and not(invCurrentCode) and not(invSerialCurrent))
  run forcedExpiredParentRejectTest = init.then(rootT1).then(tick).then(tick).then(tick).then(tick)
    .then(record(ev("createChild", "ok").with("grant", 2).with("ref", 1).with("tenant", "t1").with("actor", "admin")
      .with("ops", Set("sign")), grants.set(2, grants.get(1).with("parent", 1).with("depth", 1).with("ops", Set("sign"))), resvs, 3))
    .expect(noAmplification and not(useRequiresLiveChain) and not(inv) and not(invCurrentCode))
  run forcedNoCascadeRejectTest = init.then(rootT1).then(childA2)
    .then(record(ev("revoke", "ok").with("grant", 1).with("tenant", "t1").with("actor", "admin"),
      grants.set(1, grants.get(1).with("revoked", true)), resvs, nextId))
    .expect(not(revocationCascades) and not(inv) and not(invCurrentCode) and missed == Set())
  run forcedOrphanSettleRejectTest = init.then(rootT1).then(childA2).then(reserve("a2", "t1", 2, 1, 1, "sign", true))
    .then(record(ev("revoke", "ok").with("grant", 1).with("tenant", "t1"),
      grants.set(1, grants.get(1).with("revoked", true)).set(2, grants.get(2).with("revoked", true)), resvs, nextId))
    .expect(not(revocationCascades) and not(inv) and not(invCurrentCode))
  // A cross-tenant link, a cycle and an overdraw all fail under the exemptions.
  run forcedCrossTenantRejectTest = init.then(rootT1)
    .then(record(ev("createChild", "ok").with("grant", 2).with("ref", 1).with("tenant", "t2"),
      grants.set(2, grants.get(1).with("tenant", "t2").with("parent", 1).with("depth", 1).with("ops", Set("sign"))
      .with("budget", 1)), resvs, 3))
    .expect(not(tenantIsolation) and not(inv) and not(invCurrentCode))
  run forcedCycleRejectTest = init.then(rootT1).then(childA2)
    .then(record(ev("tick", "ok"), grants.set(1, grants.get(1).with("parent", 2).with("depth", 2)), resvs, nextId))
    .expect(not(chainBound) and not(inv) and not(invCurrentCode))
  run forcedOverdrawRejectTest = init.then(rootT1).then(childA2)
    .then(record(ev("reserve", "ok").with("grant", 2).with("ref", 1).with("tenant", "t1").with("op", "sign"),
      adjust(grants, Set(1, 2), 3, 0), resvs.set(1, { live: true, tenant: "t1", grant: 2, chain: Set(1, 2),
      amount: 3, status: "reserved", expiry: 4 }), nextId))
    .expect(not(budgetConserved) and not(inv) and not(invCurrentCode) and not(invSerialCurrent))
  run forcedUnauthorizedLinkRejectTest = init.then(rootT1)
    .then(record(ev("createChild", "ok").with("grant", 2).with("ref", 1).with("tenant", "t1").with("actor", "a2")
      .with("ops", Set("sign")), grants.set(2, grants.get(1).with("parent", 1).with("depth", 1).with("ops", Set("sign"))
      .with("minter", principal("a2"))), resvs, 3))
    .expect(not(chainBound) and not(inv) and not(invCurrentCode))
}
