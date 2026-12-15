// covered_files: packages/shared/src/delegation.ts, packages/api/src/services/delegation-chains.ts, packages/api/src/routes/delegations.ts
// last_checked_sha: ddba7656

// Decision at assertAttenuatedScope, not request parsing or ancestor liveness.
// routes/delegations.ts:109-122 forwards the request; services/delegation-chains.ts:
// 282-296,331-343 normalizes it, defaults maxDepth and inherits omitted expiry
// (explicit null stays unlimited). All other line numbers refer to delegation.ts.
// Work on parsed values (96-109,173-180): exact bigint units and epoch ms,
// not decimal syntax or Date.parse. Lists are sets (112-170,182-185), hosts
// lowercased, '*' literal. The helper itself accepts empty subsets; the service
// rejects empty operations before calling it (147-149). No bounds on set sizes
// are needed for the proof. Approval obligations compose separately (365-398).
module DelegationAttenuation {
  datatype Optional<+T> = Unlimited | Bound(value: T)
  datatype Scope = Scope(operations: set<string>, resources: set<string>,
                         hosts: Optional<set<string>>, chains: Optional<set<int>>)
  // Projection of grant/request (32-66); depth belongs to the stored grant,
  // not the request. Missing canDelegate and quorum map to false and zero.
  datatype Grant = Grant(scope: Scope, budget: Optional<nat>, expiry: Optional<int>,
                         maxDepth: int, canDelegate: bool, quorum: int)

  // every(entry => allowed.has(entry)), including absent vs empty (182-196).
  predicate Within<T(==)>(p: Optional<set<T>>, c: Optional<set<T>>) {
    p.Unlimited? || (c.Bound? && forall x :: x in c.value ==> x in p.value)
  }

  // Expiry and budget reject removal or a strict increase (242-258).
  predicate AtMost(p: Optional<int>, c: Optional<int>) {
    p.Unlimited? || (c.Bound? && !(c.value > p.value))
  }

  predicate IsAttenuated(p: Grant, depth: nat, c: Grant) {
    var next := depth + 1;
    // 206-227: integral depth, system ceiling (22), and delegation bit.
    p.canDelegate && next <= p.maxDepth && next <= 8 &&
    next <= c.maxDepth <= p.maxDepth && c.maxDepth <= 8 &&
    (!c.canDelegate || next < c.maxDepth) &&
    // 228-241: independent dimensions, not a Cartesian product (which could
    // hide a widening when resources is empty).
    (forall op :: op in c.scope.operations ==> op in p.scope.operations) &&
    (forall r :: r in c.scope.resources ==> r in p.scope.resources) &&
    Within(p.scope.hosts, c.scope.hosts) && Within(p.scope.chains, c.scope.chains) &&
    AtMost(p.expiry, c.expiry) && AtMost(p.budget, c.budget) &&
    0 <= c.quorum <= 64 // 24,259-262: validity, not a parent-relative cap
  }

  lemma SubsetAndLimits(p: Grant, depth: nat, c: Grant)
    requires IsAttenuated(p, depth, c)
    ensures c.scope.operations <= p.scope.operations && c.scope.resources <= p.scope.resources
    ensures p.scope.hosts.Bound? ==> c.scope.hosts.Bound? && c.scope.hosts.value <= p.scope.hosts.value
    ensures p.scope.chains.Bound? ==> c.scope.chains.Bound? && c.scope.chains.value <= p.scope.chains.value
    ensures p.expiry.Bound? ==> c.expiry.Bound? && c.expiry.value <= p.expiry.value
    ensures p.budget.Bound? ==> c.budget.Bound? && c.budget.value <= p.budget.value
    ensures c.maxDepth <= p.maxDepth && depth < c.maxDepth <= 8
    ensures c.canDelegate ==> p.canDelegate && depth + 1 < c.maxDepth
  {}

  // Recheck the same leaf request at the root; this does not rewrite the
  // stored depth of a descendant to that of a direct child.
  lemma Transitive(p: Grant, depth: nat, m: Grant, c: Grant)
    requires IsAttenuated(p, depth, m) && IsAttenuated(m, depth + 1, c)
    ensures IsAttenuated(p, depth, c)
  {
    SubsetAndLimits(p, depth, m);
    SubsetAndLimits(m, depth + 1, c);
  }

  lemma RootAttenuation(path: seq<Grant>, depth: nat)
    requires |path| >= 2
    requires forall i :: 0 <= i < |path|-1 ==> IsAttenuated(path[i], depth+i, path[i+1])
    ensures IsAttenuated(path[0], depth, path[|path|-1])
    decreases |path|
  {
    if |path| > 2 {
      RootAttenuation(path[1..], depth+1);
      Transitive(path[0], depth, path[1], path[|path|-1]);
    }
  }

  // Mirrored in delegation-attenuation.test.ts.
  lemma Witnesses() {
    var p := Grant(Scope({"sign", "send"}, {"wallet"}, Bound({"api"}), Bound({1, 2})),
                   Bound(9007199254740992), Bound(2000), 3, true, 0);
    var c := Grant(Scope({"sign"}, {}, Bound({}), Bound({1})), Bound(0), Bound(1000), 2, true, 64);
    assert IsAttenuated(p, 0, c);
    assert IsAttenuated(c, 1, c.(canDelegate := false));
    assert IsAttenuated(p, 0, c.(expiry := p.expiry, budget := p.budget));
    assert !IsAttenuated(p, 0, c.(budget := Bound(9007199254740993)));
    assert !IsAttenuated(p, 0, c.(budget := Unlimited));
    assert !IsAttenuated(p, 0, c.(expiry := Unlimited));
    assert !IsAttenuated(p, 0, c.(expiry := Bound(2001)));
    assert !IsAttenuated(p, 0, c.(scope := c.scope.(hosts := Unlimited)));
    assert !IsAttenuated(p, 0, c.(scope := c.scope.(chains := Bound({3}))));
    assert !IsAttenuated(p, 0, c.(scope := c.scope.(operations := {"*"})));
    assert !IsAttenuated(p, 0, c.(maxDepth := 1));
    assert !IsAttenuated(p, 0, c.(quorum := 65));
    var unrestricted := Scope({"sign"}, {}, Unlimited, Unlimited);
    var u := p.(scope := unrestricted, budget := Unlimited, expiry := Unlimited);
    assert IsAttenuated(u, 0, c);
    assert IsAttenuated(u, 0, c.(scope := unrestricted, budget := Unlimited, expiry := Unlimited));
    assert !IsAttenuated(p.(scope := c.scope.(operations := {"*"})), 0, c);
    assert !IsAttenuated(p, 0, c.(scope := c.scope.(resources := {"other"})));
    assert IsAttenuated(p, 0, c.(scope := c.scope.(operations := {})));
    var hosted := c.(scope := c.scope.(hosts := Bound({"api"})));
    assert !IsAttenuated(p.(scope := c.scope), 0, hosted);
    assert IsAttenuated(p, 0, hosted);
    assert !IsAttenuated(p, 0, c.(scope := c.scope.(chains := Unlimited)));
    assert !IsAttenuated(p.(canDelegate := false), 0, c);
    assert !IsAttenuated(p, 0, c.(maxDepth := 0));
    assert !IsAttenuated(p.(maxDepth := 9), 0, c.(maxDepth := 9));
    assert IsAttenuated(p.(scope := p.scope.(chains := Unlimited)), 0, c);
    assert !IsAttenuated(p, 0, c.(maxDepth := 4));
    assert !IsAttenuated(p.(maxDepth := 9), 8, c.(maxDepth := 9));
    var leaf := c.(canDelegate := false);
    var path := [p, c, leaf];
    assert forall i :: 0 <= i < 2 ==> IsAttenuated(path[i], i, path[i+1]);
    RootAttenuation(path, 0);
    assert IsAttenuated(p, 0, leaf);
  }
}
