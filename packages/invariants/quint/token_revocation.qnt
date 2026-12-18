// covered_files: packages/auth/src/revocation.ts, packages/auth/src/revocation-script.ts
// last_checked_sha: 9fc080641c
// One live token per marker kind, checked within its TTL and at the cutoff.
// ack is ghost history of successful revokes, independent of store contents.
module token_revocation {
  pure val kinds = Set("jti", "agent", "user")
  var shared: Set[str]
  var local: int -> Set[str]
  var ack: Set[str]
  var up: bool
  var event: { op: str, kind: str, node: int, result: str }
  pure val idle = { op: "init", kind: "", node: 0, result: "idle" }
  action init = all {
    shared' = Set(), local' = Map(0 -> Set(), 1 -> Set()), ack' = Set(),
    up' = true, event' = idle,
  }
  action control(op: str, n: int): bool = all {
    up' = if (op == "restart") up else op == "up",
    local' = if (op == "restart") local.set(n, Set()) else local,
    shared' = shared, ack' = ack, event' = { ...idle, op: op, node: n },
  }
  action call(op: str, k: str, n: int, fallback: bool): bool = {
    val write = op == "revoke"
    val memory = not(up) and fallback
    val seen = if (memory) local.get(n) else shared
    val result = if (not(up) and not(memory)) "503"
      else if (write) "ok" else if (seen.contains(k)) "denied" else "allowed"
    all {
      event' = { op: op, kind: k, node: n, result: result }, up' = up,
      shared' = if (write and up) shared.union(Set(k)) else shared,
      local' = if (write and memory) local.set(n, seen.union(Set(k))) else local,
      ack' = if (result == "ok") ack.union(Set(k)) else ack,
    }
  }
  action advance(fallback: bool): bool = {
    nondet n = Set(0, 1).oneOf()
    nondet k = kinds.oneOf()
    any { control("restart", n), control("down", n), control("up", n),
      call("check", k, n, fallback), call("revoke", k, n, fallback) }
  }
  action step = advance(false)
  // Legacy unbound process environment, not an explicit NODE_ENV=production.
  action legacyStep = advance(true)
  val neverAcceptRevoked = not(event.result == "allowed" and ack.contains(event.kind))
  val inv = neverAcceptRevoked and ack == shared
    and ((not(up) and Set("check", "revoke").contains(event.op)) implies event.result == "503")
    and ((up and event.op == "revoke") implies event.result == "ok")
    and ((up and event.op == "check") implies
      event.result == (if (ack.contains(event.kind)) "denied" else "allowed"))

  run liveReachableTest = init.then(call("check", "jti", 0, false)).expect(inv and event.result == "allowed")
  run peerRejectTest = init.then(call("revoke", "agent", 0, false)).then(call("check", "agent", 1, false))
    .expect(inv and event.result == "denied")
  run restartTest = init.then(call("revoke", "user", 0, false)).then(control("restart", 0))
    .then(call("check", "user", 0, false)).expect(inv and event.result == "denied")
  run outageTest = init.then(control("down", 0)).then(call("check", "jti", 1, false))
    .expect(inv and event.result == "503").then(call("check", "jti", 0, false))
    .expect(inv and event.result == "503").then(call("revoke", "jti", 0, false))
    .expect(inv and event.result == "503").then(control("up", 1))
    .then(call("revoke", "jti", 1, false)).then(call("check", "jti", 0, false))
    .expect(inv and event.result == "denied")
  run legacyLoss = init.then(control("down", 0)).then(call("revoke", "jti", 0, true))
    .then(control("restart", 0)).then(call("check", "jti", 0, true)).expect(not(neverAcceptRevoked))
}
