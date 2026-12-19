// covered_files: packages/api/src/routes/oidc-provider.ts, packages/api/src/routes/auth.ts, packages/auth/src/challenge-store.ts, packages/auth/src/store-backends.ts
// last_checked_sha: e928b8b8
// drift_reviewed: auth.ts reuses a derived historical SIWE id only after signature and full owner verification; OIDC code issuance and PKCE checks are unchanged.
// drift_reviewed: auth.ts narrows user INSERTs and binds the signature-derived wallet tenant after verification; membership, proof, consumption and session claims are unchanged.
// drift_reviewed: auth.ts uses IDENTITY_TOKEN_EXPIRY for identity issuance, still 15m; no session, factor or authorization code transition changes.
// drift_reviewed: OIDC signing and expires_in use shared auth constants, still 900s; code TTL, PKCE and consumption are unchanged.
// drift_reviewed: shared revocation outages now return 503 before admitting a session. See DRIFT.md.
//
// Downstream OIDC provider profile: authorization code + S256 PKCE
// (`/auth/oidc/authorize` and `/auth/oidc/token`). The relation mirrors the
// handler's check order, including which checks run before the code is burned.
//
// Fixtures. Users u1 (tenant t1) and u2 (tenant t2); "anon" has no session.
// Membership of u1/u2 can be revoked and restored. Clients: "rp" (redirect
// "cb", initially any tenant), "rp2" (redirect "cb2", initially bound to
// tenant t2) and "ghost" (not registered). Redirect "evil" is never
// registered. The set of registered clients and their redirects is static.
// The tenant binding of a registered client is mutable (`rebind`), standing
// for an operator edit of `STEWARD_OIDC_CLIENTS`, which `getOidcClient`
// re-reads on every lookup. `/token` re-checks the client's current binding
// against the tenant the code was issued for.
//
// PKCE. Verifiers are 1 and 2; 0 stands for a malformed verifier (fails
// CODE_VERIFIER_PATTERN). The S256 challenge of verifier v is abstracted as v
// (injective); challenge 0 is malformed (fails CODE_CHALLENGE_PATTERN).
//
// Time. One tick is 61 seconds; the code TTL is 120 seconds, so a code issued
// at tick a is expired at tick b iff b - a >= 2.
//
// Single use. The token handler consumes the code FIRST (atomic DELETE ...
// RETURNING on Postgres, GETDEL on Redis, synchronous get+delete in memory),
// so any redemption attempt burns a live code, whatever its verdict.
//
// Authorize membership. `verifySessionToken` already returns null for a user
// with no membership row, so a non-member gets `login_required` (401) before
// the explicit `isActiveTenantMember` check (403) is reached.
module oidc_pkce_auth_code {
  pure val TTL_TICKS = 2
  pure val MAX_CODES = 4
  pure val MAX_CLOCK = 6
  pure val USERS = Set("u1", "u2")
  pure val ACTORS = Set("u1", "u2", "anon")
  pure val CLIENTS = Set("rp", "rp2", "ghost")
  pure val REDIRECTS = Set("cb", "cb2", "evil")
  pure val METHODS = Set("S256", "plain", "absent")
  pure val NONCES = Set("", "n1")
  pure val VERIFIERS = Set(0, 1, 2)
  pure val CHALLENGES = Set(0, 1, 2)

  pure def homeTenant(u: str): str = if (u == "u1") "t1" else "t2"
  pure def registered(c: str): bool = c == "rp" or c == "rp2"
  pure def redirectOf(c: str): str = if (c == "rp") "cb" else if (c == "rp2") "cb2" else ""
  pure val BINDINGS = Set("", "t1", "t2")
  // Initial registry binding; "" means the client is not bound to a tenant.
  pure def initialTenant(c: str): str = if (c == "rp2") "t2" else ""

  type Code = {
    user: str, tenant: str, client: str, redirect: str, challenge: int,
    nonce: str, issuedAt: int, consumed: bool, boundAt: str
  }
  type Token = {
    code: int, user: str, tenant: str, client: str, redirect: str,
    verifier: int, nonce: str, at: int, boundAt: str
  }
  type Event = {
    kind: str, actor: str, client: str, tenant: str, redirect: str, method: str,
    challenge: int, nonce: str, code: int, verifier: int, outcome: str
  }
  pure val noEvent = {
    kind: "init", actor: "", client: "", tenant: "", redirect: "", method: "", challenge: 0,
    nonce: "", code: 0, verifier: 0, outcome: "init"
  }

  var codes: int -> Code
  var tokens: List[Token]
  var member: str -> bool
  // Current registry tenant binding per client ("" = unbound).
  var binding: str -> str
  var clock: int
  var event: Event

  pure def isExpired(c: Code, now: int): bool = now - c.issuedAt >= TTL_TICKS
  pure def live(c: Code, now: int): bool = not(c.consumed) and not(isExpired(c, now))

  action init = all {
    codes' = Map(),
    tokens' = List(),
    member' = USERS.mapBy(_ => true),
    binding' = CLIENTS.mapBy(c => initialTenant(c)),
    clock' = 0,
    event' = noEvent,
  }

  // `/authorize`, in handler order.
  pure def authorizeVerdict(
    m: str -> bool, b: str -> str, actor: str, client: str, redirect: str, method: str,
    challenge: int
  ): str =
    if (actor == "anon" or not(m.get(actor))) "login_required"
    else if (not(registered(client))) "invalid_client"
    else if (redirect != redirectOf(client)) "redirect_mismatch"
    else if (b.get(client) != "" and b.get(client) != homeTenant(actor)) "client_tenant_denied"
    else if (method != "S256") "method_rejected"
    else if (challenge == 0) "challenge_invalid"
    else "issued"

  action authorize(
    actor: str, client: str, redirect: str, method: str, challenge: int, nonce: str
  ): bool = {
    val verdict = authorizeVerdict(member, binding, actor, client, redirect, method, challenge)
    val id = codes.keys().size() + 1
    all {
      codes.keys().size() < MAX_CODES,
      codes' = if (verdict == "issued") codes.put(id, {
        user: actor, tenant: homeTenant(actor), client: client, redirect: redirect,
        challenge: challenge, nonce: nonce, issuedAt: clock, consumed: false,
        boundAt: binding.get(client)
      }) else codes,
      tokens' = tokens,
      member' = member,
      binding' = binding,
      clock' = clock,
      event' = { kind: "authorize", actor: actor, client: client, tenant: "", redirect: redirect,
        method: method, challenge: challenge, nonce: nonce,
        code: if (verdict == "issued") id else 0, verifier: 0, outcome: verdict },
    }
  }

  // `/token`, in handler order. `code` may name a code that was never issued.
  // The client's current registry binding is re-checked right after the
  // client match and before the redirect check.
  pure def tokenVerdict(
    cs: int -> Code, m: str -> bool, b: str -> str, now: int, code: int, client: str,
    redirect: str, verifier: int
  ): str =
    if (not(cs.keys().contains(code))) "invalid_grant"
    else {
      val c = cs.get(code)
      if (not(live(c, now))) "invalid_grant"
      else if (client != c.client or not(registered(client))) "client_mismatch"
      else if (b.get(client) != "" and b.get(client) != c.tenant) "client_tenant_mismatch"
      else if (redirect != c.redirect) "redirect_mismatch"
      else if (verifier == 0) "verifier_invalid"
      else if (verifier != c.challenge) "pkce_failed"
      else if (not(m.get(c.user))) "access_denied"
      else "token"
    }

  action token(code: int, client: str, redirect: str, verifier: int): bool = {
    val verdict = tokenVerdict(codes, member, binding, clock, code, client, redirect, verifier)
    val known = codes.keys().contains(code)
    all {
      // Consume first: any attempt on an issued code burns it.
      codes' = if (known) codes.setBy(code, c => c.with("consumed", true)) else codes,
      tokens' = if (verdict == "token") {
        val c = codes.get(code)
        tokens.append({ code: code, user: c.user, tenant: c.tenant, client: client,
          redirect: redirect, verifier: verifier, nonce: c.nonce, at: clock,
          boundAt: binding.get(client) })
      } else tokens,
      member' = member,
      binding' = binding,
      clock' = clock,
      event' = { kind: "token", actor: "", client: client, tenant: "", redirect: redirect, method: "",
        challenge: 0, nonce: "", code: code, verifier: verifier, outcome: verdict },
    }
  }

  action setMember(u: str, on: bool): bool = all {
    codes' = codes, tokens' = tokens, clock' = clock, binding' = binding,
    member' = member.set(u, on),
    event' = { ...noEvent, kind: if (on) "restore" else "revoke", actor: u, outcome: "ok" },
  }

  // Operator edit of a registered client's tenant binding.
  action rebind(client: str, tenant: str): bool = all {
    registered(client),
    codes' = codes, tokens' = tokens, member' = member, clock' = clock,
    binding' = binding.set(client, tenant),
    event' = { ...noEvent, kind: "rebind", client: client, tenant: tenant, outcome: "ok" },
  }

  action tick = all {
    clock < MAX_CLOCK,
    codes' = codes, tokens' = tokens, member' = member, binding' = binding,
    clock' = clock + 1,
    event' = { ...noEvent, kind: "tick", outcome: "ok" },
  }

  // Requests are mostly well-formed so the success paths stay reachable.
  action authorizeAny = {
    nondet actor = ACTORS.oneOf()
    nondet client = CLIENTS.oneOf()
    nondet wrongRedirect = REDIRECTS.oneOf()
    nondet goodRedirect = Set(true, true, false).oneOf()
    nondet method = METHODS.oneOf()
    nondet goodMethod = Set(true, true, false).oneOf()
    nondet challenge = CHALLENGES.oneOf()
    nondet nonce = NONCES.oneOf()
    authorize(actor, client,
      if (goodRedirect and registered(client)) redirectOf(client) else wrongRedirect,
      if (goodMethod) "S256" else method, challenge, nonce)
  }

  action tokenAny = {
    // MAX_CODES + 1 is never issued; it stands for an unknown code.
    nondet code = codes.keys().union(Set(MAX_CODES + 1)).oneOf()
    nondet faithful = Set(true, true, false).oneOf()
    nondet client = CLIENTS.oneOf()
    nondet redirect = REDIRECTS.oneOf()
    nondet verifier = VERIFIERS.oneOf()
    if (faithful and codes.keys().contains(code)) {
      val c = codes.get(code)
      token(code, c.client, c.redirect, c.challenge)
    } else token(code, client, redirect, verifier)
  }

  action step = {
    nondet u = USERS.oneOf()
    nondet on = Set(true, false).oneOf()
    nondet rc = Set("rp", "rp2").oneOf()
    nondet rt = BINDINGS.oneOf()
    any { authorizeAny, tokenAny, tokenAny, setMember(u, on), tick, rebind(rc, rt) }
  }

  // ---- Safety ----
  val tokenIdx = tokens.indices()

  // Each token was issued against a matching, well-formed verifier.
  val invVerifier = tokenIdx.forall(i => {
    val t = tokens[i]
    codes.keys().contains(t.code) and t.verifier != 0 and t.verifier == codes.get(t.code).challenge
  })
  // A code redeems at most once, and only through its consumption.
  val invSingleUse = tokenIdx.forall(i => tokenIdx.forall(j =>
    i != j implies tokens[i].code != tokens[j].code))
    and tokenIdx.forall(i => codes.get(tokens[i].code).consumed)
  // Client, redirect, tenant, user and nonce are bound by the code, and the
  // client's registry binding at redemption (not only at issuance) admits the
  // code's tenant.
  val invBinding = tokenIdx.forall(i => {
    val t = tokens[i]
    val c = codes.get(t.code)
    t.client == c.client and t.redirect == c.redirect and t.tenant == c.tenant
      and t.user == c.user and t.nonce == c.nonce and registered(t.client)
      and t.redirect == redirectOf(t.client) and t.tenant == homeTenant(t.user)
      and (t.boundAt == "" or t.boundAt == t.tenant)
  })
  // Every stored code was minted only for a well-formed S256 request of a
  // registered client and its exact redirect.
  val invCodes = codes.keys().forall(k => {
    val c = codes.get(k)
    registered(c.client) and c.redirect == redirectOf(c.client) and c.challenge != 0
      and c.tenant == homeTenant(c.user) and USERS.contains(c.user)
      and (c.boundAt == "" or c.boundAt == c.tenant)
      and c.issuedAt <= clock
  })
  // A token is issued only while its user is an active tenant member.
  val invMembership = event.kind == "token" and event.outcome == "token"
    implies member.get(codes.get(event.code).user)
  // A token is issued only before the code expires.
  val invExpiry = tokenIdx.forall(i => tokens[i].at - codes.get(tokens[i].code).issuedAt < TTL_TICKS)
  // A rejected /authorize never mints a code. A /token attempt on an issued
  // code always leaves it consumed (consume-first), whatever the verdict.
  val invRejectsInert = (event.kind == "authorize" and event.outcome != "issued" implies event.code == 0)
    and (event.kind == "token" and codes.keys().contains(event.code) implies codes.get(event.code).consumed)

  val inv = invVerifier and invSingleUse and invBinding and invCodes and invMembership
    and invExpiry and invRejectsInert

  // ---- Witnesses (also replayed against the real handlers) ----
  run happyPathReachableTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, "n1"))
    .expect(event.outcome == "issued" and codes.keys() == Set(1) and inv)
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "token" and tokens.length() == 1 and tokens[0].nonce == "n1"
      and tokens[0].tenant == "t1" and inv)
  run boundClientReachableTest = init
    .then(authorize("u2", "rp2", "cb2", "S256", 2, ""))
    .then(token(1, "rp2", "cb2", 2))
    .expect(event.outcome == "token" and tokens[0].tenant == "t2" and tokens[0].nonce == "" and inv)
  run codeReuseRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(token(1, "rp", "cb", 1)).expect(event.outcome == "token" and inv)
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 1 and inv)
  run wrongVerifierRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(token(1, "rp", "cb", 2))
    .expect(event.outcome == "pkce_failed" and tokens.length() == 0 and codes.get(1).consumed and inv)
    // The failed attempt burned the code: the right verifier is now too late.
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 0 and inv)
  run malformedVerifierRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(token(1, "rp", "cb", 0))
    .expect(event.outcome == "verifier_invalid" and tokens.length() == 0 and inv)
  run tokenRedirectRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(token(1, "rp", "evil", 1))
    .expect(event.outcome == "redirect_mismatch" and tokens.length() == 0 and inv)
  run tokenClientTenantRebindRejectTest = init
    .then(authorize("u2", "rp2", "cb2", "S256", 2, ""))
    .then(rebind("rp2", "t1"))
    .then(token(1, "rp2", "cb2", 2))
    .expect(event.outcome == "client_tenant_mismatch" and tokens.length() == 0
      and codes.get(1).consumed and inv)
    // The refusal burned the code: restoring the binding does not revive it.
    .then(rebind("rp2", "t2"))
    .then(token(1, "rp2", "cb2", 2))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 0 and inv)
  run unboundClientRebindReachableTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(rebind("rp", "t1"))
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "token" and tokens[0].boundAt == "t1" and inv)
  run tokenClientRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(token(1, "rp2", "cb", 1))
    .expect(event.outcome == "client_mismatch" and tokens.length() == 0 and inv)
  run unknownCodeRejectTest = init
    .then(token(3, "rp", "cb", 1))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 0 and inv)
  run expiredCodeRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(tick).then(tick)
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 0 and inv)
  run beforeExpiryReachableTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(tick)
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "token" and tokens[0].at == 1 and inv)
  run tokenMembershipRejectTest = init
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .then(setMember("u1", false))
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "access_denied" and tokens.length() == 0 and codes.get(1).consumed and inv)
    .then(setMember("u1", true))
    .then(token(1, "rp", "cb", 1))
    .expect(event.outcome == "invalid_grant" and tokens.length() == 0 and inv)
  run authorizeRejectTest = init
    .then(authorize("anon", "rp", "cb", "S256", 1, ""))
    .expect(event.outcome == "login_required" and codes.keys().size() == 0 and inv)
    .then(setMember("u1", false))
    .then(authorize("u1", "rp", "cb", "S256", 1, ""))
    .expect(event.outcome == "login_required" and codes.keys().size() == 0 and inv)
    .then(setMember("u1", true))
    .then(authorize("u1", "ghost", "cb", "S256", 1, ""))
    .expect(event.outcome == "invalid_client" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp", "evil", "S256", 1, ""))
    .expect(event.outcome == "redirect_mismatch" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp", "cb2", "S256", 1, ""))
    .expect(event.outcome == "redirect_mismatch" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp2", "cb2", "S256", 1, ""))
    .expect(event.outcome == "client_tenant_denied" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp", "cb", "plain", 1, ""))
    .expect(event.outcome == "method_rejected" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp", "cb", "absent", 1, ""))
    .expect(event.outcome == "method_rejected" and codes.keys().size() == 0 and inv)
    .then(authorize("u1", "rp", "cb", "S256", 0, ""))
    .expect(event.outcome == "challenge_invalid" and codes.keys().size() == 0 and inv)
}
