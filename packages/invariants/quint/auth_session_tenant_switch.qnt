// covered_files: packages/api/src/routes/auth.ts, packages/auth/src/session.ts
// last_checked_sha: 0c85efa0
//
// Protocol: user sessions, step-up MFA, tenant switching, refresh rotation, and
// first passkey enrollment.
//
// - Step-up is recorded only for a factor method the user actually enrolled and
//   only when the assertion was issued by this deployment (method + issuer provenance).
// - A session may switch only into a tenant the user is a member of, and only when
//   that tenant's policy (MFA required) is satisfied by the session's step-up.
// - Refresh tokens rotate one-time. Two concurrent refreshes of the same token:
//   the first rotates, the second is reuse and revokes the whole token family.
// - The verified-email grant may only establish the FIRST passkey for the relying
//   party; it can never add a passkey next to an existing one (anti-squatting).
module auth_session_tenant_switch {
  pure val USERS = 0.to(1)
  pure val TENANTS = 0.to(1)
  pure val METHODS = Set("totp", "sms", "passkey")
  pure val ISSUERS = Set("local", "foreign")
  pure val NO_TENANT = -1

  // Fixed membership and tenant policy: tenant 1 requires MFA.
  pure val MEMBERS: Set[(int, int)] = Set((0, 0), (0, 1), (1, 0))
  pure def tenantRequiresMfa(t: int): bool = t == 1
  pure def enrolledMethods(u: int): Set[str] = if (u == 0) Set("totp") else Set()

  var sessionTenant: int -> int
  var stepUp: int -> bool
  var stepUpProvenanceOk: int -> bool
  var refreshGen: int -> int
  var usedGens: int -> Set[int]
  var familyRevoked: int -> bool
  var staleIssued: int
  var passkeys: int -> int
  var emailGrantPasskeys: int -> int
  var lastOutcome: str

  action init = all {
    sessionTenant' = USERS.mapBy(_ => NO_TENANT),
    stepUp' = USERS.mapBy(_ => false),
    stepUpProvenanceOk' = USERS.mapBy(_ => false),
    refreshGen' = USERS.mapBy(_ => 0),
    usedGens' = USERS.mapBy(_ => Set()),
    familyRevoked' = USERS.mapBy(_ => false),
    staleIssued' = 0,
    passkeys' = USERS.mapBy(_ => 0),
    emailGrantPasskeys' = USERS.mapBy(_ => 0),
    lastOutcome' = "init",
  }

  action login(u: int, t: int): bool = {
    val ok = MEMBERS.contains((u, t)) and not(tenantRequiresMfa(t))
    all {
      sessionTenant' = if (ok) sessionTenant.set(u, t) else sessionTenant,
      stepUp' = if (ok) stepUp.set(u, false) else stepUp,
      stepUpProvenanceOk' = if (ok) stepUpProvenanceOk.set(u, false) else stepUpProvenanceOk,
      refreshGen' = if (ok) refreshGen.setBy(u, g => g + 1) else refreshGen,
      usedGens' = usedGens,
      familyRevoked' = if (ok) familyRevoked.set(u, false) else familyRevoked,
      staleIssued' = staleIssued,
      passkeys' = passkeys,
      emailGrantPasskeys' = emailGrantPasskeys,
      lastOutcome' = if (ok) "logged_in" else "login_denied",
    }
  }

  action stepUpMfa(u: int, method: str, issuer: str): bool = {
    val hasSession = sessionTenant.get(u) != NO_TENANT
    val ok = hasSession and enrolledMethods(u).contains(method) and issuer == "local"
    all {
      sessionTenant' = sessionTenant,
      stepUp' = if (ok) stepUp.set(u, true) else stepUp,
      stepUpProvenanceOk' =
        if (ok) stepUpProvenanceOk.set(u, enrolledMethods(u).contains(method) and issuer == "local")
        else stepUpProvenanceOk,
      refreshGen' = refreshGen,
      usedGens' = usedGens,
      familyRevoked' = familyRevoked,
      staleIssued' = staleIssued,
      passkeys' = passkeys,
      emailGrantPasskeys' = emailGrantPasskeys,
      lastOutcome' = if (ok) "stepped_up" else "step_up_denied",
    }
  }

  action switchTenant(u: int, t: int): bool = {
    val hasSession = sessionTenant.get(u) != NO_TENANT
    val member = MEMBERS.contains((u, t))
    val policyOk = not(tenantRequiresMfa(t)) or stepUp.get(u)
    val ok = hasSession and member and policyOk
    all {
      sessionTenant' = if (ok) sessionTenant.set(u, t) else sessionTenant,
      stepUp' = stepUp,
      stepUpProvenanceOk' = stepUpProvenanceOk,
      refreshGen' = refreshGen,
      usedGens' = usedGens,
      familyRevoked' = familyRevoked,
      staleIssued' = staleIssued,
      passkeys' = passkeys,
      emailGrantPasskeys' = emailGrantPasskeys,
      lastOutcome' =
        if (not(hasSession)) "switch_no_session"
        else if (not(member)) "switch_not_member"
        else if (not(policyOk)) "switch_policy_denied"
        else "switched",
    }
  }

  // Present refresh generation `g`. Current and unused rotates; anything already
  // used is reuse and revokes the family (the session is dropped).
  action refresh(u: int, g: int): bool = {
    val live = not(familyRevoked.get(u)) and sessionTenant.get(u) != NO_TENANT
    val current = g == refreshGen.get(u) and not(usedGens.get(u).contains(g))
    val reuse = usedGens.get(u).contains(g)
    val ok = live and current
    all {
      sessionTenant' = if (reuse) sessionTenant.set(u, NO_TENANT) else sessionTenant,
      stepUp' = if (reuse) stepUp.set(u, false) else stepUp,
      stepUpProvenanceOk' = stepUpProvenanceOk,
      refreshGen' = if (ok) refreshGen.setBy(u, x => x + 1) else refreshGen,
      usedGens' = if (ok or reuse) usedGens.setBy(u, s => s.union(Set(g))) else usedGens,
      familyRevoked' = if (reuse) familyRevoked.set(u, true) else familyRevoked,
      staleIssued' = if (ok and reuse) staleIssued + 1 else staleIssued,
      passkeys' = passkeys,
      emailGrantPasskeys' = emailGrantPasskeys,
      lastOutcome' = if (reuse) "reuse_detected" else if (ok) "rotated" else "refresh_invalid",
    }
  }

  // First passkey via the verified-email grant (only when none exists for this RP),
  // or an additional passkey from an authenticated, stepped-up session.
  action enrollPasskey(u: int, viaEmailGrant: bool): bool = {
    val emailOk = viaEmailGrant and passkeys.get(u) == 0
    val sessionOk = not(viaEmailGrant) and sessionTenant.get(u) != NO_TENANT and stepUp.get(u)
    val ok = emailOk or sessionOk
    all {
      sessionTenant' = sessionTenant,
      stepUp' = stepUp,
      stepUpProvenanceOk' = stepUpProvenanceOk,
      refreshGen' = refreshGen,
      usedGens' = usedGens,
      familyRevoked' = familyRevoked,
      staleIssued' = staleIssued,
      passkeys' = if (ok) passkeys.setBy(u, n => n + 1) else passkeys,
      emailGrantPasskeys' = if (emailOk) emailGrantPasskeys.setBy(u, n => n + 1) else emailGrantPasskeys,
      lastOutcome' =
        if (ok) "passkey_enrolled"
        else if (viaEmailGrant) "passkey_already_registered"
        else "passkey_step_up_required",
    }
  }

  action step = {
    nondet u = USERS.oneOf()
    nondet t = TENANTS.oneOf()
    nondet m = METHODS.oneOf()
    nondet i = ISSUERS.oneOf()
    nondet g = 0.to(4).oneOf()
    nondet viaEmail = Set(true, false).oneOf()
    any {
      login(u, t),
      stepUpMfa(u, m, i),
      switchTenant(u, t),
      refresh(u, g),
      enrollPasskey(u, viaEmail),
    }
  }

  // Safety: sessions only sit in member tenants whose MFA policy is satisfied,
  // step-up provenance is always valid, a revoked family holds no session, no
  // token is ever issued from a reused one, and the email grant enrolls at most
  // the first passkey.
  val inv = staleIssued == 0 and USERS.forall(u =>
    (sessionTenant.get(u) != NO_TENANT implies MEMBERS.contains((u, sessionTenant.get(u))))
    and (sessionTenant.get(u) != NO_TENANT and tenantRequiresMfa(sessionTenant.get(u)) implies stepUp.get(u))
    and (stepUp.get(u) implies stepUpProvenanceOk.get(u))
    and (familyRevoked.get(u) implies sessionTenant.get(u) == NO_TENANT)
    and emailGrantPasskeys.get(u) <= 1
    and (emailGrantPasskeys.get(u) == 1 implies passkeys.get(u) >= 1)
  )

  // Reachability: login, step-up with an enrolled local factor, switch into the
  // MFA tenant, rotate, and add a second passkey from the stepped-up session.
  run authTenantSwitchReachableTest = init
    .then(login(0, 0)).expect(sessionTenant.get(0) == 0 and refreshGen.get(0) == 1 and inv)
    .then(enrollPasskey(0, true)).expect(passkeys.get(0) == 1 and inv)
    .then(stepUpMfa(0, "totp", "local")).expect(stepUp.get(0) and inv)
    .then(switchTenant(0, 1)).expect(sessionTenant.get(0) == 1 and inv)
    .then(refresh(0, 1)).expect(refreshGen.get(0) == 2 and lastOutcome == "rotated" and inv)
    .then(enrollPasskey(0, false)).expect(passkeys.get(0) == 2 and inv)

  // Adversarial rejection: unenrolled method, foreign issuer, MFA-tenant switch
  // without step-up, non-member switch, concurrent refresh reuse, and a second
  // email-grant passkey (squatting) are all rejected.
  run authTenantSwitchRejectTest = init
    .then(login(0, 0))
    .then(stepUpMfa(0, "sms", "local")).expect(not(stepUp.get(0)) and lastOutcome == "step_up_denied" and inv)
    .then(stepUpMfa(0, "totp", "foreign")).expect(not(stepUp.get(0)) and lastOutcome == "step_up_denied" and inv)
    .then(switchTenant(0, 1)).expect(sessionTenant.get(0) == 0 and lastOutcome == "switch_policy_denied" and inv)
    .then(login(1, 0))
    .then(switchTenant(1, 1)).expect(sessionTenant.get(1) == 0 and lastOutcome == "switch_not_member" and inv)
    .then(refresh(0, 1)).expect(lastOutcome == "rotated" and inv)
    .then(refresh(0, 1)).expect(lastOutcome == "reuse_detected" and familyRevoked.get(0) and sessionTenant.get(0) == NO_TENANT and inv)
    .then(refresh(0, 2)).expect(lastOutcome == "refresh_invalid" and refreshGen.get(0) == 2 and inv)
    .then(enrollPasskey(1, true)).expect(passkeys.get(1) == 1 and inv)
    .then(enrollPasskey(1, true)).expect(passkeys.get(1) == 1 and lastOutcome == "passkey_already_registered" and inv)
}
