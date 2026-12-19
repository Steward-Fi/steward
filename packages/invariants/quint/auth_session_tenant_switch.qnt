// covered_files: packages/api/src/routes/auth.ts, packages/api/src/routes/user.ts, packages/auth/src/session.ts, packages/auth/src/tenant-switch.ts, packages/auth/src/jwt.ts, packages/auth/src/store-backends.ts
// last_checked_sha: e928b8b8
// drift_reviewed: auth.ts reuses a derived historical SIWE id only after signature and full owner verification; membership checks and session switching are unchanged.
// drift_reviewed: auth.ts narrows user INSERTs and binds the signature-derived wallet tenant after verification; membership, proof, consumption and session claims are unchanged.
// drift_reviewed: auth.ts uses IDENTITY_TOKEN_EXPIRY for identity issuance, still 15m; no session, factor or authorization code transition changes.
// drift_reviewed: JWT lifetimes stay at 15m; only identity cap admission and rotation diagnostics change, not session or tenant-switch transitions.
// drift_reviewed: shared revocation outages now return 503 before admitting a session. See DRIFT.md.
// drift_reviewed: jwt.ts identity keyring and lifetime cap touch only RS256 identity signing; HS256 session, refresh and tenant-switch tokens are unchanged. See DRIFT.md.
// drift_reviewed: jwt.ts r1 review fixes touch only RS256 identity keyring parsing and signing; HS256 session, refresh and tenant-switch tokens are unchanged.
// drift_reviewed: jwt.ts r2 review fixes (keyring predecessor timing, test seam guard) touch only RS256 identity keyring admission; HS256 tokens are unchanged.
// One user's refresh lineage, starting with a session in tenant 0.
// provenance is the session's stored authMethod claim: "email" or "passkey" (verified),
// "missing" (no claim) or "constructor" (an Object.prototype member name).
// Only verified provenance can pass the destination login policy.
// Tenants 1 and 4 admit both methods, 2 disables both, 3 has no membership.
// Step-up selects the newly issued MFA session. Older parallel sign-ins are
// outside this lineage. A tick advances past the five-minute window.
module auth_session_tenant_switch {
  // tenant records the last binding for history; liveTenant tracks the usable row.
  val NO_TENANT = -1
  type Session = { tenant: int, liveTenant: int, issuedTo: int, gen: int, spent: Set[int], revoked: bool,
    clock: int, proofAt: int, proofTenant: int, enrollmentAt: int, admittedAt: int,
    sourceClient: bool, keys: int, grantKeys: int, provenance: str }
  var s: Session
  var outcome: str
  val PROVENANCE = Set("email", "passkey", "missing", "constructor")
  val verifiedMethod = Set("email", "passkey").contains(s.provenance)
  action initWith(provenance: str): bool = all {
    s' = { tenant: 0, liveTenant: 0, issuedTo: NO_TENANT, gen: 0, spent: Set(), revoked: false, clock: 0,
      proofAt: -1, proofTenant: -1, enrollmentAt: 0, admittedAt: -1, sourceClient: true, keys: 0, grantKeys: 0,
      provenance: provenance },
    outcome' = "init",
  }
  action init = {
    nondet provenance = PROVENANCE.oneOf()
    initWith(provenance)
  }
  val recent = s.proofTenant == s.tenant and s.proofAt == s.clock
  action factor(enrolled: bool, local: bool): bool = {
    val ok = not(s.revoked) and enrolled and local
    all {
      s' = if (ok) { ...s, proofAt: s.clock, proofTenant: s.tenant, enrollmentAt: s.clock } else s,
      outcome' = if (ok) "verified" else "factor_denied",
    }
  }
  action tick = all { s' = { ...s, clock: s.clock + 1 }, outcome' = "tick" }
  // delta selects the current token, its predecessor or an unknown token.
  action rotate(target: int, delta: int): bool = {
    val presented = s.gen + delta
    val switching = target != s.tenant
    val result = if (s.spent.contains(presented)) "reuse"
      else if (s.revoked or delta != 0) "invalid"
      else if (not(Set(0, 1, 2, 4).contains(target))) "not_member"
      else if (switching and not(recent)) "step_up_required"
      else if (switching and not(verifiedMethod)) "provenance_unverified"
      else if (switching and target == 2) "login_method_not_allowed"
      else if (switching) "switched" else "rotated"
    val successor = { ...s, gen: s.gen + 1, spent: s.spent.union(Set(presented)) }
    all {
      s' = if (result == "reuse") { ...s, revoked: true, liveTenant: NO_TENANT }
        else if (result == "rotated") successor
        else if (result == "switched") { ...successor, tenant: target, liveTenant: target,
          admittedAt: s.proofAt, sourceClient: false, proofAt: -1, proofTenant: -1, enrollmentAt: -1 }
        else s,
      outcome' = result,
    }
  }
  // Personal access-token exchange does not consume the source refresh row.
  // issuedTo is the last successful exchange, not a second refresh lineage.
  action personalSwitch(target: int): bool = {
    val result = if (s.revoked or s.tenant != 0) "personal_denied"
      else if (not(recent)) "step_up_required"
      else if (target == 3) "not_member"
      else if (not(verifiedMethod)) "personal_unverified"
      else if (target == 2) "personal_disabled"
      else "personal_issued"
    all {
      s' = if (result == "personal_issued") { ...s, issuedTo: target } else s,
      outcome' = result,
    }
  }
  // The grant subject is a separate otherwise eligible new/bare account at
  // one fixed RP. The authenticated subject already has an enrolled factor.
  // keys counts additional session-authorized credentials for that subject.
  // Own passkey reauthentication can authorize enrollment, never a switch.
  // Inherited fields are not claims, even if a prototype supplies fresh values.
  val passkeyRecent = s.provenance == "passkey" and s.enrollmentAt == s.clock
  action enroll(grant: bool): bool = {
    val ok = if (grant) s.grantKeys == 0 else not(s.revoked) and (recent or passkeyRecent)
    all {
      s' = if (ok) { ...s, keys: s.keys + (if (grant) 0 else 1), grantKeys: s.grantKeys + (if (grant) 1 else 0) } else s,
      outcome' = if (ok) (if (grant) "enrolled" else "session_enrolled") else if (grant) "already_registered" else "enrollment_denied",
    }
  }
  action step = {
    nondet enrolled = Set(true, false).oneOf()
    nondet local = Set(true, false).oneOf()
    nondet target = 0.to(4).oneOf()
    nondet delta = Set(-1, 0, 1).oneOf()
    nondet grant = Set(true, false).oneOf()
    any { factor(enrolled, local), tick, rotate(target, delta), personalSwitch(target), enroll(grant) }
  }
  // A subset of step that exercises enrollment immediately after a switch.
  // Broad sampling alone rarely selects that sequence for passkey sessions.
  action enrollmentStep = {
    nondet enrolled = Set(true).oneOf()
    nondet local = Set(true).oneOf()
    nondet target = Set(1).oneOf()
    nondet delta = Set(0).oneOf()
    nondet grant = Set(false).oneOf()
    any { factor(enrolled, local), rotate(target, delta), enroll(grant) }
  }
  val inv = Set(0, 1, 4).contains(s.tenant) and s.spent.size() == s.gen
    and not(s.spent.contains(s.gen)) and s.spent.forall(g => g >= 0 and g < s.gen)
    and (s.tenant != 0 implies s.admittedAt >= 0 and not(s.sourceClient))
    and (s.proofAt >= 0 implies s.proofTenant == s.tenant)
    and (outcome == "switched" implies s.admittedAt == s.clock and s.proofAt == -1 and not(s.sourceClient))
    and (outcome == "reuse" implies s.revoked)
    and (s.revoked implies s.liveTenant == NO_TENANT)
    and (not(s.revoked) implies s.liveTenant == s.tenant)
    and (s.revoked implies not(Set("rotated", "switched", "verified", "session_enrolled", "personal_issued").contains(outcome)))
    and (outcome == "personal_issued" implies recent and verifiedMethod and s.tenant == 0
      and Set(0, 1, 4).contains(s.issuedTo))
    and PROVENANCE.contains(s.provenance)
    and (s.tenant != 0 implies verifiedMethod)
    and (outcome == "switched" implies verifiedMethod and s.enrollmentAt == -1)
    and (s.proofAt >= 0 implies s.proofAt == s.enrollmentAt)
    and (outcome == "session_enrolled" implies not(s.revoked) and (recent or passkeyRecent) and s.keys > 0)
    and (outcome == "enrolled" implies s.grantKeys == 1)
    and s.grantKeys <= 1 and s.keys >= 0

  run personalSwitchTest = initWith("email").then(factor(true, true)).then(personalSwitch(1))
    .expect(outcome == "personal_issued" and s.issuedTo == 1 and s.gen == 0 and recent and inv)
    .then(personalSwitch(2)).expect(outcome == "personal_disabled" and s.issuedTo == 1 and inv)
    .then(rotate(1, 0)).expect(outcome == "switched" and s.gen == 1 and inv)
  run personalSwitchRejectTest = initWith("constructor").then(factor(true, true)).then(personalSwitch(1))
    .expect(outcome == "personal_unverified" and s.issuedTo == NO_TENANT and s.gen == 0 and inv)
  run revokedLineageTest = initWith("email").then(factor(true, true)).then(rotate(1, 0))
    .expect(s.liveTenant == 1 and inv)
    .then(rotate(0, -1)).expect(outcome == "reuse" and s.liveTenant == NO_TENANT and inv)
    .then(rotate(1, 0)).expect(outcome == "invalid" and s.gen == 1 and inv)
    .then(factor(true, true)).expect(outcome == "factor_denied" and inv)
    .then(enroll(false)).expect(outcome == "enrollment_denied" and s.keys == 0 and inv)
  run passkeyEnrollmentTest = initWith("passkey").then(enroll(false))
    .expect(outcome == "session_enrolled" and s.keys == 1 and not(recent) and inv)
    .then(rotate(1, 0)).expect(outcome == "step_up_required" and s.gen == 0 and inv)
    .then(tick).then(enroll(false)).expect(outcome == "enrollment_denied" and s.keys == 1 and inv)
    .then(factor(true, true)).then(rotate(1, 0)).expect(outcome == "switched" and inv)
    .then(enroll(false)).expect(outcome == "enrollment_denied" and s.keys == 1 and inv)
  run enrollmentRejectTest = initWith("missing").then(enroll(false))
    .expect(outcome == "enrollment_denied" and s.keys == 0 and s.enrollmentAt == s.clock and inv)
  run switchReachableTest = initWith("email").then(enroll(true)).then(factor(true, true))
    .then(rotate(1, 0)).expect(s.gen == 1 and s.tenant == 1 and not(recent) and inv)
    .then(rotate(4, 0)).expect(outcome == "step_up_required" and s.tenant == 1 and s.gen == 1 and inv)
    .then(enroll(false)).expect(outcome == "enrollment_denied" and s.keys == 0 and inv)
    .then(factor(true, true)).then(enroll(false)).expect(s.keys == 1 and inv)
    .then(rotate(1, 0)).expect(s.gen == 2 and recent and inv)
    .then(rotate(4, 0)).expect(outcome == "switched" and s.tenant == 4 and not(recent) and inv)
  run switchRejectTest = initWith("email").then(factor(false, true)).expect(not(recent) and inv)
    .then(factor(true, false)).expect(not(recent) and inv)
    .then(factor(true, true)).then(rotate(2, 0)).expect(outcome == "login_method_not_allowed" and s.gen == 0 and inv)
    .then(rotate(3, 0)).expect(outcome == "not_member" and s.gen == 0 and inv)
    .then(tick).then(rotate(1, 0)).expect(outcome == "step_up_required" and s.gen == 0 and inv)
    .then(rotate(0, 0)).expect(outcome == "rotated" and inv)
    .then(rotate(0, -1)).expect(s.revoked and outcome == "reuse" and inv)
    .then(rotate(0, 0)).expect(outcome == "invalid" and s.gen == 1 and inv)
    .then(enroll(true)).then(enroll(true)).expect(outcome == "already_registered" and s.grantKeys == 1 and inv)
  // Fresh MFA, destination membership and an email-enabled destination, but
  // no verifiable session provenance: refused without consuming a generation.
  run missingProvenanceTest = initWith("missing").then(factor(true, true)).expect(recent and inv)
    .then(rotate(1, 0)).expect(outcome == "provenance_unverified" and s.gen == 0
      and s.spent.size() == 0 and s.tenant == 0 and not(s.revoked) and recent and inv)
    .then(rotate(4, 0)).expect(outcome == "provenance_unverified" and s.gen == 0 and inv)
    .then(rotate(0, 0)).expect(outcome == "rotated" and s.gen == 1 and s.tenant == 0 and inv)
  run inheritedProvenanceTest = initWith("constructor").then(factor(true, true))
    .then(rotate(1, 0)).expect(outcome == "provenance_unverified" and s.gen == 0 and inv)
}
