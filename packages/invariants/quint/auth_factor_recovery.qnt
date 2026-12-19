// covered_files: packages/api/src/routes/auth.ts, packages/api/src/routes/user.ts, packages/auth/src/tenant-switch.ts, packages/auth/src/email.ts, packages/auth/src/recovery-codes.ts, packages/api/src/routes/oidc-provider.ts
// last_checked_sha: e928b8b8
// drift_reviewed: auth.ts reuses a derived historical SIWE id only after signature and full owner verification; factor and recovery proofs are unchanged.
// drift_reviewed: auth.ts narrows user INSERTs and binds the signature-derived wallet tenant after verification; membership, proof, consumption and session claims are unchanged.
// drift_reviewed: auth.ts uses IDENTITY_TOKEN_EXPIRY for identity issuance, still 15m; no session, factor or authorization code transition changes.
// drift_reviewed: OIDC lifetime constants move to auth with unchanged values; no factor, recovery or claim changes.
// drift_reviewed: shared revocation outages now return 503 before admitting a session. See DRIFT.md.
//
// One email-addressed account, one tenant/RP. Mail can request, read, redeem
// or drop any delivery, but cannot forge the user's assertions, offline code,
// independent bootstrap confirmation or session. A new key/seed is NOT proof
// of prior ownership. A notice means actual independent owner delivery, not
// mail, a log, or an optional tenant webhook. No channel availability claim.
//
// CURRENT: stepCurrentCode / invCurrentCode (F1, F2 in DRIFT.md).
// PLANNED: step / inv. Candidate constraints, not an ADR: email can lead to
// TOTP/recovery but is never itself a session. First passkey needs independent
// confirmation AND notice. No delayed reset endpoint in either relation.
//
// Successful requests are atomic; one outstanding delivery, grant, login
// challenge and offline code, one representative session per actor. Expiry
// crosses the inclusive five-minute freshness boundary, not access expiry.
// TOTP represents the mandatory second-factor branch (SMS not enabled here).
// Passkeys are counted up to two. Stop after hostile first enrollment: the
// provider now possesses its own durable factor, outside email-only scope.
module auth_factor_recovery {
  pure val actors = Set("user", "mail")
  type Session = { via: str, fresh: bool, serial: int }
  pure val absent = { via: "none", fresh: false, serial: 0 }
  pure val emptySessions = Map("user" -> absent, "mail" -> absent)
  type Account = {
    keyCount: int, totp: bool, unusedCode: bool, hostile: bool,
    bare: bool, delivery: str, grant: str, challenge: str, recovering: str,
    sessions: str -> Session
  }
  pure def initial(keyCount: int, totp: bool, bare: bool): Account = {
    keyCount: keyCount, totp: totp, unusedCode: totp, hostile: false,
    bare: bare, delivery: "", grant: "", challenge: "", recovering: "",
    sessions: emptySessions
  }
  var prior: Account
  var acct: Account
  var who: str
  var event: str
  var notice: str

  action start(a: Account): bool = all {
    prior' = a, acct' = a, who' = "user", event' = "init", notice' = "none"
  }
  action init = {
    nondet a = Set(initial(0, false, true), initial(0, false, false),
      initial(1, false, false), initial(0, true, false), initial(1, true, false)).oneOf()
    start(a)
  }
  action record(p: str, kind: str, after: Account, channel: str): bool = all {
    prior' = acct, acct' = after, who' = p, event' = kind, notice' = channel
  }
  pure def protectedAccount(a: Account): bool = a.keyCount > 0 or a.totp
  pure def live(s: Session): bool = s.via != "none"
  pure def mfa(s: Session): bool = s.fresh and Set("stepKey", "stepTotp", "totp", "recover", "stepCode").contains(s.via)
  pure def strong(s: Session): bool = mfa(s) or (s.fresh and s.via == "key")
  pure def issue(a: Account, p: str, via: str): Account = {
    val s = { via: via, fresh: true, serial: a.sessions.get(p).serial + 1 }
    a.with("sessions", a.sessions.set(p, s))
  }
  // Login link and sign-in code have the same authority. Enrollment OTP is
  // purpose-separated. Whichever actor redeems first consumes the delivery.
  action send(kind: str): bool = record("user", "send", acct.with("delivery", kind), "email")
  action redeemGrant(p: str): bool = all {
    acct.delivery == "otp",
    record(p, "grant", acct.with("delivery", "").with("grant", p), "none")
  }
  pure def challengeFor(a: Account, p: str): Account = a.with("challenge", p).with("recovering", "")
  action emailLogin(p: str, current: bool): bool = all {
    acct.delivery == "login",
    {
      val a = acct.with("delivery", "").with("bare", false)
      record(p, "email", if (a.totp) challengeFor(a, p)
        else if (current) issue(a, p, "email") else a, "none")
    }
  }
  pure def keyResponse(a: Account, p: str): Account =
    if (a.totp) challengeFor(a, p) else issue(a, p, "key")
  action passkeyLogin(p: str): bool = all {
    p == "user", acct.keyCount > 0, record(p, "key", keyResponse(acct, p), "none")
  }
  action beginRecovery(p: str): bool = all {
    acct.challenge == p, acct.totp,
    record(p, "begin", acct.with("recovering", p), "none")
  }
  action complete(p: str, backup: bool): bool = all {
    p == "user", acct.totp, acct.challenge == p,
    not(backup) or (acct.recovering == p and acct.unusedCode),
    {
      val a = acct.with("challenge", "").with("recovering", "").with("unusedCode", acct.unusedCode and not(backup))
      val kind = if (backup) "recover" else "totp"
      record(p, kind, issue(a, p, kind), "none")
    }
  }
  action stepUp(p: str, kind: str): bool = all {
    live(acct.sessions.get(p)), p == "user",
    or {
      kind == "stepKey" and acct.keyCount > 0,
      kind == "stepTotp" and acct.totp,
      kind == "stepCode" and acct.totp and acct.unusedCode
    },
    record(p, kind, issue(acct.with("unusedCode", acct.unusedCode and kind != "stepCode"), p, kind), "none")
  }
  action regenerate(p: str): bool = all {
    p == "user", acct.totp, live(acct.sessions.get(p)),
    record(p, "regenerate", acct.with("unusedCode", true), "webhook")
  }
  action bootstrap(p: str, current: bool): bool = all {
    acct.bare, acct.grant == p, not(protectedAccount(acct)),
    current or p == "user", // independent confirmation in PLANNED
    {
      val a = acct.with("keyCount", 1).with("bare", false).with("grant", "").with("hostile", p == "mail")
      record(p, "bootstrap", keyResponse(a, p), if (current) "none" else "independent")
    }
  }
  action addFactor(p: str, key: bool, current: bool): bool = {
    val s = acct.sessions.get(p)
    all {
      live(s), strong(s) or (current and not(protectedAccount(acct)) and s.fresh),
      if (key) acct.keyCount < 2 else not(acct.totp),
      {
        val a = acct.with("hostile", p == "mail")
        if (key) record(p, "addKey", keyResponse(a.with("keyCount", a.keyCount + 1), p), "none")
        else record(p, "addTotp", a.with("totp", true).with("unusedCode", true).with("sessions", emptySessions), "webhook")
      }
    }
  }
  action removeFactor(p: str, key: bool): bool = all {
    p == "user", live(acct.sessions.get(p)),
    if (key) acct.keyCount > 0 and mfa(acct.sessions.get(p)) else acct.totp,
    // Removal of TOTP itself requires a new stored TOTP proof, not recovery.
    if (key) record(p, "unlink", acct.with("keyCount", acct.keyCount - 1), "webhook")
    else record(p, "disableTotp", acct.with("totp", false).with("unusedCode", false)
      .with("sessions", emptySessions).with("challenge", "").with("recovering", ""), "webhook")
  }
  action expire = record("user", "expire", acct.with("delivery", "").with("grant", "")
    .with("challenge", "").with("recovering", "")
    .with("sessions", actors.mapBy(p => acct.sessions.get(p).with("fresh", false))), "none")
  action useSession(p: str): bool = all {
    live(acct.sessions.get(p)), record(p, "use", acct, "none")
  }
  action evolve(current: bool): bool = {
    nondet p = actors.oneOf()
    nondet key = Set(true, false).oneOf()
    nondet kind = Set("stepKey", "stepTotp", "stepCode").oneOf()
    if (acct.hostile) record(p, "stop", acct, "none") else any {
      send("login"), send("otp"), redeemGrant(p), bootstrap(p, current),
      emailLogin(p, current), passkeyLogin(p), beginRecovery(p), complete(p, key),
      stepUp(p, kind), regenerate(p), addFactor(p, key, current), removeFactor(p, key),
      expire, useSession(p)
    }
  }
  action step = evolve(false)
  action stepCurrentCode = evolve(true)

  // Observe deltas, not flags set by the enrollment or recovery handler.
  val old = prior.sessions.get(who)
  val added = acct.keyCount > prior.keyCount or (acct.totp and not(prior.totp))
  // Delivery does not imply confirmation: even a notified hostile add fails.
  val noHostileEnrollment = not(acct.hostile and not(prior.hostile))
  val noSilentFactorAdd = not(added) or strong(old) or notice == "independent"
  val noEmailOnlyTakeover = all {
    not(protectedAccount(prior) and added and who == "mail"),
    not(protectedAccount(acct) and not(acct.hostile) and live(acct.sessions.get("mail")))
  }
  // Strong-only alternative: neither relation offers delayed email reset.
  val noRecoveryDowngrade = not(protectedAccount(prior) and not(protectedAccount(acct))) or all {
    who == "user", live(old),
    (event == "unlink" and prior.keyCount == 1 and mfa(old)) or
      (event == "disableTotp" and prior.totp)
  }
  // Independent issuance oracle. Changed live tokens need a matching actor,
  // evidence in the PRE-state, correct provenance and a new serial. Expiry
  // may only clear freshness. Checking both slots catches cross-actor mints.
  val validKeyAdd = all {
    acct.keyCount == prior.keyCount + 1,
    (event == "bootstrap" and prior.bare and prior.grant == who and acct.grant == "") or
      (event == "addKey" and live(old) and old.fresh and (not(protectedAccount(prior)) or strong(old)))
  }
  val validMint = {
    val s = acct.sessions.get(who)
    all {
      s.serial == old.serial + 1, s.fresh,
      or {
        s.via == "email" and event == "email" and prior.delivery == "login" and acct.delivery == "" and not(prior.totp),
        s.via == "key" and not(prior.totp) and (validKeyAdd or
          (event == "key" and who == "user" and prior.keyCount > 0)),
        who == "user" and s.via == event and prior.totp and prior.challenge == who and acct.challenge == "" and
          (event == "totp" or (event == "recover" and prior.recovering == who and prior.unusedCode and not(acct.unusedCode))),
        who == "user" and live(old) and s.via == event and
          ((event == "stepKey" and prior.keyCount > 0) or (event == "stepTotp" and prior.totp) or
            (event == "stepCode" and prior.totp and prior.unusedCode and not(acct.unusedCode)))
      }
    }
  }
  val sessionsOnlyViaModeledPaths = actors.forall(p => {
    val before = prior.sessions.get(p)
    val after = acct.sessions.get(p)
    not(live(after)) or before == after or after == before.with("fresh", false) or (who == p and validMint)
  })
  val inv = noHostileEnrollment and noEmailOnlyTakeover and noSilentFactorAdd and noRecoveryDowngrade and sessionsOnlyViaModeledPaths

  // F1: only a plain email session alongside passkeys, never TOTP or a
  // stepped-up token. F2: only first enrollment, not replacement/addition.
  val f1PasskeyEmailSession = all {
    acct.keyCount > 0, not(acct.totp), acct.sessions.get("mail").via == "email",
    not(added and who == "mail")
  }
  val f2SilentBootstrap = all {
    not(protectedAccount(prior)),
    (event == "bootstrap" and validKeyAdd and notice == "none") or
      (old.via == "email" and old.fresh and
        ((event == "addKey" and validKeyAdd and notice == "none") or
          (event == "addTotp" and acct.totp and acct.keyCount == 0 and notice == "webhook")))
  }
  val invCurrentCode = all {
    noEmailOnlyTakeover or f1PasskeyEmailSession,
    noSilentFactorAdd or f2SilentBootstrap,
    noHostileEnrollment or f2SilentBootstrap,
    noRecoveryDowngrade, sessionsOnlyViaModeledPaths
  }

  action withKey = start(initial(1, false, false))
  action withTotp = start(initial(0, true, false))
  action emailOnly = start(initial(0, false, false))
  action newIdentity = start(initial(0, false, true))

  run passkeyNativeReachableTest = newIdentity
    .then(send("otp")).then(redeemGrant("user")).expect(inv and acct.grant == "user" and not(live(acct.sessions.get("user"))))
    .then(bootstrap("user", false)).expect(inv and notice == "independent" and acct.keyCount == 1)
    .then(passkeyLogin("user")).expect(inv and strong(acct.sessions.get("user")) and not(mfa(acct.sessions.get("user"))))
    .then(addFactor("user", true, false)).expect(inv and acct.keyCount == 2)
    .then(expire).expect(inv and not(strong(acct.sessions.get("user"))))
    .then(stepUp("user", "stepKey")).expect(inv and mfa(acct.sessions.get("user")))
    .then(removeFactor("user", true)).expect(inv and acct.keyCount == 1)
    .then(removeFactor("user", true)).expect(inv and not(protectedAccount(acct)))

  run totpReachableTest = withKey
    .then(passkeyLogin("user")).then(addFactor("user", false, false))
    .expect(inv and acct.totp and acct.unusedCode and acct.sessions == emptySessions)
    .then(passkeyLogin("user")).expect(inv and acct.challenge == "user" and acct.sessions == emptySessions)
    .then(complete("user", false)).expect(inv and mfa(acct.sessions.get("user")))
    .then(useSession("user")).then(expire).then(stepUp("user", "stepTotp"))
    .expect(inv and acct.sessions.get("user").via == "stepTotp")
    .then(removeFactor("user", false)).expect(inv and not(acct.totp) and acct.sessions == emptySessions)

  run recoveryReachableTest = withTotp
    .then(send("login")).then(emailLogin("user", false)).expect(inv and acct.challenge == "user" and acct.sessions == emptySessions)
    .then(beginRecovery("user")).expect(inv and acct.recovering == "user")
    .then(complete("user", true)).expect(inv and acct.totp and not(acct.unusedCode) and mfa(acct.sessions.get("user")))
    .then(regenerate("user")).then(expire).then(stepUp("user", "stepCode"))
    .expect(inv and not(acct.unusedCode) and acct.sessions.get("user").via == "stepCode")
    .then(removeFactor("user", false)).expect(inv and not(protectedAccount(acct)) and acct.sessions == emptySessions)

  run mailChallengeReachableTest = withTotp
    .then(send("login")).then(emailLogin("mail", true)).then(beginRecovery("mail"))
    .expect(inv and acct.recovering == "mail" and acct.sessions == emptySessions)
    .then(expire).expect(inv and acct.challenge == "" and acct.recovering == "")
    .then(withKey).then(send("login")).then(emailLogin("mail", false))
    .expect(inv and acct.delivery == "" and acct.sessions == emptySessions)

  // Load-bearing CURRENT differences: remove either exemption and the
  // corresponding invCurrentCode assertion fails. No mutant handlers here.
  run f1EmailReachableTest = withKey
    .then(send("login")).then(emailLogin("mail", true))
    .expect(not(inv) and not(noEmailOnlyTakeover) and invCurrentCode and not(f2SilentBootstrap))
    .then(useSession("mail")).expect(invCurrentCode and not(inv) and not(strong(acct.sessions.get("mail"))))
  run f1RetainedReachableTest = emailOnly
    .then(send("login")).then(emailLogin("mail", true)).expect(inv)
    .then(send("login")).then(emailLogin("user", true)).then(addFactor("user", true, true))
    .expect(not(inv) and invCurrentCode and f1PasskeyEmailSession and f2SilentBootstrap)
    .then(useSession("mail")).expect(not(inv) and invCurrentCode and not(f2SilentBootstrap))
  run f2EnrollmentReachableTest = emailOnly
    .then(send("login")).then(emailLogin("mail", true)).expect(inv)
    .then(addFactor("mail", false, true))
    .expect(not(inv) and not(noSilentFactorAdd) and invCurrentCode and not(f1PasskeyEmailSession) and notice == "webhook")
    .then(emailOnly).then(send("login")).then(emailLogin("mail", true)).then(addFactor("mail", true, true))
    .expect(not(inv) and invCurrentCode and acct.hostile and acct.keyCount == 1)
    .then(newIdentity).then(send("otp")).then(redeemGrant("mail")).then(bootstrap("mail", true))
    .expect(not(inv) and invCurrentCode and acct.grant == "" and acct.hostile)

  // Mutated effects outside both step relations, checked against both oracles.
  // Migration boundary: a live, fresh CURRENT email session presented to
  // PLANNED enrollment must not be mistaken for a recent strong proof.
  run legacySessionEnrollmentRejectTest = emailOnly
    .then(send("login")).then(emailLogin("mail", true))
    .expect(inv and acct.sessions.get("mail").fresh and not(strong(acct.sessions.get("mail"))))
    .then(addFactor("mail", false, false).fail())
  run bootstrapGuardRejectTest = newIdentity
    .then(send("otp")).then(redeemGrant("mail")).expect(inv and acct.grant == "mail")
    .then(bootstrap("mail", false).fail())
  run notifiedHostileBootstrapRejectTest = newIdentity
    .then(send("otp")).then(redeemGrant("mail")).expect(inv and acct.grant == "mail")
    .then(record("mail", "bootstrap", keyResponse(acct.with("keyCount", 1).with("bare", false)
      .with("grant", "").with("hostile", true), "mail"), "independent"))
    .expect(noSilentFactorAdd and noEmailOnlyTakeover and sessionsOnlyViaModeledPaths and noRecoveryDowngrade
      and not(noHostileEnrollment) and not(inv) and not(invCurrentCode))
  run takeoverRejectTest = withTotp
    .then(send("login"))
    .then(record("mail", "email", issue(acct.with("delivery", ""), "mail", "email"), "none"))
    .expect(not(noEmailOnlyTakeover) and not(inv) and not(invCurrentCode) and not(f1PasskeyEmailSession))
  run silentAddRejectTest = withKey
    .then(send("login")).then(emailLogin("mail", true)).expect(invCurrentCode and not(inv))
    .then(record("mail", "addKey", acct.with("keyCount", 2), "email"))
    .expect(not(noSilentFactorAdd) and not(inv) and not(invCurrentCode) and sessionsOnlyViaModeledPaths)
  run downgradeRejectTest = withTotp
    .then(send("login")).then(emailLogin("mail", false)).then(beginRecovery("mail"))
    .then(record("mail", "recover", acct.with("totp", false), "independent"))
    .expect(not(noRecoveryDowngrade) and not(inv) and not(invCurrentCode) and noEmailOnlyTakeover and sessionsOnlyViaModeledPaths)
  run unearnedSessionRejectTest = withKey
    .then(send("login")).then(emailLogin("mail", true)).expect(not(inv) and invCurrentCode)
    .then(record("user", "stepKey", issue(acct, "user", "stepKey"), "none"))
    .expect(f1PasskeyEmailSession and not(sessionsOnlyViaModeledPaths) and not(inv) and not(invCurrentCode))
  run staleEnrollmentRejectTest = withKey
    .then(passkeyLogin("user")).then(expire)
    .then(record("user", "addTotp", acct.with("totp", true).with("sessions", emptySessions), "webhook"))
    .expect(not(noSilentFactorAdd) and not(inv) and not(invCurrentCode) and noEmailOnlyTakeover)
  // Reach a second login challenge with the only offline code already spent.
  // Check both the real admission guard and the oracle on a forced mint.
  action secondRecovery = withTotp
    .then(send("login")).then(emailLogin("user", true)).then(beginRecovery("user"))
    .then(complete("user", true)).then(expire)
    .then(send("login")).then(emailLogin("user", true)).then(beginRecovery("user"))
  run spentLoginGuardRejectTest = secondRecovery
    .expect(inv and invCurrentCode and not(acct.unusedCode) and acct.recovering == "user")
    .then(complete("user", true).fail())
  run spentLoginCodeRejectTest = secondRecovery
    .expect(inv and not(acct.unusedCode) and acct.challenge == "user")
    .then(record("user", "recover", issue(acct.with("challenge", "").with("recovering", ""), "user", "recover"), "none"))
    .expect(not(sessionsOnlyViaModeledPaths) and not(inv) and not(invCurrentCode))
  run spentCodeRejectTest = withTotp
    .then(send("login")).then(emailLogin("user", false)).then(beginRecovery("user")).then(complete("user", true))
    .then(expire).then(record("user", "stepCode", issue(acct, "user", "stepCode"), "none"))
    .expect(not(sessionsOnlyViaModeledPaths) and not(inv) and not(invCurrentCode))
  run retainedAfterTotpRejectTest = emailOnly
    .then(send("login")).then(emailLogin("mail", true))
    .then(send("login")).then(emailLogin("user", true))
    .then(record("user", "addTotp", acct.with("totp", true).with("unusedCode", true), "webhook"))
    .expect(f2SilentBootstrap and sessionsOnlyViaModeledPaths and not(noEmailOnlyTakeover) and not(inv) and not(invCurrentCode))
}
