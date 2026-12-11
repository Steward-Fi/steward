// covered_files: packages/shared/src/pqc/bytes.ts, packages/shared/src/pqc/suites.ts, packages/shared/src/pqc/envelope.ts, packages/shared/src/pqc/signatures.ts, packages/vault/src/pqc-keystore.ts
// last_checked_sha: 587aaa20
module pqc_crypto_agility {
  // One recipient record, initially category 3. Only rewrap may replace it.
  var level: int
  var prior: int
  var operation: str
  var accepted: bool
  action init = all { level' = 3, prior' = 3, operation' = "init", accepted' = true }
  pure def signatureOK(suite: str, classical: bool, pq: bool): bool =
    if (suite == "hybrid-active") classical and pq else suite == "pq-only" and pq
  pure def wrapOK(suite: str, oldLevel: int, newLevel: int): bool =
    suite == "hybrid-active" and newLevel >= oldLevel
  pure def openOK(suite: str, migration: bool, contextMatch: bool, writerAuth: bool): bool =
    contextMatch and writerAuth and (suite == "hybrid-active" or (suite == "classical-legacy" and migration))
  action attempt(op: str): bool = {
    val ok = if (op == "rewrap3") wrapOK("hybrid-active", level, 3)
      else if (op == "rewrap5") wrapOK("hybrid-active", level, 5)
      else if (op == "wrapRetired") wrapOK("retired", level, 5)
      else if (op == "open") openOK("hybrid-active", false, true, true)
      else if (op == "openWrongContext") openOK("hybrid-active", false, false, true)
      else if (op == "openTampered") openOK("hybrid-active", false, true, false)
      else if (op == "openLegacyMigration" or op == "openLegacyDisabled")
        openOK("classical-legacy", op == "openLegacyMigration", true, true)
      else if (op == "verifyPqOnly") signatureOK("pq-only", false, true)
      else signatureOK("hybrid-active", Set("verifyHybridBoth", "verifyHybridClassical").contains(op),
        Set("verifyHybridBoth", "verifyHybridPq").contains(op))
    all { accepted' = ok, operation' = op, prior' = level,
      level' = if (ok and op == "rewrap5") 5 else if (ok and op == "rewrap3") 3 else level }
  }
  action step = {
    nondet op = Set("rewrap3", "rewrap5", "wrapRetired", "open", "openWrongContext", "openTampered", "openLegacyDisabled", "openLegacyMigration", "verifyHybridBoth", "verifyPqOnly", "verifyHybridClassical", "verifyHybridPq").oneOf()
    attempt(op)
  }
  val inv = level >= prior and (not(accepted) implies level == prior)
    and (accepted implies not(Set("wrapRetired", "openWrongContext", "openTampered", "openLegacyDisabled", "verifyHybridClassical", "verifyHybridPq").contains(operation)))
  run upgradeReachableTest = init.then(attempt("rewrap5")).expect(level == 5 and accepted and inv)
    .then(attempt("open")).expect(accepted and level == 5 and inv)
  run downgradeRejectTest = init.then(attempt("rewrap5")).expect(inv and accepted)
    .then(attempt("rewrap3")).expect(not(accepted) and level == 5 and inv)
    .then(attempt("open")).expect(accepted and level == 5 and inv)
    .then(attempt("verifyHybridPq")).expect(not(accepted) and inv)
  run isolationAndTamperRejectTest = init
    .then(attempt("openWrongContext")).expect(not(accepted) and level == 3 and inv)
    .then(attempt("openTampered")).expect(not(accepted) and level == 3 and inv)
    .then(attempt("wrapRetired")).expect(not(accepted) and level == 3 and inv)
    .then(attempt("open")).expect(accepted and level == 3 and inv)
}
