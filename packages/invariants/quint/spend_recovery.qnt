// covered_files: packages/api/src/services/vault-accounting-effects.ts
// last_checked_sha: 5da98315
//
// SKELETON (work in progress, #967 / #701). Current non-Solana spend recovery
// behavior. Header is provisional until every covered file is re-read.
module spend_recovery {
  var charged: int
  action init = charged' = 0
  action step = charged' = charged
  val inv = charged >= 0
  run spendRecoveryReachableTest = init.then(step).expect(charged == 0 and inv)
  run spendRecoveryRejectTest = init.then(step).expect(charged == 0 and inv)
}
