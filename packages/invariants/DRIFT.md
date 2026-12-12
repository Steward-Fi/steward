# Open model drift at 42c535d0

The following models still have their old freshness headers intentionally. Passing
Quint simulations or replaying the existing adapters does not resolve these differences.

- **Tenant switch:** `packages/api/src/routes/auth.ts` checks recent MFA and the
  destination login policy before cross-tenant refresh rotation, then strips
  tenant-scoped claims. The model uses the same `stepUp` bit for admission and
  for authority after the switch. Separate admission evidence, destination
  claims and token generations before certifying the passkey and reuse witnesses.
- **Protected signing:** `packages/vault/src/protected-signer.ts` checks officer
  eligibility and each vote's digest against the current configuration, with a
  configured threshold and pinned admin per chain. A proposer read-back followed
  by two distinct votes does not model those checks. Include the signer core in
  coverage when remodeling the voting and execution transitions.
- **Trade settlement:** `TradeSessionManager.reserveSpend` still gates new spend
  atomically, but its submission fence releases the database lock before venue
  I/O. `packages/plugin-trading/src/routes/trade.ts` distinguishes a pre-submit
  failure (release) from an unknown venue outcome (retain spend), and audits a
  successful submission observed after revoke. The model's `settle` instead
  releases every pending order after revoke. Model in-flight venue outcomes and
  replay the settlement path, not only the local admission decision.

## Approval coverage

`policy_approval_lifecycle.qnt` tracks `routes/vault.ts` for changes to digest
binding, evaluation of the current policy set under the per-agent spend lock,
and single-use execution. In the ordinary EVM path the digest is recomputed
from the queued request; the model's `presented` represents the candidate
binding, not a required HTTP field. Replay calls the real policy engine, but
simulates approval orchestration. It does not exercise route authentication,
MFA, custody identity, database locking, or the protected-officer protocol.

Re-verified at 4134f2e1 (#966 slice 2): `git diff 42c535d0..4134f2e1 -- packages/api/src/routes/vault.ts`
touches only imports, the router-level lock-order checker scope
(`vault.ts:165-168`, a no-op when `NODE_ENV=production`), the encrypted
import session's agent generation (`vault.ts:288-432`) and the three import
routes (`vault.ts:13186-13508`). The modeled surfaces are unchanged: the
per-agent spend lock (`withAgentSpendLock`, `vault.ts:2371`), policy
evaluation of the current set inside it (`vault.ts:2881`), the stored
request digest binding (`vault.ts:3992`, `vault.ts:10617`) and the single-use
`approved` status CAS on the approval and transaction rows (`vault.ts:6310`,
`vault.ts:11124`). The policy-engine
covered files have no diff in that range. `last_checked_sha` moves from
42c535d0 to 4134f2e1. `onchain_protected_signer` is not bumped: its remodel is
slice 3, and it stays listed as known drift.

## Interpreting the checker in a shallow checkout

The seven remaining file-level warnings here are not seven source changes.
Three name shallow boundary `5d5f5349`: `auth/src/session.ts`,
`trade-sessions/src/index.ts` and `vault/src/local-evm-broadcast.ts` have
identical contents at the old and new review points. The remaining four
warnings still span all three models listed above.

## Re-verification at 20cc840e (2026-12-11)

Each covered file was diffed `0c85efa0..20cc840e`. No header was bumped: all
three models still carry the deep divergence above, so a bump would certify a
model that does not match the code. Classification: (A) no change relevant to
the model, (B) real divergence.

| Model | Covered file | Class | Evidence at 20cc840e |
| --- | --- | --- | --- |
| auth_session_tenant_switch | `packages/api/src/routes/auth.ts` (eb277107, 949f55de, c82b87c4) | B | Cross-tenant refresh checks recent MFA with a 5 minute window (`auth.ts:1050`, `auth.ts:1355`) and the destination login policy (`auth.ts:1113`, `auth.ts:1365`), then strips tenant-scoped claims (`auth.ts:1066`, `auth.ts:1382`). In the model, `switchTenant` reuses the same `stepUp` bit for admission and keeps it after the switch (`auth_session_tenant_switch.qnt:86-94`). |
| auth_session_tenant_switch | `packages/auth/src/session.ts` (5d5f5349) | A | `git diff 0c85efa0 20cc840e` is empty. Shallow-boundary artifact. |
| onchain_protected_signer | `packages/vault/src/governed-vault.ts` (497320a6 and others) | B | New governed signing surfaces `wallet.sign_typed_data` and `wallet.sign_message` with their own payload digests (`governed-vault.ts:21`, `governed-vault.ts:220`, `governed-vault.ts:226`). The model has one transaction path and a single `directSign` denial (`onchain_protected_signer.qnt:177`). |
| onchain_protected_signer | `packages/vault/src/local-evm-broadcast.ts` (5d5f5349) | A | Empty diff. Shallow-boundary artifact. |
| onchain_protected_signer | `packages/api/src/routes/vault.ts` (68e6ae4f, 497320a6 and others) | B | Pinned per-chain admin and review-digest recomputation (`vault.ts:2606-2607`, `vault.ts:5067-5072`), plus the officer approvals that `countBindingOfficerApprovals` counts against the configured eligibility, digest and threshold (`vault.ts:5351`, `protected-signer.ts:311`). The model hard-codes two distinct non-proposer people (`onchain_protected_signer.qnt:38`, `onchain_protected_signer.qnt:95`) and does not model eligibility, digest binding or M. |
| trading_session_policy | `packages/trade-sessions/src/index.ts` (5d5f5349) | A | Empty diff. Shallow-boundary artifact. `reserveSpend` (`index.ts:476`) and `withActiveSubmissionFence` (`index.ts:502`) match the "Trade settlement" note above. |
| trading_session_policy | `packages/policy-engine/src/evaluators.ts` (e0525dab, 44da9910, 5d5f5349) | A for this diff (model still blocked) | The spending limit now prices Solana per-mint rolling day and week history (`evaluators.ts:775`, `evaluators.ts:811`), and there is an ERC-20 approval guard (`evaluators.ts:1365`). The model's single `DAILY_CAP` over `reserved` (`trading_session_policy.qnt:19`, `trading_session_policy.qnt:52`) abstracts USD pricing, so this alone is not a new model divergence. The model is still blocked by the settlement gap: `settle` releases every pending order after revoke (`trading_session_policy.qnt:72-88`), but `plugin-trading/src/routes/trade.ts:1663` audits a submission observed after revoke, and `trade.ts:2754-2766` keeps the spend reservation when the venue outcome is unknown. `trade.ts` is not in this model's `covered_files`, so the checker would accept a bump; the pin is held by review until the settlement remodel adds `trade.ts` to coverage. |

Status: all three models are BLOCKED on the remodels listed under "Open model
drift". Each `last_checked_sha` stays at `0c85efa0` until its remodel lands.

### Formal gate baseline (`bun run scripts/gate.ts --strict-tools --no-cache`)

At 20cc840e, the gate's only real failure is `formal-vacuity`, which reports the
seven spec-drift findings above. The gate fails closed. Every step that depends
on vacuity, plus `trace-checker` after the upstream break, is reported as
`NOT RUN (missing)` and listed under `missing targets: quint-check,itf-replay,itf-mutant,trace-checker`.
Those are skipped targets, not missing tools. No required tool is missing: `quint`
0.33.1 resolves from `packages/invariants/node_modules/.bin`, and CI installs
the Rust evaluator. Run standalone at 20cc840e:

- `bun run --cwd packages/invariants check:quint`: pass for all five specs
  (typecheck, `--invariant=inv` at 300 samples, and witness tests).
- `itf-replay` with `REPLAY_MUTANT=0`: exit 0. Parity OK for
  policy_approval_lifecycle (300 traces), trading_session_policy (600), and
  credential_proxy_capability (40).
- `itf-replay` with `REPLAY_MUTANT=1`: exit 1, as expected. 9/9 mutants killed.
- `trace-checker selftest`: OK.

The checker has no baseline or allowlist mechanism, and none was added. This
drift is real, so the gate stays red until the remodels land.

## PQC crypto agility coverage

`pqc_crypto_agility.qnt` covers `packages/shared/src/pqc/{bytes,suites,envelope,signatures}.ts`
and `packages/vault/src/pqc-keystore.ts`. Model level 3 maps to the
X25519 + ML-KEM-768 suite and level 5 to X25519 + ML-KEM-1024. The replay
adapter (`src/replay/pqc-crypto-agility-adapter.ts`) runs every step through
real `rewrapHybridEnvelope`, `openHybridEnvelope`, `sealHybridEnvelope`,
`verifyPq`, and `HybridPqKeystoreBackend` (including writer MAC verification,
context isolation, retired-suite lifecycle checks, and the scrypt legacy-record
migration path). Every rejected operation asserts that the stored envelope and
keystore record remain unchanged and still decrypt to the original plaintext.
The corpus is the three named `quint test` witnesses (`upgradeReachableTest`,
`downgradeRejectTest`, `isolationAndTamperRejectTest`) plus 60 MBT traces.

Mutants killed by replay:

- `pqc_ignore_retired_lifecycle`: runs a test-only build of
  `packages/shared/src/pqc/envelope.ts` + `suites.ts` with only the
  `entry.lifecycle !== "active"` check removed while holding `RETIRED_KEM_EXAMPLE`
  and the valid ML-KEM-1024 public key fixed.
- `pqc_skip_writer_auth`: runs a test-only build of
  `packages/vault/src/pqc-keystore.ts` with only the constant-time writer MAC
  check removed, keeping strict record parsing, hex validation, context AAD,
  and envelope decryption identical to production.
- `pqc_allow_downgrade`: rewrap re-seals without the suite downgrade check.
- `pqc_accept_classical_half`: a hybrid signature passes when only Ed25519 verifies.
- `pqc_legacy_fallback_always`: legacy scrypt decrypt is enabled without the migration switch.

Covered by unit tests (not modelled in Quint): signed PQ backup manifests
(`sealPqBackupBundle` / `openPqBackupBundle` schema, writer key ID, and hybrid
signature verification), `rewrapRecord` mutable-context snapshotting across
`await`, type-tagged AAD framing (`undefined` vs `null` vs number vs string),
creation-time `CryptoAgilityPolicy` enforcement on `sealHybridEnvelope` and
`signPq`, and exception-path shared-secret zeroization.

Out of scope for Phase 1: key generation lifecycle, KMS or HSM custody, backup
bundle transport, multi-recipient rotation, and per-tenant suite policy rollout.
The model has one recipient record and one signer.
