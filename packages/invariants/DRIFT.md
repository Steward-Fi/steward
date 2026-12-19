# Open model drift

The following models intentionally remain flagged. Passing
Quint simulations or replaying the existing adapters does not resolve these differences.

- **Trade settlement:** resolved by the #968 remodel, see "Trade settlement
  remodel at 46d79a64" below. Historical note: `TradeSessionManager.reserveSpend` still gates new spend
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

Re-pinned at 01244af9 (#966 slice 3 core). `4134f2e1` was a pre-squash #979
commit that is not in this repository's history, so the checker reported
`last-checked-sha-unknown`. The supervisor verified that
`git diff 4134f2e1 9172115c` is empty on all four covered files, so
`9172115c` (develop) is an equivalent verified tree. Slice 3 changes only
`routes/vault.ts` among the covered files; the three policy-engine files have
no diff in `9172115c..01244af9`. The core branch carries the protected
quorum claim without the receipt poller, outbox and webhook lock-order work
(deferred to s3b); its `routes/vault.ts` diff from `9172115c` is
byte-identical to the one reviewed on the full slice 3 branch, so the
classification below is unchanged. Classification of the vault.ts hunks against
this model:

- Protected `/approve`: a protected agent now returns from
  `protectedVoteResponse` before the ordinary path runs, and the in-route
  officer-step logic and final-vote `officerApprovals` write are removed. That
  protocol is modeled by `onchain_protected_signer`, not here.
- Ordinary `/approve`: rejects a queued row that carries a `reviewDigest`
  (protected posture changed), and the approval CAS and the Solana claim
  select additionally require `consumed_at is null` and `review_digest is null`.
  These narrow the queued set to ordinary rows only. The stored digest check
  (`executionPayloadDigest` against the recomputed replay request), the
  current-policy re-evaluation inside `withAgentSpendLock`, and the single-use
  `pending -> approved` CAS are unchanged. The preflight approve audit moved
  inside the spend lock; it does not affect the modeled decision.
- `/sign`: under the spend lock, a protected digest whose spent proposal is
  still `pending` or `outcome_unknown` returns `PROTECTED_RECONCILIATION_REQUIRED`
  before evaluation. The failure cleanup marks a row `failed` only when this
  request staged it, and only while the linked row is unclaimed. Neither
  changes auto-approval, queueing or the evaluation verdict for ordinary rows.
- `/reject`: takes the spend lock and refuses a consumed proposal. Rejection is
  not a model action.
- Direct signing routes: protected agents are refused before any compatibility
  flag. These routes are outside this model.

The ordinary path's modeled semantics are therefore unchanged apart from
excluding protected rows, so no remodel is needed. Quint, the replay and all
three policy mutants were rerun at `01244af9`. `last_checked_sha` moves from
`4134f2e1` to `01244af9`.

## Tenant switch re-verification at ee73954d

The pin change to `46d79a64` is a squash-merge remap for #976, not a new
re-verification. All six covered files are byte-identical to those in the
verified pre-publish tree `5b990046`, rewritten as `ee73954d` for publication.
The pre-squash publish SHAs `ee73954d`, `9dddb4f3` and `ed59e00e` are not
reachable from `develop`.

After rebasing onto `2eb34e09`, all six covered files were compared with
the previously reviewed tree at `079dff4a`. They are byte-identical at
`ee73954d`, the corresponding commit in the rebased history.

Reviewed `9dddb4f3..ee73954d` for every covered file, including `user.ts`
(new coverage; also compared with `9172115c`). A = outside the protocol,
B = modeled behavior. The implementation is `ed59e00e`; `ee73954d` adds
first-factor replay without changing any covered source.

| Covered file | Class | Evidence and scope at ee73954d |
| --- | --- | --- |
| `packages/api/src/routes/user.ts` | B | `user.ts:1134-1138,1956-1972,7150-7226`: personal exchange requires own recent MFA and destination membership. It now applies the refresh login policy, using account email, not an optional JWT field. Destination SAML trust is read before entering the personal transaction and bound to the requested tenant. Refusals precede claim stripping and minting. The destination JWT inherits no source client or step-up and cannot renew the source expiry. Unlike refresh, exchange does not spend a generation. No S2 lock or ordered-audit changes. |
| `packages/api/src/routes/auth.ts` | B | `auth.ts:1047-1089,1134,1256,4906-4909` share the destination decision and SAML issuer lookup. Refresh retains its original ordering. Direct methods are replayed; account email, SSO domains, issuer trust and transaction boundaries are route concerns, not simulated database reads. |
| `packages/auth/src/tenant-switch.ts` | B | `tenant-switch.ts:22-23,70-86,231-235` share the age limit and strip all three client spellings read at `user.ts:1256` before rebinding the destination. |
| `packages/auth/src/session.ts`, `packages/auth/src/jwt.ts`, `packages/auth/src/store-backends.ts` | A | No diff from `9dddb4f3`. |

`personalSwitchTest` and `personalSwitchRejectTest` distinguish a non-consuming
exchange from rotation. Replay calls the shared decision and stripping helpers,
not HTTP. Mounted regressions in `user-tenant-admin-users.test.ts:332-433`
cover missing trust, a trusted SAML issuer and destination rebinding.
`revokedLineageTest` checks the live tenant disappears on reuse; `tenant`
remains history. A focused subset of `step` exercises enrollment after rotation.
The replay probes the production guard with no durable factor on each live
snapshot, separately from the existing-factor subject and simulated grant rows.

Auth mutants are adapter-side substitutions for a guard or store operation,
not edits to the production module. The clean run calls the real helpers;
mutant runs must diverge from the same ITF expectations.

## Tenant switch re-verification at 9dddb4f3

Reviewed both the develop pin (`0c85efa0..9172115c`) and the draft pin
(`572bef54..2f331165`), then the extraction through `9dddb4f3`. The draft pin
precedes the enrollment guard change and is not an ancestor after rebase.
The rebased history also reports `f1442a03` for both route and policy. The
only net change from the draft pin to `9dddb4f3` in the five covered files
is the enrollment check and its move into the shared policy. Line numbers
below refer to `9dddb4f3`. A = outside this protocol, B = modeled behavior.

| Covered file | Class | Evidence and scope |
| --- | --- | --- |
| `packages/api/src/routes/auth.ts` | B | `c82b87c4` and #976: `auth.ts:1033-1089,1130-1145,1213-1275,8835` refuse non-members, missing or stale own MFA, unverifiable provenance and disabled destination methods before rotation. A switch clears source bindings and both proof timestamps. `auth.ts:3765-3770,3819,7799-7817,8245-8266,8503-8508` carry login provenance and distinguish sign-in from MFA. |
| `packages/api/src/routes/auth.ts` | B | First enrollment (`auth.ts:1739-1827,8991-9142,9207-9419`) consumes one grant for a new or eligible bare account at the fixed RP. For a subject with a durable factor, `auth.ts:3384-3389,9142,9284` now delegate to the same own-claim guard exercised in replay. Locks, credential conflicts, and grant issuance are not simulated. |
| `packages/api/src/routes/auth.ts` | A | `eb277107` exports existing helpers (`auth.ts:195,905`) and scopes audit writes to the verified subject or pre-auth fallback (`auth.ts:3006,6329-6365,7349,7650-7668,7933-7949,8102-8119,8584-8667,8720-8764,8904-8966,10337-10558`). No change to membership, proof, consumption or destination claims. Audit and webhook method reads (`auth.ts:3034,3882,7820,8269`) do not grant authority. |
| `packages/api/src/routes/auth.ts` | A | `949f55de` and `c82b87c4`: callback validation, origin selection and caching (`auth.ts:2353-2657,9746`), durable store initialization and test seeding (`auth.ts:1420-1692,1844-1950`) are outside an initialized lineage. Provider discovery, upstream login and domain SSO (`auth.ts:755-772,1058-1089,1354-1380,3334-3340,4301,4474,5261-5270,11656`) are outside the direct-method fixture. |
| `packages/auth/src/tenant-switch.ts` | B | #976: `tenant-switch.ts:4-85,109-151,163-171,195-277` check finite, nonfuture own timestamps, strip scoped claims and resolve recognized methods without prototype lookup. Provider-specific branches (`tenant-switch.ts:154,173-183,245-265`) are route/unit-tested, not modeled. |
| `packages/auth/src/session.ts`, `packages/auth/src/store-backends.ts` | A | Empty diffs from both pins. Retain the original session coverage and the draft's live store coverage. |
| `packages/auth/src/jwt.ts` | A | `ea842a3e` adds previous public identity keys and JWKS handling (`jwt.ts:82-101,421-552,694-725`), not the assertion signer or verifier (`jwt.ts:731,778`). Empty diff since the draft pin. |

`passkeyEnrollmentTest` shows a fresh passkey can authorize enrollment but
not a tenant switch, and that neither stale nor stripped evidence suffices.
`enrollmentRejectTest` denies an absent method despite a fresh timestamp.
The adapter supplies inherited fields locally and exercises the production
`sessionHasRecentFactorEnrollmentStepUp` function. Separate mutants accept
inherited MFA, passkey method or enrollment time. Both session and grant
enrollment must be reached in clean replay.


The remodeled refresh lineage checks destination membership, recent source MFA,
the session's login provenance and the destination's direct login-method policy
before consuming a generation. Provenance is explicit model state: a verified
`email` or `passkey` claim, a missing claim, or an `Object.prototype` member name
(`constructor`). The admission timestamp remains a historical fact, not a
destination MFA claim. The witnesses distinguish denial without rotation, reuse
of a spent token, new destination step-up, first-passkey enrollment by
verified-email grant, and refusal of missing or prototype-named provenance with
fresh MFA, membership and an email-enabled destination
(`missingProvenanceTest`, `inheritedProvenanceTest`).

Replay uses the production JWT issuer verifier, freshness check,
`evaluateTenantSwitchLoginPolicy` (provenance resolution and direct-method
policy, the helper the refresh route calls), tenant claim stripping, and
in-memory store operations. `provenance_unverified` is a required clean-replay
outcome, and the `auth_prototype_provenance_lookup` mutant reinstates the old
plain-object lookup to prove the replay detects it. Membership, refresh
transaction ordering and passkey rows are modeled, not HTTP or SQL integration
tests. The direct-method policy fixture does not exercise provider allowlists, SSO
domains, WebAuthn ceremonies, or concurrent database locks.

Reuse after a cross-tenant switch is simulated in the adapter. Production stores
the source tenant on the spent marker and relies on user-wide revocation to kill
the destination successor; that route wiring is covered by the regression in
`packages/api/src/__tests__/auth-refresh-tenant-switch.test.ts`, not by replay.

## Re-verification at 20cc840e (2026-12-11)

Each covered file was diffed `0c85efa0..20cc840e`. No header was bumped at that point: all
three models then carried the deep divergence above (historical; the
tenant-switch model was since remodeled, see the 9dddb4f3 section), so a bump would certify a
model that does not match the code. Classification: (A) no change relevant to
the model, (B) real divergence.

| Model | Covered file | Class | Evidence at 20cc840e |
| --- | --- | --- | --- |
| auth_session_tenant_switch | `packages/api/src/routes/auth.ts` (eb277107, 949f55de, c82b87c4) | B | Cross-tenant refresh checks recent MFA with a 5 minute window (`auth.ts:1050`, `auth.ts:1355`) and the destination login policy (`auth.ts:1113`, `auth.ts:1365`), then strips tenant-scoped claims (`auth.ts:1066`, `auth.ts:1382`). In the model, `switchTenant` reuses the same `stepUp` bit for admission and keeps it after the switch (`auth_session_tenant_switch.qnt:86-94`). Superseded by the remodel at 9dddb4f3. |
| auth_session_tenant_switch | `packages/auth/src/session.ts` (5d5f5349) | A | `git diff 0c85efa0 20cc840e` is empty. Shallow-boundary artifact. |
| onchain_protected_signer | `packages/vault/src/governed-vault.ts` (497320a6 and others) | B | New governed signing surfaces `wallet.sign_typed_data` and `wallet.sign_message` with their own payload digests (`governed-vault.ts:21`, `governed-vault.ts:220`, `governed-vault.ts:226`). The model has one transaction path and a single `directSign` denial (`onchain_protected_signer.qnt:177`). |
| onchain_protected_signer | `packages/vault/src/local-evm-broadcast.ts` (5d5f5349) | A | Empty diff. Shallow-boundary artifact. |
| onchain_protected_signer | `packages/api/src/routes/vault.ts` (68e6ae4f, 497320a6 and others) | B | Pinned per-chain admin and review-digest recomputation (`vault.ts:2606-2607`, `vault.ts:5067-5072`), plus the officer approvals that `countBindingOfficerApprovals` counts against the configured eligibility, digest and threshold (`vault.ts:5351`, `protected-signer.ts:311`). The model hard-codes two distinct non-proposer people (`onchain_protected_signer.qnt:38`, `onchain_protected_signer.qnt:95`) and does not model eligibility, digest binding or M. |
| trading_session_policy | `packages/trade-sessions/src/index.ts` (5d5f5349) | A | Empty diff. Shallow-boundary artifact. `reserveSpend` (`index.ts:476`) and `withActiveSubmissionFence` (`index.ts:502`) match the "Trade settlement" note above. |
| trading_session_policy | `packages/policy-engine/src/evaluators.ts` (e0525dab, 44da9910, 5d5f5349) | A for this diff (model still blocked) | The spending limit now prices Solana per-mint rolling day and week history (`evaluators.ts:775`, `evaluators.ts:811`), and there is an ERC-20 approval guard (`evaluators.ts:1365`). The model's single `DAILY_CAP` over `reserved` (`trading_session_policy.qnt:19`, `trading_session_policy.qnt:52`) abstracts USD pricing, so this alone is not a new model divergence. The model is still blocked by the settlement gap: `settle` releases every pending order after revoke (`trading_session_policy.qnt:72-88`), but `plugin-trading/src/routes/trade.ts:1663` audits a submission observed after revoke, and `trade.ts:2754-2766` keeps the spend reservation when the venue outcome is unknown. `trade.ts` is not in this model's `covered_files`, so the checker would accept a bump; the pin is held by review until the settlement remodel adds `trade.ts` to coverage. |

At that historical baseline all three models were blocked on the remodels listed under "Open model
drift". Each `last_checked_sha` stayed at `0c85efa0` until its remodel lands.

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

## Re-verification of trading_session_policy at 9172115c (2026-12-12)

Scope: the covered-file diff `0c85efa0..9172115c` for
`packages/trade-sessions/src/index.ts` and
`packages/policy-engine/src/evaluators.ts`, each read in full.
Classification: (a) behavior outside the modeled protocol, (b) behavior inside
it. The modeled protocol covers session authority, the rolling multi-asset USD
cap, atomic reservation, release on failure, commit on fill, kill-switch
dominance, the allowlist, the per-order cap and expiry.

| Commit | Covered file | Change | Class | Evidence at 9172115c |
| --- | --- | --- | --- | --- |
| 5d5f5349 (#848) | `packages/trade-sessions/src/index.ts` | None | a | `git diff 0c85efa0 9172115c` is empty, and the blob is `481fe06e` at both ends. 5d5f5349 is the parentless shallow boundary, not a change. `checkOrderAllowed` (`index.ts:117-148`), `reserveSpend` (`index.ts:476-500`), `withActiveSubmissionFence` (`index.ts:502-535`) and `releaseSpend` (`index.ts:537-553`) are byte-identical to the pinned tree. |
| 5d5f5349 (#848) | `packages/policy-engine/src/evaluators.ts` | None of its own | a | Shallow-boundary artifact. All content changes in the range come from 44da9910 and e0525dab, listed below. |
| 44da9910 (#938) | `packages/policy-engine/src/evaluators.ts` | Solana per-mint USD pricing: `solanaAssets` and `solanaUsdHistory` context (`evaluators.ts:302-304`), per-mint request valuation in `spending-limit` and `auto-approve-threshold` (`evaluators.ts:751-756`, `evaluators.ts:995-1000`), and day and week history priced per mint that fails closed on unknown or non-integer amounts (`evaluators.ts:775-789`, `evaluators.ts:791`, `evaluators.ts:813`) | a | These are the generic signing-policy `spending-limit` and `auto-approve-threshold` evaluators over `EvaluatorContext`. They do not read or write the trade session row. The two order routes admit orders on separate paths, and neither path reaches `evaluators.ts`. Hyperliquid uses `evaluateTradeOrder` from `policy-engine/src/trade-order.ts` with notional `size * sizingPx` (`trade.ts:1308`, `trade.ts:1356`, `trade.ts:1380`), and `trade-order.ts` imports nothing. Polymarket uses its own venue notional (`trade.ts:2211`, `trade.ts:2231`) and `checkActiveOrder`, which calls `checkOrderAllowed` (`trade.ts:2238`, `trade.ts:2324`, `index.ts:429`). There is no shared pre-check. Both converge on the atomic `reserveSpend`: Hyperliquid calls it through its alias `incrementSpend` (`trade.ts:1429`, `index.ts:472-474`), and Polymarket calls it directly (`trade.ts:2552`). Neither venue notional uses the new per-mint pricing. The callers of `policyEngine.evaluate` in plugin-trading (`evm-swap.ts:538`, `operator-recovery.ts:565`, `operator-recovery.ts:590`) never call `TradeSessionManager`. The session's rolling USD cap is still the conditional `UPDATE` in `reserveSpend`, which is unchanged. |
| 44da9910 (#938) | `packages/policy-engine/src/evaluators.ts` | `contract-allowlist` entries are bound to `config.chainIds` and the entry's `chainId` (`evaluators.ts:1327-1333`) | a | The EVM contract allowlist for signing requests. This is not the session asset allowlist, which is `session.allowedAssets` in `checkOrderAllowed` (`index.ts:130-132`). |
| e0525dab (#951) | `packages/policy-engine/src/evaluators.ts` | ERC-20 and ERC-721 approval guard (`blockUnlimitedApprovals`, `maxApprovalAmount`), which fails closed on malformed calldata (`evaluators.ts:26-31`, `evaluators.ts:1351-1354`, `evaluators.ts:1365-1417`); `increaseAllowance` and EIP-2612 `permit` selector constraints (`evaluators.ts:1628-1629`, `evaluators.ts:1643-1665`) | a | Calldata constraints inside `contract-allowlist` for EVM signing. They have no effect on session status, reservations, the daily or per-order caps, or settlement. The other #951 surfaces named in the subject (hosted wallet tiers, WebAuthn step-up, nonce reconciliation, tenant export) are not in this file. |

Result: no change falls in class (b), so no remodel is needed for this drift. The
`trading_session_policy.qnt` state, actions, invariants and witnesses, and
`src/replay/trading-session-adapter.ts`, are unchanged. `last_checked_sha` moves
from 0c85efa0 to 9172115c. That bump makes one claim: the covered diff above was
re-read and does not move any modeled transition.

The bump does not claim to close the settlement abstraction gap under "Open model
drift" above. That gap is already present in the pinned tree, so it is not drift.
At 0c85efa0 and 9172115c alike, `withActiveSubmissionFence` drops its lock before
venue I/O (`index.ts:506-515`), `trade.ts:1663` audits a submission it observes
after revoke, and `trade.ts:1609` and `trade.ts:2766` keep the reservation when
the venue outcome is unknown. In the model, `settle` releases every pending order
after revoke. This refines the 20cc840e note, which held the pin for that gap.
The pin certifies covered-file drift. The gap is now an explicit, tracked
remodel item, listed below.

### What the #968 / #765 settlement remodel must add

Status at 46d79a64: every item below is done. The target transitions are
model-only in `trading_settlement_planned.qnt`, as required.

- [x] Add `packages/plugin-trading/src/routes/trade.ts` to `covered_files`, with the
  Hyperliquid and Polymarket order routes.
- [x] Split `settle` into `submit`, which runs through the fence and requires an
  active, unexpired session at fence time, and a separate venue outcome. Current
  code at 9172115c, which replay parity must match:
  - Pre-dispatch failure (release): the release branches before the venue
    call (`trade.ts:1476-1577`, `trade.ts:2584-2673`), and a Polymarket submit
    that throws before any POST is attempted (`trade.ts:2721-2726`).
  - Definitive venue rejection after dispatch (release): Hyperliquid
    `status === "rejected"` (`trade.ts:1620-1625`) and Polymarket
    `success === false`, `errorMsg` or a non-positive `actualAmount`
    (`trade.ts:2777-2788`).
  - Thrown submit after the POST may have been attempted (retain spend,
    `ambiguous` checkpoint): Hyperliquid `trade.ts:1603-1617` and Polymarket
    `trade.ts:2764-2771`.
  - Any other returned result, including `filled` and `resting` (retain spend,
    `submitted` checkpoint): `trade.ts:1682-1690`, `trade-recovery.ts:133`.
    This includes an HTTP 200 bare `{status:"err"}` with no `statuses`. It
    passes `postExchange` (`venue-hyperliquid/src/index.ts:1178-1189`) and
    `normalizeOrderResult` keeps it as the status string `err`
    (`venue-hyperliquid/src/index.ts:1653-1671`). It is not `rejected`, so it
    keeps its spend and is checkpointed as submitted, not ambiguous.
  - Target, not current parity: reclassify a bare `err` as `unknown`, as
    locked for #968 (`docs/design/765-trade-settlement-state-machine.md`),
    and add D6's `prepared -> aborted` as the competing alternative to the
    journal-first `prepared -> submitting` CAS (never after submission wins).
    The model must label both as target transitions. The replay can only
    assert them once the implementation lands, in the same PR.
- [x] Allow `revoke` and `expire` while an order is in flight. Replace
  `fillsAfterRevoke == 0` with two invariants: no submission starts after
  revoke, and every fill observed after revoke has a matching
  `submitted-after-revoke` audit event. Do not delete the current invariant
  without replacing it with something at least as strong for orders submitted
  after revoke.
- [x] Spend retention: `reserved` must include unknown-outcome orders until the
  atomic reconcile CAS resolves them, so the ledger never reopens capacity
  without proof of non-dispatch. `releaseSpend` clamps at zero
  (`index.ts:545`), and the remodel should model and replay that clamp.
- [x] Witnesses: reachability for an unknown outcome reconciled to submitted, and
  for revoke during an in-flight order. Adversarial rejections for submit after
  revoke, release of an unknown outcome without proof, and a double reconcile.
  Current reconciliation only claims stale `submitting` or `ambiguous` rows
  and writes `submitted` (`trade-recovery.ts:172-206`). Neither caller
  releases spend on reconciliation (`trade.ts:1171-1203`,
  `trade.ts:2435-2473`). The unknown-to-released witness therefore has an
  implementation prerequisite in #968: a proof-of-non-dispatch release CAS,
  separate from today's submitted-only reconcile. Until that CAS lands, the
  witness is model-only. It must not be wired into the live replay, and the
  replay corpus must not reach it. The double-reconcile rejection can be
  replayed today against the stale-claim CAS.
- [x] Replay: drive `TradeSessionManager` (`reserveSpend`, `withActiveSubmissionFence`
  and `releaseSpend`) on PGlite instead of only `checkOrderAllowed`. Add
  mutants for an unknown outcome that releases spend, a missing post-submit
  revoke re-check, and a fence that ignores expiry.

## Historical slice 3 model-first baseline at 68a05dbe

The standalone checker in this checkout reports seven file-level findings at
`68a05dbe`, including the shallow-history entries above. The remodel still
reports the same count, not the same findings: two auth, three signer, two trading. Within signer coverage,
`local-evm-broadcast.ts` leaves and `vault/src/vault.ts` enters. The pure
signer source has not changed since its introduction at `68e6ae4f`.
This pin skips changes in the route, governed vault and raw vault between
`0c85efa0` and `68e6ae4f` that were never reviewed against this model. Those
coordinator paths remain flagged only because of later commits `497320a6`
and `e3b2e417`. Keep the pin for its pure-core meaning; a quiet checker would
not certify coordinator parity. The reference replay
is not evidence of PG visibility, restricted-role permissions, lock ordering,
atomic nonce/audit writes, raw key snapshotting, or provider behavior. Replace
it and run the design's named PG integration schedules before certifying parity.

Signer mutants perturbing usage of production rules (adapter inputs or outputs):
`signer_count_duplicate_person`, `signer_ignore_digest`, `signer_trust_vote_length`,
`signer_allow_proposer`. Mutants perturbing **only** the `TODO(slice3)` reference:
`signer_double_claim`, `signer_remint_permit`, `signer_retry_unknown`,
`signer_expire_consumed`, `signer_direct_without_permit`. The `foreignTenant`
input is an abstract failed join, not a tenant isolation test.

## Protected signer production replay

The slice 3 vote adapter now applies `evaluateProtectedVote` to the stored
proposal and officer list, and applies `protectedVoteWrite` to the simulated
queue. It uses a separate instance of the production one-shot registry.
Custody generation, terminal outcome and cleanup decisions call the production
guards. Expiry projects to the real `expired` queue and `rejected` transaction
rather than inventing a transaction status. The live-worker success fence has
a rejection witness as well as a successful completion witness.

The four rule mutants still perturb officer, proposer, digest or threshold
inputs at the production decision. The five former reference mutants now
exercise these seams: stale pending/unconsumed input to the CAS decision,
issuing a second capability with the registry, issuing after an unknown
outcome, hiding consumption from the expiry predicate, and sending ordinary
posture to the raw snapshot gate. No mutant was retired. These are interface
faults, not edits to PostgreSQL's evaluator. Replay cannot prove SQL locking,
commit acknowledgments, authenticated role visibility, provider behavior or
crash recovery. The dedicated quorum-claim Integration step exercises those
obligations; do not deploy without its restricted-role positive path.

At `f14a70d4` the decision service and its PG-dependent boundaries have been
reviewed against this model, and the production replay now replaces the
historical reference above. The signer pin covers both the route/gateway and
the new decision, permit, nonce and committed-unit sources. The remaining
checkout findings were two tenant-switch files, two trading files and a missing
policy-approval review commit (`4134f2e1`, published PR ancestry). The policy
spec was not repointed then. It is now re-pinned to `01244af9` after an explicit
re-verification against the slice 3 `routes/vault.ts` changes (see Approval
coverage), not to hide the history gap.

## Re-pin at 37c2516a (#966 slice 3 core r1)

Both specs move from `01244af9` to `37c2516a`, the last code commit of the
core r1 fix for review `966-s3-core-r1-astra` (P2, s3b-2). Covered-file diff
in `01244af9..37c2516a`:

- `routes/vault.ts` (both models): the protected aggregation gate query moved
  verbatim into `findUnsettledProtectedSpend`
  (`services/vault-accounting-effects.ts`). The predicate, its position after
  the rate limit and before policy evaluation, and the
  `PROTECTED_ACCOUNTING_PENDING` refusal are unchanged. The ordinary approval
  path, digest binding, current-policy evaluation and single-use CAS that
  `policy_approval_lifecycle` tracks are untouched.
- `protected-claim.ts` (signer model): the recorded branch of a spent claim
  now also accepts a broadcast or confirmed row with a null `signedAt` when
  `receiptVerifiedOutcome` holds (exact-hash success receipt with a block
  number, settled reservation). The branch still runs after the full lock
  order and consumed-claim identity match, and it returns before permit,
  nonce or signer I/O.

The signer model has no broadcast, confirmed or accounting state. A recorded
read changes none of `row`, `permit`, `prepared`, `inFlight`, `uses`, `calls`
or `claims`, so the modeled outcome semantics are unchanged and no remodel
was needed. The "repair re-mints a permit" fault is the existing
`signer_remint_permit` mutant at the registry seam, and it is still killed.
The idempotent repair itself (no signer call, no new nonce, unchanged
`consumed_at`, accounting completed exactly once) is a PostgreSQL obligation,
proven by the new quorum-claim real-PG case and the PGlite lifecycle case.
Quint (`--invariant=inv`, all witnesses), `REPLAY_MUTANT=0` parity and
`REPLAY_MUTANT=1` (18/18 killed) were rerun at `37c2516a`.

## Re-pin at 0b117070 (#966 slice 3 core r2)

Both specs move from `37c2516a` to `0b117070`, the last code commit of the
core r2 fix for review `966-s3-core-r2-astra` (P1 1, P2 2). The signer spec
also gains `services/protected-claim-owned.ts` as a covered file. Covered-file
diff in `37c2516a..0b117070`:

- `routes/vault.ts` (both models): generic lifecycle, lifecycle
  `transaction.replaced` and `/replace` take the linked transaction row lock,
  re-read the durable consumed identity and refuse a claimed row with
  `PROTECTED_CLAIM_OWNED`. Their payload writes derive from the live locked
  row. `/retire-signed` locks the row in its audited unit and, when it lands a
  claimed signed-only row, stages the debit intent in the same UPDATE.
- `protected-claim.ts` (signer model): `receiptVerifiedOutcome` additionally
  requires `lifecyclePolling.receiptHash` to equal the row hash. The last
  commit only rewraps that function's comment.
- `protected-claim-core.ts` (signer model): new rule `nonClaimWriteRefused`.

Signer model: REMODELED. The refusal of a non-claim writer is new modeled
behavior, so the spec gains the `genericWrite` event (verdicts `claim_owned`,
`generic_written`, `generic_permitted`), the `nonClaimWriterInert` conjunct of
`inv`, and three witnesses (`genericWriterClaimOwnedRejectTest`,
`genericWriterSignedRejectTest`, `genericWriterFirstReachableTest`). The
replay adapter drives the production `nonClaimWriteRefused` rule, replay
coverage requires all three verdicts, and the new mutant
`signer_generic_write_consumed` (the writer ignores the consumed identity) is
killed. The model abstracts the writer to its effect on a still-pending
proposal; the lifecycle of an ordinary, never consumed row is out of scope.

Not modeled, and proven on PostgreSQL instead: the row lock that orders the
guard against the deciding vote (quorum-claim real-PG race case), the receipt
hash binding, and landed accounting. The signer model still has no broadcast,
confirmed or accounting state, so the `/retire-signed` debit staging changes
no modeled variable; its recovery through the officer retry is the second new
quorum-claim real-PG case.

Policy approval model: no remodel. The ordinary approval path, digest
binding, current-policy re-evaluation and single-use consumption that
`policy_approval_lifecycle` tracks are untouched; the guarded routes act only
after an authorization has been consumed, and they refuse rather than execute.

Quint (`--invariant=inv`, all witnesses, signer 23 tests), `REPLAY_MUTANT=0`
parity and `REPLAY_MUTANT=1` (19/19 killed) were rerun on the final code.

## Pin remap to a4c6b750 after rebase onto 5da98315

This is a rebase remap, not a re-verification. Rebasing the slice 3 core
branch onto `5da98315` (#982, on top of #976 and #980) rewrote every branch
SHA, so the `0b117070` pin on `onchain_protected_signer` and
`policy_approval_lifecycle` named a commit outside the published ancestry.
Both pins move to `a4c6b750`, the rebased form of `0b117070` ("docs(vault):
rewrap the receipt-verified outcome comment"). This replaces the earlier remap
to `efdc54ad`, which is not in this history. Every `covered_files` entry of
both specs has a byte-identical blob at `0b117070`, `a4c6b750` and the branch
head. #982 changes only `DRIFT.md` and the tenant-switch pin. The later
commits on this branch change tests and generated API docs only, none of them
covered. No model, replay adapter or covered source of either spec changed.
The review recorded under "Re-pin at 0b117070" above still applies unchanged.

## Drift guards and pin remaps

A `last_checked_sha` bump is a claim: someone re-read the covered diff and the
model still matches it, or the model was updated to match. Tooling can check
that the claim was made. It cannot check that the claim is true.

**PR guard.** `bun scripts/check-formal-vacuity.ts --pr-range <base>..<head>`
runs in `pr.yml` (job `validate`, step "Check formal spec drift in this PR")
with the event base SHA and the checked-out merge commit. It diffs from their
merge base. For every spec under `packages/invariants/quint` (`.qnt`) and
`packages/invariants/dafny` (`.dfy`) in the head tree, if a covered file changed
and the spec did not change in the range, it prints:

```
<spec>.qnt covers <file> (changed in this PR) but its header was not updated; re-verify the model against the diff and bump last_checked_sha, or remodel
```

It exits 1 for findings and 2 when either end of the range does not resolve,
the range is malformed, or the checkout is shallow or grafted, so a missing base
never passes silently. Renames count as changes to the old path. Covered paths
are passed to git as literal pathspecs.

The guard checks that the spec file was touched, not that its pin moved: any
edit to the spec, even a comment, satisfies it. It enforces that the claim is
made in the same PR, not that the claim is true. The full audit
(`bun scripts/check-formal-vacuity.ts`) is unchanged, but it is not a universal
backstop either: it exempts a covered change in any commit that also touches the
spec, including a squash merge. Reviewers still check the pin and the note.
A `drift_reviewed:` header comment records why a covered change falls outside
the modeled behavior without moving or recertifying `last_checked_sha`.

**Remap helper.** A squash or rebase can leave a pin pointing at a commit that
no longer exists (`last-checked-sha-unknown`). Do not pick a new SHA by hand and
do not teach the checker to accept unknown SHAs. Run:

```sh
bun scripts/check-formal-vacuity.ts --suggest-remap <spec>   # e.g. policy_approval_lifecycle
```

It reports the pin's state and the most recent commit on HEAD's first-parent
history that changed a covered file. From that commit onward, every covered blob
is byte-identical to HEAD's. It is report-only and never edits the spec. Remap
to the candidate only after confirming that the tree you reviewed has the same
covered blobs, for example by comparing `git ls-tree` output against the
pre-rewrite branch. Record that check next to the bump. The helper needs full
history: in a shallow or grafted checkout it exits 2 with "history too shallow
to suggest a remap; fetch full history", because a shallow boundary looks like a
root commit that introduced every covered file.

## Squash remap after #985

`onchain_protected_signer` and `policy_approval_lifecycle` move from
`a4c6b750` to `b182a534`, the #985 squash commit on develop. `a4c6b750` was
the publish rewrite of the reviewed pin and is not reachable from develop.
This is a squash remap, not a new re-verification: every `covered_files` entry
of both specs has a byte-identical blob at `b182a534` and at `e29c24b8`, the
head that was reviewed and gated (pinned there at `42fc80ca`, itself
byte-identical). The review recorded under "Re-pin at 0b117070" still applies.

## Trade settlement remodel at 46d79a64 (#968 / #765)

`trading_session_policy.qnt` now covers `packages/trade-sessions/src/index.ts`,
`packages/policy-engine/src/evaluators.ts`,
`packages/plugin-trading/src/routes/trade.ts` and
`packages/plugin-trading/src/routes/trade-recovery.ts`. `last_checked_sha`
moves from 9172115c to 46d79a64. `git diff 9172115c 46d79a64` is empty for all
four covered files, so the line numbers in the checklist above still hold.

### Per-file classification at 46d79a64

A = outside the modeled protocol, B = modeled and replayed.

| Covered file | Class | Modeled surface |
| --- | --- | --- |
| `packages/trade-sessions/src/index.ts` | B | `withActiveSubmissionFence` (`index.ts:502-535`, active and unexpired under the advisory lock, lock dropped before the callback), atomic `reserveSpend` (`index.ts:476-500`), `releaseSpend` clamped at zero (`index.ts:537-553`, `greatest(..., 0)` at `index.ts:545`), `revokeSession` (`index.ts:432`), `getActive` with expiry refresh (`index.ts:390`, `index.ts:572`). Replay calls each of them on PGLite. |
| `packages/plugin-trading/src/routes/trade.ts` | B | Hyperliquid route: fence (`trade.ts:1411`), pre-dispatch releases (`trade.ts:1476-1577`), pre-POST re-check `activeAfterSign` (`trade.ts:1537`), thrown submit kept as ambiguous (`trade.ts:1603-1617`), `rejected` released (`trade.ts:1620`), post-submit re-check and after-revoke audit (`trade.ts:1661-1673`), other results checkpointed as submitted (`trade.ts:1682-1690`). Polymarket mirror: fence (`trade.ts:2505`), `activeAfterBuild` (`trade.ts:2620`), not-attempted release (`trade.ts:2721-2726`), ambiguous (`trade.ts:2764-2771`), rejection (`trade.ts:2778-2788`), after-revoke audit (`trade.ts:2837-2849`). Reconcile callers (`trade.ts:1194`, `trade.ts:2450`) never release. The venue, the signer and the audit sink are not called; replay records the route decision. |
| `packages/plugin-trading/src/routes/trade-recovery.ts` | B | `beginTradeRecovery`, `checkpointTradeSubmissionStart` (`prepared -> submitting`, `trade-recovery.ts:97`), `checkpointTradeResult` (`submitted` or `rejected`, `trade-recovery.ts:120`), `checkpointTradeAmbiguous` (`trade-recovery.ts:149`), and the stale-claim reconcile CAS `checkpointReconciledTradeResult` (`submitting`/`ambiguous -> submitted`, `trade-recovery.ts:172-206`). Replay runs all of them against the real `trade_order_recoveries` table. Audit draining (`drainTradeRecoveryAudit`) is A: delivery of `trade.order.submitted`, not settlement. |
| `packages/policy-engine/src/evaluators.ts` | A | Generic signing-policy evaluators; neither order route reaches them (see the 9172115c section). Kept in coverage so a future change is re-reviewed. |

### Current behavior (live model, replayed)

- `reserve`: fence, then `checkOrderAllowed`, then atomic `reserveSpend`.
- `dispatch`: the pre-POST re-check. Revoked or expired releases
  (`revoked-before-submit`), otherwise the `submitting` checkpoint. Submission
  start is linearized at the re-check; a revoke after it is an in-flight revoke.
- `preDispatchFail`: release before any venue call.
- `venue(kind)`: `filled` keeps the spend (`filled`); `rejected` and
  `notAttempted` release; `thrown` keeps the spend as `ambiguous`; `resting`
  and a bare `{status:"err"}` keep the spend as `submitted`. Accepted results
  re-check the session and write `submitted-after-revoke` when it is no longer
  active (revoked or expired).
- `reconcile`: the stale-claim CAS, `submitting`/`ambiguous -> submitted`, no
  release. A second reconcile is a no-op.
- `revoke` and `expire` are enabled at any point, including in flight.
- `clampRelease` models the zero clamp. Conservation keeps it unengaged on every
  model path; replay checks the clamp directly once per run (reserve 20,
  release 40, ledger 0).

### Kill-switch invariant: replacement and strength argument

The old conjunct `fillsAfterRevoke == 0` is replaced by two conjuncts:

1. `noSubmitAfterRevoke`: `submitsAfterRevoke == 0`, where the counter grows
   when `dispatch` starts a submission while `active` is false.
2. `fillsAudited`: every order with `acceptedAfterRevoke` (the direct route
   observed an accepted result while revoked) has `afterRevokeAudit`.

Strength. In the old model a fill required a `settle` while `active`, so
`fillsAfterRevoke == 0` asserted "no order submitted after revoke ever fills".
Every old fill corresponds to a new `dispatch` (submission start) followed by
`venue`. An order whose submission starts after revoke violates (1) at the
start, before any venue outcome exists, so every trace the old invariant
rejected for an order submitted after revoke is still rejected, one step
earlier. That covers the case the checklist requires. The only fills the new
model admits after revoke are orders whose submission started before revoke
(in flight). The old model could not express them, because the old `settle`
released every pending order after revoke, which the code does not do
(`trade.ts:1661`). For those, (2) adds an obligation the old model lacked: the
audit must exist. `submitsAfterRevoke` is replay-compared against the real
session row status at the `submitting` checkpoint.

Known gap, carried to #968 (design I6(b), D3b): the reconcile path checkpoints
`submitted` without an after-revoke check. The model tracks it as the ghost
`reconciledAfterRevoke`, replay-compared, and deliberately leaves it out of
`inv`, because it is reachable in the code today. `trading_settlement_planned.qnt`
puts it under `inv`.

### Witnesses

Reachable: `tradingSessionReachableTest` (fill, rejection, pre-dispatch
release), `unknownReconciledReachableTest` (thrown -> ambiguous -> reconciled,
spend kept), `bareErrSubmittedReachableTest`, `revokeInFlightReachableTest`
(fill after revoke with its audit), `expireInFlightReachableTest`.
Rejected: `tradingSessionRejectTest` (allowlist, per-order cap, joint cap
overshoot, reserve after revoke and after expiry),
`submitAfterRevokeRejectTest`, `ambiguousReleaseRejectTest` (no transition
releases it, and a released ledger breaks conservation),
`doubleReconcileRejectTest`, `unauditedFillRejectTest` (`fillsAudited` is false
once the audit is removed).

### Planned behavior (model-only)

`trading_settlement_planned.qnt` holds the target transitions: D1 bare err as
`unknown`; D6 `prepared -> aborted` competing with the `prepared -> submitting`
CAS (abort only from `prepared`, release exactly once); release of an unknown
outcome only after proof of non-dispatch; D3b after-revoke audit on
reconciliation. It is checked by `check:quint` (`--invariant=inv` and witness
tests) and has no replay adapter. `itf-replay.ts` never generates traces from
it.

### Replay and mutants

`trading-session-adapter.ts` drives `TradeSessionManager` and the recovery
journal on in-memory PGLite, over three corpora (`step`, `orderStep` and
`inFlightStep`). The ledger is read from `trade_sessions.daily_spend_usd`, and
the order state from `trade_order_recoveries.state`. Required clean outcomes
include `dispatch:revoked-before-submit`, `venue:ambiguous`,
`venue:filled_after_revoke`, `venue:submitted_after_revoke` and
`reconcile:reconciled`. Mutants, all killed: `trading_ignore_revoke`,
`trading_release_leak`, `trading_unknown_releases_spend`,
`trading_missing_pre_submit_recheck`, `trading_missing_post_submit_recheck`,
`trading_fence_ignores_expiry` and `trading_fill_after_revoke_unaudited`.

### What the #968 implementation must do

- Ship D1 (bare err -> unknown/ambiguous), D6 (`aborted` state, abort CAS) and,
  if in scope, the proof-of-non-dispatch release. In the same PR, move each
  one from `trading_settlement_planned.qnt` into `trading_session_policy.qnt`
  and replay it: `venue(bareErr)` becomes `ambiguous`.
- Ship D3/D3b. The after-revoke decision must read SQL, not the cache, and be
  recorded at the `submitted` checkpoint by both the direct and the reconcile
  path. Then add `reconciledAfterRevoke implies afterRevokeAudit` to `inv`.
- Bump `last_checked_sha` only after re-reading all four covered files.

## Trade settlement r1 remodel at 5da98315 (#968 review round 1)

Pin: `last_checked_sha` moves to 5da98315 for both trading specs. `git diff
9172115c 5da98315` is empty for every covered file, now six:
`trade-sessions/src/index.ts`, `policy-engine/src/evaluators.ts`,
`policy-engine/src/trade-order.ts` (new), `plugin-trading/src/routes/trade.ts`,
`plugin-trading/src/routes/trade-recovery.ts` and
`venue-hyperliquid/src/index.ts` (new). All six were re-read at 5da98315.
Line numbers below refer to 5da98315.

### Scope of the live safety claim

`inv` (conservation, cap, per-order cap, `noSubmitAfterRevoke`,
`fillsAudited`) is unchanged and is NOT weakened. It is claimed only on the
coherent schedules `step`, `orderStep` and `inFlightStep`: a coherent session
cache, and no direct rejection that arrives after reconcile has claimed the
row. On those schedules every replayed state matches the code. The new
`gapStep` schedule adds the two current divergences below and is checked
against `invCurrentCode`, which is exactly the guarantee the code gives on
every schedule. `invCurrentCode` is `inv` with conservation reduced by the
late-released notionals (T2), and the two revocation conjuncts conditioned on
no stale cache ever having existed (T1). `gapStep` violates `inv`
(`quint run --invariant=inv --step=gapStep` finds a counterexample), which
confirms that both findings are real and not just modeling slack.

### FINDING T1 (design gap, #968 slice B, D3): cache-first revocation

`getActive` (`trade-sessions/src/index.ts:384-393`) reads Redis first. The
routes use it for admission (`trade.ts:1266`), the pre-POST re-check
(`trade.ts:1537`, `trade.ts:2620`) and the post-submit audit decision
(`trade.ts:1661`, `trade.ts:2837`). The routes supply Redis (`trade.ts:331-332`).
`revokeSession` deletes the key after its transaction
(`index.ts:455-457`). A post-commit `writeRedis` of an earlier active snapshot
(`reserveSpend` at `index.ts:497-499`, `releaseSpend` at `index.ts:550-551`)
can land after that delete, and a failed delete is swallowed
(`index.ts:609-611`). Then:

- the pre-POST re-check passes and a submission starts after revoke
  (`staleCacheSubmitReachableTest`);
- the post-submit re-check passes and no `submitted-after-revoke` audit is
  written for a fill after revoke.

Bound: the stale entry is treated as inactive once it expires, because
`refreshExpiry` checks `expiresAt` (`index.ts:572-583`), and the Redis TTL is
the remaining session lifetime (`index.ts:595-607`). New spend is still
refused by the SQL fence and `reserveSpend` (`index.ts:476-535`), so T1 does
not break the cap or conservation. Model: `cacheStale`, `staleCacheWrite`,
`observedLive`. Replay: a real `TradeSessionManager` with an in-memory Redis,
and the adapter re-writes the manager's own last active snapshot after revoke.
Mutant `trading_stale_cache_authoritative` (SQL-only reads) is killed.
Planned fix: `trading_settlement_planned.qnt` `submitStart` reads SQL;
`staleCacheRejectTest` and `inv` conjunct `submitsAfterRevoke == 0` with
`staleCacheWrite` enabled.

### FINDING T2 (code bug, separate settlement follow-up): late direct rejection after reconcile

While a direct call is outstanding, its `submitting` row can go stale and be
claimed by reconcile (`trade-recovery.ts:172-206`, a lease of 30 s at
`trade-recovery.ts:13`, entered from `trade.ts:1148-1204` and
`trade.ts:2431-2473`). Reconcile writes `submitted` and keeps the spend. If
the direct call then returns a definitive rejection, the route calls
`releaseSpend` first (`trade.ts:1620-1625`; Polymarket `trade.ts:2778-2788`,
and not-attempted `trade.ts:2721-2726`) and only then runs its token CAS
(`trade.ts:1633-1639`, `trade-recovery.ts:120-146`). The CAS misses and the
release is not rolled back. The row says `submitted` with no reservation, so
the ledger under-counts by the notional and a later order can exceed the true
daily exposure. `lateRejectionAfterReconcileReachableTest` reaches it;
replay reproduces it on PGLite (`venue:late_rejected`, `lateReleased`).
Planned fix: release only in the same transaction as the owning token CAS
(`lateRejectionRejectTest`). This is **not** the D5 lookup CAS: the separate
rejection settlement transaction in the design reference is absent on develop.

Correction for T6/T9: before slice C the late accepted route threw
`TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED` after its audit decision, and a
late throw **did** complete idempotency with 502 despite losing its CAS.
Both HTTP outcomes are fixed for Hyperliquid below. The earlier audit
and late-rejection effects are unchanged.

### FINDING T3 (observation): stale snapshot rewrites revoked as expired

`refreshExpiry` on a cached active snapshot whose `expiresAt` has passed
updates the SQL status to `expired` unconditionally by id
(`index.ts:572-580`), which can overwrite `revoked`. `revokedAt` and
`revokedBy` survive. No spend or submission effect. The replay therefore
treats `revokedAt` as the revocation fact. Fold it into D4 (#968 slice B).

### Venue outcome mapping (r1 P2, Hyperliquid normalizer pin)

`venue-hyperliquid/src/index.ts` at 5da98315: `postExchange` throws on non-2xx
(`index.ts:1178-1189`), which gives `thrown`. `submitOrder` does not call
`throwIfExchangeRejected` (`index.ts:1206-1216`). `normalizeOrderResult`
(`index.ts:1653-1673`) maps `statuses[0].error` to `rejected`, `filled` and
`resting` to those names, and any other body to its `status` string, so a
bare HTTP 200 `{status:"err"}` is `err`. The route releases only on `rejected`
(`trade.ts:1620`), so bare err is checkpointed `submitted` and keeps its
spend. Replay now feeds raw `/exchange` bodies through the real `submitOrder`
over a stub transport. Mutant `trading_bare_err_rejected` is killed.
Polymarket classification (`trade.ts:2721`, `trade.ts:2778-2781`) is not
replayed from raw responses.

### Admission boundary (r1 P2)

`reserve` is split into `admit` (route admission before the fence) and
`fence` (`withActiveSubmissionFence` plus `reserveSpend`). Replay drives the
Hyperliquid admission through the real `evaluateTradeOrder`
(`policy-engine/src/trade-order.ts:165`, called at `trade.ts:1308`) on the
cache-first `getActive` snapshot (`trade.ts:1266`). Boundary: the Hyperliquid
builder-perp leverage clamp, the preliminary market-order check
(`trade.ts:1356`) and price sizing (`trade.ts:1370-1381`) are fixed (leverage
1, given notional). Polymarket admission (`checkActiveOrder` to
`checkOrderAllowed` with a token and condition, `trade.ts:2238`,
`trade.ts:2324`, `index.ts:401-429`) is not replayed. It shares the fence,
reservation, journal and release calls replayed here.

### Planned module (r1 P2, contradictory evidence)

`trading_settlement_planned.qnt` now fixes whether the venue received the
order at submit (`venueSaw`). A sighting is monotone. An ordinary lookup miss
is inconclusive (design T15) and never proof. `proveNotSent` requires no
sighting and that the venue did not see the order.
`contradictoryEvidenceRejectTest` covers both orders: sighted then a proof
attempt, and a proof attempt on an order the venue received. Neither
releases. `inv` adds evidence consistency (`proven_absent` implies not seen,
`sighted` implies seen).

### Decisions

- **Q8, D3b REQUIRED in #968.** After D5 lands (slice C), slice B must ship D3
  (both venues' revocation checks read SQL) and D3b (both checkpoint owners,
  the direct route and reconcile, record the after-revoke obligation in the
  checkpoint transaction, with deduplicated audit delivery). The live ghost
  `reconciledAfterRevoke` then moves into `inv`, and a missing-reconcile-audit
  mutant is added.
- **Follow-up, `rootDir`.** `packages/invariants/tsconfig.json` keeps
  `rootDir: ".."` for this slice, because the adapter imports
  `plugin-trading/src/routes/trade-recovery.ts` by relative path. When package
  changes are in scope, move to a private `@stwd/plugin-trading` recovery
  subpath export with an explicit workspace dependency, and restore
  `rootDir: "src"`.

### Mutants (adapter-side substitutions, not production edits)

Killed against the full corpus: `trading_ignore_revoke`,
`trading_release_leak`, `trading_unknown_releases_spend`,
`trading_missing_pre_submit_recheck`, `trading_missing_post_submit_recheck`,
`trading_fence_ignores_expiry`, `trading_fill_after_revoke_unaudited`,
`trading_late_result_dropped`, `trading_stale_cache_authoritative` and
`trading_bare_err_rejected`. The contradictory-evidence release has no live
code to mutate (the planned module has no adapter). Its rejection is the
`contradictoryEvidenceRejectTest` witness plus the planned `inv`.

## Trade settlement: v6-1 fixed at transport boundary (#765 slice A)

Pin: `last_checked_sha` moves from 5da98315 to eb9687f198 for both trading
specs. `git diff 5da98315 eb9687f198` is empty for all six covered files; the
slice A commit changes `venue-hyperliquid/src/index.ts`,
`plugin-trading/src/routes/trade.ts` and
`plugin-trading/src/routes/trade-recovery.ts` together with both spec headers.

### What changed in code (design D1, D1b)

- `normalizeOrderResult` (venue-hyperliquid) is exported and classifies by
  allow-list into an explicit `OrderResult.kind`:

  | Raw HTTP 200 `/exchange` body | `kind` | `status` |
  | --- | --- | --- |
  | `{status:"ok",response:{type:"order",data:{statuses:[{error:"<non-empty>"}]}}}` | `rejected` | `rejected` |
  | same, `statuses:[{filled:{oid:<int>,...}}]` | `accepted` | `filled` |
  | same, `statuses:[{resting:{oid:<int>}}]` | `accepted` | `resting` |
  | same, a single status carrying more than one of `error`/`filled`/`resting` (contradictory), or a blank `error` | `unknown` | `unknown` |
  | `{status:"err",response:...}` with no statuses | `unknown` | `err` |
  | `statuses:[{}]`, `[]`, more than one status, unlisted string statuses, filled/resting with no integer oid, wrong `response.type`, non-object body | `unknown` | `unknown` |

  A non-2xx response still throws in `postExchange` (unchanged).
- The Hyperliquid order route switches three ways on `kind`: `accepted` takes
  the submitted checkpoint, `rejected` releases and audits
  `trade.order.canceled`, and anything else (including a thrown call) takes
  the ambiguous checkpoint: 502, reservation held, no `trade.order.submitted`,
  so the audit drain has nothing to deliver.
- `hyperliquidOrderStatusEvidence` (trade-recovery) requires
  `typeof cloid === "string"` and a case-normalized match with the row's
  client identity. A missing, `null` or different `cloid` returns null and the
  row stays ambiguous. The client identity is used as the reported order id
  only when the venue gives no oid (display only). The replay route uses it, so
  only proven acceptance of this order advances `ambiguous`/`submitting` to
  `submitted`. A rejected lookup is not settled on this branch (that needs the
  settlement transaction from the #765 sweeper branch); the row stays held.

### Model and replay

- `trading_session_policy.qnt`: `bareErr` and the new `okEmpty` are unknown
  outcomes (`isUnknown`), handled like `thrown`: `ambiguous`, spend held, no
  audit. `isAccepted` is `filled` or `resting` only. The outcome
  `submitted_bare_err` is gone. Witnesses: `bareErrAmbiguousReachableTest`
  (bare err and ok-empty are ambiguous; a later reconcile can still prove
  acceptance) replaces `bareErrSubmittedReachableTest`;
  `bareErrNotSettledRejectTest` shows a bare err is neither released nor
  checkpointed submitted. `okEmpty` is sampled by `step` and `orderStep`; the kill-switch
  schedules (`inFlightStep`, `expiryStep`, `gapStep`) sample
  `KILL_SWITCH_VENUE_KINDS` (every kind except `okEmpty`, which is
  model-identical to `bareErr`) so their seeded coverage of in-flight revoke
  and expiry outcomes is unchanged.
- `trading-session-adapter.ts` feeds the raw `okEmpty` body through the real
  `submitOrder` and classifies on `kind`, so the replay observes the
  normalizer's classification rather than re-deriving it from `status`.
  Mutants: `trading_bare_err_rejected` (bare err released as a rejection) is
  kept; `trading_unknown_result_accepted` (the pre-D1 behavior, every
  non-rejected result accepted) is new. Both must be killed.
- `trading_settlement_planned.qnt` is unaffected in substance: its D1
  transition already matched the shipped behavior. Its header records this
  with a `drift_reviewed:` line.
- Contradictory statuses (for example `{error, filled}`) are not a separate
  model kind: behaviorally they are one more unknown body, identical to
  `okEmpty`, and adding a venue kind would only reshuffle seeded traces. They
  are covered by the `normalizeOrderResult` table test and a route test
  (502, ambiguous, spend held, no canceled or submitted audit), not by replay.
- The cloid identity check (D1b) sits on the lookup side, which the model
  abstracts as `reconcile` (the adapter replays the journal CAS, not the
  lookup parser). It is covered by unit and route tests, not by replay.

### Finding map

- v6-1 (HTTP 200 `{status:"err"}` treated as accepted): FIXED here.
- v3 residual (missing or null lookup `cloid` accepted as evidence): FIXED here
  (D1b).
- FINDING T1, T2, T3: unchanged, owned by slices B and C.

### Venue response shapes (design risk note)

The order fixtures above follow the documented `/exchange` order response
already used by this package's tests. Whether Hyperliquid echoes `cloid` in
`orderStatus` for open, filled, canceled and rejected orders could not be
confirmed offline: no recorded venue response in this repository carries a
`cloid` field, and the testnet integration test does not query `orderStatus`.
Until a recorded testnet response confirms it, an order state that omits
`cloid` stays ambiguous with its spend held (fail-safe, operator follow-up).

## Trade settlement: v6-3 and I12 fixed (#765 slice C)

Both trading specs pin the reviewed parent `e22a53dcd8`. The live model
retains slice A's classification, including ambiguous bare `err`. The planned
model already treats reconciliation as atomic and abstracts HTTP and leases.

- **D5 (v6-3)**: `checkpointReconciledTradeResult` now checks state and lease,
  rotates the token and publishes the result and envelope in one UPDATE.
  The Hyperliquid winner uses its returned token for the submitted audit.
  Under READ COMMITTED a second UPDATE rechecks the predicate after the
  lock wait. T13b reads the committed envelope, not the pre-lookup snapshot.
- **D7 (I12 and I9b for T6/T9)**: T4 stamps `claimedAt` and `submitStartedAt`
  together. A live lease blocks reconciliation (409 Retry-After if unresolved).
  After expiry a late throw, unknown result or acceptance that loses the CAS
  reads the terminal envelope or returns 409 without completing idempotency.
  The transport test checks the exchange timeout against the 30 s lease.
- `trading_session_policy.qnt` models time by an `aged` choice at reconcile.
  A live refusal leaves the row eligible for later expiry; an ambiguous row
  releases its lease. `lastCas` records the loser response and store effect.
  `stableCas` applies under both `inv` and `invCurrentCode`. Witnesses:
  `leaseAndLateThrowReachableTest`, `lateAcceptedAfterReconcileReachableTest`
  and `staleLoserRejectTest`. `revokeRaceStep` keeps both checkpoint orders
  covered after an in-flight revoke, independently of random lease choices.
- Replay ages the insert before T4, runs two lookup CAS calls in linearized
  order on PGLite, reads the real loser envelope and probes the in-memory
  idempotency store. `trading_non_atomic_checkpoint` exposes a committed
  claim before publishing; `trading_loser_stores_502` completes the losing
  claim. The mounted `trade-reconcile-cas.real-pg.test.ts` covers what the
  sequential replay cannot: two PostgreSQL UPDATEs blocked on the row,
  two identical 200 bodies, one checkpoint and one signed submitted audit.

Scope: the journal primitives are shared. HTTP loser handling here is for
Hyperliquid T6/T9/T13b, not Polymarket or T7. T1/T3 and the missing
reconciliation after-revoke audit remain for slice B. T2 is still reachable
and replayed; this slice does not make rejection release transactional.

## Trade settlement: Polymarket loser parity (#765, after slice C)

The Polymarket order route shares the slice C journal primitives and now
shares the loser handling too. Both trading specs keep the pin `e22a53dcd8`.

- **T13b**: a lost `checkpointReconciledTradeResult` re-reads the row and
  returns its terminal envelope, or 409 Retry-After. The pre-lookup ambiguous
  snapshot is no longer echoed. Lookup failure stays evidence-only; the CAS
  and the loser read run outside that catch.
- **T6/T9**: a late throw or acceptance that loses the token CAS reads the
  stored terminal envelope, or returns 409 Retry-After. It no longer stores a
  502 or throws `TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED`. The loser writes
  nothing to idempotency, audit or webhook.
- **Lease**: clob-client posts orders through axios with no timeout and no
  retry. `submitSignedOrder` now bounds the caller's wait at
  `POLYMARKET_POST_ORDER_TIMEOUT_MS` (10 s), below the 30 s lease. The bound
  does not cancel signing or the request, which may still land, so a timeout
  is an ambiguous post error (reservation held), not a pre-submit failure.
  10 s is a margin choice, not a measured latency bound.
- **T6 audit order**: the late-throw path checkpoints `ambiguous` first. Only
  the CAS winner writes its `trade.order.canceled` (`submit-status-unknown`)
  diagnostic; a loser writes no audit that could contradict a submitted order.
  The T8 after-revoke audit is shared with Hyperliquid and left for slice B.
- **Lookup evidence**: `polymarketOrderStatusEvidence` admits a `getOrder`
  body only when it is a plain object, carries no error, its `id` equals the
  journal's signed-order hash and its status is `LIVE` or `MATCHED`. Error
  bodies, missing or different ids and any other status leave the row
  ambiguous with spend held, mirroring the Hyperliquid cloid check.

- **Journal identity**: `orderIdentity` previously called hash methods that
  clob-client's own `OrderBuilder` does not have, so every real order failed
  before the journal existed. It now hashes the signed order with
  order-utils' `ExchangeOrderBuilder` under the exchange clob-client signed
  for (`getContractConfig(137)`, `negRiskExchange` when the order was built
  with `negRisk`, else `exchange`). This is the EIP-712 digest the exchange's
  `hashOrder` computes and the CLOB reports as the order `id`. Real-SDK
  fixtures for both exchanges check it against an independent viem digest
  and the signature's recovered signer; a route test checks the journal id
  equals the digest of the POSTed order.

Neither spec models Polymarket and replay does not run its route or adapter.
This is fixed and covered by `trade-polymarket-loser.real-pg.test.ts`, not by
replay. T7 late rejection and slice B items are unchanged.

## Spend recovery model at b182a534

Specs for #967 / #701 (non-Solana spend recovery), re-derived at develop
`b182a534` (#985, S3 core) after review r1 and corrected after review
r2: lifecycle fidelity (S3) and rollback identity (S7). Design modeled:
`docs/design/701-spend-recovery-state-machine.md` on develop; `ffffd4a5`
differs only in the section 4 run label. The design's file:line citations
describe the parked `8a999a9a`. Citations below are at `b182a534` except
for lifecycle and replacement, which include the locked-row failure guards.
All covered blobs match `a15d1d2d` at the original pin; only `routes/vault.ts`
differs here. Both spend specs retain the develop pin. The current model and
replay include that diff; the planned T5/T6 commands are unchanged.

### Scope

`quint/spend_recovery.qnt` covers ONE direct `/sign` EVM broadcast row with
the local signer and no venue. Out of scope, stated as producer gaps:
`/actions/transfer`, `/approve`, intents (`routes/intents.ts:648-669`,
`:778-807` debit Redis fire-and-forget with no event id, outside the
envelope), external custody (`vault.ts` `onPreparedBroadcast`) and Solana. The
planned module is the target for all of them; Q9 asks whether #967 brings the
intent producers under T2.

### Current vs planned split

- `spend_recovery.qnt`: CURRENT behavior, live ITF replay
  (`src/replay/spend-recovery-adapter.ts`). `inv` holds on `step` and
  `raceStep`. `gapStep` adds the divergences S1/S5 (latent), S2, S3 and S7
  and is checked against `invCurrentCode` by `check:quint`. `driftStep` is
  the subset the mounted handlers really exhibit (S2, S3, S7, no latent
  S1/S5 ordering) and `readmitStep` its S7 / lifecycle-ordering subset; both
  are checked against `invCurrentCode` and replayed live.
- `spend_attempt.qnt`: live Option B T1-T5 writer and S1 legacy relabel guard. ITF drives the actual CAS and conflict read on PGlite
  and compares the outcome, stale/evidence reason and persisted rows, including
  two contenders and a prepared neighbor. Only the winning T2 grants dispatch.
  Twenty-eight mutants perturb the transaction link guard, version, tenant, phase, charge timing, lease expiry,
  conflict handling, live uniqueness, provenance, drop, release, the legacy
  binding guard, legacy drop leaving an abandoned mint bindable, global key scope, early/foreign/duplicate ACK, charge loss or post-ACK cancel,
  and for T5 shallow or foreign-hash receipts, a settled flip, a duplicate
  rewrite, charge loss, nonce release, global receipt key scope and the
  duplicate check's block height or block hash alone. The phase and
  charge mutants also hit the migration shape constraint. Real Postgres
  checks lock waits and RLS separately. Admission provides the lease,
  reservation and trusted preparer evidence; no allocator RPC, legacy
  sponsorship, approval, accounting drain or handoff is implemented.
  Blocker 2 closed (0137): a partial unique index fences active (tenant,
  wallet, chain, nonce) claims. Global wallet/chain ownership prevents a
  second tenant namespace. `allocateSpendAttemptNonce` shares the allocator's
  RPC-before-transaction, serialization, gap and counter logic. It locks an
  admitted attempt, mints `attempt_id` at insert or reclaim and never upserts
  over a legacy slot. Legacy allocations have NULL provenance. Upgrade all
  allocator writers before wiring. Unlinked T1 and T3 lock tenant, attempt, then
  inflight. Linked T1 also locks agent and transaction before attempt (0140). T1 provisionally sets `bound`; the FK requires both that state
  and `attempt_id = nonce_owner` (0133 pins the latter to the attempt ID).
  Savepoint rollback undoes rejected changes. `nonce_taken` returns the
  live winner; `nonce_unavailable` returns the caller's row for a missing,
  dropped, legacy or foreign allocation or a vanished winner. T3 nulls the
  tuple to detach the FK before marking only its own slot `dropped` in the
  same transaction. Neither T2 nor T4 releases it. Replay calls the real allocator
  for initial allocation and gap reuse with a stub pending nonce. It probes
  drop and gap eligibility via SQL, not the RPC provider. No existing signing path
  writes `bound`. The migration rejects unbacked live fixtures; no legacy
  inference. RLS relations, policies and table-level app grants are unchanged.
  Approval reuse, the events ACK or mined outcome owe (Q2), escalation (Q7)
  and replacement lineage (Q8) remain deferred.
  0138 retains all four old shapes and adds version 3 with a distinct
  provider actor allowed. The adapter attests positive acceptance of bytes
  handed off for signed_hash (the sole lineage member). This is trusted
  evidence, not proof from T2 or an RPC implementation. T4 locks tenant
  then attempt. One UPDATE stores key, provider, actor and observation time
  under existing RLS and grants. Only reuse within a tenant and provider
  returns `ack_taken` (caller row only). B's key cannot block A. Provider
  labels (64 bytes) and opaque event IDs (256 bytes) allow short names and
  digest-based IDs while keeping the composite index below btree limits.
  Oversize returns `evidence`. Wrong dispatch hash returns `hash_unknown`.
  Exact key/provider/hash retries return `already_acknowledged` with the
  winner; other stale requests remain `stale`. No charge change, permit or success event. At 0138 a trigger
  froze acknowledged rows against updates, and later transitions had to
  relax trigger and CHECK while preserving evidence; 0139 did so for T5.
  `already_acknowledged` applies only while the row is still acknowledged.
  T6 must allow increments past the acknowledged version pin of 3.
  The writer keeps its independent source-phase fence for that transition.
  0139 makes T5 live for signed_hash only. Every writer copies its command
  (and T5 its receipt) synchronously on entry and never re-reads caller
  objects; malformed or blank tenant, attempt, actor or lineage text is
  refused before SQL, and rejected numbers are never bound: T5 classifies
  them as `evidence` against the locked row. `reconcileReceipt` locks tenant
  then attempt and settles dispatch_committed or acknowledged as confirmed or
  reverted in one CAS when the receipt matches the hash and its depth meets
  `requiredDepth`. It stores a receipt event key unique per tenant (B's key
  cannot block A), block number and hash, depth, status and DB observation
  time. Reasons: `stale`, `hash_unknown`, `insufficient_depth`, `evidence`
  (malformed before SQL; blank, oversized or depth below 1 in the CAS),
  `receipt_conflict` (different receipt on a settled row, or a key used by
  another attempt in the tenant) and `already_reconciled` (same key, block
  height and hash, recognized status, outcome and lineage hash; depth may
  grow) with the winner. Replay varies block height and hash independently. The CHECK pins settled
  versions to 3 (from dispatch) or 4 (via ACK); T6 must relax them. The
  trigger, replaced in place, still freezes ACK fields, lets a T5 settle
  change only phase, version, last_actor (now the reconciler; the ACK actor is
  not retained) and receipt fields, and freezes
  settled rows (`spend_attempt_settled_immutable`). A settled nonce (mined success or EVM revert) was
  consumed on chain: the binding stays `bound`, legacy helpers refuse it and
  allocator reclaim cannot reach it. Tenant deletion still refuses settled
  attempts until Q2 says what they owe. Once routed, one settled spend makes
  both deletion paths refuse forever; admission wiring first needs an
  operator escalation path and an audited Q2 discharge or retention
  condition, never a slot release or guard bypass. T5 emits or discharges no
  accounting, sponsorship, audit, webhook or success event and does not
  escalate (Q7). The receipt poller is not wired.
  S1 (0140): optional T1 agent/transaction pair, no backfill. A composite
  FK to agents binds tenant, another to transactions binds agent; one
  immutable link per transaction. Admission cannot link. Linked T1 locks tenant (class 3),
  agent FOR KEY SHARE (7), transaction FOR UPDATE (8), then attempt (9)
  and inflight. Taking the agent lock explicitly before the transaction
  avoids the agent FK's late KEY SHARE inverting agent deletion's 7 -> 8. It checks tenant, agent,
  chain, signed hash and absence of an existing link (`tx_mismatch` on
  conflict). No other attempt locks are taken. The legacy writer locks
  **only** the transaction (class 8), then reads the link without locking
  the attempt (class 9). At READ COMMITTED the
  second statement sees a T1 that won during the wait. Conversely T1 sees
  the new hash if replacement won. Both routes hold the lock through CAS.
  `/replace` and lifecycle `transaction.replaced` return 409
  `SPEND_ATTEMPT_LINKED` before accounting, audit or writes, including
  settled rows. A different hash supplied on broadcast or funds events
  cannot bypass this guard. This deliberate scope extension fits Q8-a
  without foreclosing Q8-b via T6. S6 (lineage) and any external-custody
  slice must revisit it, especially for provider-normalized first hashes.
  T3 releases the nonce, not the link: no handoff
  means there is no broadcast to replace. The existing tenant-delete
  guards still apply independently to attempts and legacy transactions.
  Once T1 links an attempt, single-agent deletion returns 409
  `blocked_by_spend_attempt` before revocation in every linked phase,
  including cancelled and settled. Signed-artifact retirement terminalizes
  the transaction but does not release the link or unblock agent deletion.
  Only a permitted tenant deletion can remove the link today. Agent-level
  release is an open S6 question alongside Q2/Q7, not a current operation.
  Failed transaction retention skips linked evidence.
  Replay drives the shared guard and an abstract legacy hash update, not
  the routes or their lock order. `spend-attempt-deletion.real-pg.test.ts`
  owns both HTTP guards and lock-order parity, including T1 races with
  replacement and agent deletion. Removing T1's transaction lock fails
  the replacement-first race. No producer,
  T6 lineage (Q8) or Q2 obligations are wired by S1.
  The platform tenant-delete blocker is closed. The ordinary route and the
  personal lifecycle function (0136) fence FK admission with the tenant lock
  and lock non-cancelled attempts in ID order `FOR UPDATE`, including admitted
  rows that could still be prepared. Prepared, dispatch_committed, acknowledged,
  confirmed and reverted block deletion; only admitted and cancelled can cascade. Real Postgres route and
  restricted-role tests cover deletion, outside the T1-T5 replay boundary.
  Route wiring must preserve deletion's lock order: tenant parent (at least
  `FOR KEY SHARE`) before attempt rows (class 9). A writer that locks an
  attempt first and then inserts or locks another tenant child can deadlock
  with deletion and must retry the aborted transaction. This is fail-safe:
  a rolled-back `prepare` never handed off bytes.
  Legacy helper wiring prerequisite closed: confirm and drop lock the
  inflight row before deciding, without acquiring an attempt lock. They
  throw `EvmNonceAttemptBoundError` for `bound`, not FK violation 23503.
  The stale-counter upsert checks the locked conflict row and throws the
  same error, rolling back the counter. Absent a reclaimable gap, a stale
  counter on a bound nonce blocks legacy allocation for that wallet and
  chain until the binding resolves or the pending nonce passes it. This is
  intentional fail-closed behavior: do not skip the nonce. B1 can retain
  a `dispatch_committed` or `acknowledged` binding forever if the transaction never mines.
  Escalate to manual operator reconciliation (Q7). Settled bindings are permanent.
  Gap recovery locks dropped candidates as defense in depth; cooperating
  reclaimers already serialize under the advisory lock.
  `reconcileHostedWalletNonce` reports `attempt_bound` for any non-null
  `attempt_id`, even before T1. It never confirms, drops or offers to
  replace such a mint. Pending inspection is a plain advisory read, not
  permission to sign; future RBF wiring must recheck ownership under lock.
  Explicit confirm/drop can still abandon an unbound allocation. ITF drives
  both bound refusals and pre-T1 confirmation separately from raw FK probes.
  If confirmation deletes the allocation first, T1 returns `nonce_unavailable`;
  if T1 binds first, confirmation refuses. Restricted-role Postgres tests
  observe both waits, reallocation and binding after abandonment, and a
  stale counter upsert waiting on T1. The helpers avoid an inflight-first
  FK probe against T3 on bound rows. Old or direct SQL writers still can
  deadlock (40P01); retry aborted T3 from fresh state, never hand off.
  Now covered: ITF replays legacy drop of an unbound mint (dropped, provenance cleared, T1 `nonce_unavailable`) and restricted-role Postgres asserts the pre-T1 reconcile refusal plus confirm/drop abandonment.
  Migration ordering: the parked #765 recovery sweeper carries
  `0133_trade_order_recovery_audit_sweep_idx` (collides with the merged
  `0133_spend_attempts`), `0134_trade_order_recovery_audit_identity` and
  `0135_trade_order_recovery_audit_insert_fence`. On resumption, renumber
  and append all three after the deployed journal tip with strictly increasing
  `when` values above `1787601600000`. Drizzle uses only the greatest recorded
  `created_at`, so it would silently skip earlier timestamps on databases at
  `0140`; `migrate.ts` rejects missing entries below that cutoff.
- `spend_recovery_planned.qnt`: TARGET Option B T6, successor ACK (Q8) and T5 over a replaced lineage, model-only. Retains
  an abstract T1-T4 prefix for integrated schedules, not writer parity.
  Checked on `step`, `progressStep` and `--init=initAny` (samples the
  unsupported adapter).

### Transaction visibility (r1 R1)

`/vault/*` runs under tenantAuth (`app.ts:217`), which runs the handler inside
one tenant RLS transaction (`context.ts:968-995`, `tenant-rls-context.ts`)
and binds `getDb()` to it (`db/client.ts:1151-1156`). The `/sign` anchor
insert (`routes/vault.ts:3242`), the checkpoint upsert
(`vault.ts:1549-1630`, called through the same handle at `vault.ts:2912`) and
the route's terminal writes (`routes/vault.ts:3333-3376`, `:3478-3501`) are
request-private until the request commits, and the RPC
(`local-evm-broadcast.ts:69`) runs inside that transaction. The route's
`completeNonSolanaAccountingEffects` (`routes/vault.ts:3393`) reads the
private row, so Redis is debited before commit and is not rolled back.

The model separates `priv` (the open request's view) from `row` (committed).
Other writers (poller, `/replace`, `/lifecycle`, accounting from another
request) only read and write `row`. The poller runs per tenant in its own
transaction (`tenant-job.ts`, `transaction-receipt-poller.ts:648`); each of its
writes and each `/replace` or `/lifecycle` write is modeled as one committed
step.

Replay boundary for this: the adapter keeps the request-private row in memory
and writes it only on `commit`, or for the duration of the in-request
accounting call (then deletes it again). This emulates the tenant request
transaction; it is not the real tenantAuth wrapper. PGLite has one connection,
so a real open request transaction would block the other writers.

A commit with no in-request completion abstracts a pre-debit accounting
outage (the 503 at `routes/vault.ts:3395`), not the normal success path. This
emulation is observationally faithful for the serialized modeled steps with no
intervening reader; it is not SQL isolation or crash proof.

### Attempt identity and rollback (r2 finding 2)

Every admission mints a fresh transaction id (`routes/vault.ts:3134`,
`crypto.randomUUID()`), and the accounting event key is `vault:<txId>`
(`vault-accounting-effects.ts:38`, `:51`). A rollback removes the anchor and
also the execution-authorization nonce behind the idempotency lookup
(`routes/vault.ts:2818-2854`; minted and consumed on the request handle,
`execution-authorization.ts:160-163`, `:196-213`, `:227-243`). Nothing of the
attempt is left in PostgreSQL, so the same request can be admitted again and
gets a NEW id.

The model therefore discards the row identity on rollback. `txId` counts
admissions. `redisCharges`, `redisMarker`, `sent`, `minedHash` belong to the
current id only and are cleared by a rollback. What survives a rollback is
outside PostgreSQL and is kept as a ledger with no row: `lostSent` (ids whose
bytes were handed to the RPC) and `orphanDebits` (ids whose Redis debit and
marker remain). `rolledBack` records the ids a rollback write discarded. No
invariant refers to a row surviving a rollback: `sentRowDurable` is
`lostSent == Set()`, `debitHasRow` is `orphanDebits == Set()`, and
`freshIdentity` (never exempted) says a rolled-back id is never live again
and an admission starts with no Redis or chain evidence. Bound: at most 3
admissions per trace.

The adapter mints a fresh id and fresh signed bytes per admission, never
rolls back the fake Redis, and compares per rolled-back id whether its bytes
reached the RPC and whether its spend marker exists with the model's ledger.
The `/sign` admission is emulated, so the fresh id is the adapter's; the
citation above is the evidence that production does the same.

### /lifecycle relabels (r2 finding 1)

Handler order after the S3 fix, modeled as `operatorRelabel` /
`operatorRelabelBlocked` and replayed on the real handler:

1. Read the locked row and refuse a consumed claim (`routes/vault.ts:7062-7064`).
   For failure events, reject signed origin first (`:7075-7089`), including
   the stamp from `/replace` on a signed row (`:7546-7549`).
2. Refuse failure on any `confirmed` row (`:7095-7100`), then a conflicting
   supplied hash (`:7101-7103`). Both return 409 before accounting, audit
   or mutation. `failureRefusalInert` checks the row and charge ghosts;
   replay compares the specific refusal and checks no audit was appended.
   Hash 0 omits the input; 1 and 2 select original and replacement hashes
   on failures with a known stored hash. The three failure event names
   share a guard; replay uses `transaction.failed` and route tests cover all.
3. Complete mandatory accounting (`:7105-7114`) for `broadcast`, `confirmed`
   and `outcome_unknown`. A pending envelope is completed and Redis debited
   (or the marker hits). A false return is a 503 with no relabel.
4. Accept confirmation only from `broadcast` (`:7129-7134`). This 409 comes
   AFTER step 3, so a refused confirmation can still complete accounting.
5. Authorize and write under the status/hash CAS (`:7265-7316`).

`relabelAccounted` excludes a pending envelope on a successful relabel;
legacy rows without an envelope can still lack a debit (S2). A confirmed
row cannot be flipped to failed, even with a pending envelope. There is
no lifecycle exemption from `casMonotonic`.

The old S1/S5 witnesses assumed the checkpoint was visible to other writers
during the RPC. At this sha it is not, so neither is a demonstrated `/sign`
race. They stay as latent divergences behind an explicit
`independentCheckpoint` precondition (a producer that commits its checkpoint
in an independent unit, as `withIndependentAuthenticatedTenantDatabase` does
for Monero at `routes/vault.ts:8942`).

### Per-file classification (covered_files)

| File | Classification |
|---|---|
| `packages/api/src/services/vault-accounting-effects.ts` | Modeled and replayed: stage (:30), complete (:67, claim :100-120, spend/aggregation :132-154, fault :143, release :178). Legacy rows return true with no charge (:89). Permissive posture with no Redis completes without a debit (:132-135); not modeled (Redis is configured in the model). |
| `packages/api/src/routes/vault.ts` | Modeled: fresh id per admission (:3134), /sign anchor (:3242), terminal writes (:3333-3376, :3478-3501), accounting in request (:3393), catch (:3545-3556), replay (:2861), /lifecycle (locked preflight and failure guards :7062-7103, completion :7105-7114, confirmation source guard :7129-7134, broadcasted stages from the live row :7206, relabels :7215/:7227, replaced :7234, live write :7294-7316, completion after :7331), /replace (:7424, live locked row and origin stamp :7534-7550). Replayed via the router: /replace from broadcast and from signed, /lifecycle `transaction.broadcasted`, `transaction.failed`, `transaction.confirmed`. /sign writes are emulated (see visibility). |
| `packages/vault/src/vault.ts` | Modeled: `recordSignedTransaction` upsert by id with no status predicate (:1549-1630); local broadcast lifecycle (:2880-2960). |
| `packages/vault/src/local-evm-broadcast.ts` | Replayed: the real `executeLocalEvmBroadcast` with an instrumented RPC (checkpoint completion and bytes sampled at callback entry, handoffs counted after the gate, typed error). |
| `packages/api/src/services/transaction-receipt-poller.ts` | Replayed: cursor (:498), no receipt (:524), hash binding (:539), depth (:563), promote (:570), live merge and status/hash CAS (`transitionPolledRow`, :259-287). |
| `packages/redis/src/spend-tracker.ts` | Modeled: SET NX marker (:118-128), 32-day TTL (:49), occurrence-time buckets. Reached through the real `recordSpend` call; the Lua is not executed. |
| `packages/redis/src/aggregation-tracker.ts` | Modeled as the second write (:122-136, :154). Reached through the real call; the Lua is not executed. |
| `packages/api/src/middleware/redis-enforcement.ts` | `recordVaultSpend` (:224-295): zero value returns without a debit, no client plus configured Redis throws, oracle-down uses the conservative floor. Replayed with a positive native value only. |
| `packages/api/src/middleware/redis.ts` | `recordAgentSpend` (:486-508) forwards event id and occurrence time. Replayed. |
| `packages/api/src/services/context.ts` | Stats `HELD` set (:951); request transaction (:968-995). |
| `packages/api/src/services/tenant-job.ts`, `packages/api/src/app.ts`, `packages/db/src/client.ts`, `packages/db/src/tenant-rls-context.ts` | Transaction and visibility boundaries above. |
| `packages/api/src/services/execution-authorization.ts` | Idempotency across attempts (r2 R6): the nonce is minted and consumed on the request handle (:160-163, :196-213, :227-243), so a rollback removes replay protection. Modeled as the fresh id on readmission; not replayed. |

### Invariants

Current (`inv`): `noDoubleCharge` (per transaction id); `chargeEligible` (a
charge in this step was against an accountable row with the envelope, checked
at debit time); `noReopenWithoutProof`; `ackNeverMined`; `chargeIdentity`;
`casMonotonic` (per committed write, status/envelope/hash never move
backwards); `sentRowDurable` (no handed-off bytes without a row);
`debitHasRow` (no Redis debit without a row); `relabelAccounted` (an operator
relabel never leaves a pending envelope); `freshIdentity` (a rolled-back id
is never live again; an admission starts with no Redis or chain evidence).

`invCurrentCode` is `inv` minus the named exemptions only. Both are the same
predicate `invWith(...)`; `inv` passes false for every exemption switch.
`noDoubleCharge`, `chargeEligible`, `relabelAccounted`, `failureRefusalInert`
and `freshIdentity` have no exemption.

| Exemption | Allows | Bounded by |
|---|---|---|
| `s1s5Exempt` | `casMonotonic` | Only the request's own late commit, writing exactly its private row with the prepared hash. |
| `s2Exempt` | `chargeIdentity` | Only the lineage started by the replacement from signed (`s2Lineage`, set by that write alone and cleared by a late commit or any unsupported write), while the row is still accountable with no envelope, the replacement hash and the signed-origin stamp. |
| `s3FailExempt` | `noReopenWithoutProof` | Only `failed` released by the operator label, never on a signed-origin row, never with a pending envelope. |
| `s3ConfirmExempt` | `ackNeverMined` | Only `confirmed` written by the operator relabel and unchanged since, never with a pending envelope. |
| `s7Exempt` | `sentRowDurable`, `debitHasRow` | Only ledger entries for ids that a rollback write discarded (`lostSent` and `orphanDebits` within `rolledBack`). |

After r2 the S3 exemption covers the evidence-free status only. Accounting
is no longer part of the divergence: the relabel completes it first.

`exemptionsLoadBearingTest` shows that each divergence state violates
`invCurrentCode` once its exemption is removed (`invNoS*Exempt`, including
both S7 shapes). `unrelatedViolationStillFailsRejectTest` applies each forged
write to the divergence state itself (the `init` calls only separate the
scenarios): a forged release and a forged regression on the S2 state; the S2
shape written by a non-replacement writer (`forgeUnstaged`, monotone, fails
only because the exemption is bound to the lineage); an ineligible debit on
the S3 failed state; a forged release of the S3 confirmed state; on the S7
state a debit with no row under an id no rollback discarded, and a
readmission that reuses the rolled-back id.

Planned (`inv`): the same properties in Option B terms, plus
`dispatchOwnership` (Steward hands off at most once, only the hash bound at
T2, only by the T2 owner; a replacement never grants a Steward send). The
owner clause uses independent evidence: `handoffActor` records who handed
off and must equal `dispatchOwner`; `foreignHandoffViolatesOwnershipRejectTest`
bypasses the guard and violates `inv`. T1 is guard-level only, under the
assumption of a single allocator reservation that matches the attempt
(`spend_recovery_planned.qnt` header): a mismatched reservation, a foreign
nonce owner or a caller-supplied nonce cannot be represented, so nothing is
proven about them. No production equivalence is claimed for planned code.
Also
`escalationNotRelease` and `onlySupportedDispatch`. `casMonotonic` is
`version == casCount` with each applied command carrying the version it
replaced. A losing command stutters; the real loser must re-read the winner,
which a stutter only approximates.

### Production findings (ordinary rows), severity per r1 and r2

| ID | Severity | Status after lifecycle guards | Evidence |
|---|---|---|---|
| S1 | P1 latent | Present; no demonstrated mounted-route race | The terminal writes (`routes/vault.ts:3333-3376`, `:3478-3501`) and the `recordSignedTransaction` upsert (`vault.ts:1549-1630`) match id/agent only. This only matters if the checkpoint is committed independently, which direct `/sign` does not do at this sha. Witness `s1LateCommitGapTest`. |
| S2 | P1 | Present | `/replace` (`:7424`, live write `:7534-7550`) and lifecycle `transaction.replaced` (`:7234`) promote `signed` to `broadcast` without staging an envelope. The worker treats the row as legacy and skips the debit (`vault-accounting-effects.ts:89`); the DB stats still count it. The later mandatory completion in `/lifecycle` passes such a row without a debit too. Witness `s2ReplaceSignedGapTest`; replayed. |
| S3 | P1 | Present: receipt-free statuses | `/lifecycle` can still write `failed` (`routes/vault.ts:7227-7233`) or `confirmed` (`:7215-7226`) without a receipt. `failed` drops DB eligibility while the Redis charge stays. Mandatory completion (`:7105-7114`) does not prove settlement. Witnesses `s3OperatorFailGapTest`, `s3OperatorConfirmGapTest`; rejections `signedOriginFailureRejectTest`, `relabelCompletionOrderRejectTest`. |
| S3 flip | P1 | Fixed | Failure on `confirmed` or with a conflicting stored hash returns 409 (`routes/vault.ts:7095-7103`) before accounting, audit or write. Witnesses `s3OperatorFlipConfirmedRejectTest`, `s3FailureHashConflictRejectTest`; live replay requires poller-confirmed refusal and a conflict on an accountable pending envelope. |
| S4 | n/a | Fixed on develop | `/replace` derives the payload from the live locked row (`:7534-7550`), lifecycle merges into the live row (`:7294-7302`), the poller merges live (`transaction-receipt-poller.ts:238`). Removed from `gapStep`; `casMonotonic` covers it in `inv`. |
| S5 | P2 latent | Present (rebuild); no demonstrated mounted-route race | The terminal writes rebuild the payload instead of merging (`:3345`, `:3486`). Same precondition as S1. Witness `s5LateCompleteResetGapTest`. |
| S6 | P2 | Present (liveness) | On **unlinked** rows `/replace` and `transaction.replaced` still overwrite `txHash` with an unchecked caller value. The status/hash CAS is not chain evidence and the poller follows only the current hash. If the predecessor mines, the CAS loses and no later poll reconciles it; the row stays `broadcast` (DB-held within the stats window). `racedPoll` hooks the replacement at the receipt client's head read: a CAS-unit approximation of the production window between the candidate SELECT (:630) and the CAS, or before the next poll. Witness `s6RacedPollStuckGapTest`. |
| S7 | P1, confirmed reachable (r2) | Present | Ordinary local no-venue `/sign` runs entirely inside the tenant request transaction (`app.ts:217,344`, `context.ts:968-995`, `tenant-rls-context.ts:133-138,187-188`): the fresh anchor (`routes/vault.ts:3221-3271`), checkpoint and send (`vault.ts:2484-2529`, `:2912-2970`, `local-evm-broadcast.ts:58-89`), the terminal write and the in-request completion (`:3333-3398`, `:3478-3517`). The completion awaits the Redis spend and aggregation BEFORE finishing the DB claim (`vault-accounting-effects.ts:131-170`), and Redis is not enlisted in the PostgreSQL transaction. Failure window: the RPC accepts, the Redis debit succeeds, then the process or DB session dies before PostgreSQL receives COMMIT. PostgreSQL aborts; the submission can survive on chain; the anchor and the idempotency record (`:2818-2854`, `execution-authorization.ts:160-163,196-213,227-243`) are gone; the Redis debit stays for its window. A retry is admitted under a fresh id (`:3134`), sends again and is charged again. An earlier crash (after handoff, before the spend) leaves neither row nor debit. Bounds: an ordinary caught exception or HTTP 500 does not imply rollback; a lost COMMIT acknowledgment alone is ambiguous; this is loss of reconciliation and potential duplicate execution, not proof that a second transfer always lands. No mounted crash test; replay emulates the request transaction. Witnesses `s7RollbackAfterSendGapTest`, `s7RollbackInFlightGapTest`, `s7OrphanDebitUnsentGapTest`, `s7ReadmitFreshIdentityGapTest` (rollback, readmission under a fresh id, both charged, orphan debit visible). Fix direction: Q10. |

### Replay boundary

- Real code: accounting effects (stage, complete, fault hook);
  `recordVaultSpend` -> `recordAgentSpend` -> `recordSpend` and
  `recordAggregationEvent` through the real Upstash adapter;
  `executeLocalEvmBroadcast`; the receipt poller; the `/replace` handler
  (from broadcast and from signed) and the `/lifecycle` handler
  (`transaction.broadcasted`, `transaction.failed`, `transaction.confirmed`,
  including signed-origin, confirmed, hash-conflict and confirmation-source
  409s and the 503 under the injected after-spend fault).
- Emulated: the `/sign` request transaction (see visibility), its fresh id
  per admission, its rollback, and its row writes, with the real payload
  builder replaced by the equivalent `{type, broadcast}`
  (`routes/vault.ts:785-802` with no optional fields).
- Send ordering (r2 finding 4): the broadcast callback samples checkpoint
  completion and the bytes at ENTRY, before it waits for the model's handoff
  gate; handoffs are counted after the gate, so a refused RPC is one entry
  and no handoff. The checkpoint callback completes only after a real
  asynchronous boundary, so an unawaited checkpoint is seen as incomplete.
  Entries must equal completed checkpoints; handoffs must equal the model's
  `send` steps.
- Redis stand-in (r1 R7): the fake does not execute Lua. It checks that each
  script keeps its `SET ... 'NX'` marker, separates spend (`HINCRBY`, 4 keys)
  from aggregation (`ZADD`), and that every marker is
  `spend:<agent>:event:vault:<txId>` / `agg:<agent>:event:vault:<txId>`. It
  counts increments for each separately. It does NOT verify bucket keys, units,
  EX/PX values, timestamps or expiry. Markers never expire. The no-double-charge
  claim is therefore bounded to: positive native value, Redis configured,
  marker live (32 days, `spend-tracker.ts:49`). After the marker expires, a
  re-drive would increment the original occurrence-time buckets again.
- Per-step oracle: row and private-row parity (including the signed-origin
  stamp), the id count and distinctness, the rollback ledger (`rolledBack`,
  `lostSent`, `orphanDebits`), live-id and total Redis debits, the event key
  of every Redis call in the step, inflight, RPC entry/handoff/order/bytes,
  the typed `ExternalBroadcastOutcomeUnknownError` for lost and refused, nonce
  release only before the checkpoint, and an independent verdict per step
  (route status codes, `completeNonSolanaAccountingEffects` return value,
  poller summary) mapped from the model's `lastOutcome`. Route status checks
  stay active in mutant runs.
- Corpus, seed `0x5157`: 30 `step` + 30 `raceStep` traces of 20 steps
  (simulated against `inv`), 60 `driftStep` + 40 `readmitStep` traces of 25
  steps (simulated against `invCurrentCode`). 39 required outcomes, with lost
  and refused required separately, including the derived
  `readmitted_after_orphan`, `charged_again_after_orphan`,
  `refused_poll_confirmed` and `refused_pending_hash_conflict`.
- Gate cache caveat (r2 R6): `scripts/gate.ts` cache globs do not list every
  replayed api/vault/redis/db source of this spec. Run the gate with no cache
  when judging this model.

Mutants (all killed by `REPLAY_MUTANT=1`). Each is an adapter-side substitution
at one production seam; together they show that replay observes these
behaviors, not that production code was mutated:

| Mutant | Seam | Killed by |
|---|---|---|
| `spend_replay_double_charge` | After a fault release, the retry uses a re-derived event id (state untouched) | `redisCharges` parity |
| `spend_release_on_ambiguous` | Poller fails an `outcome_unknown` row with no receipt | `row.status` parity |
| `spend_ack_as_final` | Accepted terminal write says `confirmed` | `priv.status` parity |
| `spend_skip_cas` | Receipt finalize drops its status/hash CAS | `row.status` parity on `racedPoll` |
| `spend_double_send` | The bytes are handed off twice for one send | RPC handoff count |
| `spend_send_before_checkpoint` | Orchestration starts `lifecycle.broadcast(bytes)` before awaiting the checkpoint and awaits it afterwards (the real callbacks, reordered) | Checkpoint completion at callback entry |
| `spend_unawaited_checkpoint` | Orchestration does not await the checkpoint | Checkpoint completion at callback entry |
| `spend_readmit_reuses_identity` | Readmission after a rollback reuses the rolled-back id and bytes | Distinct ids per admission (and the orphan ledger) |
| `spend_relabel_skips_completion` | The relabel writes the status without the mandatory completion | `row.env` parity |
| `spend_relabel_ignores_signed_origin` | A refused signed-origin failure relabel is written anyway | `row.status` parity |
| `spend_relabel_ignores_confirmed` | Write through the confirmed-row refusal | `row.status` parity |
| `spend_relabel_ignores_hash` | Overwrite the stored hash despite the conflict | `row.hash` parity |

### What the #967 implementation must do

- Route every writer through versioned T1-T6 with an expected version and
  owner: closes S1 and S5, and keeps S4 closed.
- S7 (Q10): commit the T2 dispatch record in an independent unit before
  handoff, so a request rollback after send cannot lose the anchor or the
  idempotency record; or move the Redis debit after the commit behind an
  outbox, so a rollback cannot leave a debit with no row. Mint the charge
  identity at T2 for every producer (S2).
- Remove the evidence-free relabels from `/lifecycle`, or make them operator
  reconciliation records that never free capacity or finalize (remaining S3).
- T6 appends to the lineage only with verified successor evidence and never
  mints a send permit. T5 matches any lineage hash (S6).
- Move each planned transition into the live model and replay in the same
  PR; keep the current properties at least as strong.

### Open questions for #967

- Q1/Q7: who releases an aged `dispatch_committed` row, and on what proof?
- Q2: on a revert the model keeps the conservative charge. Which sponsor,
  audit and webhook events are owed, under which key?
- Q3: legacy rows without an envelope are never charged by the worker.
- Q5: which custody providers prove no send after a rejected callback?
- Q8: the isolated `t4SuccessorAck` records a successor ACK without moving
  the phase. Confirm or replace.
- Q9: intent transfer and send-calls debit Redis fire-and-forget with no
  event id. Bring them under T2 in #967?
- Q10 (S7, confirmed reachable P1): choose the fix. (a) Commit the T2
  dispatch record in an independent unit before handoff while the route
  still runs inside tenantAuth; the B2/B3 slices must name that unit. Or
  (b) move the Redis debit after the PostgreSQL commit with an outbox.

## Auth factor recovery at a311a00e (pre-ADR)

### CURRENT surface map

`auth.ts` and `user.ts` below are in `packages/api/src/routes/`. Assume an
active member, a tenant allowing these methods, no mandatory SSO and valid,
unexpired inputs. The email service can read every link and code and withhold
mail. A usable ordinary user session counts as takeover, not necessarily access
to MFA-gated operations (transaction and message signing require recent MFA
unless separately authorized by `signerAuth`, `user.ts:5713,6181`).

| Flow | Proof, result and notice |
| --- | --- |
| Email login | Send at `auth.ts:9689-9776`; link and sign-in code converge at `auth.ts:9921-9936,9980-10005,4572-4610`. The callback redirects with an exchange code or fails on MFA (`auth.ts:9813-9860`); polling is status only (`auth.ts:10009-10049`). The shared issuer stamps enrollment freshness, challenges TOTP first, else SMS, else returns access + refresh even with a passkey (`auth.ts:3563,3793-3883`). |
| Separate email OTP | Send/verify yields a five-minute grant, not a session (`auth.ts:1688-1701,10060-10191`). First WebAuthn registration needs the grant, new or pending bare identity and tenant/RP intent; locked recheck and atomic marker consumption, not an existing-account reset (`auth.ts:1795-1814,9029-9100,9251-9268,9315-9341,9359-9403`). |
| Enrollment | Session path checks both phases. Fresh MFA or fresh passkey auth suffices; fresh primary login alone suffices only without any TOTP, SMS or passkey (`auth.ts:3372-3393`; `packages/auth/src/tenant-switch.ts:4-60`, own timestamps aged 0 through 5 minutes inclusive). Passkey registration checks the new credential and goes through the shared issuer, without revoking prior sessions or a dedicated add notice (`auth.ts:9147,9289,9315-9341,9421-9472`). TOTP requires the pending secret's code, returns recovery codes; SMS requires new phone OTP. Both revoke sessions and dispatch tenant webhooks, not user mail (`auth.ts:1100-1109,7571-7700,7996-8146`). |
| Passkey login and step-up | RP-bound assertion then same issuer, including TOTP if enabled (`auth.ts:9483-9519,9582-9633,9663-9678`). Primary login is not an MFA timestamp. With a session, passkey assertion, TOTP, unused recovery code or configured SMS proof can mint a new recent-MFA pair (`auth.ts:3746-3791,7830-7892,8279-8325,8328-8540`). Email is not step-up. |
| Recovery | Five-minute TOTP login challenge + TOTP or a single-use offline recovery code mints recent MFA, not factor removal (`auth.ts:3563,7715-7827`). Regeneration requires session + stored TOTP and sends a recovery setup webhook (`auth.ts:7906-7971`). No email-only reset or delay path. Wallet restore is separate (`user.ts:5106-5108`). |
| Removal | Session + current TOTP or SMS management OTP disables that factor, revokes sessions and emits a tenant webhook (`auth.ts:8542-8692`). Passkey unlink needs recent MFA (five minutes) and another login method; emits an unlink webhook (`user.ts:1134-1139,3809-3855,3900-3947,3987`). No guaranteed independent owner notice or user email on these changes. |
| Session use | Bearer verification (`auth.ts:7196-7210`), logout and refresh rotation (`auth.ts:8695-8750,8786-8870`) are distinct from new factor proof. Tenant webhook calls (`auth.ts:7689,7965,8140,8618,8687`; `user.ts:3987`) do not require owner delivery; neither do audit records. |

Single-use assumptions: successful link and sign-in code redemption consume
one shared challenge; enrollment OTP uses a separate challenge
(`packages/auth/src/email.ts:1046-1050,1152-1161,1215-1231`). Offline codes
skip used entries and require a successful mark-used operation
(`packages/auth/src/recovery-codes.ts:141-169`; `auth.ts:7764-7783`).

### Other paths at this revision (outside the transition relation)

The session invariant covers only issuance in the modeled flows, not every
issuer in the API. The following boundaries matter when interpreting F1:

- **Device and downstream delegation:** an active same-tenant session can
  approve a pending device request without recent MFA. Redemption produces
  another access/refresh pair with device provenance (`auth.ts:7218-7228,
  7303-7353,7372-7385,7488-7500`). A session can also request an identity
  assertion when configured (`auth.ts:7520-7552`) or authorize an OIDC
  relying party (`packages/api/src/routes/oidc-provider.ts:256-279,288-355,
  413-502,541-544`, email maps to OTP). The latter requires client, redirect,
  client tenant binding and PKCE checks. These are uses of existing authority, not new factor
  evidence. Device polling, multiple devices and downstream token audiences
  are outside the single-session-per-actor abstraction.
- **Guest promotion and repeat upgrade:** guest creation issues a separate
  limited session (`auth.ts:10263-10340`). Upgrade needs a session and a
  tenant-bound magic link (`auth.ts:10434-10481`). Promotion rejects an email
  belonging to another user, preserves the guest ID and directly issues a
  pair (`auth.ts:10515-10561`). The already-full-user branch also bypasses
  the shared issuer, but only for the session's own user and matching email
  (`auth.ts:10483-10512`). It extends existing authority without granting
  recent MFA or enrollment freshness. Not a separate email-only takeover
  finding; guest lifecycle and session renewal are outside this model.
- **Account linking:** wallet, OAuth, phone, Telegram and Farcaster linking
  require recent MFA (`user.ts:2792,2978,3124,3194,3389,3438,3560,3587,
  3686,3714`). The mail-only actor lacks that proof. Only passkey unlink,
  not general account management, is in the model.
- **Other primaries:** SIWE/SIWS, Telegram, Farcaster, SMS and WhatsApp
  reach the shared issuer (`auth.ts:6982,7161,5483,5626,6531,6711`), as do
  JWT/OIDC (`auth.ts:5760,6103,4332`), SAML (`auth.ts:5205,4466`) and OAuth
  (`auth.ts:10938,11420,11653`). Mail delivery alone supplies none of those
  external proofs. SAML JIT and OAuth can match by email (`auth.ts:4406-4417,
  11475-11485,11527-11531`); control of the identity provider as well as
  mail is a different trust boundary. Test accounts are excluded; production
  token exchange requires explicit opt-in (`auth.ts:6230-6245,6307,6354`).

No admin impersonation route or email-change endpoint was found in the API
route inventory at this revision. API keys, agent tokens and enrollment grants
are not user sessions (`auth.ts:3324-3370` requires a verified bearer session
with user ID); service principals are out of scope.

### CURRENT findings under the delivery-provider threat model

- **P1 F1: email still grants a session on a passkey-only account.**
  `auth.ts:4599-4609,3829-3883` has no passkey challenge on this path.
  Also, adding a first passkey does not retire an already issued email
  session (`auth.ts:9421-9472,7196-7210`). Impact extends beyond reads to
  device-code approval and downstream OIDC authorization as mapped above.
  TOTP/SMS challenge paths and privileged step-up are not exempt.
- **P1 F2: silent first factor via session.** With no durable factor, email sign-in
  freshness can authorize enrollment of a new device or authenticator
  (`auth.ts:3384-3393,7640-7700,8081-8146,9289-9341`; `tenant-switch.ts:41-60`).
  The new credential proves possession by the enrollee, not the prior owner.
  **P1 also applies to linked-identity users** with a real email on file:
  `hasAnyDurableFactor` counts only TOTP, SMS and passkeys (`auth.ts:3372-3382`),
  not wallet or OAuth proofs. The model projects these accounts to `emailOnly`
  for enrollment purposes. TOTP enrollment revokes the owner's sessions
  (`auth.ts:7666-7672`); subsequent SIWE and OAuth logins also face the new
  TOTP challenge (`auth.ts:6982,11653,3829-3848`), risking lockout. Whether
  linked identities should count as prior proof is an ADR decision.
  An optional tenant webhook is insufficient as owner notification.
- **P2 F2: silent first passkey via enrollment grant.** A new or pending
  bare identity lacks independent notice (`auth.ts:9359-9403,9455-9472`).
  This is a signup race, not displacement of a prior credential: the bare
  check excludes existing verified identities and factors (`auth.ts:1795-1814`).

### Model boundary and checks

`auth_factor_recovery.qnt` checks PLANNED `step` against `inv`. This is a
candidate safety envelope pending the auth ADR, not a product decision:
email alone cannot mint, the bare-account passkey ceremony requires independent
confirmation and an unsuppressible owner notice, and there is no delayed
reset. The model takes the strong-proof branch of the downgrade rule only.
A future delay alternative must model elapsed time and actual independent
notice before allowing removal. Recovery codes are offline bearer proofs,
not delivered by the email provider.

CURRENT `stepCurrentCode` checks `invCurrentCode`: only `f1PasskeyEmailSession`
relaxes `noEmailOnlyTakeover`, and only `f2SilentBootstrap` relaxes
`noSilentFactorAdd` and `noHostileEnrollment`. A notice alone cannot authorize
first enrollment by the email provider. Neither relaxes `noRecoveryDowngrade` or
`sessionsOnlyViaModeledPaths`. The F1 and F2 witnesses require `inv` to fail;
`unearnedSessionRejectTest` and `retainedAfterTotpRejectTest` require unrelated
failures to remain visible even with the respective exemption active.

This is a serialized slice, not a concurrency or cryptographic proof. It tracks
one account and RP, up to two passkeys, TOTP (no SMS), one offline code, and
one session per actor. It ends at a hostile first enrollment rather than treating
the newly acquired credential as email-only authority. It abstracts verified
WebAuthn and OTP checks, successful revocation, and the post-login use of a
bearer; it does not simulate refresh rotation, other identity providers,
linked accounts, policy changes or wallet restore. Live ITF replay and handler
mutant checks are follow-ups: drive the real delivery, challenge, WebAuthn,
recovery store and session handlers together. Existing replay gates do not
exercise this spec.

CI must run `bun scripts/check-formal-vacuity.ts --pr-range "${BASE_SHA}..${MERGE_SHA}"`
with full history. The full audit alone does not replace this pre-merge check;
a shallow checkout cannot certify the PR range.

## Slice 3b covered drift on b182a534 (no re-pin)

`onchain_protected_signer`, `policy_approval_lifecycle`, `spend_recovery` and
`spend_recovery_planned` keep `last_checked_sha: b182a534`. All four cover
`packages/api/src/routes/vault.ts`, which slice 3b changes in one commit, the
one that makes busy Solana recovery webhook claims retryable. That same commit
adds a `drift_reviewed` header line to all four specs, so the PR guard and the
full audit see the claim made where the change is.

Changed covered lines (`routes/vault.ts` relative to `b182a534`):

- the `../services/webhook-dispatch` import also takes
  `WebhookConfigBusyError` (about line 171);
- `completeSolanaRecoveryEffects`, in its catch block, after the existing
  guarded release of the Solana recovery token: `if (error instanceof
  WebhookConfigBusyError) return false;` (about line 12299).

Signer and policy models: the change is limited to the Solana post-sign
recovery effects path. It runs after signing, does not touch the EVM quorum
vote, claim, permit handoff, consumption, finalization or the `genericWrite`
refusal on a consumed claim, and it grants no new authority to sign. The
claim token is released before the return, and the caller maps `false` to the
existing retryable 409. It does not touch digest binding, current-policy
evaluation or single-use execution. All other covered files of these two
specs are byte-identical to `b182a534`, including `protected-claim-owned.ts`,
`protected-claim-core.ts` and the policy engine.

Spend models: `completeSolanaRecoveryEffects` is reached only through
`tryCompleteSolanaRecoveryEffects` on the Solana native execution branch
(`solanaNativeExecutionToken`) and from `/reconcile-solana`. The modeled
non-Solana `/sign` row takes the `completeNonSolanaAccountingEffects` branch
of the same `if`, and neither `/lifecycle`, `/replace` nor
`vault-accounting-effects.ts` reaches the changed lines. Solana producers are
out of scope for both spend specs. The typed import adds no behavior.

Both spend specs also cover `services/transaction-receipt-poller.ts` and
`spend_recovery` covers `db/tenant-rls-context.ts`; slice 3b changes those in
other commits. That drift is recorded in "Slice 3b poller and tenant-context
drift for the spend models" below.

Evidence: slice 3b review round 1 found the covered paths of the signer and
policy specs differ only at those two `routes/vault.ts` sites, and review
round 2 found all of them unchanged by its delta. `check:quint`,
`REPLAY_MUTANT=0` parity and `REPLAY_MUTANT=1` (all mutants killed) pass on
this code.

## Slice 3b poller and tenant-context drift for the spend models

`spend_recovery` and `spend_recovery_planned` cover
`services/transaction-receipt-poller.ts`, and `spend_recovery` also covers
`db/tenant-rls-context.ts`. Slice 3b changes both. Every commit that does
also updates a `drift_reviewed_s3b_poller` header line in the affected spend
specs. `last_checked_sha` stays `b182a534`.

What changed in the poller: the batch runs as one short selection and cursor
unit (`SKIP LOCKED`, id tie-breaker, a cursor that never moves backwards),
then one short audited unit per row with the RPC outside any transaction.
Each row unit writes the guarded row first, then the webhook delivery intent
(class 9), then the audit (class 10). Still-pending reminders are decided on
the locked live row. Unusable webhook secrets are skipped and configs are
never rewritten. Outbox and escalation payloads bind `receiptHash` to the
row hash.

What did not change, and what the model replays: the per-write status/hash
CAS in `transitionPolledRow`, the live JSONB merge of `lifecyclePolling`, the
held-to-settled reservation flip, exact-hash receipt binding, the depth check
and the promotion of shallow `outcome_unknown` rows. `spend_recovery` models
each poller write as one committed step on `row`, which the per-row units now
match more closely than the old single batch transaction did.

One observable difference: when `/replace` wins the race, the old batch
counted the lost CAS as `confirmed` or `reverted` in its summary. The per-row
poller reports it as `skipped`, because the guarded UPDATE matched no row and
nothing was finalized. A row unit that throws is also counted as `skipped`,
so the summary alone is not evidence of a lost CAS. The replay adapter's
`racedPoll` therefore observes the poller's existing test seam for the
replayed row and reports `poll_cas_lost` only when the batch checked one row
and skipped it, the row unit reached `transition-audited` (it ran to
completion) and no `row-failed` was reported. A failed unit is reported as
`racedPoll:row-failed` and diverges from the model. The replacement now
commits after the selection and cursor unit has committed and before the
per-row transition unit, at the receipt client's head read. The new mutant
`spend_unit_fail_as_cas_lost` makes the row unit throw after the replacement
committed. It is killed by the verdict check: the model says `poll_cas_lost`,
the code says `racedPoll:row-failed`. State parity still checks the row.

`tenant-rls-context.ts` gains `deferUntilTenantTransactionsEnd`. A task runs
only after the outermost tenant unit of its async context ends, and is
dropped if the registering unit rolls back. Transaction visibility is
unchanged: the request is still one tenant RLS transaction with `getDb()`
bound to it. The only user is the deferred webhook fan-out, which runs after
commit and touches no `transactions` row.

`REPLAY_MUTANT=0` parity holds for all adapters, including `spend_recovery`
(160 traces), and `REPLAY_MUTANT=1` kills every mutant, including
`spend_unit_fail_as_cas_lost`.

## Slice 3b deferred send ownership (no re-pin)

After slice 3b review round 1, the deferred webhook fan-out renews its exact
processing claim before each send and skips the send when the retry worker
owns or has finished the row (`services/webhook-dispatch.ts`). Neither that
file nor `packages/webhooks` is a `covered_files` entry of any spec. The
receipt poller comment now states its per-unit lock order. The poller is
covered by `spend_recovery` and `spend_recovery_planned`, and that
comment-only change is reviewed in both spend headers (see the poller drift
section above). The `b182a534` pins on all four specs and the covered drift
recorded above are unchanged. The restricted-role
quorum-claim suite grows to 42 cases with the two lost-claim schedules.

Slice 3b review round 2 found that the renewal read the time
before its row-lock wait. It now locks the delivery row first, then judges
expiry and sets the new lease from `clock_timestamp()`, and declines a lease
without a safety margin on return. The file is still not covered by any
spec, so the `b182a534` pins stand. The quorum-claim suite now has 43 cases,
adding a renewal held behind a row lock past its lease.

## S3 failed-relabel guard on b182a534 (no re-pin)

`packages/api/src/routes/vault.ts:7058-7079,7091-7104` uses the locked row for
lifecycle preflight, shares the failure predicate and moves hash parsing up
from old line 7142. After claim ownership and signed-origin checks, generic
failures now reject confirmed rows and conflicting hashes before accounting.
`onchain_protected_signer` models only
pending generic writes and refusal after consumption, not ordinary settlement;
its quorum, claim and permit transitions are unchanged. No policy evaluation,
approval or authorization consumption in `policy_approval_lifecycle` changes.
Both pins remain `b182a534`.

## MFA exhaustion codes on 6b49abf9 (response shape only)

`packages/api/src/routes/auth.ts` adds a `mfaExhausted` helper and uses it at
the eleven existing attempt-limit 429 returns (SMS/WhatsApp verify, TOTP and
SMS login completion, step-up, recovery-code regeneration, SMS/TOTP unenroll).
Each response gains a machine-readable `code` (`mfa_challenge_exhausted` or
`mfa_code_attempts_exhausted`); status, message, attempt budgets, claim-first
ordering and challenge deletion are unchanged. Neither
`auth_factor_recovery` nor `auth_session_tenant_switch` models HTTP error
bodies or attempt limits, so both transition relations are unaffected. Both
pins move to `6b49abf9`, the base this diff was reviewed against.

## Phone link exhaustion code on ac56bf1b (response shape only)

Re-verified 2026-12-13. `packages/api/src/routes/user.ts` adds the existing
`mfa_code_attempts_exhausted` code to the 429 returned by
`/user/me/accounts/phone/{sms,whatsapp}/verify` when `claimSmsVerifyAttempt` refuses the
per-phone link-purpose budget, matching `/auth/sms/verify`. Status, message,
attempt budget, purpose scoping and claim-first ordering are unchanged, and
`auth.ts` is not touched. Neither `auth_factor_recovery` nor
`auth_session_tenant_switch` models phone linking, HTTP error bodies or attempt
limits, so both transition relations are unaffected. Typecheck, tests and the
configured `check:quint` runs pass for both. Both pins move from `6b49abf9` to
`ac56bf1b`, the base this diff was reviewed against.
After rebasing onto `62553e3b` (#1002, which had already moved the
`auth_session_tenant_switch` pin to `ac56bf1b`), that pin moves to `62553e3b`;
`auth_factor_recovery` stays at `ac56bf1b`.
After merging `bda3ad14` (#1005 anchored identity JWT `iat`/`exp` to one
second in `packages/auth/src/jwt.ts`; #1006/#1007 do not touch covered files),
`auth_session_tenant_switch` moves to `bda3ad14`. The model's `tick` is an abstract
window step and does not model token clock reads, so no transition changes.

## Trade recovery lease clock at 62553e3b (#765 D7)

`trade-recovery.ts` uses database time for T4, T13 and audit effect leases,
including both expiry predicates. `trading_session_policy` distinguishes live
from expired leases but does not model clock sources; `trading_settlement_planned`
abstracts away leases entirely. No transition changes. Replay ages rows against
the database clock; the real PostgreSQL route test covers application skew.
## Delegation chains attenuation at c6f3745d (#955)

`delegation_chains_attenuation.qnt` models hierarchical delegation grants:
attenuated child creation, use (budget reservation, settle, release),
cascading revocation and expiry, in two tenants with up to four grants and
three execution refs. It is model-first: production code is unchanged, and
the two CURRENT gaps below are recorded as findings, not fixed.

### Surface map

| Concern | Code |
| --- | --- |
| Attenuation lattice | `assertAttenuatedScope` (`packages/shared/src/delegation.ts:202-264`): parent `canDelegate`, depth `parent.depth + 1` bounded by parent `maxDepth` and `MAX_DELEGATION_DEPTH = 8` (`delegation.ts:22`), child `maxDepth` in `[depth, parent.maxDepth]`, operations and resources subset, hosts and chains optional subset (absent parent = unrestricted, `delegation.ts:192-196`), expiry `<=` parent (unbounded child of a bounded parent rejected), budget `<=` parent (unbounded under bounded rejected). |
| Chain validation | `assertValidDelegationChain` (`delegation.ts:271-314`): length bound, cycle set, same tenant, same root, depth equals position, `revoked` before `expired`, expiry `<= now` is expired (`delegation.ts:296-305`), parent links and root. `walkDelegationChain` (`delegation.ts:321-344`) is the bounded cycle-safe walk. |
| Budget | `assertChainBudgetHeadroom` (`delegation.ts:407-422`): `spent + reserved + amount <= limit` on every bounded ancestor. `resolveEffectiveFromChain` (`delegation.ts:365-401`): approval OR, quorum MAX, earliest expiry, minimum headroom. |
| Create | `createDelegationGrant` (`packages/api/src/services/delegation-chains.ts:276-384`): root path validates `maxDepth`; child path locks the parent chain (`delegation-chains.ts:327`, `lockChain` at `delegation-chains.ts:227-237` over `lockGrants` ascending id `FOR UPDATE`, `delegation-chains.ts:210-224`), revalidates it, runs the route hook, inherits an omitted expiry (`delegation-chains.ts:334`), attenuates, inserts with `grantorId = actor.actorId` and `grantorType = actor.actorType` (`delegation-chains.ts:353-354`). |
| Use | `reserveDelegationBudget` (`delegation-chains.ts:442-513`): lock chain (`:458`), idempotent replay or `conflict` on `(tenant, executionRef)` (`:471-479`) BEFORE chain revalidation, then revalidate, headroom (`:487`), increment every chain counter (`adjustChainBudget`, `:243-268`), store `ancestorGrantIds` and an expiry equal to the earliest chain expiry. `finishReservation` (`:515-600`): lock grants then the reservation row, idempotent on the same outcome, `settled` refused once the reservation expiry passed (`:561`); no chain revalidation. |
| Revoke | `revokeDelegationGrant` (`delegation-chains.ts:623-737`): unlocked root-tree id read (`:638-648`), lock that set (`:649`), descendant BFS over the locked rows, revoke active ones (`:673-677`), release every `reserved` reservation on a revoked grant (`:690-726`). |
| Routes | `principal` (`packages/api/src/routes/delegations.ts:46-73`): API key acts as `actorId "api-key"` (`:62`), owner/admin sessions as their user id, agent tokens as the agent id. Agents cannot mint roots (`:108`); create, settle, release and reserve require the agent to hold the parent or leaf (`:125,159,177,265`); revoke allows the agent grantor (`grantorType` `agent`, since 0132) or an active holder of a strict ancestor (`:217-241`). Mounted behind `tenantAuth` (`packages/api/src/app.ts:288-289,373`). |
| Schema | `packages/db/drizzle/0129_delegation_chains.sql`: depth and root checks (`:35-44`), same-tenant composite parent FK (`:51-54`), unique `(tenant_id, execution_ref)` (`:74-75`), tenant RLS policies and RLS enabled (`:80-91`). |
| Concurrency | `withTenantAuditedTransactionOnDb` takes the per-tenant audit advisory lock first unless `deferChainLock` (`packages/db/src/audit-chain.ts:553,583`). Production calls the default (lock first). The race test runs both modes (`delegation-chains-race.real-pg.test.ts:54-79`). |

### Model structure

- `serialStep` / `invSerialCurrent`: the production schedule. Every
  mutation holds the tenant advisory lock for its whole transaction, so each
  action is atomic.
- `stepCurrentCode` / `invCurrentCode`: adds the row-locks-only schedule.
  `revokeBegin` is the unlocked tree read, `revokeCommit` locks and cascades
  over that snapshot. Other actions may commit in between.
- `step` / `inv` (PLANNED): reservations name the operation they authorize
  and it must be in the leaf scope; `revokeCommit` rediscovers the tree
  under lock.
- `raceStep` and `useStep` are CURRENT schedules that seed replay coverage
  (race window and use path); both are simulated against `invCurrentCode`.

Scaling: per-grant `maxDepth` is picked from 0..2, so the system ceiling 8
never binds with four grants (covered by `delegation.test.ts`). Resources and
hosts are fixed; operations carry the subset lattice. Approval obligations
(`resolveEffectiveFromChain`) are not modeled: no use path in the service
enforces them (O2).

### Invariants

- `noAmplification`: every live child has a live parent, operations subset,
  budget and expiry `<=` (unbounded only under unbounded), `maxDepth <=`,
  parent `canDelegate`, same root.
- `chainBound`: `depth <= maxDepth <= 8`, root iff depth 0 iff self-rooted,
  depth is parent depth + 1, the chain is acyclic with exactly `depth + 1`
  links to its root, and every link was minted by a tenant principal or the
  parent's holder; roots only by a tenant principal.
- `revocationCascades`: a grant under a revoked ancestor is revoked, and no
  `reserved` reservation sits on a chain containing a revoked grant.
- `useRequiresLiveChain`: a successful child creation, reservation or settle
  committed on a state in which the used grant's whole chain was live (same
  tenant, unrevoked, unexpired, rooted).
- `tenantIsolation`: chains and reservations are single-tenant, execution
  refs are tenant-scoped, every success is in the caller's tenant.
- `budgetConserved`: per grant, `reserved` and `spent` equal the sum of
  reserved and settled holds whose chain contains it, and stay within a
  bounded limit (the sibling overdraw race).
- `useWithinScope`: a created child's operations and a reservation's
  operation are inside the exercising grant's scope.

### CURRENT findings

- **P2 D1: a reservation is not bound to an operation.**
  `reserveDelegationBudget` takes amount, `executionRef` and expiry only
  (`delegation-chains.ts:442-452`); `resourceScope` is never consulted at
  use. A holder of a `sign`-only grant reserves budget the caller can spend
  on any operation; scope is enforced only at child creation. Exemption
  `d1ReserveScopeUnchecked` exempts exactly an in-budget reservation on a
  live chain whose intended operation is outside the leaf scope. Load-bearing
  witness `d1ScopeReachableTest` (fails `inv`, passes `invCurrentCode`, and
  the PLANNED reserve returns `scope_widened`).
- **P2 D2: row-locks-only revoke misses a child created in its window.**
  The tree read at `delegation-chains.ts:638-648` is unlocked and never
  repeated after `lockGrants` (`:649`). A child committed between the two
  (its creator locks only its own ancestor chain, `:327`) is outside the
  locked set: it stays `active` under a revoked ancestor, a hold it took
  stays `reserved`, and that hold can still be settled because
  `finishReservation` does not revalidate the chain (`:515-600`). New
  reservations on it still fail (`ancestor_revoked`), since reserve
  revalidates. Latent: production takes the tenant advisory lock first
  (`audit-chain.ts:583`), which serializes the whole revoke. The real-PG
  race test claims row-locks-only is sufficient but races only reserve vs
  revoke (`delegation-chains-race.real-pg.test.ts` case d), not create vs
  revoke. Exemptions are judged on the current state. `d2StaleCascade`:
  every active grant under a revoked ancestor is an outstanding miss, and
  every live hold under a revoked chain belongs to such a grant.
  `d2SettleOrphan`: the settled grant was such an orphan in the pre-state.
  The ghost `missed` set holds only outstanding misses: any later write that
  revokes a missed grant retires it, on both the ordinary and split cascade
  paths. Load-bearing witness `d2StaleCascadeReachableTest`;
  `d2RepairReachableTest` shows a later cascade repairs the orphan and strict
  `inv` holds again with an empty ghost set; `d2RepairedHoldRejectTest`,
  `d2RepairedSettleRejectTest` and `d2SiblingHoldRejectTest` show the
  exemptions do not cover a repaired grant or a healthy sibling.
  `invSerialCurrent` holds on `serialStep` and fails on the D2 witness, and
  `plannedRaceReachableTest` shows the rediscovery fix closes it.
- **P3 O1 (FIXED): grantor identity is not namespaced.** The tenant API
  key's grantor is the literal `"api-key"`, user grantors are user ids and
  agent grantors are agent ids. Agent ids previously accepted any
  `[a-zA-Z0-9_\-.:]{1,128}`, so an agent whose id equalled `"api-key"` or a
  minting user's id passed the revoke hook's `grantorId === agentId` check.
  Fixed: migration `0132_delegation_grantor_type` adds
  `delegation_grants.grantor_type` (`agent`, `api-key`, `user`, `system`;
  NOT NULL, check constraint), the service writes it from the acting
  principal (`delegation-chains.ts:353-354`), and the direct-issuer
  shortcut requires `grantorType === "agent"` as well
  (`delegations.ts:230`). Legacy rows are typed from their
  `delegation.grant.create` audit group only when every event agrees on a
  known type and the grantor id; otherwise never `agent` (`api-key` stays
  `api-key`, anything else `user`), which leaves only the ancestor walk and
  tenant principals able to revoke them. The backfill is one set-wise pass
  (create events aggregated once per tenant and resource, one hash-joined
  UPDATE) and judges each audit group as a whole before filtering.
  Defense in depth: caller-chosen agent ids reject `api-key`, `system`,
  `platform`, `user` (any case) and uuid-shaped ids. `/agents/protected`
  and platform single and batch create return `AGENT_ID_RESERVED`; account
  `wallets_configuration` returns a string error and `scripts/provision-agent.ts`
  throws a CLI error.
  Model: `revokeAuth` compares the typed minter with `(agent, actor id)`
  for direct issuers. `collidingAgentRevokeRejectTest` shows that a legacy
  agent named `api-key` cannot revoke an API-key-issued root. The root stays
  active. Replay seeds the agent directly, checks both grantor fields
  and kills `delegation_untyped_revoke` on that refusal. User collisions
  remain covered by HTTP tests; legacy grant backfill is not modeled.
  Covered source pin: `a8cbbc68`.
- **O2 (observation): approval obligations are computed, not enforced.**
  `resolveEffectiveFromChain` unions `approvalRequired` and takes the max
  quorum, but only `GET /:id` reports it; reserve and settle do not consult
  it. Follow-up for whichever consumer turns a reservation into an action.
- **O3 (observation): replay precedes revalidation.** An idempotent reserve
  replay returns the stored reservation before the chain is revalidated
  (`delegation-chains.ts:471-479`). After a revoke the stored row reads
  `released`, so nothing is spendable; modeled as `replayed`.

Every other unrelated violation still fails `invCurrentCode`: forced
witnesses for widening, expired-parent use, a missing cascade (no `missed`
ghost), a revoked chain with a live hold, a cross-tenant link, a cycle, an
overdraw and an unauthorized link all fail `inv`, `invCurrentCode` and,
where relevant, `invSerialCurrent`.

### Replay and mutants

`src/replay/delegation-chains-adapter.ts` drives the real `/v2/delegations`
routes (API key and agent-token principals) and `DelegationChainService` on
in-memory PGLite with real migrations and audited transactions. Time is
frozen at `BASE + clock` hours. After every step it compares the response
code with the model's `event.code` and every grant and reservation row
(status, counters, depth, maxDepth, expiry, budget, operations, parent,
root, grantee, grantor id and type, tenant) with the model. The full persisted grant and
reservation row sets of both trace tenants must equal the model's live ids,
so an extra or missing row fails parity, and each reservation's persisted
chain (`grantId` plus `ancestorGrantIds`) must contain the leaf exactly once,
no duplicates, and equal the modeled chain. Corpus: 10 deterministic
witnesses (forced and PLANNED-only ones excluded by name), 120
`stepCurrentCode`, 60 `raceStep` and 80 `useStep` traces at seed 0x5157.
Coverage requires 38 selected outcomes (not every outcome the corpus
produces) across create, reserve, settle, release, revoke and the race, plus
derived `reserve_out_of_scope` (D1), `stale_cascade_missed` and
`orphan_settled` (D2). `orphan_settled` counts only a settle whose grant was
an outstanding miss in the pre-state and active under a revoked ancestor; a
healthy grant settled after an unrelated miss does not count (unit tested in
`delegation-replay.test.ts`).

Row-locks-only boundary: PGLite has one connection, so `revokeBegin` runs
the production tree query outside a transaction, and `revokeCommit` runs
the real `revokeDelegationGrant` with only that query's result pinned to the
begin-time snapshot. Only a projection of exactly `delegationGrants.id`
from `delegationGrants` is intercepted, and the commit asserts exactly one
interception. This emulates which ids the read can see under immutable tree
membership; it is not a database concurrency proof. Locking, the descendant
walk, the cascade and the release are production code. The interleaving itself is proven on real
Postgres only by the existing race test, which does not cover D2.

Mutants wrap the singleton service the routes call (hooks and clock), never
the shared helpers. All seven are killed:
`delegation_child_broadens_scope` (wideningRejectTest, `scope_widened` vs
`ok`), `delegation_revoke_not_cascaded` (grant 2 `revoked` vs `active`),
`delegation_expired_parent_accepted` (`ancestor_expired` vs a later check),
`delegation_extra_grant_row` (grant row set has an unreported row),
`delegation_reservation_chain_mismatch` (leaf persisted twice in the chain),
`delegation_untyped_grantor` (grant `grantorType` `user` vs `api-key`
or `agent`, added with the O1 fix) and `delegation_untyped_revoke`
(`collidingAgentRevokeRejectTest`, state 2, `not_found` vs `ok`).

### What a fix must do

- D1: add an operation (and resource) to the reservation request, check it
  against the leaf scope under the chain lock, store it, and model and replay
  it by switching the adapter's `planned` reserve on.
- D2: after `lockGrants`, re-read the root tree under lock and extend the
  locked set to a fixed point (or lock the root row first in every create
  and revoke), and add a create-vs-revoke case to the real-PG race test in
  both lock modes. Optionally revalidate the chain on settle.

## MFA completion exhaustion at 146c404c

The fifth invalid TOTP or recovery code now returns the restart 429. TOTP
already deleted the challenge on that failure; recovery now deletes it there
instead of at the next request. SMS retains its claim-first budget and now
uses the same restart message. `auth_factor_recovery` models successful
completion and expiry, not failed attempts, exhaustion or SMS. No session or
recovery credential is issued or consumed by these failures. Neither these
responses nor the prior phone-link response change affect tenant switching.
No transition or replay changes. Recheck `auth_factor_recovery` (from
`ac56bf1b`) and `auth_session_tenant_switch` (from `bda3ad14`) at `146c404c`.

## Atomic TOTP failure accounting at e963b2b0

Rechecked `auth_factor_recovery` and `auth_session_tenant_switch` at `e963b2b0`
(from `146c404c`), on top of the MFA completion exhaustion change above. TOTP
login, step-up, unenrollment and recovery-code regeneration now count
concurrent failures atomically, preserving the sliding ten-minute TTL. Neither
model represents failed-attempt counters or response codes. Successful factor
proofs, session issuance and tenant binding are unchanged. The counter records
failures, not reservations for in-flight requests. (Superseded by the
reservation section below: the counter now records reservations.)

## TOTP reserve-before-verify at 51d3c45c

Rechecked `auth_factor_recovery` and `auth_session_tenant_switch` against
baseline `51d3c45c` (#1018, from `e963b2b0`); the reservation change itself
lands on top of that baseline. TOTP login, step-up, unenrollment and
recovery-code regeneration now atomically reserve an attempt before verifying a
TOTP or recovery code, so at most five codes per scope are ever verified within
one counter lifetime, which ends on a successful verification or on expiry of
the sliding ten-minute TTL, including under concurrency. A reservation past the
budget is refused with the path's existing exhaustion response and its code is
not verified. A failed verification is counted by its reservation alone; a
successful one clears the counter. A verification error after a reservation
fails closed and keeps the reservation. For normal verification outcomes,
sequential responses are unchanged. Neither model represents attempt counters,
reservations or response codes. Successful factor proofs, session issuance and
tenant binding are unchanged.

## OIDC provider authorization code + PKCE (#954)

`oidc_pkce_auth_code.qnt` models the downstream OIDC provider in
`packages/api/src/routes/oidc-provider.ts`: `/authorize` mints a 120s
single-use code bound to user, tenant, client, exact redirect URI, S256
challenge and optional nonce, and `/token` redeems it. The relation follows
the handler check order. `src/replay/oidc-pkce-adapter.ts` drives the real
Hono routes on in-memory PGLite with the memory challenge store and real
ES256 identity signing, and checks code liveness, stored bindings and token
claims after every step.

Verified properties, each checked against the code before it was asserted:

- Single use per code (each authorization code redeems at most once,
  `invSingleUse`, `oidc_pkce_auth_code.qnt:230-232`; this is not a per-client
  limit): `/token` consumes the code before any other check
  (`oidc-provider.ts:442`). Every backend consume is atomic: Postgres
  `DELETE ... RETURNING` with `expires_at > now()`
  (`store-backends.ts:558`), Redis `GETDEL` (`store-backends.ts:359`,
  which throws rather than falls back to a read-then-delete) and the memory
  backend's synchronous get and delete (`store-backends.ts:199`). A failed
  attempt (wrong verifier, wrong redirect, non-member) also burns the code.
  No read-then-write race was found.
- Verifier: only a well-formed verifier whose S256 digest equals the stored
  challenge yields a token. `plain` and a missing method are rejected at
  `/authorize`.
- Binding: client (exact id, still registered), redirect URI (exact string),
  tenant, user and nonce of the token come from the stored code.
- Client tenant re-check: `/token` re-reads the client registration once and
  refuses (`400 invalid_grant`, after the code is burned) when the client's
  current `tenant_id` is set and differs from the tenant the code was issued
  for (`oidc-provider.ts:463-473`). It runs after the client match and before
  the redirect check, as in `tokenVerdict`
  (`oidc_pkce_auth_code.qnt`, `client_tenant_mismatch`). The model's client
  tenant binding is mutable (`rebind`, an operator edit of
  `STEWARD_OIDC_CLIENTS`), so `invBinding` checks the binding at redemption,
  not only at issuance. `tokenClientTenantRebindRejectTest` replays a
  rebind between authorize and token: refused, code burned, and still refused
  after the original binding is restored.
- Membership: `/token` re-checks `isActiveTenantMember` (`oidc-provider.ts:485`).
- Expiry: a code whose age (time since it was issued at `/authorize`) is at
  or past its TTL is not redeemable. The model counts
  time in ticks (`TTL_TICKS = 2`, `oidc_pkce_auth_code.qnt:33,257`) and the
  replay maps one tick to 61s, so model traces check code age 0s and 61s
  (live) against 122s or later (expired): discrete before and after expiry
  at that resolution, not the exact cutoff. The exact cutoff is pinned by a
  separate boundary probe in the adapter (`boundaryProbe`), run once per
  replay outside the model traces: a code redeemed through the real `/token`
  at 119.999s yields a token, and a fresh code redeemed at exactly 120.000s is
  rejected, so the store's `>=` comparison is checked at the boundary. Both
  probe outcomes are required replay coverage. The probe runs on the memory
  backend only; Postgres compares `expires_at > now()` and Redis uses `PX`
  expiry, which are not probed.

Scope notes (not drift in the relation, but limits of what is proven):

- Authorize membership: `verifySessionToken` already returns null for a user
  with no membership row or a deactivated account (`routes/auth.ts:1429`,
  `routes/auth.ts:1444`), so a non-member gets `login_required` (401). The
  explicit `isActiveTenantMember` 403 at `oidc-provider.ts:298` is defense in
  depth that removing a membership row cannot reach; the model maps
  non-membership at `/authorize` to `login_required`, as the route test does.
- Client tenant binding is enforced at `/authorize` (`oidc-provider.ts:317`)
  and re-checked at `/token` (`oidc-provider.ts:467`), so the operator
  re-binding window (a client moved to another tenant while a code issued
  under the old binding is still live) is closed. Only a registered client's
  `tenant_id` is mutable in the model: adding or removing clients and editing
  redirect URIs between authorize and token are not modeled (`/token` still
  requires the client to be registered and the redirect to equal the stored
  one). Route regression: `oidc-pkce-provider.test.ts` "client tenant binding
  re-check at token redemption".
- Not modeled, with existing test coverage per item (`oidc-pkce-provider.test.ts`
  unless named otherwise):
  - `response_mode=redirect` (302 with code): `:249`.
  - Key rotation (active and previous keys published, pre-rotation tokens
    verify): `:386`, comma-separated previous PEMs `:452`. The key lifecycle
    is modeled separately in `identity_key_rotation.qnt` (see "Identity
    signing key rotation" below). Private material
    in previous keys fails closed with 503 at `/.well-known/jwks.json`
    (`:438`); that is the discovery route, not `/token`.
  - `response_type` other than `code`: `:316` (`response_type=token`, 400).
  - `state` echo: `:196` (checks the value is returned). The `state` length
    limit is not covered by a test.
  - Unsupported `grant_type` and missing token parameters: `:381`.
  - Audit writes on authorize and token: `:473` checks a successful,
    tenant-verified write only. That both handlers wrap the audit in
    `withVerifiedAuthTenant` is a source check in
    `auth-login-audit-rls-boundary.test.ts:96`. An audit write failure (500)
    is not covered by a test.
  - Scope normalization and `invalid_scope`: not covered by a test.
  - `nonce` length and empty-nonce rejection: not covered by a test (`:196`
    covers nonce propagation into the `id_token` only).
  - Duplicate form parameters: not covered by a test.
  - Token endpoint rate limiting (429): not covered by a test.
  - Authorization store unavailability (503 on store or consume failure): not
    covered by a test.
  - Code collision on store (500): not covered by a test.
  - Identity signing not configured or misconfigured at `/token` (503): not
    covered by a test.
- Replay uses the memory backend; Postgres and Redis atomicity is argued
  from the statements above, not replayed.

Witnesses: 14 `run` tests, 4 positive (`happyPathReachableTest`,
`boundClientReachableTest`, `beforeExpiryReachableTest`,
`unboundClientRebindReachableTest`) and 10 rejection runs
(`authorizeRejectTest` groups the nine `/authorize` rejections). All 14 are
replayed against the routes, followed by 60 random schedules.

Mutants (all killed by the replay). Each is listed with its related model
properties. A kill is a parity divergence between the routes and the model
trace (verdict, code liveness or stored binding); the replay does not report
which Quint predicate would fail, so this is not a per-invariant attribution.

- `oidc_skip_verifier_check`: related model properties `invVerifier`.
- `oidc_code_reuse`: `invSingleUse` and the consume-first clause of
  `invRejectsInert` (the second clause; its first clause, that a rejected
  `/authorize` mints nothing, is not what this mutant perturbs).
- `oidc_ignore_token_redirect`: `invBinding` (redirect).
- `oidc_ignore_token_client`: `invBinding` (client).
- `oidc_skip_token_membership`: `invMembership`.
- `oidc_ignore_expiry`: `invExpiry`.
- `oidc_expiry_off_by_one` (TTL + 1ms): `invExpiry` at the exact cutoff;
  killed only by the boundary probe, since model ticks cannot resolve it.
- `oidc_authorize_any_redirect`: `invCodes` (exact registered redirect).
- `oidc_client_tenant_unbound`: `invCodes` and `invBinding` (client tenant).
  It drops every binding at both `/authorize` and `/token`, so it is killed
  at `/authorize` and is not evidence for the redemption re-check.
- `oidc_skip_token_tenant_recheck`: `invBinding` (binding at redemption).
  The presented client is unbound for the duration of one `/token` request
  only; `/authorize` sees the real binding. Killed by
  `tokenClientTenantRebindRejectTest`.

Gaps in the mutant inventory (no dedicated mutant; nonblocking for this
slice):

- User binding: covered by stored-binding parity (`userId` compared after
  every step, `oidc-pkce-adapter.ts:519-529`) and token `sub` parity, and by
  the api test asserting the verified subject
  (`oidc-pkce-provider.test.ts:228-238`).
- Nonce binding: covered by the same stored-binding parity and `id_token`
  nonce parity, and by `oidc-pkce-provider.test.ts:228-238`.
- `plain` or missing `code_challenge_method`: covered by the
  `authorizeRejectTest` witness parity and `oidc-pkce-provider.test.ts:316-323`.
- Challenge format (`CODE_CHALLENGE_PATTERN`): covered by the same witness
  and `oidc-pkce-provider.test.ts:316-323`.

## Safe multisig orchestrator (#950)

`safe_multisig_orchestrator.qnt` models sequential requests to the Safe router
(`packages/api/src/routes/safe.ts`, abbreviated `safe.ts` below). One tenant
registers one Safe; another probes its IDs. There is one proposal slot per
trace: a fixed transfer with nonce 7 or 8. Given the fixed domain and transfer,
the nonce names the hash symbolically. Later proposal attempts repeat the same
transaction, except for a denied delegatecall. This is not nonce uniqueness:
the database deduplicates by tenant, account and hash, not by nonce
(`packages/db/src/schema.ts:3250-3259`).

### What the relation checks

- `invAccess`, `invInert`: owner or admin session context, plus recent MFA
  on writes and payload requests (`safe.ts:132-150,497,660,737,935,1154,1169,1256`);
  single-resource reads omit MFA (`safe.ts:643,862`). Tenant-scoped lookups
  return not found (`safe.ts:431-461`). Denials leave the modeled rows alone.
  MFA age is measured from `sessionMfaVerifiedAt` at the handler check,
  inclusive from zero to five minutes (`packages/auth/src/tenant-switch.ts:4-19`).
  Replay sets it to now or six minutes before context setup, not the boundary.
- `invAccount`, `invRefresh`: discovery validates threshold and owner count,
  then configuration independence (`safe.ts:509-566`). For the valid RPC
  fixtures, refresh keeps retained metadata, defaults new owners to external,
  and rejects pending and ready proposals on owner or threshold change
  (`safe.ts:665-715`). It does not repeat registration's configuration checks.
- `invBinding`, `invPreflight`: proposal creation snapshots threshold and
  stores the transaction, account and canonical hash after policy and live
  checks (`safe.ts:744-802`). Signature submission recomputes that hash
  (`safe.ts:963-975`). Preflight rejects a consumed nonce, not a future one
  (`packages/vault/src/safe-orchestrator.ts:977-991`).
- `invAppend`, `invSigners`, `invReady`: custody, cached owner membership,
  EIP-712 recovery and per-owner deduplication precede append
  (`safe.ts:948-1006`, `safe-orchestrator.ts:626-631,643-669`). One managed
  signer A, external B and C (or D replacing C), threshold two or three,
  one required external, disjoint operator/officer roles and distinct physical
  IDs. Policy checks configuration and approvals
  (`packages/policy-engine/src/signer-independence.ts:185-253,265-324`).
  The external-signer clause of `invReady` is not independently exercised:
  A alone cannot meet either threshold. Registration rejects configurations
  with more managed owners than threshold minus the external minimum
  (`safe.ts:551-566`, `signer-independence.ts:235-253`), and refresh never
  lowers this fixture's threshold below two. `insufficient_external_signatures`
  (`signer-independence.ts:303-310`) is unreachable here, with no dedicated mutant.
  B can submit A's device ID: the signature persists but readiness fails.
  Explicit IDs take precedence over configured defaults (`safe.ts:959-961`,
  `signer-independence.ts:277-285`); this is not device attestation.
- `invRecheck`, `invPreflight`: a pending proposal can be promoted without
  another signature only after passing independence, quorum and live checks.
  An already-ready response is inert, not a fresh preflight. Terminal rows
  cannot be reopened (`safe.ts:1068-1166`). The locked re-check refuses
  promotion if a signature was appended during RPC. This last condition is
  tested at the API boundary, not by the sequential model.
- `invRace`, `invReady`: `raceSign` is the one modeled interleaving. A
  submission that would promote commits its signature, then a second complete
  signature request runs on its own RPC snapshot before the first takes its
  promotion lock. The first promotes only the set it evaluated: a changed set
  returns 200, ready=false, reason `signatures_changed`, and stays pending,
  unless the racer itself evaluated and promoted the full set. Both appends
  stay committed. The router compares owner, source and physical signer ID
  per position, the inputs to signer independence and quorum, not only the
  count. Appends are the only concurrent signature writes, so a count check
  would also catch this race; the comparison does not rely on that.
  `invRace` requires the stored set to be the submitter's append, optionally
  followed by exactly the racer's append. A ready outcome with both appends
  also requires the racer's own preflight to have succeeded and the full set
  to be independent. Scratch variants: promoting an independent raced set
  whose racer was offline violates `invRace` (`invReady` still holds, and the
  previous `invRace` missed it); promoting the raced set unconditionally also
  lets a reused device become ready, which violates `invReady`. The submitter reaches promotion only after its own live check
  succeeds; the model fixes that snapshot to healthy, so a failing submitter
  snapshot is the ordinary `sign` path. `raceRejectTest`,
  `raceRecheckRejectTest` and `raceOfflineRacerRejectTest` are the rejection
  witnesses. The seeded `check:quint` simulation (`0x5157`, 300 samples) does
  not reach the offline-racer variant, so `raceOfflineRacerRejectTest` drives
  that exact schedule: A signs, then C submits while B races with an offline
  snapshot. It asserts the real model leaves the independent set pending, and
  that the pure `raceAllowed` predicate behind `invRace` rejects the same
  prior, request and stored set reported ready. In a scratch copy the V3
  variant fails this witness, as does an `invRace` without the racer-preflight
  conjunct on the real model, while seeded simulation passes both.
  `raceReachableTest` and
  `raceRejectedRacerReachableTest` keep both ready paths reachable
  (`safe.ts:1034-1066,1105-1133`).
- `invPayload`, `invTerminal`: payload generation checks ready status, live
  governance, exact next nonce and quorum, packs signatures and writes an
  audit event, not a proposal update (`safe.ts:1177-1249`). Cancellation and
  refresh rejection are terminal here (`safe.ts:703-715,941-943,1264-1272`).

### Important limits and observed behavior

- No execution, broadcast, transaction service or execute-once guard exists
  in this router (`safe.ts:29-30,1168-1253`). Fetching twice succeeds while
  the nonce stays next. A subsequent consumed nonce blocks the payload.
  The `executed` schema value is not a transition of this model.
- Readiness is **not monotonic**. A further valid signature resets ready to
  pending before a separate preflight/transaction. Even a failed preflight
  leaves that signature committed, with HTTP 200 and a readiness reason
  (`safe.ts:1001-1006,1025-1151`). Below quorum the router checks cached
  owners, not fresh chain membership. A ready row is not a statement about
  the current chain. Refresh does not revive a rejected proposal.
- Apart from `raceSign` (one second signature request between a submission's
  append and its promotion lock, with a healthy submitter snapshot), the
  relation does not cover concurrent requests: other interleavings, races
  with cancel or refresh, more than two signers, PostgreSQL advisory/row locks
  (`safe.ts:450-462`),
  RLS, malformed RPC data, unsupported versions, list/filter endpoints,
  body limits, audit failure, multiple accounts or competing transactions,
  contract signatures, eth_sign, policy permutations, or out-of-band DB edits.
  In particular, payload generation does not repeat signature submission's
  stored-hash comparison. No test coverage is claimed for those paths here.

### Replay and evidence

`src/replay/safe-multisig-adapter.ts` mounts the real Hono router on migrated
in-memory PGlite. It supplies auth context instead of verifying a JWT, and
uses `setSafeReadClientFactoryForTests` (`safe.ts:80-92`) for chain ID,
VERSION, owners, threshold, nonce and offline responses. Each request sees
one snapshot relative to the cached account and proposed nonce, not a
monotonic chain history. Ephemeral keys sign real typed data. Replay checks
HTTP verdict/readiness, persisted account and proposal identity, transfer,
nonce, hash, threshold, status and ordered signature bytes after each step,
plus packed signatures and calldata on payload success
(`safe-multisig-adapter.ts:334-579,613-645`).

Seventeen Quint witnesses (`safe_multisig_orchestrator.qnt:217-418`) precede 32
random schedules. `recheckReachableTest` stores all three signatures, fails
preflight twice, then recovers and fetches a payload. This is a reachability
witness, not an eventual RPC availability guarantee. `recheckRejectTest`
covers missing, foreign, unauthorized, below-quorum, conflicting and rejected
cases. `payloadReachableTest` checks repeat fetch and denial on nonce advance;
`demotionReachableTest` checks ready-to-pending demotion. The clean and mutant harness assertions are in
`src/__tests__/invariants.test.ts:106-120,124-145`.

Separate API assertions (`packages/api/src/__tests__/safe-routes.test.ts`):
missing MFA and API key denial `:218-229`, conflicting roles `:231-256`,
foreign account read `:271-273`, delegatecall denial `:301-313`, custody
and non-owner rejections `:333-361`, pending/duplicate/ready `:363-410`,
packed payload and stale/offline denial `:412-438`, cancellation `:453-459`
and threshold refresh rejecting a pending proposal `:461-482` (threshold
change, not an owner replacement despite the test title). Readiness tests
at `:524-830` check recovery, idempotent audit, payload preflight, concurrent
append and cancellation, a submission racing an unevaluated append (`:613`),
a submission whose own live check fails after a concurrent promotion and
which returns its own pending snapshot with the RPC reason (`:695`), session
gates, tenant isolation and below quorum. The concurrent append cases with a
successful submitter preflight also run on real PostgreSQL in
`safe-signature-promotion-race.real-pg.test.ts`: two real requests overlap
through the production router and commit separately, and an independently
connected inspector reads the result. It does not assert that the two writers
use distinct backend sessions.

### Mutant inventory

These are seam substitutions, not source edits or per-invariant proofs.
Related model properties and observed parity differences:

- `safe_ignore_tenant`, `safe_ignore_role`, `safe_ignore_session`,
  `safe_ignore_mfa`: substitute home tenant, owner role, session auth or
  fresh MFA respectively. Foreign read or denied registration succeeds
  (`invAccess`, `invInert`).
- `safe_duplicate`: hide the prior signature during resubmission; pending
  instead of duplicate (`invSigners`, `invInert`).
- `safe_non_owner`: include the outsider in cached owners for verification;
  the signature is accepted rather than rejected (`invSigners`).
- `safe_ignore_independence`: disable distinct physical IDs during approval;
  pending becomes ready (`invReady`).
- `safe_skip_ready`: present a cancelled proposal with quorum as ready for
  the payload request. The real quorum and nonce checks pass, so the router
  returns executable calldata instead of 409 `notReady` (`invPayload`,
  `invTerminal`; `safe_multisig_orchestrator.qnt:327-343`). The mutant test
  requires this success-versus-denial divergence, not a changed error reason
  (`src/__tests__/invariants.test.ts:140-143`).
- `safe_recheck_skip_quorum`: lower the cached and live threshold from three
  to two for the re-check only. Two approvals promote a three-required row.
- `safe_recheck_skip_live`: supply healthy governance despite an outage on
  re-check. The fully signed pending row incorrectly becomes ready.
- `safe_recheck_ignore_terminal`: present a cancelled quorum as pending for
  re-check. Its response is ready instead of closed. All three re-check kills
  require a ready response, not merely a different error.
- `safe_stale_payload`, `safe_future_payload`: report the proposal nonce
  instead of a consumed or not-yet-next nonce. Payload succeeds instead of
  409 (`invPayload`). The stale probe follows successful fetches.
- `safe_submit_promote_changed_set`: replace the router's promotion set check
  through `setSafePromotionSetCheckForTests`, so the submitter promotes
  whatever set it locks. `raceSign` responds ready with status ready instead
  of `signatures_changed` and pending (`invRace`, `invReady`). The mutant test
  requires that ready-versus-pending divergence.

No double-execution mutant is possible here. Other gaps: no dedicated
mutants for the second quorum check, signature packing, hash recomputation,
proposal-specific tenant predicate, role conflicts, refresh invalidation,
registration version bounds, custody/source matching, signature recovery,
preflight at proposal creation or during signature submission, delegatecall
rejection, terminal cancelled/rejected guards on signing and cancellation,
the rejected-status payload guard, or audit atomicity.

## Shared access-token revocation

`token_revocation.qnt` is separate from refresh lineage and OIDC code consumption:
access-token markers outlive a process and apply across both protocols. Within
one live token lifetime per marker kind, `inv` compares acknowledged writes to
shared Redis and rejects acceptance after revocation. Two instances can restart
independently. No assumption is made that a failed write actually committed;
the model samples the no-write case. Redis dataset loss, eviction, wall time and
replication lag are outside the model. The real Redis tests cover cutoff/TTL
monotonicity and a killed backend. `legacyStep` models an unbound runtime using
local memory (explicit production already rejected missing REDIS_URL). Running
with `--step=legacyStep --invariant=neverAcceptRevoked --seed=0x5157` exposes a
peer accepting a locally revoked token; `quint test --match=legacyLoss` also
checks the restart case.

Live ITF drives `RedisRevocationStore` with shared command doubles, one missing
binding and one failed transport during outages. Mutants substitute a local
posture, allow a failed read or acknowledge a failed write. The API maps the
typed outage to 503. Reviewing the auth, user, proxy, context and app diffs:
no change to factor proofs, rotation, OIDC code consumption, capability or
delegation decisions on admitted requests. The error mapping does not alter
request transaction boundaries or tenant scoping. Committed deletion outboxes
still retry all failed revocations before writing completion evidence.

`spend_recovery.qnt`: `context.ts` rethrows `RevocationUnavailableError` for
`app.ts` to return 503 before admission. Spend transitions and transaction scope are unchanged.

## Identity signing key rotation (#954 overlap, keyring)

`identity_key_rotation.qnt` models the identity/OIDC RS256/ES256 signing key
lifecycle `next -> active -> retiring -> removed`, the published JWKS, issued
tokens (`kid`, `exp`), two verifier caches with fetch time and the SDK
refresh-on-miss cooldown, on an abstract clock (`maxTokenTtl = 2`,
`jwksCacheTtl = 2`, cooldown 1). HS256 access, agent and refresh tokens are out
of scope: they have no kid and no JWKS.

Publication is a transform of the supplied material. `doc` records which JWK
members each key contributes: the active key is always supplied as private
PKCS8 material, and a staged key may be a pasted private JWK (`privateInput`).
Sanitization strips the private members and whatever survives is published.
`available` is false while the configured previous-keys list cannot be
published.

Invariants: I1 the signing kid is served; I2 every token's kid stays served
until `exp + jwksCacheTtl`; I3 a key signs only after a full `jwksCacheTtl` of
publication; I4 exactly one active key, and it is the signer; I5 every
published key contributes only public members and only staged keys are
published. `validTokenAccepted` is the consequence that matters to relying
parties: no verifier answers `unknown_kid` or `jwks_unavailable` for an
unexpired token. I6: a token is only issued while its keyset is published.
`invCurrentCode` is I4, I5, I6 and I1 while the keyset publishes.

`step` is the keyring's gated rotation and keeps `inv`. Every action is also
reachable through the legacy env variables, without the gates. With seed
0x5157, 300 samples and 20 steps, the legacy relations `legacyRetireStep`,
`earlyActivateStep`, `envSwapStep` and `brokenConfigStep` each keep
`invCurrentCode`. The faulty `unsanitizedPublishStep` and
`unpublishedIssueStep` are not the code and are not checked against
`invCurrentCode`. `check:quint` requires exactly five violations and fails if
any disappears: `unsanitizedPublishStep:I5`, `brokenConfigStep:I1`,
`legacyRetireStep:I2`, `earlyActivateStep:I3` and `unpublishedIssueStep:I6`.
The `envSwapStep` violations below are reported only; no check asserts them.

- `legacyRetireStep` (no retirement gate): I2. Reproduce with `--seed=0x521f`.
  Witness `legacyRetireCounterexampleTest`: key 1 signs a token with exp 4,
  key 2 is activated and key 1 is dropped from
  `STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS` at once. A verifier whose cache
  expired refetches and rejects the live token with `unknown_kid`.
- `earlyActivateStep` (no activation gate): I3. Witness
  `earlyActivateCounterexampleTest`: key 2 is staged and activated in the same
  tick. A verifier holding a fresh cache from before the stage gets
  `unknown_kid`, because the refetch cooldown suppresses the refresh.
- `envSwapStep` (the legacy variables, including replacing the private key
  with an unstaged one): I2, I3 and `validTokenAccepted`. `envSwapRefreshTest` shows
  the mitigation that exists: after the cooldown, one refresh on the unknown
  kid succeeds.
- `brokenConfigStep` (the legacy variables plus a malformed or 11-entry
  previous-keys list): I1, because the configured signer is not served.
  Witness `brokenConfigCounterexampleTest`. The code no longer issues tokens
  in that state (I6 holds); before the keyring change it kept issuing tokens
  that verifiers requiring a JWKS fetch cannot check, which is
  `unpublishedIssueStep`: I6, witness `unpublishedIssueCounterexampleTest`.
- `unsanitizedPublishStep` (a faulty publisher, not the code): I5. Witness
  `unsanitizedPublishCounterexampleTest` publishes private members of both
  keys. `privateInputRejectTest` shows the sanitized path: a pasted private
  JWK is published as public members only.

Enforced by `STEWARD_IDENTITY_JWT_KEYRING` (`jwt.ts`): I2, I3, I6 and
`validTokenAccepted` now hold against code for the gated `step`, not only as
operator procedure. The legacy variables (`STEWARD_IDENTITY_JWT_PRIVATE_KEY`,
`_KID`, `_PREVIOUS_PUBLIC_KEYS`) keep today's untimed behaviour, so
`envSwapStep`, `legacyRetireStep` and `earlyActivateStep` stay valid as the
legacy relation and keep replaying against it. Since the keyring change the
legacy signer also resolves the whole published set before signing, so the
`brokenConfigStep` traces show JWKS, discovery config and signing all
refusing (503) while the previous-keys list is broken; the signer that kept
issuing is the faulty `unpublishedIssueStep` (I6, below).

Keyring semantics as built:

- Entries `{kid, alg, state: next|active|retiring, privateKey (next/active:
  PKCS8 PEM or private JWK) | publicJwk (retiring: public members only),
  publishedAt, activateNotBefore? (next/active), supersededAt and
  retireNotBefore (retiring)}`, RFC 3339 UTC timestamps that must round-trip
  to the same calendar fields (`2025-02-31` is refused), 1 to 10 entries.
  Rejected: unknown fields, duplicate kids, one key under two kids, private
  members in `publicJwk`, material of the wrong kind or algorithm, JWK
  `kty`/`crv`/`alg`/`use`/`kid` metadata that disagrees with the entry
  (public and private), an RSA modulus under 2048 bits (measured in bits),
  zero or two active keys, two next keys with `activateNotBefore`, and the
  keyring together with any legacy key variable.
- Gate TTL `STEWARD_IDENTITY_JWT_GATE_TTL` (whole seconds, 300 s to 7 d), default
  `max(IDENTITY_JWKS_MAX_AGE_SECONDS, SDK jwksCacheTtlMs maximum)` = 24 h.
  The published JWKS and discovery `Cache-Control` is `max-age=300`, taken
  from the same exported constant; the 24 h default covers SDK verifiers
  configured with their maximum cache. The model's `jwksCacheTtl` is this
  gate TTL.
- Token lifetime cap `STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL` (whole seconds,
  minimum and default 15 m, at most 24 h, also applied on the legacy path):
  `signIdentityJwtPayload` accepts a per-call lifetime of whole seconds `s` with
  `1 <= s <= cap` and stamps `exp = iat + s`, so `exp - iat` is exactly the
  checked lifetime (`0.1s` would otherwise give `exp == iat`).
  The model's `maxTokenTtl` is this cap.
- Activation (I3): a key signs only once `now >= max(publishedAt + gateTtl,
  activateNotBefore)`. The one `next` key with `activateNotBefore` takes
  over from the `active` key at that instant; a `next` key without it is
  staged and never signs. Only one key can be eligible as the handoff, and it
  beats the active key, so for one configuration and one clock sample exactly
  one key can sign (I4). Signing loads the keys, then takes a single clock
  sample after the last await, and selects the signer and stamps `iat`/`exp`
  from that same sample, so a call that crosses a handoff while loading signs
  with the key due at its `iat`. If no
  key is eligible (a fresh active key still inside its gate), signing and the
  discovery config fail closed while JWKS still publishes the key.
- Retirement (I2): every superseded key must be listed as `retiring` with its
  own `supersededAt` (the last instant it could sign on any replica: its
  successor's activation) and `retireNotBefore`, and the active key must
  carry `activateNotBefore` (its handoff). Each retiring key is checked on
  its own: `retireNotBefore >= supersededAt + max token TTL + gate TTL`, and
  `supersededAt` may not follow the active key's activation. A single bound
  across all retiring keys would let an older key's later retirement cover a
  predecessor that leaves at the handoff. A retiring key is published until
  `retireNotBefore` and dropped automatically from then on (the model's
  `autoTick`).
- Handoff predecessor: while the handoff's own floor (activation + max token
  TTL + gate TTL) is ahead, a ring that lists retiring keys must keep at
  least one with `supersededAt` equal to the active key's activation.
  "At least one" is intentional: several keys claiming the handoff are all
  retained. This is judged against each clock sample (validation, JWKS and
  signing), never cached with the parsed ring, so a process started before
  the floor cannot keep an omission verdict past it.
- Supported cleanup order: an entry may be deleted from env once its own
  `retireNotBefore` has passed (it is no longer published by then). Older
  keys can go in any order once their deadlines pass; the handoff
  predecessor can go from its floor on, also while an older key with a later
  deadline stays listed. Deleting the predecessor earlier is refused (startup
  and signing stop) unless every retiring entry is removed.
- What the validator cannot check: a ring with no retiring entries is
  accepted as a first issuer, and the validator cannot tell an honest first
  issuer from omitted history, nor verify that a claimed `supersededAt` is
  the real last signing instant. Not every mislabelled or missing
  predecessor is detectable; the guarantee rests on the operator supplying
  accurate and complete history.
- Startup: `validateIdentityJwtEnv()` runs in the Bun entry and in Worker
  init and fails on a keyring or previous-keys list that cannot be published;
  every sign also resolves the full published set first, so such a
  configuration never signs (I6), not just the JWKS route. A valid keyring
  whose active key is still inside its gate starts and publishes but refuses
  to sign; for the first key of a new issuer no verifier holds a cache, so
  operators may backdate its `publishedAt`.

Scope and assumptions:

- One ring, one clock and one served JWKS. Replicas agree because the gates
  are wall-clock timestamps in identical env, not local events. The
  single-signer property is per identical configuration and clock sample;
  it is not distributed single-signer enforcement. Replicas with skewed
  clocks disagree near an instant by the skew. A clock rollback, or
  redeploying an older configuration, republishes removed keys or restores
  an earlier signer: there is no persistent monotonic retirement record. Operators
  must set `publishedAt` only after every serving replica publishes the key
  (rollout complete), and set the active key's `activateNotBefore` so that
  the rollout that removes the old key's private material completes before it
  (the handoff). Rollouts are phased with completion barriers; clock skew
  between replicas shifts the handoff by the skew, so leave margin. The
  guarantee holds only for verifiers caching at most the gate TTL.
- Two private-material paths in `jwt.ts` on the legacy list: a previous entry
  given as a JWK has its private members stripped and is published; a
  previous entry given as a PEM containing `PRIVATE KEY` is rejected (503).
  The keyring rejects private members in `publicJwk` outright.
- Out of scope: HS256 session, agent, access and refresh tokens. Discovery
  `id_token_signing_alg_values_supported` still lists the signer's algorithm
  only; listing every algorithm across a mixed RS256/ES256 overlap, the
  doctor keyring checks and the runbooks are a follow-up.

Model changes for the keyring: `autoTick` (automatic removal at
`retiredAt + maxTokenTtl + jwksCacheTtl`) replaces the manual gated `retire`
in `step`; `issue` requires `available`; new invariant I6 (an issued token's
keyset is published) is part of `inv` and `invCurrentCode`.
`unpublishedIssueStep` (a signer that issues while unpublishable, the
pre-keyring code) must violate I6, and `unpublishedIssueRejectTest` shows the
refusal. Retirement is per key in the model already: each key's window is
`retiredAt + maxTokenTtl + jwksCacheTtl` from its own demotion, and the
replay writes `supersededAt = retiredAt` for every retiring key, so the
per-key admission rule needs no model change. `check:quint` runs every invariant separately, keeps every
`--invariant` flag, and fails if any of the five expected violations
disappears.

Live ITF (`identity-key-rotation-adapter.ts`): the witnesses except the two
faulty models (unsanitized publisher, unpublished issue), plus 24 traces each
of `step`, `envSwapStep` and `brokenConfigStep`, on RSA keys (the SDK
verifier is RS256 only). Gated traces (`step`, tagged `keyring:`, and the
gated witnesses) rewrite `STEWARD_IDENTITY_JWT_KEYRING` from the model ring
on every stage and activate: the signer is `active` with `activateNotBefore`
= its model activation, staged keys are `next`, and retiring and removed
keys stay in env as `retiring` with `retireNotBefore = retiredAt +
maxTokenTtl + jwksCacheTtl`, so the code itself must drop them at the model's
`autoTick`. Legacy traces rewrite the legacy variables as before. One tick is
450 s, so gate TTL and max token TTL are both 900 s. This preserves the
model's two-tick windows while respecting the new minimum cap: startup must
admit the longest lifetime actually issued by identity and OIDC. After every step:

- with the keyset available, `getIdentityJwtConfig` returns the model signing
  kid and the `getIdentityJwks` document contains exactly one entry per model
  key, each equal member-for-member to `{kty, n, e, alg, use, kid}`;
- with the keyset broken, `getIdentityJwks`, `getIdentityJwtConfig` and
  `signIdentityJwtPayload` all throw `IdentityJwtConfigurationError`;
- on keyring traces, for every staged key, a keyring that schedules its
  handoff at the current instant must sign with it exactly when the model's
  activation gate is open (`clock >= publishedAt + jwksCacheTtl`);
- on each issue, a lifetime one second over the cap is refused;
- on keyring traces, for every retiring or removed key, the real parser
  (`validateIdentityJwtEnv`) refuses a keyring whose `retireNotBefore` for
  that key is one ms short of its own floor, also while every other retiring
  key retires later, and accepts it at the floor;
- on keyring traces with both a handoff predecessor and an older retiring
  key, omitting every key superseded at the handoff is refused at their
  floor - 1 ms and accepted at the floor (explicit clock samples to the real
  validator). Two activations in one tick leave several claimants; keeping
  any one of them is admitted before the floor.

The model is unchanged for cleanup: model keys are never deleted from the
ring, only dropped from JWKS at their window, so env-entry deletion is
covered by the adapter probe and `jwt-keyring.test.ts` rather than by
transitions.

Before the traces, two deterministic duplicate-kid probes check
first-key-wins on the legacy list. Issued tokens must carry the model kid and
verify under that key alone. Each verify step runs the SDK
`createStewardJwtVerifier` against a JWKS URL serving the real document (503
when it throws) and must reproduce the model verdict (`ok`, `ok_refreshed`,
`expired`, `unknown_kid`, `jwks_unavailable`) and whether it fetched. The
replay verifier uses a 900 s cache TTL, a 450 s refetch cooldown and 0 skew.

Mutants: publish the private JWK, sign with the previous key, drop the active
key, drop the previous-keys list, publish without the kid dedup, and six
keyring mutants: `rotation_skip_retire_admission` and
`rotation_skip_predecessor_check` (the production retirement-window check,
or the time-dependent predecessor check, is disabled through
`setIdentityRetirementAdmissionForTests`, which throws unless `NODE_ENV` is
exactly `test`; the replay CLI defaults an unset `NODE_ENV` to `test`), `rotation_activate_before_gate` (keys count as published a
gate TTL early), `rotation_retire_before_window` (retiring keys leave one
max token TTL early), `rotation_no_ttl_cap` (the over-cap probe runs with a
1 d cap) and `rotation_sign_unpublished` (the signer ignores the broken
previous-keys list). All are killed with seed 0x5157.

Pins: `identity_key_rotation.qnt` and `auth_session_tenant_switch.qnt` cover
`jwt.ts` and move to `f27ed535e0` (develop after the B1a merge),
then to `c41c20afc6` with the review fixes (per-key retirement windows, one
clock sample, strict parsing, whole-second lifetimes), then to `47fab00824`
with the predecessor cleanup timing and the `NODE_ENV=test` seam guard, and
finally to `5c134c11d0`, the squash merge of #1068 on develop, because the
branch-only `47fab00824` does not exist after the squash. The spec and
`jwt.ts` at `5c134c11d0` are the reviewed pair from #1068. For
`auth_session_tenant_switch` the change adds identity-key resolution and a
lifetime cap to `signIdentityJwtPayload` only; HS256 session, refresh and
tenant-switch signing and verification are untouched, so no transition
changes.

The discovery metadata review moves `identity_key_rotation.qnt` to develop
base `57b48156a6`. Root and tenant metadata project the distinct algorithms
of the published JWKS instead of only the signer. The JWKS, readiness and
cache rules observed by replay are unchanged. `identity-discovery.test.ts`
checks this projection through staging and the retirement boundary.
HS256-only deployments advertise `[]` and ES256-only rings omit RS256. This
intentionally departs from OIDC's RS256 MUST rather than advertising a key
that cannot be retrieved. The cap and OIDC lifetime review also pins
`auth_session_tenant_switch`, `auth_factor_recovery` and `oidc_pkce_auth_code`
to `57b48156a6`: session and OIDC lifetimes remain 15 minutes and no session,
factor or code-flow transition changes.

## Audit HMAC key rotation (B3a)

`audit_hmac_rotation.qnt` models one tenant chain under a kid keyring: key 1
is `STEWARD_AUDIT_HMAC_KEY` (kid `legacy`), keys 2 and 3 are
`STEWARD_AUDIT_HMAC_KEYS` entries, and a stored kid 0 is a NULL kid (a row
written before migration 0141 or by a replica still on older code). MACs are
abstract and unforgeable. The operator stages verify-only keys, activates one
(the previous active becomes verify-only) and retires verify-only keys, either
safely (no stored row names it) or as the explicit unsafe removal. A DB-write
attacker relabels a row's kid, edits a body, truncates the tail, or swaps
neighbours; the keyring and the chain head row are out of its reach.

Invariants, each checked with `--invariant` at seed 0x5157, 300 samples and 20
steps: I1 exactly one active kid; I2 the untampered chain verifies while every
kid it uses is configured; I3 a chain with a row whose kid is not configured
never verifies; I4 every honest row was signed by a then-active kid; I5 every
tamper is detected. `check:quint` requires one violation per faulty relation:
`unboundStep:I5` (MAC input without the kid: a legacy row relabelled to NULL
verifies), `acceptUnknownStep:I3` (unknown kids skipped),
`verifyOnlySignStep:I4` (a verify-only key signs) and
`unlinkedRotationStep:I2` (the first row under a new key restarts from the
genesis hash).

Replay (`audit-hmac-rotation-adapter.ts`) drives the real `writeAuditEvent`
and `verifyAuditChain` on in-memory PGlite, rewriting the three env variables
to the model ring at every step, and asserts the stored kid, the predecessor
link and every verify verdict. Mutants through the keyring's test-only fault
seam (refused in production): `audit_hmac_unbound_kid`,
`audit_hmac_accept_unknown_kid`, `audit_hmac_sign_verify_only`,
`audit_hmac_unlinked_rotation`.

Scope and known gaps:
- Model kid 0 appends are emulated by the adapter (current code always records
  a kid). `audit-hmac-kid.real-pg.test.ts` proves the same interleaving with an
  old-code writer on Postgres.
- The model treats `audit_chain_heads` as attacker-immutable. A DB-only
  attacker who also rewrites the head row can still drop the tail, as before
  this change; signed checkpoints bound that. `verifyAuditChain` now also
  checks the walk's last MAC against `head_hmac` when it reaches the head.
- Checkpoints do not record a kid yet; the checkpoint payload, integrity route
  and offline bundle verifier are the B3a-2 follow-up. Archived rows keep
  linkage-only verification as before and do not carry a kid.
- Interleaved kids are valid (rolling restarts sign with both kids), so there
  is no contiguity rule; continuity comes from prev_hash and the bound kid.

Review fixes (keyring validation and canonicalization):
- Canonicalization (option a). Objects in the keyed-row encoding are built
  with `Object.fromEntries`, so an own `__proto__` key in metadata is part of
  the MAC input; a DB-only edit that adds or changes one breaks verification.
  NULL-kid (legacy) rows keep the original encoding, where assignment into
  `{}` drops an own `__proto__` key, because changing it would make any stored
  legacy row with such a key fail verification. The gap cannot reach new rows:
  every new row is keyed (the writer always records a kid), and the writer
  drops `__proto__`, `constructor` and `prototype` keys from metadata before
  the MAC and INSERT. The offline trace checker shares the same two encodings.
  The model abstracts the MAC input, so it is unchanged; the gap is covered by
  a persisted-row test rather than a model action.
- Keyring validation is one function, `parseAuditHmacKeyring`, used by the
  writer, the verifier, the offline trace checker and the SOC2 check (the CLI
  mirrors it and a test pins the two). Every configured key on every path is
  checked against the dev key in production, and two kids whose keys
  normalize to the same HMAC-SHA256 key block (trailing zero bytes, or a key
  longer than 64 bytes and its SHA-256) are rejected. A variable that is set
  but empty is a config error, not "unset". The trace checker runs
  unauthenticated only when all three variables are unset and says so.

## RLS deployment readiness gate (B3b-1a)

`rls_readiness.qnt` models the readiness decision and the per-authority cache
in front of `assertRlsDeploymentSafety` (abstracted as a per-authority `safe`
verdict). Covered files: `packages/db/src/rls-readiness.ts` (env policy,
typed `RlsReadinessError`) and `packages/api/src/rls-readiness.ts` (authority
key, promise cache, cap). Bun startup and Workers (per request and init) call
those modules; `index.ts` and `worker.ts` are not covered files.

Decision order: the embedded PGlite override skips; an explicit `development`
or `test` NODE_ENV skips; otherwise PGlite env flags without the override
refuse (`RLS_READINESS_PGLITE_WITHOUT_OVERRIDE`), and everything else checks.
Per key the gate is `unchecked`, `checking` or `ready`; a failed check returns
to `unchecked` (retry) and a new key past the cap is the `cap_exhausted`
refusal. Three authorities, cap 2, six env values (including empty, unset and an
unknown `staging`).

Invariants, each checked with `--invariant` at seed 0x5157, 300 samples and 20
steps: `NoServeUnlessReady`, `FailureNeverReady`, `ConcurrentShareOne`,
`AuthorityChangeRechecks`, `UnknownEnvEnforced`,
`PgliteBypassOnlyWithOverride` (plus `CapBounded` inside `inv`).
`check:quint` requires one violation per faulty relation:
`cacheFailureStep:FailureNeverReady`, `servePendingStep:NoServeUnlessReady`,
`duplicateCheckStep:ConcurrentShareOne`,
`sharedKeyStep:AuthorityChangeRechecks`, `unknownEnvStep:UnknownEnvEnforced`,
`pgliteModeSkipStep:PgliteBypassOnlyWithOverride`.

Replay (`rls-readiness-adapter.ts`) drives the real `createRlsReadinessGate`
and `decideRlsReadiness` with an injected deferred `assertReady`, one distinct
`DATABASE_URL` per model authority. After every step it asserts the request
verdict (skip reason, typed refusal code, served or parked), the catalog
checks started, the parked callers served at completion, and `status()` plus
in-flight count per authority. Mutants through the test-only fault seam
(refused unless NODE_ENV is exactly `test`): `rls_cache_failure_as_success`,
`rls_skip_pglite_mode_without_override`, `rls_unknown_env_not_enforced`,
`rls_serve_before_ready`, `rls_authority_key_ignores_url`,
`rls_duplicate_check`.

Scope and known gaps:
- The catalog check itself is not modeled; `rls-deployment-safety.ts` keeps
  its own real-PG proofs.
- Bun `/ready` and proxy startup use the same policy. Bun coalesces
  concurrent checks by authority. A completed success expires after 5s,
  a failure after 1s; the next probe at expiry rechecks for drift.
  Only token-authorized probes get error codes. Proxy `/health` stays a
  liveness check; the bounded startup gate precedes the listener and refuses
  PGlite flags in enforced environments before the tenant driver can run.
  Proxy transactions use PGlite only with an installed database override;
  `credential_proxy_capability.qnt` admission and dispatch are unchanged.
- Workers now skip role validation and catalog checks at cold initialization
  as well as per request in explicit development/test. Migration and Redis
  checks still apply. Failed gates return 503 (`RLS_NOT_READY`) or skip
  scheduled sweeps. Specific codes stay in logs. The Worker catalog adapter
  rethrows a cached failure for 1s per authority, never a success. The
  modeled gate still evicts failed checks and retries on the next request;
  the adapter may reject that retry without new I/O. TTLs are runtime-tested,
  not part of the modeled catalog verdict.
- Transport, diagnostic filtering, timeout and startup wiring are not model
  state. Runtime tests, not ITF replay, cover dropping the probe failure key,
  returning 500 instead of 503 and ignoring proxy PGlite refusal.
- Proxy startup reports which migration readiness setting was rejected with a
  fixed code (`RLS_READINESS_MIGRATION_CONFIG_MODE_REQUIRED`, `_MODE_INVALID`,
  `_SCHEMA_REQUIRED`) mapped from the resolver's typed reason, never its
  message; an untyped failure stays `RLS_READINESS_MIGRATION_CONFIG_INVALID`.
  These are refusal labels, not gate transitions.
- Embedded detection is split on purpose. The proxy tenant transaction picks
  its driver from the installed override only. The db helpers
  (`committed-unit.ts` `embedded()`, `audit-chain.ts` `isPGLiteRuntime()`,
  `lock-order.ts` `usesAdvisoryLocks()`) and about 25 API, vault and plugin
  call sites still read `STEWARD_DB_MODE` / `STEWARD_PGLITE_MEMORY`. Only the
  gated serving entrypoints refuse those flags without the override in every
  enforced env (`RLS_READINESS_PGLITE_WITHOUT_OVERRIDE`): Bun API startup,
  proxy startup and each Workers request (config phase, before the request
  database). Behind those entrypoints the flags reach the helpers only in an
  explicit development or test env. Paths outside them run no readiness
  decision and are outstanding alignment work: standalone operator scripts
  such as `scripts/rotate-master-password.ts` (its completion audit goes
  through `writeAuditEvent` to `audit-chain.ts` `isPGLiteRuntime()`, which
  would skip the tenant binding and chain lock if the flags were set), and
  library hosts that import `@stwd/api` without one of those entrypoints.
  Moving the db helpers alone would disagree with the remaining call sites
  and change dev/test suites that set the flags without installing an
  override, so the alignment is a separate whole-repo change.

## Historical wallet tenant lookup under RLS

After SIWE verification, `auth.ts` prefers the canonical `eth:` tenant, then
checks the historical `t-` plus eight lowercase hex digits against the full
owner address. Only canonical ids are created. Arbitrary `t-` ids, including
Solana rows, have no supported derivation here. A `SECURITY DEFINER` owner
resolver is parked pending supervisor sign-off.

Unsupported legacy shapes (an Ethereum `t-` row whose id does not re-derive
from its owner, and a Solana `t-` row with owner `solana:<publicKey>`) are
never found by login lookups: the canonical lookup is by `eth:` or `solana:`
id, and the historical lookup only accepts the derived Ethereum id. Login
then attempts the canonical insert with the lowercased Ethereum owner, or the
exact `solana:<publicKey>` owner. The global owner index is case-sensitive,
so the outcome depends on the stored owner:

- Exact owner match (Ethereum owner stored lowercase, or Solana owner equal to
  `solana:<publicKey>`): the insert conflicts on the owner index, then the
  `id AND owner` retry and the by-id lookup find nothing, so
  `createBoundWalletTenant` throws and the route returns 500 before any user
  or membership write. No duplicate tenant is created. This now also holds
  in unenforced envs (PGlite, dev, pre-activation, migrator role), where the
  old exact owner SELECT reused these rows. Under activated RLS they already
  returned 500, because the bound owner SELECT saw no rows.
- Ethereum owner stored mixed case (checksummed): the insert does not
  conflict, so login returns 200 on a new canonical `eth:` tenant beside the
  historical row. This is the same dual-tenant shape as the canonical and
  historical pair below. It predates #1082: the old exact owner SELECT did not
  match the checksummed owner either.
- No generator for either shape exists in history: early SIWE always wrote
  `t-` plus the first eight lowercase hex digits of the address, and Solana
  always wrote `solana:<publicKey>`. Such rows would need the parked resolver
  or an operator rekey.

A canonical and historical pair resolves to canonical:

- The global owner index is case-sensitive, so a lowercase canonical `eth:`
  row and a checksummed historical `t-` row for the same wallet can coexist,
  and such pairs could predate #1082. Login prefers the canonical id.
- The historical tenant and its owner membership are left untouched. A SIWE
  login issues a session for the canonical tenant, so it cannot switch
  directly. `POST /me/tenants/switch` (`user.ts:7154`) first requires a
  personal user session, whose tenant is `personal-<userId>`
  (`requirePersonalUserSession`, `user.ts:7155`, `user.ts:2021-2028`), then a
  recent MFA step-up (`user.ts:7172`), a membership of that user in the target
  tenant (`user.ts:7180-7188`), and the target tenant's login-method policy
  (`tenantSwitchLoginPolicyError`, `user.ts:7191`).
- A login tenant hint cannot reach it, because `t-` is reserved and
  `resolveAndValidateTenant` (`auth.ts`) rejects reserved ids other than the
  caller's own personal tenant.
