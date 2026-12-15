# Protected signing: commit the deciding vote before releasing signing authority

**Decision:** A protected EVM transaction gets at most one signing attempt, not a guarantee of one signature. Commit the deciding officer's vote, the verified quorum and the execution claim in the **same top-level tenant transaction**. Only the caller that observes that commit succeed may dispatch. An `approved` row, even a genuine one, is not a signing capability.

## 1. Current flow at `3608478d` (not the implementation on develop)

The following file:line references are pinned to `3608478d`; CI references below are pinned to develop `65d49e80`. In this section `routes/` means `packages/api/src/routes/`, `V` means `packages/vault/src/vault.ts`, and `G` means `packages/vault/src/governed-vault.ts`.

**Connection key:** R is the authenticated request's open tenant-RLS transaction (`packages/api/src/services/context.ts:881-900`); `getDb()` and nested `db.transaction` there use R and savepoints, not new durable commits. I is an independent tenant-bound transaction (`context.ts:909-922`); S is a dedicated venue signing session (`V:977-1002`); P is the platform-authority connection. The vote is **not** submitted by a background system identity. A local test without request middleware can have different transaction lifetimes.

### `/vault/:agentId/sign`

`routes/vault.ts:2564-2642` validates agent and posture, pinned chain/recipient and review digest. Policy, backend and rate checks at `:2693-2736`; PG spend advisory lock (agent id, xact scope) at `:2373-2380`. A permitted protected request still goes to manual review: R savepoint inserts pending `transactions` **then** pending `approval_queue` with digest and empty votes at `:2904-2940`; audit at `:2942`. Returns 202 without reading signing material or producing a signature. Hard deny records a rejected transaction instead (`:2990-3006`). Ordinary auto-approved EVM signing uses authorization and the governed gateway at `:3096-3205`; no protected grant from a mere `/sign`. At the raw boundary `V:2229,2356-2374,1404-1446` checks freeze, locks tenant agent `FOR SHARE`, checks posture, and reads the chain key/external binding/legacy key on that generation. Missing grant for protected posture fails before signing. Venue assertion caveat below.

### `/vault/:agentId/approve/:txId`: vote

Owner/admin session, recent MFA, current membership, tenant agent, transaction/approval join, pinned admin and recomputed digest: `routes/vault.ts:5013-5114`. Checks fresh vs recovery and action type `:5207-5322`; authorized audit on R `:5323-5342`, then spend xact lock `:5344`. On R the route reads pending votes (no `FOR UPDATE`), applies eligibility, proposer separation, digest and duplicate checks `:5352-5385`. Below threshold it writes the JSON list with a pending-status predicate and audits on R `:5386-5433`; returns pending. At threshold the new list is only a local variable `:5435`.

### `/approve`: decision to I/O

Re-evaluates policy, rate, normalized payload and custody binding, rejects on hard deny `routes/vault.ts:5459-5689`. For primary EVM, **R** writes `approved`, resolver and final list (`:5721-5738`); not yet committed. Solana recovery reads/claims at `:5695-5720,5791-5810` are a different protocol, not officer authority. R mints/consumes execution nonce and audits `:5982-6048` (`packages/api/src/services/execution-authorization.ts:194,230`); G checks exact payload/capability/backend, attaches approval id on options, calls raw signer (`G:246-285,305-321`). Raw fallback `routes/vault.ts:6055-6070` is not an alternative protected grant.

### `/approve`: attempted claim

Raw vault removes the one-use in-memory options grant `V:534-547,2229`; snapshot `V:1404-1446,2356-2374` holds agent `FOR SHARE`. `V:569-644` reads config, approved queue row, pinned digest, eligible distinct binding votes and pending linked tx on snapshot connection. `V:667-702` conditionally updates queue by row id, agent, approved, matching digest, null consumption. With a PG tenant tx it **switches to I for the update only**. I cannot match R's uncommitted approved row; a conflicting update can also wait on R, which is waiting for I. With a venue assertion S takes a custody session lock and does its own approval read and possible local wallet-address decryption **before** the snapshot/claim (`V:2245-2328`); S cannot see R's final decision either. With PGlite the update uses the same tx; a later rollback restores the approval.

### `/approve`: effect/result

After check, chain/legacy decrypt or external sign at `V:2387,2462,2616`, local EVM prepare/sign/broadcast or signed-only result at `V:2706-2810`; S stays locked through venue I/O. `routes/vault.ts:6118-6180` updates transaction, accounts and audits. The non-irreversible failure branch can reset status, resolver, claim **and votes** on R (`:6283-6324`). Signed-only is not evidence that no signature escaped.

### Intent create/authorize/execute

No officer vote: `routes/intents.ts:83-91,2262-2264,2404-2419` denies transfer/wallet action, policy/rule and quorum intents for protected agents; read-only RPC and display metadata are not custody. Execution reserves on I (`:1261-1273,1784-1884`): tenant audit lock, deletion fence, agent `FOR KEY SHARE`, intent CAS and required audit. Another I validates reservation and posture, dispatches typed executor (`:1896-1917,1745-1777`). Transfer/send-calls take spend lock and use raw vault without officer authority (`:610-646,710-774,1407-1414`). Policy/rule/quorum mutation uses agent `FOR UPDATE` then writes child rows in a savepoint (`:1428-1448,1505-1519,1530-1617,1620-1715`). The agent lock survives savepoint release; checkpoint now takes tenant audit lock on that same I (`:1924-1978`). Direct admin mutation instead takes audit lock, then agent-authority advisory, then agent row (`routes/agents.ts:445-460,1964-1978`). This is the inverse edge. Final status/audit/webhook are on R after execution checkpoint; failure/unknown use independent transactions (`routes/intents.ts:1988,2051,2568-2606,2633-2704`).

### Key import

Import init/submit posture gates and direct import MFA/audits (`routes/vault.ts:13233,13286,13335,13359-13447`). `V:3046-3075` derives/encrypts caller material and reads `existingAgent` before mutation. In R savepoint (standalone vault: its own tx), custody tuple advisory xact lock, then tenant agent `FOR UPDATE`, then external-wallet check (`V:3084-3117`). Missing locked row is not a rejection; `:3119-3159` branches on the **old** row to update/insert agent and legacy key, then upserts chain key and wallet at `:3162-3204`. No signing. External handle import also checks presence/protection after provider registration, under custody lock then agent lock (`V:3309-3356`); preserve that final check.

### Mnemonic restore

`routes/user.ts:5009` -> `packages/vault/src/user-wallet.ts:540-556` -> `V:1904-1959`: absent means create via a separate insert path (`V:1786-1855`); existing means check recoverable type, stored addresses and external metadata **before** the write tx. Derive/encrypt, then in R savepoint or standalone tx lock unscoped custody tuples EVM then Solana; only wallet metadata is reread (`V:1961-1999`). Agent UPDATE, legacy/chain key and wallet writes (`:2001-2088`) follow without a locked protection/type/identity check. Apply defaults after return. No signer.

### Protected create

`routes/agents.ts:1076-1086,1150-1207`: admin/MFA, config, reserved-id check, authorization audit on R, then vault. `V:1557-1572,1611-1643` validates config and mandatory matching completion audit. Under tenant audit advisory lock (`packages/db/src/audit-chain.ts:537-563`), insert protected agent **already configured**, baseline policies, encrypted legacy/chain keys and wallet rows (`V:1628-1714`); append completion audit before releasing same tx/savepoint (`:1716-1722`). FK insert takes tenant key-share; no window of signable unprotected posture. No signer dispatch.

### Tenant deletion

Ordinary: `routes/platform.ts:2335-2356,2412-2452`, deletion-audited tx: tenant deletion advisory fence -> tenant `FOR UPDATE` -> tenant's agents `FOR UPDATE`; refuse protected, otherwise preflight/cleanup, audits then deletes, including parent cascade. Audit lock is deferred (`packages/db/src/audit-chain.ts:512-519`). Personal: P transaction sets reserved platform context, calls bootstrap wrapper with `false`, audits, then `true` (`routes/platform.ts:2200-2222,2230-2269`); this wrapper uses the platform audit chain first. `packages/db/drizzle/0130_personal_tenant_protected_agent_guard.sql:35-50,89-105,146-165` takes lifecycle locks, redundantly locks all agent rows, refuses protected, otherwise prepares/deletes. The redundant lock requires privileges the function's effective role does not have. No officer vote or signer on either branch.

## 2. Target protocol

### Lock order and transaction ownership

For overlapping operations use one order, skipping unused classes: **account lifecycle/user row/ordered owner lifecycle -> tenant deletion fence -> tenant parent -> membership -> agent spend/authority -> sorted custody tuples -> tenant-scoped agent row -> linked transaction -> approval/intent and other child rows -> tenant audit chain**. For several agents/rows acquire in ascending primary-key order; sort custody by `(tenant, agent, family, venue)` with null venue first. Deletion's account advisory and user row precede owner lifecycle, as today. For an absent agent, take the shared agent-authority advisory key before probing; a missing row cannot be locked. Agent insertions and retirement must participate, including import/create variants; keep FK and unique conflicts fail-closed. This is a rule on **acquired locks**, including implicit update/FK locks, not just `SELECT FOR UPDATE` statements.

For paths taking both resource and audit locks, use a deferred-chain audited callback on the **same handle** (`audit-chain.ts:524-563`); acquire all needed conflicting resource locks before the first append. Do not just change the intent helper: migrate contending direct policy/quorum writers (including templates), reservation and execution checkpoint, creation and deletion together. Pre-lock rows to be changed after an authorization audit, or commit that preflight audit separately before taking resource locks; never hold that earlier chain lock across a subsequent domain lock. Preserve completion audit atomicity. Personal deletion's wrapper runs preflight with locks before its first audit. Test actual trigger/FK ordering as well as explicit locks. In particular, do not nest an independent unit under R's spend or audit lock. No user of a retained S custody lock may call back to another connection for a lock earlier in this order.

### Officer decision (one top-level commit)

1. R authenticates the actual session, checks MFA and parses the request. Before any request-owned lock/write, branch protected review into a scoped coordinator. Use authenticated tenant context and user id on a fresh DB handle (`context.ts:909-922` pattern); pass its `tx` explicitly through policy, approval, nonce and audit helpers. No outer `writeVaultAudit`, spend lock, approval update, or mutable input visible only to R. No ambient fallback when the independent handle cannot be obtained. Budget pool slots/timeouts; deny before I/O on exhaustion.
2. Start I at READ COMMITTED, transaction-local tenant/user bindings. Reread and lock the active user, take the tenant deletion fence, tenant parent `FOR KEY SHARE`, and membership `FOR SHARE` (current owner/admin, as at `routes/vault.ts:1933-1946`); acquire spend and authority advisories in that order. Lock the following rows **on I**, failing closed on zero or ambiguous matches (SQL uses named parameters):

   ```sql
   SELECT id FROM users WHERE id=:user AND deactivated_at IS NULL FOR SHARE;
   SELECT public.steward_lock_tenant_deletion(:tenant);
   SELECT id FROM tenants WHERE id=:tenant FOR KEY SHARE;
   SELECT id FROM user_tenants WHERE tenant_id=:tenant AND user_id=:user
     AND role IN ('owner','admin') FOR SHARE;
   SELECT pg_advisory_xact_lock(hashtextextended(:agent,0));
   SELECT pg_advisory_xact_lock(hashtextextended('steward_agent_authority_' || :tenant || ':' || :agent,0));
   SELECT * FROM agents WHERE tenant_id=:tenant AND id=:agent FOR SHARE;
   SELECT * FROM transactions WHERE agent_id=:agent AND id=:tx FOR UPDATE;
   SELECT * FROM approval_queue
     WHERE agent_id=:agent AND tx_id=:tx AND approval_kind='transaction'
       AND (tenant_id=:tenant OR tenant_id IS NULL) ORDER BY id FOR UPDATE;
   ```

   The agent join is the tenant authority for legacy null `approval_queue.tenant_id` (`routes/vault.ts:1971-1985`); `transactions` has no tenant column. Require exactly one queue row. Require protected valid config, pending transaction, pending unconsumed approval, ordinary primary EVM transaction, supplied digest = stored digest = recomputed digest of **locked** tenant/agent/chain/to/value/data. Validate pinned destination and enforce existing freeze, payload normalization, backend/identity, current policy revision, rate/spend and hard-deny checks. Reject unsupported surfaces without falling through to a raw signer. Recheck mutable bindings at dispatch; never decrypt a key to authorize the vote.
3. Apply existing officer evaluator to the locked list and authenticated user: configured officer, not the proposer where applicable, no duplicate, same digest. Count distinct eligible binding votes, including this vote; do not trust array length. Below threshold update **only** `officer_approvals` using the predicate below; require one returned row, append required vote audit, commit and return pending. No signer token. Invalid/duplicate vote never changes the list. For a deciding vote execute one CAS on I:

   ```sql
   UPDATE approval_queue
      SET officer_approvals=:new_votes, status='approved', resolved_at=:now,
          resolved_by=:resolver, resolved_by_type='user', resolved_by_id=:user,
          consumed_at=:now, consumed_by='steward-protected-signer'
    WHERE id=:queue AND agent_id=:agent AND tx_id=:tx AND approval_kind='transaction'
      AND (tenant_id=:tenant OR tenant_id IS NULL) AND review_digest=:digest
      AND status='pending' AND consumed_at IS NULL
      AND EXISTS (SELECT 1 FROM transactions WHERE id=:tx AND agent_id=:agent AND status='pending')
   RETURNING id, tx_id, consumed_at;
   ```

   Bind `:resolver` in the existing `${type}:${id}` format (`user:<authenticated user id>`), alongside the typed resolver columns (`routes/vault.ts:5726`).

4. Exactly one row is success; otherwise no dispatch. Leave the linked `transactions` row `pending` at claim commit and through signing; the consumed queue row distinguishes it from an unclaimed proposal. Every generic pending cleanup, failure or expiry writer must lock the linked transaction first and exclude a matching consumed approval under that lock before mutating either row. This includes pending/approved failure updates such as `routes/vault.ts:3471`; status alone is not a guard. Test expiry against claim in both lock orders. If a spend cap depends on an outstanding attempt, reserve its amount under the spend lock on I and include unresolved reservations in subsequent decisions; do not reopen budget on an unknown outcome. Mint and consume the normal request-bound execution nonce on I, binding the same payload, policy revision, backend identity and approval to this attempt. Append required decision/claim and authorization evidence with the same `tx` before **COMMIT**. Audit/nonce failure rolls the entire unit back. No key decrypt, provider, RPC signing or broadcast inside a retryable transaction callback. No HTTP response or permit until the outermost commit is acknowledged. Remove the protected R update at `routes/vault.ts:5721` and the separate raw-vault DB claim at `V:688`. Keep ordinary/non-protected and Solana recovery decisions distinct.
5. Only the successful coordinator returns a private, non-serializable one-shot dispatch permit to the governed signer. Bind it to queue PK, linked tx, tenant, agent, review and full execution payload digests, backend identity, and consumed nonce id. Do not mint it from `approvalId`, a DB reread, JSON, or a nonce alone. Consume the in-process permit once, synchronously, before any asynchronous signer path. Preserve gateway digest/backend validation; replace its old nonce-consumption callback for this path with validation of the already committed, matching permit (no second nonce CAS). Raw vault requires the private handoff at its signing boundary for a protected row. Re-lock the tenant agent, validate still-protected posture, queue PK/tx lineage and digest, freeze and custody; snapshot ciphertext or provider binding on that same locked generation **before** releasing the row. Direct signers without a permit must reject under that lock. Move the venue address/decrypt precheck behind it, including under S. Use tenant RLS on any new signing connection. Reject a changed generation/binding rather than downgrading to unprotected signing. Releasing I before external I/O does not license an unlocked second key lookup.
6. Post-sign, commit signed/broadcast evidence and matching audit in a fresh tenant unit using tx/claim identity, not R's eventual outcome; return an existing result on a duplicate request only if already durably recorded. On verified refusal before dispatch set the linked transaction to `failed`; a provider timeout, ambiguous commit acknowledgment, crash after claim/before sign, or missing completion is **spent, not retryable**. For ambiguity, a claim-aware finalizer (or reconciler after a crash) first verifies the committed consumed claim, then CASes the linked `pending` row to `outcome_unknown` without overwriting a recorded result. Keep its spend reservation charged independently of status until reconciled. For unknown outcomes, reconcile stored evidence or query a provider by attempt identity without signing. Never clear `consumed_at`, reset votes, or re-mint a permit, including in catch/finally and recovery. A new proposal with a new tx id and fresh votes is a separate decision only after resolving possible broadcast. This buys at-most-once dispatch, not exactly-once external effects.

**PGlite:** Two overlapping transactions on its one connection cannot implement this contract (`packages/db/src/client.ts:582-591` explicitly rejects this override inside a tenant tx). Prefer sequential top-level phases: finish the read/auth phase, run/commit a tenant-bound decision unit, then run signer/finalization outside it. If middleware cannot relinquish R, reject protected execution before taking the deciding vote or doing I/O; never substitute a savepoint or a process mutex for durable commit. The same no-I/O rule applies to an unknown database driver.

**Import and restore:** Derivation/encryption can be prepared outside the tx, but authority cannot. With tenant parent, shared authority advisory and sorted custody locks held, select the tenant agent `FOR UPDATE` including protection, type, address, platform/owner identity; fail on protected. Re-read the scoped wallet rows under lock. Only that result selects update vs create. For an existing-only HTTP operation, missing or replaced means conflict/not found; never recreate it from a stale preflight. For explicit create-if-absent, insert under the same fence, fail on PK conflict, never upsert over a different tenant/generation. For restore compare derived EVM/Solana addresses and recoverable type/owner with the locked agent and wallets and refuse external custody. Change keys, wallet rows and required audit on that tx; no delete/update by bare agent id after a missing or mismatched tenant row. Do not apply hosted defaults to a newly observed generation after commit without a new locked check.

## 3. Review findings and their disposition

| Finding | Resolution and observable result |
|---|---|
| Round 2 R1: final vote invisible on PG | Steps 2-4: decision and claim on I, no intermediate approved state on R; observer sees both before first signer call. |
| Round 2 R2: personal deletion requires agent UPDATE | Section 4: keep the parent lock; read children, do not lock them. Ordinary eligible personal deletion still works. |
| Round 2: embedded rollback erases claim | Top-level phases or explicit refusal; R rollback cannot create new signing authority. |
| Round 2: intent vs admin deadlock | Resource-before-audit order at reservation, mutation, checkpoint and contending admin writes. No opposite edge on the agent row. |
| Round 2: stale import branch | Locked presence/posture chooses branch; no orphan key write or stale create-on-update. |
| Round 2: mnemonic restore | Revalidate identity, type, custody and protection inside both-family write fence. |
| `56c4b2f6`: repeat execution from historical quorum | Pending-only CAS + consumed marker + private permit; historical approved rows, even without consumption timestamps, never mint authority. |
| `56c4b2f6`: generation swap during direct sign | Step 5: locked posture and key snapshot; no early venue decrypt or unlocked second read. |
| `56c4b2f6`: missing required protected-create audit | Keep agent, policies, keys and completion audit on the same tx; audit failure rolls back all rows. |

## 4. Migration 0130: keep the parent lock, not an agents privilege

Delete exactly `PERFORM 1 FROM public.agents a WHERE a.tenant_id = p_tenant_id FOR UPDATE;` at `0130_personal_tenant_protected_agent_guard.sql:94`; replace the adjacent misleading comment. Keep `IF EXISTS ... a.is_protected` and the status returned at lines 95-102. `0123_personal_lifecycle_invariants.sql:360-385` already locks account, user, ordered owner lifecycles, tenant deletion fence, **then tenant FOR UPDATE**. Inserting a protected agent needs a conflicting key-share on that parent FK (`packages/db/src/schema.ts:466-472`). If insertion wins, the subsequent check sees it at READ COMMITTED; if delete wins, creation waits and fails the FK. The parked implementation sets protected posture at insertion. The develop route instead inserts an ordinary agent, then applies protection by updating it. In slice 1, that update transaction first locks the same tenant parent `FOR KEY SHARE`. A delete-first update finds no parent and fails; a protection-first update commits before the delete checks `is_protected`. Neither path depends on locking a nonexistent child row.

Use `CREATE OR REPLACE` of the same public function/signature and existing bootstrap wrapper; preserve owner, search path, grants and reserved platform checks. Bootstrap has SELECT on agents (`scripts/postgres/rls-bootstrap.sql:579`), not UPDATE; do not add it, change owner, grant BYPASSRLS or add a definer function. No new table/policy: no `ENABLE` or `FORCE ROW LEVEL SECURITY` delta; retain existing enforcement. Run `bun scripts/generate-rls-policy-manifest.ts` and verify generated TS/SQL manifests unchanged; no new bootstrap allowlist entries or function-manifest signature changes. Verify with actual app/platform/bootstrap role deployment, not only CI's migration owner. 0130 is absent on `65d49e80`; correct the unpublished migration on port, register once in the Drizzle journal. If already deployed elsewhere, leave history immutable and use a new numbered replacement migration.

## 5. Proof on live PostgreSQL

Add `packages/api/src/__tests__/protected-agent-quorum-claim.real-pg.test.ts` and name it explicitly in a dedicated Bun step in `.github/workflows/ci.yml` job `integration` (display name **Integration Tests (Postgres)**, develop lines 477-493). Use the migrated PostgreSQL service after dependency installation/build/migration (519-528), as in the explicit vault race invocation at 559-562. Run `bun test ./packages/api/src/__tests__/protected-agent-quorum-claim.real-pg.test.ts` in its own process; supply the CI database environment, ephemeral signing/audit test config and provisioned least-privilege application/platform roles. Use admin connection for fixtures/inspection only. Assert effective app role is non-owner, not superuser/BYPASSRLS, and that bootstrap lacks agent UPDATE. Do not rely on the generic API sweep (607-622), which includes PGlite-forcing suites.

Copy the harness mechanics, not its credentials: `packages/vault/src/__tests__/custody-transition-race.real-pg.test.ts:25-45,73-120,142-155` uses unique fixtures, blocker and inspector clients, bounded lock observation and cleanup. Mount real tenant authentication, route, vault and audit on PG; replace external signer/broadcast only with a counting test double. Assert distinct backend PIDs and inspect `pg_blocking_pids`/`pg_locks` at barriers, not sleeps. Make the named CI step fail on missing PG, embedded mode, skipped suite or zero tests. Include a foreign-tenant role probe and configure a bounded lock timeout so that reverting to the split transaction fails promptly. Test in both serial orders where meaningful.

| Schedule | Assertion at the barrier and after completion |
|---|---|
| Two officers competing for last slot; two racing before last slot | At threshold exactly one CAS winner/permit/signer invocation; losers conflict without overwriting votes. Starting two short of quorum records both distinct votes and signs once. Duplicate user, proposer, changed digest and wrong tenant cannot count. |
| Final vote visibility | Keep R open; pause winner immediately before first decrypt/provider call. Third connection sees final voter, full quorum, approved, resolver, consumed marker and required audit **together**. Release; legitimate primary EVM signing succeeds, including venue assertion. A test that only observes conflicts does not pass. |
| Rollback/failure | Fail required audit or nonce before commit: no deciding vote/claim/dispatch. Force R rollback after committed claim and after signed-only output; fresh connection sees spent quorum; replay signer count stays at one. Provider timeout/refusal leaves spent claim. |
| Crash after commit before sign | Stop worker at postcommit/pre-dispatch barrier; restart with fresh process and repeat `/approve` and raw sign. Zero signer calls, claim survives; no takeover on timeout. Also interrupt after provider accepts but before finalization: observer sees spent claim, exactly one external call. |
| Lock order | Overlap actual policy/quorum intent checkpoint with direct admin mutation of same agent, and reservation with deletion. Hold first ordered lock, establish waiter, then release; bounded success or documented conflict, no `40P01` or timeout. Verify final protected data and audits, not just absence of exception. |
| Key import / mnemonic restore | Pause after initial read, remove old unprotected generation and recreate protected before writer resumes. Also cover existing-to-missing, absent-to-present, wrong tenant, changed recoverable address/type, and external handle winning a family lock. Assert no protected key/wallet/agent change, no custody downgrade, no unexpected creation. For writer-first assert coherent old generation only. |
| Other invariants | Race direct sign with protected recreation (no new-generation key or provider call); inject protected-create completion-audit failure (zero agent/policy/key/wallet residues). Exercise ordinary eligible personal deletion and protected refusal through real bootstrap wrapper in prepare+execute, and creation racing deletion in both orders. |

Keep `packages/vault/src/__tests__/protected-signer.test.ts` for pure config/digest/vote rules and the mounted `packages/api/src/__tests__/{protected-signer-lifecycle,protected-agent-direct-sign-guard}.test.ts` cases for route denials, eligibility, maker/checker, policy, atomic create and stale generations. Update positive historical-approval fixtures to drive a real deciding vote; keep replay negatives. Embedded positive signing requires the sequential commit boundary; test unsupported ambient-transaction refusal separately. PGlite is not evidence for cross-connection visibility, bootstrap privileges or deadlock absence.

## 6. Implementation slices and gates

1. **Deletion guard only.** Port 0130, status mapping and restricted-role integration cases. Gate: migrated PG bootstrap preflight/execute, protected refusal and FK race; migration gap/backfill, role deployment and manifest diff clean.
2. **Resource locking and immutable custody.** Introduce shared order and propagate through contending intent/admin/delete/create/import/restore paths as one lock-protocol change. Retain atomic protected-create completion audit. Gate: bounded two-session inversion and custody races, audit-failure rollback, mounted guards, existing custody-transition real-PG suite. Do not release mutually inverse callers in different versions without a coordinated rollout.
   Review by caller, then ship together:
   - Intent: trace reservation, mutation and checkpoint through the first audit append.
   - Admin: check direct and template writes against the intent order.
   - Delete: check ordinary and personal preflight, parent locks and cascades.
   - Create: check absent-agent serialization, FK acquisition and atomic completion audit.
   - Import: check both family and external bindings against the locked generation.
   - Restore: check ordered two-family custody locks and the create-if-absent branch.
3. **Protected vote-to-dispatch vertical slice.** Route, nonce/permit, raw snapshot, PGlite phase handling, no-reopen finalization, formal model and explicit PG CI step as one change; no intermediate public callable signer. Gate: every positive and negative schedule above in the named job, existing unprotected EVM/Solana recovery and PGlite tests, `bun run scripts/gate.ts --strict-tools` with covered Quint/ITF freshness and mutant checks. Require independent review before enabling. Do not deploy the blocked head as a prerequisite.

## 7. Supervisor decisions requested

- Is fail-closed protected execution acceptable for embedded deployments until middleware supports sequential top-level transactions, or is full PGlite positive-path parity a release gate?
- For a spent claim with no result, which operator owns reconciliation, and should the API expose a distinct `outcome_unknown` response versus conflict with a status link? Neither permits automatic re-signing.
- Should legacy approved-but-unconsumed protected proposals require fresh submission (recommended), and has any environment applied 0130 already?
- Can the Integration job provision the restricted role set and coordinate rollout of the common lock order across replicas? Keep production approval blocked until the app-role positive path is observed.
- How many simultaneous pool connections does one request hold? R stays open while I votes (at least two slots on PG); measure peak demand including venue sessions and size the pool or bound admission before enabling.
- Can old and new servers coexist during slice 3? Unverified: the old request transaction holds the queue row lock; at READ COMMITTED the new pending-only UPDATE should wait, then match zero rows if the old approval commits. Rollback instead restores eligibility; test whether any old dispatch could already have escaped. Drain old approvers before enabling unless both commit and rollback schedules prove safe.
