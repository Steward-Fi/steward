# #966 slice 2: lock acquisition inventory

The "current acquisition" tables below describe the code BEFORE slice 2, at the slice 1 head `d88ffdf0`; their `file:line` references are pinned to that commit. The final section describes the slice 2 head. Paths are relative to `packages/api/src/` unless
prefixed; `V` is `packages/vault/src/vault.ts`. Canonical classes follow
`protected-agent-quorum-claim.md` section 2: 1 account/user/owner lifecycle, 2 tenant
deletion fence, 3 tenant parent, 4 membership, 5 agent spend/authority, 6 sorted custody,
7 tenant agent row, 8 linked transaction, 9 approval/intent/child rows, 10 tenant audit chain.
R is the request transaction, I an independent tenant transaction.

## Intent

| Step | Current acquisition (`file:line`) | Target | Inversion |
|---|---|---|---|
| Reservation | `routes/intents.ts:1738` audited tx takes chain (10) first, then fence (2) `:1746`, agent KEY SHARE (7) `:1748-1752`, intent CAS (9), audit | 2, 7, 9, 10 | 10 before 2/7. Against deletion (2 -> 7 FOR UPDATE -> audit deferred) the fence serializes it, but the chain lock is held while waiting on the fence |
| Mutation (policy/rule/quorum) | executor on I `routes/intents.ts:1459,1499-1556,1571-1679`: policy/quorum child writes (9) take an implicit agent KEY SHARE (7) via the FK; no authority advisory (5) | 5, 7, 9 | Missing 5: child rows are written without the shared authority key that every direct writer holds |
| Checkpoint | `routes/intents.ts:1851` nested audited tx on the same I takes chain (10) while 7 and 9 from the mutation are still held | 10 last | None by itself, but see admin |

## Admin (direct and template writers)

| Caller | Current acquisition | Target | Inversion |
|---|---|---|---|
| Direct policy `PUT /:agentId/policy` `routes/agents.ts:1975` | audited tx takes chain (10), then authority (5) and agent FOR UPDATE (7) via `lockAgentAuthority` `:446-461` | 5, 7, 9, 10 | 10 before 5/7: inverse of the intent edge (intent holds 7, waits on 10; admin holds 10, waits on 7) -> `40P01` |
| Signers, key quorums, policy set and rules `routes/agents.ts:2775,3027,3140,3461,3624,3733,4057,4192,4323,4408` | preflight `writeAgentAudit` on R holds chain (10) until R commits, then the same 10 -> 5 -> 7 sequence | 5, 7, 9, 10 | Same inverse edge, plus the earlier chain lock is held across a later domain lock |
| Template assign `routes/policies-standalone.ts:866-890` | preflight audit on R (10), audited tx (10), template row (9), then per agent 5 and 7 | 5, 7 (sorted), 9, 10 | 10 and 9 before 5/7 |
| User wallet signers `routes/user.ts:1056,5290,5465` | preflight audit (10), audited tx, 5, 7 | 5, 7, 9, 10 | Same as direct signers |

## Delete

| Caller | Current acquisition | Refuses protected under lock |
|---|---|---|
| Ordinary agent delete `services/agent-deletion.ts:72-316` (routes `routes/agents.ts:2177`, `routes/platform.ts:2953`) | deferred chain; fence (2) `:87`, agent FOR UPDATE (7) `:112-116`, child rows (9), audit (10) | No. `routes/agents.ts:2160` checks unlocked before the tx; `routes/platform.ts:2953` does not check |
| `deleteAgentRows` `routes/agents.ts:391` (create rollback) | child rows (9) then agent (7) by bare id | No |
| `deletePlatformCreatedAgent` `routes/platform.ts:256` (create rollback) | 9 then 7 | No |
| Claim source retirement `routes/user.ts:4671` | chain (10) first, then agent DELETE (7) | No |
| Account wallet retirement `services/account-wallet-lifecycle.ts:178` | chain (10), lifecycle row (9), account advisory, agent DELETE (7) | No |
| Ordinary tenant delete `routes/platform.ts:2334` | deferred; 2, tenant FOR UPDATE (3), agents FOR UPDATE (7) | Yes (slice 1) |
| Personal tenant delete `0130` via `routes/platform.ts:2217,2272` | 1, 2, 3; reads children | Yes (slice 1) |
| `steward_platform_delete_user_v2` `packages/db/drizzle/0123_personal_lifecycle_invariants.sql:628` | 1 (lifecycle, user); deletes user rows only | Not an agent deletion path: `agents.owner_user_id` has no FK and the function refuses while the personal tenant exists, so no migration is needed |

## Create, import, restore

| Caller | Current acquisition | Target | Inversion |
|---|---|---|---|
| Protected create `routes/agents.ts:1150-1207` | authorization audit committed on R (10), `vault.createAgent` insert (implicit tenant KEY SHARE 3), then `applyProtectedAgentPosture` 3 -> 7 | 3, 5, 7, 9, 10 | Audit held on R across 3/7 |
| Key import `V:2620-2780` | unlocked `existingAgent` read `:2654`, then custody (6), wallet read, agent write chosen from the stale read | 5, 6, 7 FOR UPDATE with `isProtected`, then writes | Missing 5 and 7; stale branch; no protected refusal |
| Mnemonic restore `V:1486-1690` | unlocked agent and wallet reads, custody evm then solana (6), agent UPDATE (7) by bare id | 5, 6 sorted, 7 FOR UPDATE with protection/type/identity | Missing 5 and locked 7 recheck; no protected refusal |

## Final acquisition sequences (slice 2 head)

### Primitive

`withOrderedMutation(tenantId, plan, mutate, completionAudit)` in `packages/db/src/lock-order.ts` is the one ordered unit. In a single tenant-audited transaction with a deferred chain lock it acquires every class named in `plan` in canonical order with ascending keys inside each class, runs `mutate`, then appends. `plan` names the implicit acquisitions explicitly: `tenantParent: "key share"` is the FK lock of an agent or child INSERT, `agentRows` is the row lock of an UPDATE or DELETE, `linkedTransactionsOf` is the transaction rows a delete or cascade reaches. `mutate` receives `queueAudit`, which only buffers: authorization evidence queued there and the completion events are appended after `mutate` returns, so no statement of the mutation runs after an append. A refusal that `mutate` returns keeps its queued attempt evidence; a throw rolls the unit back. An optional `afterQueuedAudit` runs between the queued and the completion events for side effects that are not transactional and must not precede the authorization evidence.

`acquireOrderedLocks(tx, tenantId, plan)` is the same acquisition for a unit another module opened. The vault custody unit keeps its own helper, `lockTenantAgentForCustody` (`packages/vault/src/vault.ts`), which takes 3, 5, 6 sorted, then the complete agent row set (target plus `alsoLockAgents`) in ascending id order.

Committed units: `commitPreflightAudit` (chain only), `runCommittedAuditedUnit` (deferred chain) and `runCommittedUnit` (the vault opens the transaction) in `packages/api/src/services/ordered-audit.ts` run on an independent tenant transaction on PostgreSQL, so nothing they lock is held by the request. On embedded PGlite they run inline under a separate checker scope; PGlite has one connection and no lock waits, and is not evidence of a commit boundary.

### Checker

`packages/db/src/lock-order-tracker.ts`. State belongs to the innermost transaction boundary: an explicit scope, else the tenant transaction (savepoints share it), else the JS handle. Outside production it throws `LockOrderViolation` when a class is requested after a later class, and when a key of the same class is requested after a greater key of that class (authority keys, custody tuples, agent rows). A lock already held under the same key is not rechecked. `markLockOrderSavepoint` restores the observations when a savepoint rolls back (`withOrderedMutation`, the audited savepoint in `audit-chain.ts`, the vault custody unit); a released savepoint keeps them. The agents, intents, policies, vault, user, accounts and platform routers wrap each request in `runInRequestLockOrderScope`, so a mounted request without tenant middleware is still one transaction for the assertion. The only exemption is `NODE_ENV === "production"`.

Limits: the checker sees annotated acquisitions only. It does not see raw SQL outside the primitives, lock upgrades, or locks taken inside database functions, and it keys on the request context rather than a backend PID. Zero violations is not proof of order; the real-PG suite is the proof for the schedules it covers.

### Sequences

| Caller | Final sequence |
|---|---|
| Agent policy, signer, key quorum, policy set and rule writers (`routes/agents.ts`) | `withOrderedMutation`: 3 tenant KEY SHARE, 5 authority, 7 agent FOR UPDATE with posture (403 on protected); mutate: 9 child row locks and writes; 10 queued authorization, then completion |
| User wallet signer create and revoke (`routes/user.ts`) | same plan and order |
| Template create, update, delete (`routes/policies-standalone.ts`) | preflight audit committed separately; 9 template row; 10 completion |
| Template assign | `withOrderedMutation`: 3, 5 sorted, 7 sorted in one `ORDER BY id` statement; mutate: 9 template row, policy rows, replace; 10 queued authorization, then completion |
| Claim token rotate | `withOrderedMutation`: 5, 7; mutate: recheck of the claimed marker on the locked row (409 when a reservation landed), agent UPDATE as a CAS on that marker; 10 queued authorization, then completion |
| Intent reservation (independent unit) | 2 fence, 7 agent KEY SHARE, 9 intent CAS, 10 |
| Authority intent execution (independent unit) | 3, 5, 7 with posture (403), live baseline recheck (409 when an admin write intervened), 9 child writes, 9 checkpoint CAS, 10 |
| Intent failure | 9 intent CAS, 10 |
| Intent finalization (request transaction) | 9 intent CAS, 9 webhook config and delivery rows (enqueue), 10 final append |
| Manual authorize, reject, cancel, fail, expire (request transaction) | 9 guarded intent UPDATE, then 10 attempt and completion evidence with the eager wrapper; the request takes no lock after them |
| Intent outcome-unknown (independent unit) | `withOrderedMutation`: 7 agent KEY SHARE, 8 evidence transaction, 9 intent CAS, 10; a lost CAS throws, so evidence and CAS share one rollback boundary |
| Agent deletion (`services/agent-deletion.ts`) | `withOrderedMutation`: 2 fence, unlocked executing-intent refusal, 5, 7 with posture, 8 linked transactions; mutate: 9 proxy, provider, intent, lease and capability children, then deletes; 10 authorization, then the non-transactional token revocation (`afterAuthorizationAudit`, no database locks), then completion. Both route callers run this on the request transaction; a refusal keeps its authorization evidence |
| Agent token mint (`services/context.ts` `createAgentTokenForExistingAgent`; tenant route, platform route, enrollment) | `withOrderedMutation`: 5, 7 FOR UPDATE; each caller passes a required posture policy; the tenant endpoint's `refuse-protected` is applied to the locked row (403, attempt evidence kept, nothing signed), platform and enrollment pass `allow-protected`; the token is signed under the locks; 10 queued authorization, then completion. A failed append withholds the token. Enrollment still writes its own stage audits with the eager wrapper before and after the unit and passes no evidence into it |
| Platform single and batch agent create (`routes/platform.ts`) | preflight committed separately; one committed vault unit per agent: 3, 5, 6 sorted, 7 insert, keys, per-item policies, 10 completion. The compensating delete helper is removed |
| Ordinary tenant deletion | 1 each member's account advisory in ascending user id order, then the tenant owner-lifecycle advisory (the keys the membership-delete trigger takes during the cascade); 2, 3 FOR UPDATE, 4 membership FOR UPDATE in user id order with the set revalidated against the held account advisories (409 `membership changed` otherwise), 7 agents `ORDER BY id`, 8 linked transactions in id order, 9 capability plugin rows, child deletes and the parent cascade, 10 both audits. The member set that names the advisories is read without a lock, so a member added concurrently is refused, not ordered |
| Platform member removal and role change | authorization audit committed separately; 1 account advisory, session advisory, owner-lifecycle advisory; 4 membership row FOR UPDATE; 9 refresh tokens; 10 completion. Member removal also takes the same three advisories in an earlier read-only preflight transaction on the request |
| Personal tenant deletion | on the platform transaction: bootstrap preflight (1, 2, 3), bootstrap execute and cascade (same locks), then 10 both platform audits |
| Account wallet recovery and inline retirement | one committed unit PER wallet: 2, 5, account advisory, 7 with posture (protected: attention and backoff), 8 linked transactions, 9 lifecycle, 10. The candidate list is read in its own job transaction. From a request each unit runs on an independent transaction, so it requests the fence with no later class held by the request |
| Configured-account provisioning (`routes/accounts.ts`) | wallets in ascending wallet id order, one committed vault unit each: 3, 5, 6, 7 insert, keys, 9 lifecycle row inserted as `provisioned` inside that unit. Adoption (create and update) is one deferred-chain unit on the request: 3, 5 staged wallets sorted, account advisory, 7 attached and staged wallet rows in one `ORDER BY id` statement, 9 account, membership and lifecycle rows, 10 completion |
| Ordinary create, batch create, pregenerated wallet create | preflight committed separately; one committed vault unit per agent: 3, 5, 6 sorted, 7 insert, keys, child writes, 10 completion |
| Venue wallet create | preflight committed separately; committed vault unit: 3, 5, 6, 7 with posture, key and wallet rows, 10 completion |
| Protected create | preflight committed separately; vault unit: 3, 5, 6, 7 insert, keys, posture, policies, 10 completion |
| Claim reservation (independent deferred unit, bound to the personal tenant) | 3 target tenant KEY SHARE, 5 target authority, 7 source agent UPDATE then target agent INSERT, 9 lifecycle and freeze rows, 10 authorization. Resume: 3, 5, 9 lifecycle lease, no append. OPEN: see S2b-1 for the cross-tenant source read |
| Claim imports | vault unit: 3, 5, 6 sorted (both families), 7 target and source in ascending id order, 8 linked transactions of the source, keys, 9 lifecycle advance |
| Claim adoption and retirement | 7 source agent, 8 its linked transactions, 9 lifecycle, policies and freeze, 7 source DELETE under the held row lock, 10 completion |
| Key import (HTTP) | preflight committed separately; vault unit: 3, 5, 6, 7 locked-first: required to exist (404) and unprotected (403) on the locked row, keys, 10 completion with `walletAddress`. The two-request encrypted submit is disabled by default (409) pending a generation id; see below |
| User wallet key import | one observation decides existing or absent; existing must still exist under the lock (409 otherwise), absent refuses if a row appeared (409); defaults inside the unit |
| Recovery setup (create) | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 insert, keys, defaults, 10 completion |
| Mnemonic restore | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 with posture, then authorization of type, EVM identity and platform binding against the locked row (the locked read is authoritative; the UPDATE writes only the derived address and, when supplied, the caller's platform binding, never a value from the pre-lock read), keys, defaults, 10 completion with `restoredExisting` |
| External handle import | 3, 5, 6, 7 with posture before key material |

### Existing-row authorization: locked-first

The agents table has no generation column and none was added. No value readable before the lock identifies an incarnation, so single-request existing-only writes do not bind to anything read before the lock. `lockTenantAgentForCustody` takes the ordered locks, reads the target row FOR UPDATE, and decides on that row, which stays locked until the unit commits:

- missing: `AgentChangedError`. The row is never created by an existing-only write.
- protected: `ProtectedAgentCustodyError`, mapped by the import routes to 403 `PROTECTED_AGENT_IMMUTABLE`.
- otherwise the caller's `authorize(current, ...)` runs on the locked row. It is a required property of `{ kind: "existing" }`.

Callers:

- `POST /vault/:agentId/import` passes `lockedRowIsAuthoritative()`. The target is named by the route's tenant and agent id and there is no earlier incarnation to preserve. Missing under the lock is 404, protected is 403. Its unlocked reads are early refusals only.
- User wallet import makes ONE observation (`getUserWallet`). Observed: `existing` with `lockedRowIsAuthoritative()`, so a wallet that is gone under the lock is 409 and is never recreated. Not observed: `absent`, so a wallet that has appeared is 409 and is never overwritten.
- Mnemonic restore reads the row once to choose create or restore. The restore branch authorizes recoverable type, the EVM identity the mnemonic derives and the caller's platform binding on the locked row; the create branch is expected-absent. It reads no row version. EVM addresses compare case-insensitively; Solana addresses exactly.

Stated consequence: in a single request, an unprotected agent recreated under the same id before the lock is the current target and is written to if it passes the same authorization. That is the locked-first contract; it does not pin an incarnation.

### Two-request encrypted import: submit DISABLED by default, pending generation id

`POST /vault/:agentId/import/init` issues a session and `POST /vault/:agentId/import/submit` consumes it later. Submit must refuse an agent replaced after init, and that needs an incarnation id the schema does not have. Review ruled that the PostgreSQL row version (`xmin`) is not acceptable as that binding, so:

- `/import/init` still works and still records the row version in the session.
- `/import/submit` fails closed BEFORE any mutation: 409 `ENCRYPTED_IMPORT_PENDING_GENERATION`, "Encrypted import is temporarily disabled pending generation binding; use plaintext import". No session is consumed, no audit is written, no key is touched. Every outstanding session is refused the same way.
- `STEWARD_ALLOW_INTERIM_ENCRYPTED_VAULT_IMPORT=true` re-enables submit outside production only; it is ignored when `NODE_ENV` is `production`. With it set, submit compares the session's row version on the locked row (`sessionRowVersion`), which is best-effort and not an incarnation check. The flow's existing tests run under this override.
- Flows disabled: the tenant-admin encrypted agent key import (`POST /vault/:agentId/import/submit`, SDK `submitEncryptedAgentKeyImport`). Not affected: plaintext `POST /vault/:agentId/import`, and the user wallet encrypted import (`/user/me/wallet/import/init` and `/submit`), which uses a different session and binds nothing to a row version.

The row version is read only for this flow: `lockTenantAgentForCustody` reads it solely when the caller sets `sessionRowVersion`, which only this route does. Why `xmin` was rejected:

- `xmin` is a 32-bit transaction id. A frozen row keeps its raw value, so a replacement written in a later epoch can show the same number without any wraparound during the session.
- Several versions written by one transaction share it.
- It also changes on any UPDATE of the row, so it refuses legitimate submits after an unrelated modification.
- Its behaviour on the restricted role under RLS has not been run on PostgreSQL.

### Single-request replacement: current behavior and what `0131` changes

Review also ruled that single-request existing-only writes must return 409 when their target was replaced, because each route observes the agent before the lock. That cannot be distinguished from the original without a generation id, so the current behavior is unchanged and documented by tests: an unprotected agent deleted and recreated under the same id before the lock is authorized on the locked row and written.

Once a database-assigned generation exists, these switch from "write to the replacement" to 409 with no write:

| Route | Observation to bind | Today on replacement | After `0131` |
|---|---|---|---|
| `POST /vault/:agentId/import` | the route's early `ensureAgentForTenant` read | 200, key written to the replacement | 409 |
| `POST /user/me/wallet/import/submit`, existing-wallet branch | the single `getUserWallet` observation | 200, key written to the replacement | 409 |
| `POST /user/me/wallet/recovery/restore` (mnemonic restore) | the pre-lock agent read that selects the restore branch | 200 when the replacement passes type, EVM identity and platform checks | 409 |
| `POST /vault/:agentId/import/submit` | the generation stored in the session at init | 409 (disabled) | enabled again; 409 on replacement or on a session without a generation |

Unchanged by `0131`: missing under the lock (404 or 409 as today), protected under the lock (403), expected-absent finding a row (409).

Options, none implemented:

| Option | What it is | Cost | Exact guarantee |
|---|---|---|---|
| (a) Migration `0131`: generation column | A `generation` column on `agents` with a non-reusable value assigned at INSERT (a sequence or `gen_random_uuid()` default), never updated. The session stores it; submit compares it on the locked row | One migration plus journal entry, schema and manifest review (a new column on an RLS table, no new policy), backfill of existing rows, and the vault insert paths must not supply it. Lifts the no-migration rule for this slice | Submit writes only to the row that existed at init. A delete and recreate always differs. Unrelated UPDATEs do not cause refusals. This is the only option that is an incarnation id |
| (b) Bind to an existing unique immutable column | Use a column already on `agents` | None, if one existed | Not available. `agents` has `id`, `tenant_id`, `name`, `wallet_address`, `platform_id`, `erc8004_token_id`, `owner_user_id`, `wallet_type`, `is_protected`, `protected_config`, `created_at`, `updated_at`. The only unique keys are `id` and `(tenant_id, id)`, which a recreate reuses. `created_at` is caller-supplied at millisecond precision and `wallet_address` is reproducible from the same key material |
| (c) Refuse submit when the agent changed after init, non-xid signal | Store the init time in the session (already there as `createdAt`) and refuse at submit when the locked row has `created_at` or `updated_at` later than it; optionally also compare a digest of the row's columns | No migration. Depends on every writer maintaining `updated_at` (several UPDATE paths set it by hand, some raw SQL paths do not) and on application and database clocks agreeing | Refuses a recreate or modification whose timestamps are later than init. It does NOT refuse a recreate that supplies an earlier `created_at` and `updated_at` (importKey and createAgent take them from the application clock), nor a writer that skips `updated_at`. Weaker than (a); comparable to the tuple the reviewer already rejected, plus a time bound |

Recommendation for the decision: (a). (b) does not exist and (c) cannot be made exact without a database-assigned value, which is (a).

The agent token mint binds nothing to an earlier read: it applies the caller's required posture policy (`refuse-protected` or `allow-protected`) to the locked row.

### Known gaps (inside slice 2)

- Tenant deletion names its members with an unlocked read (`routes/platform.ts:2349`). A member added in that window is detected by the revalidation (`:2386`) and the deletion is refused with 409; it is not ordered. Member writers and the deletion are serialized by the account and owner-lifecycle advisories only for members that existed at the read.
- Manual intent transitions (`routes/intents.ts`, `writeAttemptAudit`) and the member-removal preflight still use the eager audit wrapper on the request transaction. Their appends are the last lock the request takes, which the request-scope checker enforces, but they are not deferred units.
- Writers outside this slice that append with the eager `writeAuditEvent` on a request and take no agent, custody or tenant-parent lock afterwards (signing freeze, key export, signing) are unchanged.
- Real-PG schedules exist for intent vs admin, reservation vs deletion, mint vs deletion and the custody races. There is no real-PG schedule for member writer vs tenant deletion, for failed-provision retirement vs tenant deletion, or for rotate vs reservation; those are covered on PGlite under the request-scope checker only.

## S2b: pre-existing defects deferred

These predate slice 2 (`872ca57c` has the same code shape) and sit outside the changes slice 2 made. They do not block slice 2. Token mint, configured-account provisioning and the pregenerated batch were also pre-existing, but their fixes are already committed on this branch and are described in the sequences above, so they are not listed here.

### S2b-1 Cross-tenant pregenerated claim is invisible under RLS (functional, not a lock inversion)

- Where: `routes/user.ts:4422` (reservation unit bound to the personal tenant), source reads and writes at `:4476`, `:4509`, `:4602`, `:4769`, and the key export at `:4644`. On `872ca57c` the same reads run inside `withTenantAuditedTransaction(personalTenant, ...)` on a request that `userSessionAuth` binds to the session tenant (`routes/user.ts:1927` there), so the binding is identical. Slice 2 changed which transaction the reservation runs on, not which tenant it is bound to.
- Conflict: the transaction carries `steward.tenant_id = personal-<user>`. The `agents` policy is `tenant_id = steward_rls.tenant_id()`, and the key and wallet tables derive from it. Every statement that names `tenant_id = sourceTenantId` therefore matches zero rows on the restricted role. The lifecycle table is the only one whose policy admits source OR target.
- Repro on PostgreSQL with RLS active and the restricted app role: create tenant `A` with a pregenerated wallet and a claim token; authenticate a user whose personal tenant is `personal-<user>`; `POST /user/me/wallet/claim-pregenerated` with `tenantId: "A"`. Expected 201; actual 404 `Invalid or already claimed wallet token`, because the `claimable` select returns no row. PGlite has no RLS, which is why `pregenerated-wallet-claim-lifecycle.test.ts` passes with distinct tenants.
- Why not fixed here: it needs either a source-tenant-bound transaction that the application opens on the strength of the claim token (an authorization-boundary decision, and a two-transaction custody protocol because one transaction cannot see both tenants' agents), or a definer wrapper (forbidden in this slice). Neither is privilege-neutral.

### S2b-2 Enrollment appends before it mints

- Where: `routes/agent-enroll.ts:218` (authorization stage audit, eager wrapper), `:234` (mint), `:250` (issuance stage audit).
- Sequences: enrollment takes 10 (append), then 5 and 7 (the mint unit), then 10 again. Agent deletion takes 2, 5, 7, 8, 9, then 10.
- Today the route is mounted without a tenant request transaction (`app.ts:338-339`), so each append commits on its own and no chain lock is held across the mint: the sequences do not overlap and there is no deadlock. It becomes the old mint inversion only if a request transaction is ever bound around it. Repro in that case: pause enrollment after `:218` on a request-bound transaction, start `DELETE /agents/:id` to the point it holds the agent row and requests the chain, release enrollment into the mint.
- Fix when taken: pass the stage evidence into `createAgentTokenForExistingAgent` as `authorization` and `completion`, as the tenant and platform token routes now do.

OpenAPI: the platform `DELETE /tenants/:id/agents/:agentId` route is not declared in the generated spec, so the new 403 `PROTECTED_AGENT_IMMUTABLE` refusal is documented here instead.
