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
| Key import (HTTP) | preflight committed separately; vault unit: 3, 5, 6, 7 locked-first: required to exist (404) and unprotected (403) on the locked row, keys, 10 completion with `walletAddress`. The two-request encrypted submit additionally requires the locked row to show the generation recorded at init (409 `AGENT_GENERATION_CONFLICT`); see below |
| User wallet key import | one observation decides existing or absent; existing must still exist under the lock (409 otherwise), absent refuses if a row appeared (409); defaults inside the unit |
| Recovery setup (create) | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 insert, keys, defaults, 10 completion |
| Mnemonic restore | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 with posture, then authorization of type, EVM identity and platform binding against the locked row (the locked read is authoritative; the UPDATE writes only the derived address and, when supplied, the caller's platform binding, never a value from the pre-lock read), keys, defaults, 10 completion with `restoredExisting` |
| External handle import | 3, 5, 6, 7 with posture before key material |

### Existing-row authorization: locked-first

Single-request existing-only writes deliberately bind nothing read before the lock, including `agents.generation` (migration `0131`, used only by the two-request encrypted import below): by accepted decision the row they lock is the authority. `lockTenantAgentForCustody` takes the ordered locks, reads the target row FOR UPDATE, and decides on that row, which stays locked until the unit commits:

- missing: `AgentChangedError`. The row is never created by an existing-only write.
- protected: `ProtectedAgentCustodyError`, mapped by the import routes to 403 `PROTECTED_AGENT_IMMUTABLE`.
- otherwise the caller's `authorize(current, ...)` runs on the locked row. It is a required property of `{ kind: "existing" }`.

Callers:

- `POST /vault/:agentId/import` passes `lockedRowIsAuthoritative()`. The target is named by the route's tenant and agent id and there is no earlier incarnation to preserve. Missing under the lock is 404, protected is 403. Its unlocked reads are early refusals only.
- User wallet import makes ONE observation (`getUserWallet`). Observed: `existing` with `lockedRowIsAuthoritative()`, so a wallet that is gone under the lock is 409 and is never recreated. Not observed: `absent`, so a wallet that has appeared is 409 and is never overwritten.
- Mnemonic restore reads the row once to choose create or restore. The restore branch authorizes recoverable type, the EVM identity the mnemonic derives and the caller's platform binding on the locked row; the create branch is expected-absent. It reads no row version. EVM addresses compare case-insensitively; Solana addresses exactly.

Stated consequence: in a single request, an unprotected agent recreated under the same id before the lock is the current target and is written to if it passes the same authorization. That is the locked-first contract; it does not pin an incarnation.

### Single-request replacement: ACCEPTED locked-first semantics (maintainers, 2026-12-11)

Decision: for single-request existing-only writes the row locked by the unit is the authority. An unprotected agent that was deleted and recreated under the same id before the lock is the current target of that request; it is authorized on the locked row and written, and the request succeeds. This applies to `POST /vault/:agentId/import`, the existing-wallet branch of `POST /user/me/wallet/import/submit`, and mnemonic restore. These routes bind nothing read before the lock, and they do not read or compare the generation. Unchanged: missing under the lock is 404 or 409, protected under the lock is 403, expected-absent finding a row is 409.

### Two-request encrypted import: bound to the agent generation (migration `0131`)

`POST /vault/:agentId/import/init` issues a session and `POST /vault/:agentId/import/submit` consumes it in a later request. Submit must refuse an agent that was modified or replaced after init, which needs an identity the earlier request can record.

`agents.generation` (`packages/db/drizzle/0131_agents_generation.sql`) is a `bigint NOT NULL` assigned by the database from the sequence `agents_generation_seq` on every INSERT and every UPDATE, including an UPDATE that changes nothing, by the BEFORE INSERT OR UPDATE trigger `agents_assign_generation`. A value supplied by the statement is overwritten. It is therefore unique per row version across the table and never reused: a row recreated under the same id gets a new value even when every other column is identical, and any modification gets a new value.

- init reads the generation before its existence and posture checks and stores it in the session (`agentGeneration`).
- submit passes it as `sessionGeneration`; `lockTenantAgentForCustody` compares it with the row it holds FOR UPDATE and raises `AgentChangedError` on any difference. The route returns 409 `AGENT_GENERATION_CONFLICT`.
- A session without a generation (issued before `0131`) is refused the same way.
- Consequence to know about: any write to the agent row between init and submit, even an unrelated one, makes submit return 409 and the import must be restarted. That is the requested behavior (every writer bumps).

- Precedence on submit: a valid session's generation comparison on the locked row comes before posture. An agent protected after init (protecting is a write, so the generation advanced) returns 409 `AGENT_GENERATION_CONFLICT`, whether the protection landed before submit started or inside it before the lock. The route's unlocked protected check no longer pre-empts a valid session; it still answers 403 when there is no valid session. Single-request callers supply no generation and keep the protected 403.
- Known low limit: the generation is carried as a JavaScript number (session field and comparison). Values above 2^53 - 1 lose precision; the sequence starts at 1 and advances once per agent write, so this is not reachable in practice. Carrying it as a decimal string end to end was left out as a non-trivial change to the column mapping.

The earlier interim binding on the PostgreSQL row version (`xmin`) is removed entirely; nothing reads `xmin`.

Privileges: the trigger function is SECURITY INVOKER, so the writing role needs USAGE on the sequence. The migration grants nothing. `scripts/postgres/rls-bootstrap.sql` already grants USAGE and SELECT on all public sequences to the application role, the only non-owner role with INSERT or UPDATE on `agents`, and `rls-activate.sql` expects exactly that pair for every public sequence. The bootstrap also assigns the trigger function to the migration role. The platform and bootstrap roles get nothing and do not write `agents`. Between `0131` and the next bootstrap run, application writes to `agents` fail closed with a permission error on the sequence; the deploy chain runs the bootstrap after the final migration and before the API starts.

The agent token mint binds nothing to an earlier read: it applies the caller's required posture policy (`refuse-protected` or `allow-protected`) to the locked row.

### Known gaps (inside slice 2)

- Tenant deletion names its members with an unlocked read (`routes/platform.ts:2349`). A member added in that window is detected by the revalidation (`:2386`) and the deletion is refused with 409; it is not ordered. Member writers and the deletion are serialized by the account and owner-lifecycle advisories only for members that existed at the read.
- Manual intent transitions (`routes/intents.ts`, `writeAttemptAudit`) and the member-removal preflight still use the eager audit wrapper on the request transaction. Their appends are the last lock the request takes, which the request-scope checker enforces, but they are not deferred units.
- Writers outside this slice that append with the eager `writeAuditEvent` on a request and take no agent, custody or tenant-parent lock afterwards (signing freeze, key export, signing) are unchanged.
- Real-PG schedules exist for intent vs admin, reservation vs deletion, mint vs deletion and the custody races. There is no real-PG schedule for member writer vs tenant deletion, for failed-provision retirement vs tenant deletion, or for rotate vs reservation; those are covered on PGlite under the request-scope checker only.

## Webhook writers (slice 3)

Paths are relative to `packages/api/src/`. C is a `webhook_configs` row, D a `webhook_deliveries` row, A the tenant audit chain advisory lock. C and D are class 9, A is class 10. Within class 9 the order is C before D, and several C rows are taken in ascending id order.

### Row lock strengths on C

PostgreSQL has four row lock strengths. Only two pairs matter here:

| Held or requested | KEY SHARE | SHARE | NO KEY UPDATE | UPDATE |
|---|---|---|---|---|
| KEY SHARE (FK of a D insert, test send, replay, durable dispatch) | ok | ok | ok | conflict |
| SHARE (manual retry) | ok | ok | conflict | conflict |
| NO KEY UPDATE (update of non-key columns, secret upgrade, rotation) | ok | conflict | conflict | conflict |
| UPDATE (update of `url`, delete) | conflict | conflict | conflict | conflict |

`url` is a key column: it belongs to the unique index `webhook_configs_tenant_url_idx (tenant_id, url)`, and PostgreSQL takes the full UPDATE strength for a change to any column of a unique index that could back a foreign key, whether or not one references it. So an update that changes `url` cannot be weakened. Every other update of C needs only NO KEY UPDATE, which is compatible with every KEY SHARE holder. `PUT /webhooks/:id` therefore locks C `FOR UPDATE` only when the body carries `url`, and `FOR NO KEY UPDATE` otherwise, and takes that lock at full strength before A so the later UPDATE statement never upgrades it.

### Rules

1. A webhook writer never waits for a C row lock while it holds A. The only D row lock wait after A is delete's FK action, analyzed below.
2. A transaction that will append takes every C lock it needs first, at the strength its later statements need, then any existing D it must explicitly lock, then A.
3. No dispatch path upgrades its lock on C. The in-place upgrade of a legacy plaintext secret runs only as a statement that is a transaction of its own.
4. Events raised from inside a tenant transaction with `dispatchWebhook` take no lock in that transaction. The fan-out runs after the outermost tenant transaction of the request has ended (`deferUntilTenantTransactionsEnd`, `packages/db/src/tenant-rls-context.ts`), in fresh tenant units that never append.

Chosen option for audit-first fan-out: (b), a fresh tenant unit after the authorizing commit with revalidation. Option (a), locking every matching config before the first append, was rejected: `dispatchWebhook` has about ninety call sites across eight route files, each with its own position relative to its appends, and every one would have to be reordered and kept that way. Option (b) is one change in `services/webhook-dispatch.ts` and holds for every present and future caller.

### Writer table

| Writer | Lock sequence | Waits while holding A |
|---|---|---|
| Create `POST /webhooks` (`routes/webhooks.ts`) | tenant parent KEY SHARE (3), A, count and URL reads, C insert, A | none: the parent lock is already held; the (tenant, url) index entry cannot be in flight in another transaction because every writer of this tenant's entries holds A (create, and update of `url`) or holds the tenant parent FOR UPDATE (tenant deletion), which conflicts with the parent KEY SHARE |
| Update `PUT /webhooks/:id` without `url` | C NO KEY UPDATE, A, C update (same strength), A | none |
| Update with `url` | C UPDATE, unlocked URL read, A, URL read again (final under A, 409 on conflict), C update, A | none: see create for the index entry |
| Delete `DELETE /webhooks/:id` | C UPDATE, A, C delete with `ON DELETE SET NULL` on its D rows, A | the SET NULL row locks on D, see "D rows" below |
| Test send `POST /webhooks/:id/test` | C KEY SHARE, A, D insert (FK re-takes the held KEY SHARE), network, D settle, A | none |
| Replay `POST /webhooks/deliveries/:id/replay` | plain D read, C KEY SHARE, A, D insert (as test send), network, D settle, A | none |
| Manual retry `POST /webhooks/deliveries/:id/retry` | plain D read, C SHARE, D UPDATE lock, A, D update, A | none |
| Receipt poller unit (`services/transaction-receipt-poller.ts`) | transaction row (8), C KEY SHARE via FK in ascending id per event, D insert, A | none |
| Intent success outbox (`routes/intents.ts`, `enqueueWebhookDurablyWithinTx`) | intent CAS (9), C KEY SHARE via FK in ascending id per event, D insert, A | none |
| Deferred fan-out of `dispatchWebhook` (all audit-first request and job callers) | per unit, one of: plain C read; C NO KEY UPDATE (secret upgrade, single statement); C KEY SHARE via FK plus D insert; D claim renewal (the D row only, before any network I/O); D settle. Never A | not applicable: never holds A |
| `dispatchWebhook` with no tenant transaction | the same statements, each auto-committed. Never A | not applicable |
| `dispatchWebhookDurably` inside a tenant transaction (vault recovery effects) | whatever the caller holds (possibly A), then C KEY SHARE with `SKIP LOCKED` in ascending id, D insert, network, D settle | none: an exclusively locked C raises `WebhookConfigBusyError` instead of a wait; the recovery claim is released and retried |
| Retry worker (`packages/webhooks/src/persistent-queue.ts`) | Both D terminalization sweeps and D claim use `FOR UPDATE SKIP LOCKED`, plain C read, own claimed D settle. Never locks C or A | not applicable |
| Rotation script (`scripts/rotate-master-password.ts`) | rotation advisory, C NO KEY UPDATE in ascending id, audit after commit | not applicable |
| Tenant deletion (`routes/platform.ts`) | 1, 2, tenant parent UPDATE (3), ..., cascade C delete and D SET NULL (9), A | none |

### Why the webhook writers do not close a cycle

Order the locks C (ascending id), then any existing D it must explicitly lock, then A. A cycle needs a transaction that waits for a lock earlier in that order than one it holds.

- A before C. No transaction waits for C while holding A. Create, update, delete, test send, replay, retry, the poller and the outbox hold their C locks before A by construction. The deferred fan-out and the worker never hold A. The durable in-transaction dispatch may hold A but uses `SKIP LOCKED` and refuses.
- C before C. Multi-config holders (poller, outbox, durable dispatch) take only KEY SHARE, which is compatible with itself, so two of them never wait for each other in any order. The writers that take a conflicting strength on C (update, delete, secret upgrade, rotation per row) hold exactly one C row, or take rows in ascending id order (rotation).
- A before A. A is one lock per tenant.
- KEY SHARE holders against update. An update without `url` does not conflict with them at all. An update with `url` and delete do conflict, and wait for C while holding nothing later in the order.

D rows. A transaction can wait for a D row lock while holding A in exactly one place: delete's `SET NULL` on the config's deliveries. The holders of a conflicting D lock are manual retry (holds C SHARE on the same config first, so delete is still waiting for C and has no A), the retry worker (below), inline settlement (only one D, no further waits), and test send or replay settling its own row (holds C KEY SHARE, so delete is again still waiting for C).

A D-only worker is not automatically harmless: delete X could hold A and wait for D_X while the worker holds D_X and waits for D_Y and retry Y holds D_Y and waits for A. The expired/exhausted sweep, dead-predecessor sweep and claim now select only deliveries they can lock immediately. The predecessor is a plain snapshot read, not a second lock target. The tenant job retains its locks through settlement, which updates only its own claimed deliveries. Thus it cannot bridge D_X to a wait on D_Y. Skipped rows remain eligible for reconsideration next tick; the claim still excludes exhausted attempts and requires a delivered predecessor. This removes the worker edge without making DELETE prelock an unbounded delivery history before auditing.

Savepoints do not change this: a released savepoint keeps its locks, and the argument is over the whole PostgreSQL transaction.

### Legacy plaintext secrets

The poller and the intent outbox seal a legacy secret in the delivery snapshot only (the `upgradeLegacySecret` option is removed; there is no in-transaction upgrade left). The stored row is rewritten in two places: the single auto-committed compare-and-set of an inline dispatch that runs outside any tenant transaction (including the deferred fan-out, in a unit of its own), and the rotation script.

### Evidence boundary

For a deferred fan-out the delivery row is committed in its own unit before any network I/O, and the request's audit evidence is committed before that. What is not atomic: a process crash between the request commit and the delivery insert loses that event. That is the same guarantee inline dispatch had before (it was best effort and detached); events that need the atomic guarantee use the outbox (`enqueueWebhookDurablyWithinTx`), as the poller and intent finalization do.

### Deferred send ownership

A deferred fan-out commits every delivery row before it starts any send, and each row's lease starts at its insert. If recording a later row waits on its config past an earlier row's lease, the retry worker can claim that expired row with a new token. It may then deliver it, or terminalize it because its config was deleted. So before each send, the sender renews its claim in a unit of its own. It first locks its D row (`SELECT ... FOR UPDATE`, holding nothing else while it waits). Only then does one conditional UPDATE match the exact id, the exact claim token, `processing`, a lease still later than `clock_timestamp()` and a non-null config, and set the new lease from `clock_timestamp()`. Expiry is therefore judged on database time read after the lock wait. A single UPDATE would judge it at scan time, because PostgreSQL does not re-evaluate the WHERE clause after waiting behind a holder that only locked the row. The sender also declines when the returned lease is not at least `min(30 s, half the visibility timeout)` ahead of its own clock. The retry worker judges expiry against its host clock, so this assumes host and database clocks agree well within that margin, as every lease in the queue already does. That unit takes only the D row lock (class 9) and no C, transaction or audit lock. If the UPDATE changes no row, the send is skipped and the row is left to its current owner. A renewal that succeeds extends the lease, so the worker skips the row until the send settles or the new lease expires. This is the same exposure as any inline send that outlives its lease, and the settle still requires the token.

### Follow-up: bound deferred recording latency

The request owner awaits the config read, sequential secret work and delivery recording for up to 50 endpoints per event, not the network sends. A long URL update or deletion can stall the legacy CAS or the delivery FK in a fresh unit after the business commit. There is no local deadline; optional driver timeouts are not a request budget.

Add a shared recording deadline with transaction-local lock and statement limits, bounded pool admission and redacted diagnostics for unfinished endpoints. Test a held config and Workers lease cleanup through rollback. A timer race alone would let database work outlive its request handle; aborting best-effort recording also enlarges the loss window above. Keep the owner awaiting cleanup until cancellation and the treatment of unrecorded endpoints are defined and tested.

### Proofs

`__tests__/protected-agent-quorum-claim.real-pg.test.ts`, restricted app role: three backends with retry Y paused before audit, worker terminalizing X, DELETE X waiting on the worker and retry Y waiting on DELETE, test send against update, test send against delete, audit-first fan-out against update and delete, a deferred sender whose expired claim the worker revoked (once after config deletion, once after its own delivery; no second HTTP call), a deferred renewal held behind a plain D row lock until its short lease expired (it declines and only the worker sends), two intent outboxes over legacy configs in opposite orders, two updates to one URL, durable dispatch and mounted Solana reconciliation against an exclusively locked config (409, then one recorded event on retry), poll against both update strengths. The lock-order checker cannot see row lock strengths or `SKIP LOCKED`; these schedules are the proof for the cases they cover, not for all schedules.

### Not covered

- Create against ordinary tenant deletion: create now takes the tenant parent KEY SHARE before A, which removes the edge the r5 review named. There is no real-PG schedule for it.
- Retention and tenant deletion cascades are outside this argument. The parent fence does not establish an id order for the cascade against multirow maintenance.
- A durable in-transaction dispatch inserts D by a deterministic id with `ON CONFLICT DO NOTHING`. If another transaction is inserting the same id at that moment the insert waits for it, possibly while holding A. The only other writer of that id is a second recovery of the same transaction, which the recovery claim token on the transaction row already excludes. Unchanged by this slice.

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

## Deferred to s3b (core baseline and resolutions)

The slice 3 core branch carries the protected quorum claim and two poller changes: a held protected spend reservation is settled in the same guarded UPDATE that moves an outcome-unknown or broadcast row on an exact-hash receipt (review `966-s3-slice-r1-opus55` P2), and every poller write merges into the live `action_payload` instead of writing back the pre-RPC snapshot (s3b-2, closed below). The batch shape of the poller is still the develop shape. The remaining defects below predate or sit beside those changes. Branch `nyx/steward-966-s3b-webhook-lock-order` owns them, along with the webhook outbox and the config lock-order work. The descriptions below distinguish the core baseline from the fixes on this branch.

### s3b-1 Batch tenant transaction holds the audit chain (class 10) across rows (closed in s3b)

- Where on core: `services/transaction-receipt-poller.ts`, `pollBroadcastTransactionReceipts` loops over every selected row inside the single tenant transaction that `pollBroadcastTransactionReceiptsForAllTenants` opens through `runInternalJobForEachTenant`. After the first audited transition, the savepoint keeps the class 10 advisory, and the next row's guarded UPDATE takes class 8. Two schedulers that select tied rows in different orders can deadlock. Selection has no unique tie-breaker.
- Review: `966-s3-fixA-r2-astra.md` P2. This predates slice 3.
- Second schedule (slice 3 core review round 3, P2): the batch holds class 10 after finalizing A. Ordinary `/replace` holds B at class 8 and waits for class 10. The next cursor update waits for B. The same edge exists for a still-pending lifecycle append.
- Closed in s3b: selection and cursor advancement use a single short `SKIP LOCKED` unit with an id tie-breaker. RPC runs outside it. Each transition runs in a separate tenant transaction: exact row (8), delivery intent (9), audit (10), commit. Before visiting B the poller has released A's chain. If replacement wins B, the old hash cannot match. The restricted-role `poll A then B` test pauses A at the audit head, observes the mounted replacement waiting for the advisory while B is locked, then checks both commits and the lost stale-hash update.
- Ownership: `lockRowForNonClaimWrite` remains before lifecycle and replacement audits. The receipt poller is a permitted claim-family writer, not a generic editor: it merges into the live payload under the id, agent, status and hash guard. Classified receipts bind `receiptHash` in the same write as status, block and any settlement. A malformed observation may alert but cannot associate an old unbound or different-hash success with the current hash. An absent receipt is not evidence. Webhook test, replay, enqueue, retry, settlement and deferred dispatch do not update `transactions` at all.

### s3b-2 Stale JSONB write-back (closed in core)

- Was: `finalizeReceipt`, `reconcileOutcomeUnknownAsBroadcast` and `markStillPending` wrote the entire `action_payload` captured at batch selection. A protected accounting completion (`recoveryEffectsState=complete`) committed between selection and that row's UPDATE was reverted to `pending`, and the protected aggregation gate (`PROTECTED_ACCOUNTING_PENDING`) then refused every later protected proposal on the agent with no time bound. A same-proposal officer retry could not repair it, because the claim conflicted on a null `signedAt` before the recorded branch.
- Reviews: `966-s3-fixA-r1-astra.md` P2, `966-s3-core-r1-astra.md` P2 (blocking).
- Closed in core in two parts:
  - Live merge: the archive fix `90b679e4` is carried forward unchanged. Each guarded UPDATE merges only `lifecyclePolling` into the live column with `jsonb_set`, and the held-to-settled reservation flip is a second `jsonb_set` predicated on the live `state = 'held'`. PostgreSQL re-evaluates both against the current row version under the row lock, so a concurrent accounting completion survives. The audited unit defers the class 10 chain lock until the first append, after the class 8 row UPDATE. On core's single tenant batch transaction, this is the order each row already used (the row UPDATE precedes its append). It adds no edge, and s3b-1 is neither fixed nor worsened.
  - Idempotent recovery: the recorded branch of the claim (`protected-claim.ts`, `receiptVerifiedOutcome`) also accepts a broadcast or confirmed row with a null `signedAt` when the poller verified it, meaning an exact-hash `success` receipt with a block number and a settled reservation. This is the existing repair path made reachable, not a new one. It runs after the canonical claim lock order (lifecycle, fence, tenant, membership, spend, authority, agent, linked tx, queue) and after the full consumed-claim identity match (queue PK, tx, tenant, agent, consumed nonce, digest, backend). It returns before any permit, nonce or signer call and never clears `consumed_at`. `finishAccounting` then completes the staged effect once by its claim token. It covers a same-proposal retry after a dead worker, after a reverted write, or after poller reconciliation. A row without verified receipt evidence still conflicts.

### s3b-3 Unclassified receipts (closed in core)

- Was: `classifyReceiptLifecycle` mapped every status that is not `success` to `transaction.execution_reverted`, so a malformed status would finalize as reverted and, with the core settle change, settle a held protected reservation.
- Review: `966-s3-fixA-r1-astra.md`, rated P1 against the settle path.
- Closed in core by carrying the s3b fix forward: the poller refuses any status other than exact `success` or `reverted` (and a bigint block) before any transition, and the malformed-status matrix in `transaction-outcome-reconciliation.test.ts` covers both protected and plain rows. Bounded operator escalation for persistently malformed receipts stays in s3b.

### s3b-4 Webhook writer order (closed in s3b)

- Where on develop: config PUT and DELETE (`routes/webhooks.ts`) enter the eager `withTenantAuditedTransaction` (class 10 taken first) and then `SELECT ... FOR UPDATE` the config row, although their explicit append follows that SELECT. A concrete reverse edge on develop is the intent success path (`routes/intents.ts:2706-2713`): `enqueueIntentSuccessWebhooksWithinTx` inserts a delivery row, holding a FK key-share lock on the config before the final audit append. A DELETE that owns the audit chain then waits for that config, while the intent unit waits for the chain. Develop's receipt poller dispatches after its audit commits, so it is not a demonstrated config-before-audit writer on develop. Detached lifecycle dispatch is also not a durable intent between the receipt commit and enqueue.
- Later schedules: the reviews below also describe writer schedules from the s3b and archive branches (outbox worker, test-send, manual retry, cross-config DELETE). They are recorded as s3b design obligations, not develop reproductions.
- Reviews: `966-s3-fixC-r3-astra.md` P2 (delivery durability, duplicate reminders), `966-s3-fixD-r4-astra.md` P2 x3 (config vs poller order, transient enqueue loss, opposing CAS), `966-s3-fixE-r5-astra.md` P2 (PUT/DELETE vs test-send and audit-first fan-out), `966-s3-fixF-r6-astra.md` P2 (cross-config DELETE / worker / manual retry deadlock), and `966-s3-core-r1-astra.md` nit (this entry).
- s3b fix: config row before the audit chain on every writer, atomic receipt delivery intents, deferred ordinary fan-out and nonblocking worker sweeps (see Webhook writers above).
