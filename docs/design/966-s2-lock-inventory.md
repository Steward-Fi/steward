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
| Agent token mint (`services/context.ts` `createAgentTokenForExistingAgent`; tenant route, platform route, enrollment) | `withOrderedMutation`: 5, 7 FOR UPDATE; the tenant endpoint's protected-agent refusal is applied to the locked row (403, attempt evidence kept, nothing signed); the token is signed under the locks; 10 queued authorization, then completion. A failed append withholds the token. Enrollment still writes its own stage audits with the eager wrapper before and after the unit and passes no evidence into it |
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
| Key import (HTTP) | preflight committed separately; vault unit: 3, 5, 6, 7 required to exist, unprotected and the exact row version the request (or its import session) read, keys, 10 completion with `walletAddress` |
| User wallet key import | as above; an existing wallet must be the row version the request read, an absent one is expected-absent and refuses if a row appeared; defaults inside the unit |
| Recovery setup (create) | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 insert, keys, defaults, 10 completion |
| Mnemonic restore | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 with posture, the preflight's row version, then authorization of type, EVM identity and platform binding against the locked row, keys, defaults, 10 completion with `restoredExisting` |
| External handle import | 3, 5, 6, 7 with posture before key material |

### Existing-row identity (row version, no migration)

The agents table has no generation column and none was added. No tuple of column values identifies an incarnation: a replacement created from the same key material in the same millisecond reproduces all of them. Existing-only writes are therefore bound to the PostgreSQL row version, the `xmin` system column (the id of the transaction that wrote the row version), read as text. A deleted and recreated row is written by a later transaction, so its version differs even when every column is identical. Any UPDATE of the row changes it too, so the binding is "the exact row version I read": stricter than an incarnation, and it fails closed with a retryable conflict.

- `Vault.getAgentRowVersion` is the caller's first authoritative read. `lockTenantAgentForCustody` locks the row FOR UPDATE, requires it to exist, refuses a protected row, reads the version of the locked row, and calls the caller's `authorize(current, version)` before any write; the lock is retained until the unit commits. `authorize` is a required property of `{ kind: "existing" }`, so an existing-only caller cannot omit it.
- `POST /vault/:agentId/import` and the user wallet import read the version first in the request and pass `sameAgentRowVersion(version)`. `POST /vault/:agentId/import/init` stores the version in the import session, and `/import/submit` requires the locked row to be that version; a session stored without one is refused.
- Mnemonic restore binds its preflight checks to the version and also re-authorizes type, EVM identity and platform binding on the locked row. EVM addresses compare case-insensitively; Solana addresses exactly.
- A missing, replaced or modified target raises `AgentChangedError`, which the routes return as 409.

Limits: `xmin` is a 32-bit transaction id and is rewritten to a frozen value by vacuum freeze, and it wraps after about four billion transactions. A freeze between a read and its write can only cause a false 409. A false match would need the row to be replaced by a transaction whose id equals the observed one after a full wraparound within the life of one request or one import session (minutes), which is not reachable. The agent token mint does not use the version: it applies its posture rule to the locked row (`refuseProtected`) and binds nothing to an earlier read.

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
