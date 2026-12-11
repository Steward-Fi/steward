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

`packages/db/src/lock-order-tracker.ts`. State belongs to the innermost transaction boundary: an explicit scope, else the tenant transaction (savepoints share it), else the JS handle. Outside production it throws `LockOrderViolation` when a class is requested after a later class, and when a key of the same class is requested after a greater key of that class (authority keys, custody tuples, agent rows). A lock already held under the same key is not rechecked. `markLockOrderSavepoint` restores the observations when a savepoint rolls back (`withOrderedMutation`, the audited savepoint in `audit-chain.ts`, the vault custody unit); a released savepoint keeps them. The agents, intents, policies, vault, user and accounts routers wrap each request in `runInRequestLockOrderScope`, so a mounted request without tenant middleware is still one transaction for the assertion. The only exemption is `NODE_ENV === "production"`.

Limits: the checker sees annotated acquisitions only. It does not see raw SQL outside the primitives, lock upgrades, or locks taken inside database functions, and it keys on the request context rather than a backend PID. Zero violations is not proof of order; the real-PG suite is the proof for the schedules it covers.

### Sequences

| Caller | Final sequence |
|---|---|
| Agent policy, signer, key quorum, policy set and rule writers (`routes/agents.ts`) | `withOrderedMutation`: 3 tenant KEY SHARE, 5 authority, 7 agent FOR UPDATE with posture (403 on protected); mutate: 9 child row locks and writes; 10 queued authorization, then completion |
| User wallet signer create and revoke (`routes/user.ts`) | same plan and order |
| Template create, update, delete (`routes/policies-standalone.ts`) | preflight audit committed separately; 9 template row; 10 completion |
| Template assign | `withOrderedMutation`: 3, 5 sorted, 7 sorted in one `ORDER BY id` statement; mutate: 9 template row, policy rows, replace; 10 queued authorization, then completion |
| Claim token rotate | `withOrderedMutation`: 5, 7; mutate: agent UPDATE; 10 |
| Intent reservation (independent unit) | 2 fence, 7 agent KEY SHARE, 9 intent CAS, 10 |
| Authority intent execution (independent unit) | 3, 5, 7 with posture (403), live baseline recheck (409 when an admin write intervened), 9 child writes, 9 checkpoint CAS, 10 |
| Intent failure, finalization | 9 intent CAS, 10 |
| Intent outcome-unknown (independent unit) | `withOrderedMutation`: 7 agent KEY SHARE, 8 evidence transaction, 9 intent CAS, 10; a lost CAS throws, so evidence and CAS share one rollback boundary |
| Agent deletion (`services/agent-deletion.ts`) | `withOrderedMutation`: 2 fence, unlocked executing-intent refusal, 5, 7 with posture, 8 linked transactions; mutate: 9 proxy, provider, intent, lease and capability children, then deletes; 10 authorization, then the non-transactional token revocation (`afterAuthorizationAudit`, no database locks), then completion |
| Create rollback helper (`routes/platform.ts` `deletePlatformCreatedAgent`) | 2, 5, 7 with posture, 8, 9; no audit |
| Ordinary tenant deletion | 2, 3 FOR UPDATE, 4 membership FOR UPDATE in user id order, 7 agents `ORDER BY id`, 8 linked transactions in id order, 9 child deletes and the parent cascade, 10 both audits |
| Personal tenant deletion | on the platform transaction: bootstrap preflight (1, 2, 3), bootstrap execute and cascade (same locks), then 10 both platform audits |
| Account wallet recovery | one tenant job transaction PER candidate: 2, 5, account advisory, 7 with posture (protected: attention and backoff), 9 lifecycle, 10. The candidate list is read in its own job transaction. From a request the unit runs on an independent transaction |
| Ordinary create, batch create, pregenerated wallet create | preflight committed separately; one committed vault unit per agent: 3, 5, 6 sorted, 7 insert, keys, child writes, 10 completion |
| Venue wallet create | preflight committed separately; committed vault unit: 3, 5, 6, 7 with posture, key and wallet rows, 10 completion |
| Protected create | preflight committed separately; vault unit: 3, 5, 6, 7 insert, keys, posture, policies, 10 completion |
| Claim reservation (independent deferred unit) | 3 target tenant KEY SHARE, 5 target authority, 7 source agent UPDATE then target agent INSERT, 9 lifecycle and freeze rows, 10 authorization. Resume: 3, 5, 9 lifecycle lease, no append |
| Claim imports | vault unit: 3, 5, 6 sorted (both families), 7 target and source in ascending id order, keys, 9 lifecycle advance |
| Claim adoption and retirement | 7 source agent, 9 lifecycle, policies and freeze, 7 source DELETE under the held row lock, 10 completion |
| Key import (HTTP) | preflight committed separately; vault unit: 3, 5, 6, 7 with posture and the authorized incarnation, keys, 10 completion with `walletAddress` |
| User wallet key import | as above; an existing wallet is bound to its incarnation, an absent one is expected-absent and refuses if a row appeared; defaults inside the unit |
| Recovery setup (create) | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 insert, keys, defaults, 10 completion |
| Mnemonic restore | preflight committed separately; vault unit: 3, 5, 6 sorted, 7 with posture, incarnation and identity, keys, defaults, 10 completion with `restoredExisting` |
| External handle import | 3, 5, 6, 7 with posture before key material |

### Incarnation identity

The agents table has no generation or version column, and no migration was added. An existing-only write is bound to `AgentIncarnation` (`createdAt`, `walletAddress`, `platformId`) and compared on the row locked FOR UPDATE, which is held to the end of the unit. A replacement agent draws new key material, so its wallet address differs even when both rows were created in the same millisecond.

### Known gaps

- `routes/accounts.ts` configured-wallet provisioning is NOT migrated and its router does not enable the request-scope checker. On the request transaction it creates several wallet agents in a loop (3, 5, 6, 7 for the first, then 5 for the next) and its failure path runs the inline retirement (2 fence, then 9 and 10 per staged wallet) after those locks. Enabling the request scope on that router makes `digital-asset-accounts.test.ts` fail with `class 5 requested after class 7`, so under a real tenant request outside production the checker rejects multi-wallet provisioning. The fence-after-tenant-parent edge on the failure path opposes tenant deletion. This needs its own change: provision and retire each wallet as a committed ordered unit.
- Writers outside this slice that append with the eager `writeAuditEvent` on a request and take no agent, custody or tenant-parent lock afterwards (signing freeze, token mint, key export, signing) are unchanged.

OpenAPI: the platform `DELETE /tenants/:id/agents/:agentId` route is not declared in the generated spec, so the new 403 `PROTECTED_AGENT_IMMUTABLE` refusal is documented here instead.
