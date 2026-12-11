# #966 slice 2: lock acquisition inventory

Pinned to the slice 1 head `d3ddac47`. Paths are relative to `packages/api/src/` unless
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

## Final acquisition sequences (after review round 1)

The checker (`packages/db/src/lock-order-tracker.ts`) tracks the tenant PostgreSQL transaction, so savepoints share state and any audit append, eager or deferred, counts as class 10 held until that transaction ends. In dev and test, a later class followed by an earlier one throws `LockOrderViolation`. Re-acquiring a lock already held under the same key is not checked.

| Caller | Final sequence |
|---|---|
| Admin, signer, quorum, policy writers (`routes/agents.ts`, `routes/user.ts`) | 3 tenant KEY SHARE, 5 authority, 7 agent FOR UPDATE with `isProtected` (403 on protected), 9 child rows, 10 authorization + completion audit |
| Template create/update/delete (`routes/policies-standalone.ts`) | preflight audit committed separately, 9 template row, 10 completion audit |
| Template assign | 3, 5 sorted, 7 in one `ORDER BY id ... FOR UPDATE` statement with posture, 9 template + policies, 10 |
| Intent reservation | 2, 7 KEY SHARE, 9 intent CAS, 10 |
| Authority intents (execution) | 3, 5, 7 with posture (403), 9 child writes; checkpoint/failure/unknown/finalization CAS 9 then 10 (deferred) |
| Agent deletion (`services/agent-deletion.ts`) | 2, 5, 7 with posture, 8 transactions, 9 approvals and children, 10 authorization + completion |
| Ordinary tenant deletion | 2, 3 FOR UPDATE, 7 agents ORDER BY id, child deletes and the parent cascade (8, 9), then both audits (10) |
| Personal tenant deletion | bootstrap preflight (1, 2, 3) on the platform transaction, then 10 (deferred) |
| Account wallet recovery | 2, 5, account advisory, 7 with posture (protected: attention + backoff), 9 lifecycle, 10 |
| Claim | reservation unit committed separately; imports lock 3, 5, 6 sorted (both families), 7 target + source; lifecycle 9 inside the unit; retirement 7 source then 9 then 10 |
| Protected create | preflight audit committed separately; vault unit 3, 5, 6, 7 insert, keys, posture, policies, 10 completion |
| Key import (HTTP, user wallet) | preflight committed separately; vault unit 3, 5, 6, 7 with posture and expected generation, keys, defaults, 10 completion |
| Recovery setup (create) | preflight committed separately; vault unit 3, 5, 6 sorted, 7 insert, keys, defaults, 10 completion |
| Mnemonic restore | preflight committed separately; vault unit 3, 5, 6 sorted, 7 with posture/generation/identity, keys, defaults, 10 completion |
| External handle import, venue wallet, createWallet | 3, 5, 6, 7 with posture before key material |

OpenAPI: the platform `DELETE /tenants/:id/agents/:agentId` route is not declared in the generated spec, so the new 403 `PROTECTED_AGENT_IMMUTABLE` refusal is documented here instead.
