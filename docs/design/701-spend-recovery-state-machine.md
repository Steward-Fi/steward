# #701: Who may move a spend row?

**Decision requested: rewrite the direct-route recovery protocol, not the accounting worker.**
Keep #701 parked. A locally derived hash identifies bytes; it does not say whether anyone sent them.
The reviewed implementation lets that one fact authorize three different things: looking up a receipt,
charging a conservative spend limit, and publishing a successful transfer. Only the first follows from the hash.

This is a source-level design review of `8a999a9a`, not a description of `develop`, a runtime test report,
or a proposal to ship that commit. Scope: non-Solana transaction spend in sign, action, approval and
intent execution; shared lifecycle writers and Solana callbacks are included where they cross that boundary.
Monero relay, provider-action approvals and the independent Solana recovery protocol are not replacement targets.

## 1. Entities and stores

Source key for all `file:line` references below (line numbers are at the reviewed commit):

| Key | File |
|---|---|
| V | `packages/api/src/routes/vault.ts` |
| I | `packages/api/src/routes/intents.ts` |
| K | `packages/vault/src/vault.ts` |
| E | `packages/api/src/services/vault-accounting-effects.ts` |
| L | `packages/api/src/services/agent-spend-queue.ts` |
| P | `packages/api/src/services/transaction-receipt-poller.ts` |
| S | `packages/db/src/schema.ts` |

* **Transaction (DB):** authoritative for service commitments, not chain inclusion. Identity is tenant-scoped via agent, transaction ID, chain and, once known, hash. The nine status values are at S:157. `signedAt`, `confirmedAt`, `receiptPolledAt`, policy results, execution reference/backend/digests, signed-artifact evidence and its digest are distinct from `actionPayload` (K:1180, P:448, V:14000). Do not infer signature from policy approval or acceptance from `signedAt`.
* **Payload (same row):** typed transfer token/amount/recipient, `referenceId`, `idempotencyKeyDigest`, `requestDigest` bind replay. Direct EVM sign also checks the authorization nonce record, payload digest and execution reference (V:3187, V:3225). `notSubmitted` releases the transfer bindings by renaming them, not by reusing the old row (V:371). Intent checkpoints also bind `intentExecutionReservationId` and `intentExecutionDigest` (I:2171). `terminalBookkeepingPending` means sponsorship, success audit and webhook enqueue remain owed, **not** that success is known (V:5170). `lifecyclePolling` records observed receipt status, block, confirmations and fee data (P:283); it is not an accounting claim.
* **Accounting envelope (same payload):** `recoveryEffectsType`, `Version`, `State`, `EventId`, `OccurredAt`, `SpendContract`, `RecordSpend` (all with the `recoveryEffects` prefix) are staged together at E:38. The event is `vault:<txId>`. `SpendUnits`, `Token`, `LeaseUntil`, `LastAttemptAt`, `CompletedAt` track valuation, ownership, retry and completion (E:250, E:352, E:372). Absent envelope is not equivalent to pending: unmarked legacy rows might already have been charged (E:200). Signed-only is not charged on signing.
* **Approval queue (DB):** authoritative for human decision/claim, not dispatch. Transaction arm: pending, approved, rejected; expired/stale/consumed are provider-arm values (S:172). Resolver identity, officer votes and transaction ID survive the request (V:6385, V:6752). A queue row can be approved while its spend row is pending.
* **Intent (DB):** authoritative authorization and execution reservation, separate from its child transaction(s). Pending/authorized admission, rejection/cancellation/expiry/failure, executing with a reserved, completed or outcome-unknown envelope, and executed are not transaction statuses (I:1916, I:2624, I:3103, I:3355, I:3456). Only the exact reservation/binding may publish or restore its result. Batch call identity is intent ID plus call index (I:863).
* **Redis:** materialized enforcement data, not the source for whether an obligation exists. Day/week/month spend buckets and their event deduplication use the persisted occurrence time and integer units (`packages/redis/src/spend-tracker.ts:320`); aggregation records native value, recipient, chain and time under the event ID (`packages/redis/src/aggregation-tracker.ts:153`, E:328). These are two writes, not one DB/Redis transaction. Token spend is valued using token amount/address, not native value (E:110). Redis is operationally required in durable deployments; not a disposable cache that can be flushed and assumed rebuilt by a pending-only sweep.
* **Agent spend lease:** `withPoolSafeAgentSpendLock` serializes per-agent admission without dedicating a DB connection to the lock. Local queue, reentrancy and bound-PGLite exception at L:354; required Redis unavailable fails closed, otherwise local-only fallback at L:171. Distributed acquisition is SET NX/PX with random token (L:188); renewal and release compare ownership (L:249, L:297). `assertAgentSpendLockHeld` checks local loss/deadline and returns if no context exists (L:119). Neither a persistent DB fencing epoch nor the accounting worker's separate 60-second claim (E:14).
* **Nonce allocator:** DB tracks allocator-issued nonces per tenant/wallet/chain using the pending chain nonce; caller-specified nonces must never be released by Steward (K:2477). Confirm acceptance or drop a provably unused allocator nonce using the exact signed bytes (K:1929, K:1943). Chain/provider evidence, not allocator state, determines submission.
* **Audit, outbox and sponsorship:** DB records the audit, required delivery work and reserved/submitted/failed gas sponsorship. Dispatch is downstream, not evidence of RPC acceptance. Direct success enqueue already uses per-event idempotency keys (V:1550); deduplicating delivery alone cannot deduplicate an audit or sponsor write. intent success enqueue I:1514; sponsorship V:1165. Poller audits transitions in its own transaction and dispatches afterward (P:296, P:355). Exactly-once here means one committed business event, not guaranteed single delivery over a network.

## 2. State machine at the reviewed commit

Read a state as `(transaction status, submission evidence, accounting state, bookkeeping flag, queue/intent state)`. Omitting the last four components makes several distinct recoveries look identical. `pending` can mean awaiting approval or a temporary sponsored anchor; `approved` means admitted, not signed; `rejected` means policy/human denied; `signed` means an artifact exists, not sent by this path; `retired` means signed artifact no longer usable. `outcome_unknown` conflates prepared-but-unsent and possibly sent; `broadcast` means recorded submission; `confirmed` is a lifecycle result. Split `failed` into definite failure, explicitly `notSubmitted`, receipt-reverted, and previously claimed/valued. Only the last two can owe recovery, and `notSubmitted` wins (E:87).

In the tables, **L** = within agent lease scope, **F** = explicit local ownership assertion, **C** = DB compare-and-set predicate, **N** = no agent lease required or asserted by this actor. Neither L nor F excludes the poller, cleanup or sweeper. A DB phase means one transaction when independently bound; nested route phases can reuse an outer transaction (V:223, V:247). Arrows between phases are crash boundaries. Side effects not listed for an edge are not its responsibility; in particular, staging an envelope never itself debits Redis.

### Admission, signing and submission

| From -> to | Actor, guard and source | Commit boundaries and effects |
|---|---|---|
| absent -> pending / rejected | Direct `/sign` L V:3187, V:3392, V:3470; `/actions/transfer` L V:4746, V:4941; `/actions/send-calls` L V:4237, V:4302, V:4387. Policy/manual decision, bound request; send-calls also queues rather than auto-executes. | Insert row, queue when applicable and audit in route DB phase; optional sponsorship reservation/status, refusal removes staged transfer (V:4962). No nonce or spend. |
| absent -> approved | `/sign` L: mint bound execution authorization, consume it before signer (V:3542, V:3630). Transfer L: same-key/ref lookup repeated under lock, authorize, optional transient pending -> approved (V:4747, V:5112, V:5182). | Sign: mint/audit then consumption/audit + anchor. Transfer: one phase with sponsor reservation, staged effects and bookkeeping flag for broadcast; reservation refusal deletes tentative anchor (V:5160). No bytes sent. |
| pending -> pending / rejected | `/approve/:txId` L: officer vote C queue pending (V:6385); policy revalidation rejects row/queue V:6676. Human rejection N: queue C pending then reject row V:7697, V:7716. | Vote + audit or decision writes; no submission or debit. |
| queue pending -> approved, transaction still pending | `/approve/:txId` L: fresh pair, resolver/quorum, current policy; C queue tx/agent/pending (V:6241, V:6347, V:6726). | Claim phase records resolver, reserves sponsorship, stages accounting on broadcast row (V:6786, V:6834); invalid sponsored signed-only or unavailable reservation resets queue in same phase. Signing is later. |
| admitted/absent -> signed | Sign/transfer/approval or signed-only intent L: signing guard at V:3714, V:5337, V:7119 or I:694; K:1171 upserts by ID with agent/status guard. | Return artifact, persist evidence where supported; success bookkeeping in route phase, no broadcast accounting. Offline artifact can later be presented by another party. |
| admitted/absent -> outcome_unknown(hash) | Local EVM signer, direct and approval L+F V:463; intent L+F I:2095. K:2479 allocates nonce if omitted; K:2500 prepares/signs; K:2510 upserts checkpoint with C K:1173, K:1244. | One preparation DB phase; verify exact row/hash before release of bytes V:471 or I:2115. During the post-commit/pre-RPC gap the sweeper already considers this row accountable. |
| admitted -> outcome_unknown(hash), external custody | Provider callback; F at provider entry if supplied K:2243, hash-consistency check K:2267, guarded DB write K:2276, optional F **after** write K:2290. | Provider I/O surrounding a checkpoint DB phase. Callback rejection can mean no broadcast at all, yet leaves accountable checkpoint. No local allocator release can establish external provider behavior. |
| prepared/unknown -> broadcast, or -> unknown | Local direct/approval F immediately before send V:490, RPC V:505; intent F I:2153, RPC I:2204, C status/hash/reservation/digest I:2224. Provider return/error K:2296, K:2364. | Send outside independent checkpoint; mismatched hash/error preserves ambiguity. Accepted local send confirms allocator nonce in later best-effort DB phase V:517, I:2239. No autonomous resend. Signer fallback K:2545 can execute within signing DB wrapper, not equivalent to independent prepare-only. |
| prepared/unknown -> failed(notSubmitted) / absent | Proven pre-send F loss. Direct cleanup N+C ID/agent/unknown/hash V:400, V:421. Intent cleanup N+C adds reservation/digest, **deletes** row I:2163. | Direct strips accounting/bookkeeping, renames bindings, clears hash; intent removes checkpoint. Release allocator nonce in cleanup phase. Transfer sponsorship release is a later conditional phase V:5533. Neither cleanup checks first accounting claim. |
| approved -> approved (stranded); approved queue -> approved (stranded) | F loss between transfer staging and checkpoint V:5317; approval after queue claim V:7398. | Transfer error only releases sponsorship for failed/notSubmitted V:5541; no reversal of approved anchor. Approval rethrows before reopen; outer handler emits retryable 503 V:2822. These are missing transitions, not successful compensations. |
| reversible error -> failed / queue reopened | Sign C pending/approved V:4038; transfer updates staged row by agent/ID or inserts failed V:5819. Approval ordinary reversible error C approved + resolver -> pending V:7444. | Failure handling separate from preparation; transfer clears marker and updates sponsorship, approval clears resolver and updates sponsorship. Irreversible approval errors instead preserve unknown/broadcast and never deliberately reopen V:7526. |
| accepted/signed -> recorded broadcast/signed; ambiguous -> unknown | Direct sign V:3793, V:3961; transfer V:5371, V:5596; approval V:7247, V:7526. L, C V:297 excludes confirmed/failed and checks compatible hash; unknown guard V:303 also excludes broadcast. | Terminal route phase with required success audit/outbox, plus applicable sponsorship; separate accounting completion. Ambiguous branch stages effects and unknown audit, not success. If accepted but bookkeeping fails, transfer preserves result and sets marker even if terminal CAS lost (V:5693, V:5734). Same-hash receipt winner is tolerated V:309; this is not a bookkeeping claim. |
| Solana prepared callback -> checkpoint (shared routes only) | Native `/sign` V:3787 and `/approve` V:6907 use execution-token checkpoint V:12475 but lack spend F at callback; compare parsed transfer V:5281, V:5288. | Checkpoint before broadcast, token/hash CAS on completion K:1158. Token establishes row ownership, not distributed spend admission. Do not route Solana rows through E:38. |

### Intent reservation and replay

| From -> to | Actor and guard | Commit boundaries and effects |
|---|---|---|
| pending -> authorized or terminal nonexecution decision | Intent lifecycle actor; allowed source/expiry CAS I:3456, I:3489; expiry on execution I:3103. | Admission/decision and lifecycle audit; no spend row or Redis debit by this edge. |
| authorized -> executing/reserved | Intent execute N, C authorized, expiry and exact envelope I:1916, I:1966. | Independent audited reservation transaction before external I/O; bind execution to request, not merely intent ID. |
| reserved -> reserved + child signed/checkpoint | Intent execute L, binding rechecked; local broadcast I:2061, I:2095; signed-only transfer I:694; batch F each call I:864. | Broadcast uses separate prepare/send/confirm phases above. Other spend intents run inside audited execution/checkpoint unit I:2413; batch has per-call artifact and metadata I:765. Broadcast batch is explicitly disabled I:794. |
| reserved -> authorized / failed / executing with unknown envelope | Intent error classifier: C executing + exact reserved envelope I:2514, I:2542, I:2606. Restoration only for typed retryable lock loss I:3263. | Separate restoration (no failure event), or audited failure then webhook, or audited unknown carrying available hash. Internal signed-only/batch catches convert lock loss to ordinary 503 I:737, I:923; I:3280 commits failure instead of restoration. Never restart an unknown execution as a fresh attempt. |
| reserved -> executing/completed -> executed | Executor then finalizer/replay N for finalization; C reserved identity/digest then completed envelope (legacy result handled separately) I:2315, I:2434, I:3244, I:3355. | Checkpoint redacted result + required audit; finalization in another audited transaction with success outbox I:3389, I:1514. Replay completes without signing again. Lost checkpoint after accepted hash is unknown I:2360, not a definite failure. |

### Evidence, accounting and other concurrent writers

| From -> to | Actor and predicate | Commit boundaries and effects |
|---|---|---|
| unknown -> unchanged / broadcast / confirmed / failed; broadcast -> still pending / confirmed / failed | Receipt poller N: candidate non-null hash P:573, missing receipt leaves unknown alone P:474; require exact receipt hash and trustworthy confirmations P:489, P:504. C observed status/hash P:311, P:406. | Stamp poll separately. Insufficient depth with positive receipt promotes unknown to broadcast; terminal receipt merges live polling metadata + required audit in one DB tx, webhook afterward P:296, P:355, P:395. Revert remains eligible even before first claim. No spend or transfer-success bookkeeping by poller. |
| absent envelope -> pending; pending or expired processing -> processing | Stage at producer write E:38. Request/replay or accounting sweeper N (may be called inside L), eligibility E:87; tenant sweep age/order E:467. C ID/agent/status/type and pending/expired claim E:263. | Read DB, quote outside, claim token/lease and immutable units in one DB write E:235, E:254. Bound outer transaction without runner observes only E:180. Do not backfill unmarked legacy rows. |
| processing -> complete / pending / expired processing | Claim owner N, no agent lease: E:318, E:328, finish/release C exact token E:354, E:375. Reclaim on expiry as above. | Redis spend if enabled, then aggregation, **then** DB completion. Crash leaves lease; failure releases claim preserving units/time. Required Redis absent never marks complete; explicit permissive dev posture can settle with no backend E:302. Scheduler `packages/api/src/services/vault-accounting-effects-scheduler.ts:55` retries independently of replay. |
| any matching row -> same status on replay; bookkeeping pending -> removed | Sign replay L digest/ref V:3225; approval replay N checks approved queue + accountable status V:6202; transfer replay N on first lookup, L on repeat V:4737. Accounting on eligible rows; transfer additionally predicates success on stored hash/status V:4631. | No fresh send. Transfer CAS marker in one DB tx with sponsorship, audit and outbox V:4644. Hash-only unknown erroneously qualifies. Non-accountable approved row falls through to default response `signed` V:1235. On receipt-wins original success path V:5425 marker removal may not occur despite bookkeeping commit. |
| signed/broadcast -> broadcast (manual promotion/replacement); broadcast -> confirmed | Admin + recent MFA N, valid source, no pending approval V:7963, V:8046. C old status/hash V:8227. Separate `/replace` guard and CAS V:8394, V:8463. | Lifecycle phase can first finish accounting V:8041. On signed promotion stage at V:8133; replacement assigns new hash and rebuilds payload V:8168 (other endpoint V:8457). Audits + state in lifecycle phase, completion/dispatch later V:8238, V:8273. Separate `/replace` issues audit/update/audit V:8432, V:8451, V:8482; no fresh agent lease. |
| lifecycle error -> failed; funds event -> confirmed; still-pending -> same | Manual N, signed-origin failures blocked V:8017; error/funds/still-pending switch V:8154, V:8175. Same status/hash CAS for mutations. | Lifecycle audit and later events; these generic events do **not** have the same source-state/evidence predicates as receipt finalization. Do not treat an admin error as a reverted receipt. |
| signed -> retired or landed broadcast/confirmed/failed | Retirement actor N, recent MFA, digest-bound artifact evidence and authoritative inspection V:13955, V:14000, V:14056. C signed/evidence V:14102. | Inspection before audited DB transition V:14073; live/unknown inspection blocks retirement. This is evidence-based artifact disposition, not a generic failure or automatic #701 debit. |

## 3. Checkable invariants

Verdicts describe the inspected revision and named scope, not proofs about all deployments.

1. **Failing:** no Redis charge for provably unsent work; genuinely ambiguous dispatch may conservatively count. Pause after checkpoint before RPC, run recovery, then prove pre-send lease loss. Eligibility already allowed the claim (E:87).
2. **Failing:** first charge claim and pre-send cancellation are mutually exclusive. After committing claim or Redis spend, attempt cleanup; neither direct nor intent CAS rejects the resulting row (V:421, I:2169).
3. **Failing:** success sponsorship/audit/outbox commit once and only on submission evidence. Exercise pre-RPC replay and receipt-before-terminal-write; count committed business events and inspect marker, not just HTTP responses (V:4633, V:5425).
4. **Failing:** a retryable approval response leaves either a resumable claim or the same pending pair. Lose lease after V:6754; retry reaches V:6252 rather than the signer.
5. **Partial:** every irreversible send boundary has a live spend fence and a defined no-send loss transition. Split local EVM send checks V:490; provider loss has no safe exit K:2290; execution-token-only callbacks V:3787, V:6907 do not check spend ownership.
6. **Failing:** no DB connection is held across network I/O. Independent send and effect phases achieve this for raw send/Redis; prepare still encloses nonce RPC and transaction preparation V:464, I:2061, K:2485, K:2500.
7. **Holding within accounting writer:** after claim, retries use identical time, event ID and persisted units; completion requires matching token and successful required writes. Crash after each Redis write, expire claim, and compare original bucket deltas (E:261, E:318, E:375). This says nothing about a different writer erasing the claim.
8. **Failing:** replay never upgrades evidence, and proven pre-send contention never consumes an intent. Check approved transfer response V:1235 and retries for signed-only/batch intents I:737, I:923.
9. **Partial:** receipt and normal terminal writers preserve worker-owned fields; manual replacement must do so too. Change only accounting state between lifecycle read and CAS; unchanged status/hash cannot detect the stale payload (V:284, P:305, V:8168).
10. **Holding within receipt reconciliation:** absence of receipt is not failure; a different transaction's receipt is not evidence. Poll unknown under no receipt, mismatched hash and unavailable head; no terminal success should be committed (P:474, P:489, P:494).

## 4. Finding map

v12, run `706da896`; numbers follow the review, not severity order within P1.

| Finding | Missing transition or guard | Invariant |
|---|---|---|
| 1 P1 | Prepared hash is stored V:487 before send V:505. Replay V:4633 treats identity as accepted submission. | 1, 3 |
| 2 P1 | V:421 and I:2169 cancel a row under the same status/hash that E:263 can already claim. No mutually exclusive durable decision. | 2 |
| 3 P1 | Receipt wins status CAS; V:5425 permits success bookkeeping but no longer consumes its marker. Next replay can repeat it. | 3 |
| 4 P1 | Custody callback K:2290 rejects after checkpoint commit but before provider handoff. Nothing distinguishes this known no-send from uncertainty. | 1, 5 |
| 5 P1 | Transfer V:5317 loses lease after admission/reservation; no approved-to-retryable edge. V:1235 reports a signature that does not exist. | 8 |
| 6 P1 | Approval V:7398 skips resolver-guarded reopen after V:6754 consumed the queue. Retryable 503 becomes 409. | 4 |
| 7 P1 | I:737/I:923 discard error type; I:3280 fails reserved intent rather than taking I:3263 restoration. | 8 |
| 8 P1 | Solana callbacks V:6907/V:3787 validate execution claim, not spend lease at handoff. | 5 |
| 9 P1 | Manual replacement V:8168 copies a snapshot older than V:8041 accounting completion; CAS covers status/hash only. | 9 |
| 10 P2 | V:464/I:2061 put a pool connection around K:2485/K:2500 network calls. Pool-safe lease acquisition alone cannot fix this. | 6 |

The last four reviews found 4 P1 + 1 P2, 7 P1, 5 P1 + 1 P2, then 9 P1 + 1 P2. They did not just find ten missing `if` statements. Signer, route catches, replay, receipt poller and manual lifecycle each write overlapping status/payload fields. Cleanup, sweeper and caller race on a different axis (charge ownership), while queue resolution and sponsorship commit on yet another. The spend lease serializes *admission*, not those later actors. Checking status/hash at final write cannot validate the snapshot's accounting version; checking lease after durable staging cannot undo staging. Adding another handler spreads the same inference to another writer.

## 5. Options for the supervisor

**A. Split the existing implementation.** Lower initial change cost, higher integration/re-review cost. Land in dependency order:

1. Isolate pool-safe lease primitive and Redis event-id/units writers with bounded ownership, pool-pressure and partial-write tests. Do not switch all producers merely because the helper passes.
2. Isolate receipt polling (positive exact-hash evidence only), metadata merge and receipt-race tests. A receipt records chain state, never claims transfer-success bookkeeping.
3. Isolate accounting worker/scheduler with synthetic eligible rows and real DB/Redis crash tests. Do not enable sweeping pre-RPC checkpoints until cleanup and accounting have disjoint eligibility. Do not migrate unmarked legacy data by guessing.
4. An intent-only producer slice could then land, **not unchanged**: repair cancellation/claim race, retry classification and pool pinning; keep batch broadcast disabled. Release direct sign, transfer, approvals and shared Solana callbacks only in follow-ups with race tests. Main risk: prolonged mixed producer contracts or accidentally enabling workers before those contracts exist.

**B. Rewrite the direct recovery transitions; reuse the narrow primitives above.** Higher initial design and compatibility cost, lower risk of relitigating the same crash boundaries for each route. Recommended slice order:

1. Agree on a typed attempt record/table (or versioned columns) and a single writer API. Commands carry attempt ID, expected phase/version, actor and evidence. Store approval resolution, nonce ownership, sponsorship reservation, charge event and success event as distinct obligations. Route adapters cannot replace a whole payload. Old rows need an explicit read-only legacy adapter.
2. Implement admission and preparation only: `admitted -> prepared(hash)` is non-accountable; on proven no-send, fenced cancellation releases only that attempt's allocator nonce/reservation and restores or makes the approval resumable. Split nonce reservation, network preparation, and checkpoint CAS so no DB connection spans RPC. Never reuse signed bytes/nonce after a handoff may have occurred.
3. Implement `prepared -> dispatch_committed` by expected attempt/version with a valid lease, mutually exclusive with cancellation. Only its owner may hand bytes to the provider. A process can die between DB commit and the call: label it **may have sent**, never **accepted**. It may conservatively reserve/charge under the chosen policy, but cannot emit success. Do not claim DB and RPC commit atomically. Provider adapters must declare evidence and support this boundary or remain disabled.
4. Implement positive ACK/matching receipt -> submitted/reverted/confirmed. One DB transaction consumes a unique success-event key, posts sponsor status + audit + outbox; route, poller and replay call the same transition. Accounting consumes a separate immutable event. Replacement changes hash lineage, never accounting identity; replay observes or drains obligations, never signs again.
5. Port one local EVM transfer producer end to end; then approvals, direct sign, intent adapters, external custody and shared Solana fence contract. Test both orderings of claim/cancel, receipt/ACK, expiry/handoff, replay/finalize, replacement/claim, plus crash after each commit and Redis write. Roll out readers before writers and preserve unknown legacy attempts for reconciliation.

**Recommendation: B for the direct protocol; A1/A2 are independently reviewable enablers, not approval of the parked branch.** Require the transition table and adversarial ordering tests before broad route edits. A worker-only release can improve liveness but cannot decide which work is owed.

## 6. Open questions for the supervisor

1. For `dispatch_committed` without ACK or receipt, reserve capacity, debit conservatively, or defer? Who releases an ambiguity that never gets chain evidence, and under what proof?
2. Does success bookkeeping mean RPC acceptance or mined success? For an on-chain revert, which sponsor, audit and webhook events are owed, and which business key deduplicates each?
3. May we add a versioned attempt/obligation table with unique event IDs, or must legacy JSON remain writable? How should already ambiguous, already charged and unmarked rows be surfaced without rebroadcast or double charge?
4. Should a never-sent approved attempt reopen human approval, or resume under the same decision with a new fenced attempt? Specify changes requiring policy re-evaluation or a new vote.
5. Which custody providers guarantee no send after a rejected callback, and which can supply signed-hash lookup/positive acknowledgement? Is disabling unsupported broadcast preferable to guessing?
6. Which compatibility slice ships first, and who owns Redis-loss rebuild, aged ambiguous rows, nonce reconciliation and unfinished sponsorship when the original caller never returns?
