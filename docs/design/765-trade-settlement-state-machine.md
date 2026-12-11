# #765 Hyperliquid trade settlement: state machine and invariants

Status: design (read-only pass). No source changes.
Reference head: `a8702aea` (branch `nyx/steward-765-trade-audit-recovery-sweeper`, 13 commits on `42c535d0`).
All `file:line` citations are at `a8702aea` unless noted. Paths are abbreviated:

- `trade.ts` = `packages/plugin-trading/src/routes/trade.ts`
- `recovery.ts` = `packages/plugin-trading/src/routes/trade-recovery.ts`
- `sessions.ts` = `packages/trade-sessions/src/index.ts`
- `hl.ts` = `packages/venue-hyperliquid/src/index.ts`
- `schema.ts` = `packages/db/src/schema.ts`
- `fence.test.ts` = `packages/plugin-trading/src/__tests__/trade-venue-submit-fence.test.ts`

Why this doc exists: #765 went through six cross-family review rounds (P1 counts 1, 2, 2, 1, 1, 2) without converging. Every finding sat in the Hyperliquid submit / reconcile / settle path. The fixes were local and correct for the finding, but there was no written model of the row states, the stores and which of them is authoritative, so each fix added a new writer or a new transition that broke an unstated invariant somewhere else. This doc writes the model down so the next change can be checked against it.

---

## 1. Entities and stores

| Store | What it holds | Authority |
|---|---|---|
| `trade_order_recoveries` row (`schema.ts:3116-3153`) | One row per (tenant, agent, venue, idempotency key hash), unique index `trade_order_recoveries_replay_uidx` (`schema.ts:3138`). Durable submit journal and response envelope. | **Authoritative** for the order's lifecycle and for the replay response. |
| `trade_sessions.daily_spend_usd` | Reserved plus spent notional for the session. Mutated by `reserveSpend` (`sessions.ts:476-500`, guarded `status='active' AND not expired AND spend+amt <= cap`) and `releaseSpend` (`sessions.ts:543-570`, `greatest(spend - amt, 0)`, no status guard). | **Authoritative** for spend. |
| `trade_sessions.status` | `active` / `revoked` / `expired`. Revocation is `revokeSession` (`sessions.ts:432-459`): advisory lock, `UPDATE status='revoked'`, commit, **then** `deleteRedis`. | **Authoritative** for revocation. |
| Redis session cache (`sessions.ts:595-625`) | Serialized `TradeSession` snapshot, `setex` by `writeRedis` (`sessions.ts:605-617`, skips non-`active` snapshots) and removed by `deleteRedis`. Read first by `getSession` (`sessions.ts:376-388`) and therefore by `getActive` (`sessions.ts:390-393`). | **Cache only.** Unversioned, last-writer-wins, no tombstone. |
| Idempotency store (`hlIdempotencyStore`, `trade.ts:502-512` `getIdempotency`) | Short-lived claim / response per key for pre-journal outcomes (policy denials, cap exceeded, revoked before submit). | Cache-like. Authoritative only for responses never journaled in the recovery row. Store failures are swallowed on the success path (`completeTradeIdempotencyBestEffort`, `trade.ts:778-787`). |
| Audit chain (`writeAuditEvent`, `withTenantAuditedTransaction`) | Signed `trade.order.submitted`, `trade.order.canceled`, `trade.order.submitted-after-revoke`, etc. `trade.order.submitted` is fenced by a unique `tradeRecoveryId` (see `requiredAuditExists`, `recovery.ts:281`). | Authoritative, append-only. Signed events cannot be retracted. |
| `proxy_audit_log` mirror (`trade.ts:652-664`) | Best-effort copy of `trade.order.canceled`. | Informational; `.catch(() => undefined)`. |

### 1.1 Recovery row fields

- `state` in `('prepared','submitting','ambiguous','submitted','rejected','completed')` (check constraint `schema.ts:3147-3150`). Default `prepared`.
- `claimToken uuid`, `claimedAt timestamptz`: the lease. `EFFECT_LEASE_MS = 30_000` (`recovery.ts:13`). `RELEASED_CLAIM_TIME = new Date(0)` (`recovery.ts:16`) marks an immediately stealable lease.
- `venueIdentity`: the Hyperliquid `cloid` (`0x` + 32 hex of `tradeRecoveryHash(tenant:agent:hyperliquid:key)`, `trade.ts:1714`).
- `venueResult jsonb`, overloaded across states:
  - `spendReservation.amountUsd`: written by `checkpointTradeSubmissionStart` (`recovery.ts:101-136`) before venue I/O. Read by `tradeRecoveryReservedSpendUsd` (`recovery.ts:195-199`).
  - `venueRejection {status,result,envelope}`: saved rejection evidence (`SAVED_REJECTION_KEY`, `trade.ts:683`), merged in by `saveUnsettledHyperliquidRejection` (`trade.ts:728-760`) with `coalesce(venueResult,'{}') || saved`. Read by `savedHyperliquidRejection` (`trade.ts:685-719`).
  - On a terminal checkpoint the whole column is **overwritten** with the raw venue result or the lookup evidence (`recovery.ts:149-153`, `:232-236`). The reservation amount is gone after that; it must have been consumed in the same transaction.
- `responseEnvelope jsonb`: `{status, body, headers?}` the replay returns. Also overloaded: `ambiguous` rows carry a 502 (`trade.ts:1926-1936`) or a 503 settle-pending (`trade.ts:737-745`) envelope.
- `submitStartedAt`, `auditDeliveredAt`, `occurrenceAt`.

Note: `checkpointTradeSubmissionStart` does **not** refresh `claimedAt`. The direct submitter's lease therefore starts at row insert (`recovery.ts:60-79`, `claimedAt defaultNow`), not at venue submit.

---

## 2. State machine

### 2.1 States

| State | Meaning | Reservation | Replay response |
|---|---|---|---|
| (no row) | Pre-journal. Policy, cap, revocation and sign failures live only in the idempotency store. | Possibly held (see T2 gap) | Idempotency store |
| `prepared` | Row inserted, submit not started. | Held, **not journaled** | 409 Retry-After forever (`trade.ts:1520-1525`), see O-5 |
| `submitting` | Venue I/O in flight or crashed mid-flight. `spendReservation` journaled. | Held, journaled | 409 Retry-After, or reconciliation |
| `ambiguous` | Venue outcome unknown (throw) or known rejection whose settlement failed (`venueRejection` saved). Lease released (`claimedAt = epoch`). | Held, journaled | stored 502/503, or reconciliation |
| `submitted` | Venue acceptance recorded; `trade.order.submitted` audit pending. | Kept (spent) | stored 200 + audit drain |
| `rejected` | Venue rejection recorded and (since `f530942f`) settled in the same tx. Terminal. | Released | stored 400 |
| `completed` | `submitted` plus audit delivered. Terminal. | Kept (spent) | stored 200 |

### 2.2 Transition input: venue response classification

The direct path classifies in two layers, and the classification is the root input to every downstream decision:

1. **Transport** `postExchange` (`hl.ts:1178-1190`): throws on non-2xx. HTTP 200 bodies pass through unchanged, including `{status:"err", response:"..."}`.
2. **Adapter normalization** `normalizeOrderResult` (`hl.ts:1653-1673`, reached via `submitOrder` `hl.ts:1206-1214`):
   - `response.data.statuses[0]` has `error` -> `status:"rejected"` (`hl.ts:1655-1661`).
   - `filled` -> `"filled"`, `resting` -> `"resting"`.
   - **Otherwise** `String(raw.status ?? "submitted")` (`hl.ts:1667`). For `{status:"err"}` this yields `status:"err"`, i.e. neither rejected nor proven accepted.
   - Note `throwIfExchangeRejected` (`hl.ts:1196-1205`) already handles `status:"err"` for other actions, but the order path does not use it.
3. **Route** `trade.ts:1942`: `if (result.status === "rejected")` goes to settlement; **every other value**, including `"err"` and the `"submitted"` default, goes to the accepted branch (`trade.ts:2014-2066`).

The reconciliation path classifies differently and correctly by allow-list: `classifyHyperliquidOrderStatus` (`recovery.ts:501-508`) returns `accepted` / `rejected` / `null`, and `hyperliquidOrderStatusEvidence` (`recovery.ts:542-570`) returns null (stay ambiguous) unless the outer `status === "order"`, the nested order exists, the `cloid` matches, and the state classifies.

So the two paths disagree on the default: reconciliation is "ambiguous unless proven", direct submit is "accepted unless proven rejected". That asymmetry is v6-1.

### 2.3 Transitions

Actors: **D** = direct submit route (`POST /hyperliquid/order`, first request for a key), **R** = replay/reconciliation (same route, existing row, `trade.ts:1316-1525`), **S** = sweeper (`sweepPendingTradeRecoveryAudits`, `recovery.ts:660-730`), **ST** = settlement tx (`settleHyperliquidRejection`, `trade.ts:612-666`, called by D or R).

"1 tx" means one DB transaction. "N stmts" means separate autocommit statements with crash windows between them.

| # | From -> To | Actor | Guard | Side effects | Atomicity | Cite |
|---|---|---|---|---|---|---|
| T0 | (none) -> pre-journal checks | D | idempotency claim; cache-first `getActive` | policy eval from **cached** `dailySpendUsd`; on daily-cap denial: SQL confirm read (503 if it throws) and **full-session `publishSession`** of the earlier cached snapshot with the SQL spend | N stmts | `trade.ts:1560`, `:1591-1601`, `:1680-1702` (publish `:1699`) |
| T1 | (none) -> fence entered | D | advisory lock + SQL `status='active' AND not expired`, lock released before callback | none | 1 tx (lock only) | `trade.ts:1732`, `sessions.ts:502-541` |
| T2 | reserve spend | D | SQL `reserveSpend` guard (active, unexpired, under cap) | `daily_spend_usd += sizeUsd`; post-commit `writeRedis` of the returned **active** snapshot | 1 stmt + cache write | `trade.ts:1750`, `sessions.ts:476-500` |
| T2a | reserve -> released (pre-submit abort) | D | none (code path) | `releaseSpend` (non-tx, then `writeRedis`); some paths audit `trade.order.canceled` | N stmts | leverage fail `:1797-1808`, sign fail `:1839-1853`, revoked after sign `:1858-1873` (cache-first `getActive`), recovery conflict/existing `:1885-1911` |
| T3 | (none) -> `prepared` | D | `INSERT ... ON CONFLICT DO NOTHING` on replay unique index | new `claimToken`, `claimedAt=now` | 1 stmt | `trade.ts:1876`, `recovery.ts:53-93` |
| T4 | `prepared` -> `submitting` | D | `id, claimToken, state='prepared'` | journal `spendReservation.amountUsd`, `venueIdentity`, `submitStartedAt`; throws `TRADE_RECOVERY_SUBMIT_CLAIM_LOST` on miss (reservation then leaks) | 1 stmt | `trade.ts:1913-1923`, `recovery.ts:108-136` |
| T5 | venue call | D | none | `adapter.submitOrder(signed)`; classification of 2.2 | network | `trade.ts:~1926`, `hl.ts:1205` |
| T6 | `submitting` -> `ambiguous` (throw) | D | `id, claimToken, state='submitting'` | envelope 502, `claimedAt=epoch`; reservation held | 1 stmt | `trade.ts:1926-1940`, `recovery.ts:167-193` |
| T7 | `submitting` -> `rejected` (direct rejection) | D via ST | `checkpointTradeResult(tx)` CAS `id, claimToken, state='submitting'` | in the same tx: `releaseSpend(tx)`, required `trade.order.canceled` audit; post-commit `publishSession(session-from-tx)` and mirror insert | **1 tx** + cache write | `trade.ts:1942-2001`, `:612-666`, `recovery.ts:138-165` |
| T7a | `submitting` -> `ambiguous` + `venueRejection` (settle threw) | D | `id, claimToken, state='submitting'` | JSON-merge saved rejection beside `spendReservation`; envelope 503; `claimedAt=epoch`. If this save also fails the row stays `submitting` without evidence (accepted residual) | 1 stmt | `trade.ts:1986-1993`, `:728-760` |
| T7b | T7 CAS lost | D | n/a | re-read row and return its stored envelope | 1 stmt read | `trade.ts:1994-1999` |
| T8 | post-submit revoke check | D | cache-first `getActive` | if inactive: `trade.order.submitted-after-revoke` audit | 1 read | `trade.ts:2014-2024` |
| T9 | `submitting` -> `submitted` (direct accept) | D | `id, claimToken, state='submitting'`; throws `TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED` on miss | stores 200 envelope + raw result (overwrites `spendReservation`) | 1 stmt | `trade.ts:2038-2048`, `recovery.ts:138-165` |
| T10 | `submitted` -> `completed` | D, R, S | `claimRecoveryEffects`: `state IN ('submitted','completed')` and (own token, or lease stale) | sign `trade.order.submitted` (unique `tradeRecoveryId`), then `state='completed', auditDeliveredAt`; on failure release lease (`claimedAt=epoch`) | N stmts (claim, audit, complete) | `trade.ts:2050`, `:1505`; `recovery.ts:257-279`, `:334-404`; sweeper `:660-730` |
| T11 | `ambiguous`/`submitting` + `venueRejection` -> `rejected` | R via ST | `checkpointReconciledTradeResult(tx)`: stale-lease claim then token-guarded update | as T7, plus `recoveredBy: trade-recovery-saved-rejection`; no venue call | **1 tx** (claim + update are 2 stmts inside it) | `trade.ts:1333-1374`, `recovery.ts:208-248` |
| T12 | `ambiguous`/`submitting` -> lookup | R | cache-first `getSession`, same agent and venue | `adapter.getOrderStatus(cloid)`; `hyperliquidOrderStatusEvidence` | network | `trade.ts:1375-1404`, `recovery.ts:542-570` |
| T13 | `ambiguous`/`submitting` -> `submitted` (lookup accepted) | R | `checkpointReconciledTradeResult(db)`: **claim stmt** (`state IN (...) AND claimedAt < now-30s`, `recovery.ts:219-230`) then **checkpoint stmt** (`claimToken AND state IN (...)`, `recovery.ts:231-247`) | 200 envelope, raw lookup stored; then T10 | **2 stmts, autocommit** | `trade.ts:1405-1430` |
| T13b | T13 CAS lost | R | n/a | re-read; terminal -> stored envelope, still unresolved -> 409 Retry-After | 1 read | `trade.ts:1431-1438`, `:1517-1525` |
| T14 | `ambiguous`/`submitting` -> `rejected` (lookup rejected) | R via ST | as T11 | as T7 with `recoveredBy: trade-recovery-reconciliation` | **1 tx** | `trade.ts:1442-1500` |
| T15 | lookup null / throws | R | n/a | no change; stored 502/503 or 409 | none | `trade.ts:1439-1441`, `:1517-1525` |

`rejected` and `completed` have no outgoing transitions. `prepared` has no outgoing transition other than T4 by the original claimant.

---

## 3. Invariants

Each is a checkable statement over the stores in section 1. "Holds at `a8702aea`" is marked Y / N / partial.

1. **I1 Reservation journaled.** Every `daily_spend_usd` increment made for an order is recorded as `spendReservation.amountUsd` on that order's row before any venue I/O. *Partial*: T2 precedes T3/T4 by several statements; a crash or `TRADE_RECOVERY_SUBMIT_CLAIM_LOST` between them leaks an unjournaled reservation (O-5).
2. **I2 Release at most once.** For a given row, `releaseSpend` for its reservation commits at most once. *Y* for T7/T11/T14 (CAS inside the settle tx). Pre-submit releases (T2a) happen before T4 so there is no overlap.
3. **I3 Release with rejection.** A row reaches `rejected` only in the same transaction that releases its journaled reservation and appends `trade.order.canceled`. *Y* except legacy rows with no amount (documented follow-up).
4. **I4 Accepted only on proof.** A row reaches `submitted` (and thus a `trade.order.submitted` audit is signed by D, R or S) only when venue acceptance is positively proven: direct `filled`/`resting` (or another explicitly allow-listed accepted shape), or a lookup that passes `hyperliquidOrderStatusEvidence` with `accepted`. *N*: v6-1, any unrecognized 200 body (including `{status:"err"}`) is treated as accepted at `trade.ts:1942`.
5. **I5 Rejection evidence durable.** Once the route has observed a definitive venue rejection, either the row is `rejected` (I3) or the rejection is saved on the row. *Partial*: the save itself can fail (accepted residual; row stays `submitting` with reservation held, recoverable by lookup only if the venue knows the cloid).
6. **I6 Revocation admits no new venue submit.** If `trade_sessions.status='revoked'` committed before T5 starts, T5 does not run, or if it does the venue order is audited `trade.order.submitted-after-revoke`. *N*: the checks at T2a (`:1858`) and T8 (`:2014`) read the Redis cache, which can hold a resurrected active snapshot (I7).
7. **I7 Cache never resurrects.** No cache write makes Redis show `active` for a session whose SQL status is not `active` at the time of the write. *N*: `publishSession` at `trade.ts:1699` (new in r6, v6-2) writes a snapshot read before the request's policy eval. The same race exists, narrower, for every post-commit `writeRedis` of an earlier active snapshot: `reserveSpend` (`sessions.ts:~499`) and `settleHyperliquidRejection`'s `publishSession` (`trade.ts:651`) both write after their tx commits, so a revoke whose `deleteRedis` lands between commit and `setex` is undone.
8. **I8 Safety decisions read authority.** Every decision that permits or audits a venue submit (revocation, cap) is made from SQL, or from a cache value that cannot be stale in the unsafe direction. *N* (I6/I7). Cap is safe today because `reserveSpend` re-checks in SQL; only a cap **denial** can come from the cache, which r6 now confirms in SQL.
9. **I9 Stable terminal response.** Once a row is `rejected`, `submitted` or `completed`, every replay of that key returns the stored envelope, and a CAS loser re-reads instead of returning its own stale view. *Y* for responses after the winner commits. Between the two statements of T13 a loser can observe "unresolved" and return 409 Retry-After (v6-3). That is a legal non-terminal response, not a violation, but tests must accept it or the statements must merge.
10. **I10 One required audit per accepted order.** At most one `trade.order.submitted` per row (unique `tradeRecoveryId`), and every `submitted` row eventually gets one (sweeper). *Y*.
11. **I11 Unresolved rows never signed.** The sweeper only touches `submitted`/`completed` (`recovery.ts:678-681`); `prepared`/`submitting`/`ambiguous`/`rejected` are never relabelled by S. *Y*, but S inherits I4: it faithfully signs whatever D wrote as `submitted`, which is how v6-1 becomes a false signed audit.
12. **I12 Lease covers venue I/O.** No R can claim a `submitting` row whose D is still inside venue I/O. *Partial*: D's lease clock starts at T3 insert and is never refreshed (`recovery.ts:117-126`), so after 30 s R may run T13/T14 concurrently with D's in-flight T5. D's later T7/T9 then lose the token CAS and throw or re-read; the row outcome is still decided once, but the direct caller gets a 500 (`TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED`) for an order that did land.

---

## 4. Finding map (all six rounds)

| Round | Review | Sev | Finding | Transition / invariant | Status at `a8702aea` |
|---|---|---|---|---|---|
| v1 | `079ab249` | P1 | Recovery evidence and swept audit read the venue oid from the wrong nesting; client cloid reported as order id | T12/T10 audit fidelity (I4 evidence binding) | Fixed `4374be7a` |
| v2 | `970453dd` | P1 | Malformed lookup `{status:"order", order:{status:"open"}}` treated as success | T13 guard, I4 | Fixed `63eddd97` |
| v2 | `970453dd` | P1 | Filled qty / avg price derived wrong (`limitPx` as avg, no `origSz - sz`) | T13 envelope fidelity | Fixed `63eddd97` |
| v3 | `91c5b005` | P1 | Lookup `order.status:"rejected"` checkpointed as `submitted` | T13 vs T14 classification, I4 + I3 | Fixed `ec42c4b2` |
| v3 | `91c5b005` | P1 | `cloid` ignored; evidence for another order accepted | T12 guard, I4 | Fixed `ec42c4b2` |
| v4 | `b6237cf9` | P1 | `rejected` checkpoint commits before spend release; failure leaves terminal row with held spend | T7/T14 atomicity, I3 | Fixed `f530942f` (one tx) |
| v4 | `b6237cf9` | P2 | Rejection CAS loser returns stale 502 | T7b/T14 loser, I9 | Fixed `f530942f` |
| v5 | `8c34d7a8` | P1 | Settle failure fallback stores "status unknown", drops known rejection; with `unknownOid` lookups spend held forever | T7a, I5 (introduced by r5 fallback) | Fixed `a8702aea` (saved evidence, T11); residual: save failure |
| v5 | `8c34d7a8` | P2 | Stale cached spend after release causes false daily-cap denial stored under key | T0, I8 | Fixed `a8702aea` (SQL confirm), but the fix introduced v6-2 |
| v5 | `8c34d7a8` | P2 | Accepted-branch CAS loser returns stale 502 | T13b, I9 | Fixed `a8702aea`; test non-deterministic (v6-3) |
| v6 | `7f9a3ad5` | P1 | HTTP 200 `{status:"err"}` normalized to `status:"err"`, route treats as accepted, keeps reservation, checkpoints `submitted`, sweeper signs false audit. Tests mock `submitOrder` after normalization | T5 classification (2.2), I4, I3, I11 | **Open** (pre-existing since before #765) |
| v6 | `7f9a3ad5` | P1 | Cap-confirm `publishSession` of stale full snapshot resurrects a concurrently revoked session; later `getActive` at `:1858`/`:2014` misses revocation | T0 side effect, I7, I6 | **Open** (introduced r6) |
| v6 | `7f9a3ad5` | P2 | Accepted-CAS barrier test does not order winner checkpoint before loser re-read; claim + checkpoint are 2 stmts, 409 is legal | T13/T13b, I9 | **Open** |

Not P1/P2 but judged acceptable by v6: 503 when the SQL cap-confirm read throws (`trade.ts:1684-1692`); evidence-save failure residual (I5 partial).

### 4.1 Why point fixes kept regressing

1. **No stated authority model.** The Redis cache was used both as a performance cache and as a safety input (`getActive` for revocation). Fix v5-P2 treated "cache is stale" as a spend problem and repaired it by writing the cache, which is exactly the operation that breaks revocation (I7). With I7/I8 written down, a cache write from a request-scoped snapshot is visibly illegal.
2. **Classification by exclusion on one path, by allow-list on the other.** Rounds 2 and 3 hardened the lookup classifier to "ambiguous unless proven", but the direct path at `trade.ts:1942` kept "accepted unless `rejected`". Nobody was asked to compare the two, so v6-1 survived five rounds.
3. **Tests below the boundary.** `fence.test.ts` stubs `HyperliquidAdapter.prototype.submitOrder` / `getOrderStatus` with already-normalized `OrderResult`s (`fence.test.ts:230-259`). Any bug in `normalizeOrderResult` or `postExchange` is invisible. The lookup path got real raw-shape fixtures in round 2, the submit path never did.
4. **Overloaded `venueResult` / `responseEnvelope`.** The same JSON columns carry reservation, saved rejection, raw venue result and lookup evidence depending on state. Each round added a key or overwrote one; correctness depended on which writer ran last. (r4 found the terminal overwrite dropped the reservation before release; r5 found the fallback overwrote the rejection.)
5. **Multi-statement CAS.** `checkpointReconciledTradeResult` is two statements; concurrency tests written against it either flake or assert a single schedule (v6-3).
6. **Fix-then-review loop with fresh reviewers each round** without a shared model: each reviewer re-derived the state machine from code, found the next edge, and the builder fixed that edge only.

---

## 5. Target design (minimal changes)

D1. **Normalize at the transport boundary, allow-list acceptance.** In `hl.ts`, `submitOrder` (or `normalizeOrderResult`) maps:
   - `raw.status === "err"` -> `rejected` with `error = String(raw.response)` (reuse `throwIfExchangeRejected` semantics without throwing, or a typed `HyperliquidExchangeRejectedError` the route maps to rejection);
   - `statuses[0].error` -> `rejected` (today);
   - `statuses[0].filled` / `.resting` / known string statuses (`"waitingForFill"`, `"waitingForTrigger"`, `"success"` if applicable) -> accepted;
   - **anything else -> unknown**, which the route treats as T6 (ambiguous, 502, reservation held, lookup reconciles).
   The route changes `trade.ts:1942` from `=== "rejected"` / else-accepted to a three-way switch on an explicit `kind: "accepted" | "rejected" | "unknown"`. This restores I4 and makes D and R share the "ambiguous unless proven" default.
   Open point: whether an `err` with no `statuses` should be `rejected` (release now) or `unknown` (lookup decides). Hyperliquid documents `err` as "action not processed", so `rejected` is correct; if the supervisor is unsure, `unknown` is the safe choice because reconciliation is already allow-listed (see Q3).

D2. **No request-scoped full-session cache writes.** Remove `publishSession` at `trade.ts:1699`. Keep the SQL spend local to the policy evaluation (`sessionPolicy.dailySpendUsd = authoritative`), which is all the v5-P2 fix needs. Optionally replace it with `deleteRedis` (cache invalidation is always safe: next read falls through to SQL).

D3. **Revocation decisions read SQL.** Add `getActiveAuthoritative(tenantId, id)` (SQL `status='active' AND expiresAt > now`, no cache) and use it at `trade.ts:1858` and `:2014` (and the Polymarket mirrors `:2973`, `:3190`). This makes I6 independent of I7, so any remaining cache race (below) cannot hide a revoke.

D4. **Close the general resurrection race (I7).** Post-commit `writeRedis` of an active snapshot can follow a revoke's `deleteRedis`. Options, smallest first:
   a. Make `writeRedis` conditional: after `setex`, re-read SQL status and `del` if not active (cheap, narrows to near zero), or
   b. Version the cache: store `revokedAt`/a `revision` and use a Lua compare-and-set, or have `revokeSession` write a short-lived tombstone key that `writeRedis` checks (`SET NX` semantics).
   With D3 in place this is defence in depth, not a P1.

D5. **Atomic reconcile CAS.** Merge `recovery.ts:219-247` into one `UPDATE ... SET state, venueResult, responseEnvelope, claimToken, claimedAt WHERE id AND state IN ('submitting','ambiguous') AND claimedAt < staleBefore RETURNING *`. Under READ COMMITTED a concurrent loser blocks on the row lock, re-evaluates the predicate after commit, gets 0 rows, and its re-read sees the terminal row, so T13b always returns the stored 200. Keep the 409 branch for the genuine "still unresolved" case and document it as legal. Update the v6-3 test to assert the deterministic schedule after D5, and add a second test that holds the winner between lookup and checkpoint to assert the loser's legal 409.

D6. **Journal before reserve, or reserve in the journal tx (I1).** Move `beginTradeRecovery` + `checkpointTradeSubmissionStart` and `reserveSpend` into one tx: insert the row as `submitting` with `spendReservation` and reserve in the same transaction. Then T2a releases become "settle prepared/submitting row as aborted" behind the claim token, and a crash never leaves an unjournaled reservation. This also removes the `prepared` state from new rows (O-5). Larger than D1-D5; can be a later slice.

D7. **Refresh the lease at T4 (I12).** `checkpointTradeSubmissionStart` sets `claimedAt = now()`, and the lease must exceed the venue timeout (`withTimeoutSignal`) plus signing. Cheap; prevents R from reconciling while D is in flight.

D8. **Split `venueResult`.** Longer term, move `spendReservation` and `venueRejection` into dedicated columns (`reserved_spend_usd numeric`, `saved_rejection jsonb`) so terminal checkpoints cannot overwrite them. Not required for correctness once D1-D5 land; recommended before any further feature work on this table.

---

## 6. Implementation slices

Each slice is one branch / one review, gated by `biome`, `tsc` for touched packages, the named tests, `NODE_ENV=test` fence suite, and `shadow-stack gate all` where configured.

**Slice A: transport-boundary classification (D1).** Owns v6-1.
- `hl.ts`: explicit `kind` on `OrderResult`; `err` and unknown shapes handled.
- `trade.ts:1942`: three-way switch; unknown -> T6.
- Tests (new, transport level, no `submitOrder` spy): inject a `HyperliquidTransport` / `fetch` stub returning raw bodies: `{status:"err",response:"..."}` (expect 400, spend released once, row `rejected`, zero `trade.order.submitted`, one `trade.order.canceled`); `{status:"ok",response:{type:"order",data:{statuses:[{}]}}}` (expect 502, row `ambiguous`, reservation held, sweeper delivers nothing); `{statuses:[{error:"..."}]}`; `filled`; `resting`. Plus a unit table test on `normalizeOrderResult`.
- Gate: fence suite + new adapter tests + recovery/scheduler suite unchanged.

**Slice B: cache authority (D2, D3, D4a).** Owns v6-2.
- Remove `trade.ts:1699` publish; add `getActiveAuthoritative`; use it at both revocation re-checks (Hyperliquid and Polymarket).
- `writeRedis` post-check (D4a).
- Tests: barrier test that revokes the session between the cap-confirm read and the submit, with Redis present, and asserts 409 before submit or a `submitted-after-revoke` audit after; a `trade-sessions` test that a `reserveSpend` racing `revokeSession` leaves no active Redis entry; the existing cap-confirm test still passes.
- Gate: `trade-sessions` suite, fence suite.

**Slice C: atomic reconcile CAS and lease refresh (D5, D7).** Owns v6-3 and I12.
- Single-statement `checkpointReconciledTradeResult`; `claimedAt = now()` at T4.
- Tests: deterministic two-replay test (both 200 after D5); explicit legal-409 schedule test; a test where D's venue call outlasts the lease and R does **not** reconcile while D is inside the new lease. Ideally run the CAS tests against real Postgres (`*.real-pg.test.ts`, CI Integration job) because the guarantee is a row-lock property.
- Gate: fence suite, recovery suite, real-pg job.

**Slice D (optional, after A-C merge): journal-first reservation (D6, D8).** Owns I1 and O-5. Migration for dedicated columns. Tests: crash-injection between reserve and journal is now impossible by construction; legacy `prepared` rows get an operator path.

A and B are independent and can be reviewed in parallel by different builders; C touches only `recovery.ts` and tests.

---

## 7. Open questions for the supervisor

1. **Restart or continue?** Recommendation: continue on `a8702aea`. Rounds 1-6 fixes are correct against this model (section 4: everything except the three v6 items is fixed and consistent with I2, I3, I9, I10, I11). Slices A-C are additive and small. Restarting from `42c535d0` would re-open the 11 findings already closed. The exception is the `trade.ts:1699` publish, which slice B deletes. Alternative if Sol prefers clean history: cut slices A-C as separate PRs on `develop` after landing #765's sweeper commits (`a465a23d..c4445278`) on their own.
2. Should slice A (pre-existing v6-1) be filed as its own issue and PR off `develop`, independent of #765, since it predates the sweeper and affects production today?
3. For `{status:"err"}` with no `statuses`: release immediately (`rejected`) or treat as `unknown` and let reconciliation decide? `rejected` matches Hyperliquid docs; `unknown` is safer if any `err` can follow partial processing.
4. Is a real-Postgres test lane available for slice C now, or does it wait on the CI Integration (Postgres) fix currently in flight?
5. Scope of D3: apply the authoritative revocation read to the Polymarket route too (`trade.ts:2973`, `:3190`) in slice B, or file a follow-up?
6. Are D6/D8 (journal-first reservation, dedicated columns, migration) in scope for #765, or a separate hardening issue? They close I1 and the `prepared`-row leak (O-5) but need a migration.
7. Legacy no-amount rows and the evidence-save-failure residual: confirm both stay documented follow-ups with an operator recovery path, not blockers.

### Observations not raised in any review round (O-n)

- O-5: a crash after T3 and before T4, or `TRADE_RECOVERY_SUBMIT_CLAIM_LOST` at `trade.ts:1922`, leaves a reservation held with no journal (I1), and a `prepared` row replays 409 Retry-After forever (`trade.ts:1520-1525`). Bounded by session lifetime; fixed by D6.
- O-12: D's lease starts at insert and is not refreshed (I12). A slow sign + submit over 30 s lets R reconcile concurrently and D then throws `TRADE_RECOVERY_RESULT_CHECKPOINT_FAILED` (500) for an order that landed. Fixed by D7.
- O-7: post-commit `writeRedis` in `reserveSpend` and `publishSession` in `settleHyperliquidRejection` share the v6-2 resurrection race in a narrower window (I7). Neutralized by D3, closed by D4.
