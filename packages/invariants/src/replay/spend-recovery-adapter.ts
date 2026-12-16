/**
 * Replay adapter: `quint/spend_recovery.qnt` (CURRENT behavior, direct `/sign`
 * scope) against real Steward code on in-memory PGLite.
 *
 * Real code driven:
 * - `stageNonSolanaAccountingEffects` / `completeNonSolanaAccountingEffects`
 *   and the after-spend fault hook (api vault-accounting-effects), reaching the
 *   real `recordVaultSpend` -> `recordAgentSpend` -> `recordSpend` Lua call and
 *   the real `recordAggregationEvent` through the real Upstash adapter.
 * - `executeLocalEvmBroadcast` (vault local-evm-broadcast). The RPC callback is
 *   instrumented at two points (review r2 finding 4): at callback ENTRY it
 *   records whether the checkpoint had completed and checks the exact signed
 *   bytes, before it waits for anything; AFTER the model's handoff gate it
 *   counts the actual handoff. A refused RPC is one entry and no handoff. The
 *   checkpoint callback has a real asynchronous boundary before it completes,
 *   so a checkpoint that is not awaited is observed as incomplete at entry.
 *   The thrown error class is asserted.
 * - `pollBroadcastTransactionReceipts` with a stub read-only receipt client.
 * - `/replace` (from broadcast and from signed) and `/lifecycle`
 *   (`transaction.broadcasted`, `transaction.failed`, `transaction.confirmed`)
 *   via `vaultRoutes`. Relabels check the real signed-origin, confirmed and
 *   hash-conflict 409s (including absence of audit writes),
 *   mandatory accounting completion (503 under the injected fault), source
 *   guard, status write.
 *
 * Attempt identity (review r2 finding 2): every admission mints a fresh
 * transaction id (as `routes/vault.ts:3134` does) with fresh signed bytes. A
 * rollback discards the request-private row and the id; the fake Redis is NOT
 * rolled back. The adapter then reports, per rolled-back id, whether its bytes
 * were handed to the RPC and whether its Redis marker exists, and compares
 * both with the model's `lostSent` / `orphanDebits`. The /sign admission
 * itself is emulated, so the fresh id is the adapter's, not the route's.
 *
 * Visibility (review R1): the model separates the open /sign request's
 * private row from the committed row. The adapter keeps the request-private
 * row in memory and only writes it to the table on `commit` (or for the
 * duration of the in-request accounting call, then removes it again), so the
 * poller, /replace and other-request accounting see exactly what the model's
 * committed `row` holds. This is an emulation of the tenant request
 * transaction, not the real tenantAuth wrapper (PGLite has one connection; a
 * real open transaction would block the other writers). See DRIFT.md.
 *
 * Redis (review R7): an in-process Upstash REST stand-in behind `fetch`. It
 * does not execute Lua. It checks the script contract the replay relies on
 * (SET ... NX marker, spend buckets via HINCRBY, aggregation via ZADD), the
 * marker key shape `spend:<agent>:event:vault:<txId>` /
 * `agg:<agent>:event:vault:<txId>`, and counts spend and aggregation
 * increments separately. Markers never expire.
 *
 * Mutants are adapter-side substitutions at one production seam each; they
 * test that replay observes the behavior, not that production code mutates:
 * - `spend_replay_double_charge`: after a fault release, the retry uses a
 *   re-derived event id instead of the persisted `vault:<txId>` (state is not
 *   touched).
 * - `spend_release_on_ambiguous`: a missing receipt fails an outcome_unknown row.
 * - `spend_ack_as_final`: the accepted terminal write says `confirmed`.
 * - `spend_skip_cas`: the receipt finalize write drops its status/hash CAS.
 * - `spend_double_send`: the RPC callback is invoked twice for one send.
 * - `spend_send_before_checkpoint`: the orchestration starts
 *   `lifecycle.broadcast(bytes)` before awaiting the checkpoint and awaits it
 *   afterwards (same callbacks, reordered copy of the orchestration).
 * - `spend_unawaited_checkpoint`: the orchestration does not await the
 *   checkpoint before the broadcast callback.
 * - `spend_readmit_reuses_identity`: a readmission after a rollback reuses the
 *   rolled-back transaction id and signed bytes.
 * - `spend_relabel_skips_completion`: the failed/confirmed relabel writes the
 *   status without the mandatory accounting completion.
 * - `spend_relabel_ignores_signed_origin`: a refused signed-origin failure
 *   relabel is written anyway.
 * - `spend_unit_fail_as_cas_lost`: on `racedPoll`, the receipt row unit throws
 *   after the replacement committed, instead of losing its CAS. The batch
 *   counts it as skipped; replay must not accept it as a lost CAS.
 * - `spend_relabel_ignores_confirmed` / `spend_relabel_ignores_hash`: write
 *   through the respective 409, restoring the old failure assignment.
 */
import { agents, auditEvents, closeDb, eq, getDb, tenants, transactions } from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import type { AppVariables } from "@stwd/shared";
import { ExternalBroadcastOutcomeUnknownError } from "@stwd/vault/src/external-key-custody";
import { executeLocalEvmBroadcast } from "@stwd/vault/src/local-evm-broadcast";
import { Hono } from "hono";
import { type Hex, keccak256 } from "viem";
import {
  asBool,
  asInt,
  asRecord,
  asSet,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export type SpendRecoveryMutant =
  | "none"
  | "spend_replay_double_charge"
  | "spend_release_on_ambiguous"
  | "spend_ack_as_final"
  | "spend_skip_cas"
  | "spend_double_send"
  | "spend_send_before_checkpoint"
  | "spend_unawaited_checkpoint"
  | "spend_readmit_reuses_identity"
  | "spend_relabel_skips_completion"
  | "spend_relabel_ignores_signed_origin"
  | "spend_unit_fail_as_cas_lost"
  | "spend_relabel_ignores_confirmed"
  | "spend_relabel_ignores_hash";

// The api modules read their environment at import time, so they are loaded
// only after the replay environment is installed. The specifiers are kept out
// of the type graph (the api package has its own tsconfig); the narrow
// interfaces below are the only surface the adapter uses.
interface Api {
  effects: {
    stageNonSolanaAccountingEffects(
      payload: unknown,
      input: { txId: string; occurredAt: Date; shouldAccount: boolean; recordSpend?: boolean },
    ): Record<string, unknown>;
    completeNonSolanaAccountingEffects(input: {
      tenantId: string;
      agentId: string;
      txId: string;
    }): Promise<boolean>;
    __setVaultAccountingEffectFaultForTests(fault: "after_spend" | null): void;
  };
  poller: {
    pollBroadcastTransactionReceipts(options: {
      minConfirmations?: number;
      stillPendingAfterMs?: number;
      clientFactory?: (rpcUrl: string) => {
        getTransactionReceipt(input: { hash: `0x${string}` }): Promise<unknown>;
        getBlockNumber(): Promise<bigint>;
      };
    }): Promise<unknown>;
    __setReceiptPollerSeamForTests(
      seam:
        | ((
            phase: "selected" | "lifecycle-intent" | "transition-audited" | "row-failed",
            detail: { rowId?: string; error?: unknown },
          ) => Promise<void | readonly string[]>)
        | null,
    ): void;
  };
  redis: { initRedis(): Promise<boolean>; shutdownRedis(): Promise<void> };
  routes: { vaultRoutes: Hono<{ Variables: AppVariables }> };
}

const API_ROOT = "../../../api/src";

async function loadApi(): Promise<Api> {
  const load = (path: string): Promise<unknown> => import(`${API_ROOT}/${path}`);
  return {
    effects: (await load("services/vault-accounting-effects")) as Api["effects"],
    poller: (await load("services/transaction-receipt-poller")) as Api["poller"],
    redis: (await load("middleware/redis")) as Api["redis"],
    routes: (await load("routes/vault")) as Api["routes"],
  };
}

export const SPEND_RECOVERY_MUTANTS: readonly SpendRecoveryMutant[] = [
  "spend_replay_double_charge",
  "spend_release_on_ambiguous",
  "spend_ack_as_final",
  "spend_skip_cas",
  "spend_double_send",
  "spend_send_before_checkpoint",
  "spend_unawaited_checkpoint",
  "spend_readmit_reuses_identity",
  "spend_relabel_skips_completion",
  "spend_relabel_ignores_signed_origin",
  "spend_unit_fail_as_cas_lost",
  "spend_relabel_ignores_confirmed",
  "spend_relabel_ignores_hash",
];

const TENANT_ID = "spend-replay-tenant";
const AGENT_ID = "spend-replay-agent";
const CHAIN_ID = 8453;
const TO = "0x1111111111111111111111111111111111111111";
const VALUE = "40000000000000000";
const MIN_CONFIRMATIONS = 12;
const REPLACEMENT_HASH = `0x${"22".repeat(32)}` as Hex;
const KV_URL = "http://127.0.0.1:7/upstash-replay";
const STEP_TIMEOUT_MS = 5_000;

const ENV_KEYS = [
  "NODE_ENV",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
  "REDIS_DRIVER",
  "KV_REST_API_URL",
  "KV_REST_API_TOKEN",
  "REDIS_URL",
  "STEWARD_RPC_8453",
] as const;

/**
 * Upstash REST stand-in: ping and the two idempotent EVAL scripts. Checks the
 * script contract and marker key shape; does not execute Lua.
 */
class FakeUpstash {
  markers = new Set<string>();
  spendIncrements = 0;
  aggIncrements = 0;
  spendMarkers: string[] = [];
  aggMarkers: string[] = [];
  /** Spend increments per marker key (one event key per transaction id). */
  spendByMarker = new Map<string, number>();
  lastError = "";

  reset(): void {
    this.markers.clear();
    this.spendByMarker.clear();
    this.spendIncrements = 0;
    this.aggIncrements = 0;
    this.spendMarkers = [];
    this.aggMarkers = [];
  }

  handle(body: unknown): unknown {
    const cmd = body as unknown[];
    if (!Array.isArray(cmd)) throw new Error("fake upstash: malformed command");
    const name = String(cmd[0]).toLowerCase();
    if (name === "ping") return btoa("PONG");
    if (name === "eval") {
      const script = String(cmd[1]);
      const numKeys = Number(cmd[2]);
      const marker = String(cmd[3]);
      const isSpend = script.includes("HINCRBY");
      const isAgg = script.includes("ZADD");
      if (isSpend === isAgg) throw new Error("fake upstash: unknown script");
      if (!/redis\.call\('SET', KEYS\[1\], '1', 'NX'/.test(script)) {
        throw new Error("fake upstash: script lost its SET NX marker");
      }
      if (isSpend && numKeys !== 4) throw new Error("fake upstash: spend script key count");
      if (isSpend) this.spendMarkers.push(marker);
      else this.aggMarkers.push(marker);
      if (this.markers.has(marker)) return 0;
      this.markers.add(marker);
      if (isSpend) {
        this.spendIncrements += 1;
        this.spendByMarker.set(marker, (this.spendByMarker.get(marker) ?? 0) + 1);
      } else this.aggIncrements += 1;
      return 1;
    }
    throw new Error(`fake upstash: unsupported command ${name}`);
  }
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (v: T) => void;
  reject: (e: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  promise.catch(() => undefined);
  return { promise, resolve, reject };
}

async function bounded<T>(p: Promise<T>, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new ReplayDivergence(`${what} did not settle`)),
      STEP_TIMEOUT_MS,
    );
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

const tick = () => new Promise<void>((r) => setTimeout(r, 0));

function makeApp(vaultRoutes: Api["routes"]["vaultRoutes"]) {
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    c.set("tenantId", TENANT_ID);
    c.set("userId", "spend-replay-owner");
    c.set("tenantRole", "owner");
    c.set("authType", "session-jwt");
    c.set("sessionMfaVerifiedAt", Date.now());
    await next();
  });
  app.route("/vault", vaultRoutes);
  return app;
}

interface PrivRow {
  status: string;
  hash: Hex | null;
  payload: Record<string, unknown>;
}

type BroadcastResult = { ok: true; hash: Hex } | { ok: false; error: unknown };

class SpendRecoverySut {
  private readonly app: ReturnType<typeof makeApp>;
  txId = "";
  /** Admissions in this trace (the model's `txId`). */
  attempt = 0;
  /** Distinct transaction ids minted in this trace, by attempt number. */
  mintedIds = new Map<number, string>();
  /** Ledger of rolled-back attempts: observed external effects with no row. */
  rolledBack = new Set<number>();
  private handoffsByAttempt = new Map<number, number>();
  private byteSeq = 0;
  hashes = new Map<number, Hex>();
  minedHash = 0;
  minedOk = false;
  deep = false;
  inflight: "none" | "awaiting" | "sent" = "none";
  priv: PrivRow | null = null;
  // RPC instrumentation.
  // `rpcEntries`: broadcast callback entries. `rpcHandoffs`: entries that
  // passed the handoff gate (bytes actually handed to the RPC).
  rpcEntries = 0;
  rpcHandoffs = 0;
  rpcBeforeCheckpoint = 0;
  rpcBadBytes = 0;
  releaseCalls = 0;
  checkpoints = 0;
  private checkpointDone = false;
  private sendGate: Deferred<void> | null = null;
  private rpc: Deferred<Hex> | null = null;
  private broadcastRun: Promise<BroadcastResult> | null = null;
  private rawTx: Hex = "0x";
  private faultReleased = false;
  private replayKey = 0;
  /** Verdict of the last real call, compared to the model's lastOutcome. */
  lastVerdict = "";
  private beforePollCas: (() => Promise<void>) | null = null;
  private lastSummary: { checked: number; skipped: number } | null = null;

  constructor(
    private readonly mutant: SpendRecoveryMutant,
    private readonly redis: FakeUpstash,
    private readonly api: Api,
  ) {
    this.app = makeApp(api.routes.vaultRoutes);
  }

  async reset(): Promise<void> {
    await this.abandonBroadcast();
    this.api.effects.__setVaultAccountingEffectFaultForTests(null);
    this.redis.reset();
    await getDb().delete(transactions).where(eq(transactions.agentId, AGENT_ID));
    this.txId = "";
    this.rawTx = "0x";
    this.attempt = 0;
    this.mintedIds = new Map();
    this.rolledBack = new Set();
    this.handoffsByAttempt = new Map();
    this.hashes = new Map([[2, REPLACEMENT_HASH]]);
    this.minedHash = 0;
    this.minedOk = false;
    this.deep = false;
    this.inflight = "none";
    this.priv = null;
    this.rpcEntries = 0;
    this.rpcHandoffs = 0;
    this.rpcBeforeCheckpoint = 0;
    this.rpcBadBytes = 0;
    this.releaseCalls = 0;
    this.checkpoints = 0;
    this.checkpointDone = false;
    this.faultReleased = false;
    this.replayKey = 0;
    this.lastVerdict = "init";
    this.beforePollCas = null;
  }

  private async abandonBroadcast(): Promise<void> {
    if (!this.broadcastRun) return;
    this.sendGate?.reject(new Error("replay abandoned"));
    this.rpc?.reject(new Error("replay abandoned"));
    await this.broadcastRun.catch(() => undefined);
    this.broadcastRun = null;
    this.sendGate = null;
    this.rpc = null;
  }

  private stagedPayload(broadcast: boolean, account: boolean): Record<string, unknown> {
    return this.api.effects.stageNonSolanaAccountingEffects(
      { type: "transaction", broadcast },
      { txId: this.txId, occurredAt: new Date("2026-12-12T00:00:00.000Z"), shouldAccount: account },
    );
  }

  async row() {
    const [r] = await getDb().select().from(transactions).where(eq(transactions.id, this.txId));
    return r;
  }

  private async writeRow(p: PrivRow): Promise<void> {
    const values = {
      status: p.status as "approved",
      toAddress: TO,
      value: VALUE,
      chainId: CHAIN_ID,
      txHash: p.hash,
      signedAt: new Date(),
      actionPayload: p.payload,
    };
    await getDb()
      .insert(transactions)
      .values({ id: this.txId, agentId: AGENT_ID, policyResults: [], ...values })
      .onConflictDoUpdate({ target: transactions.id, set: values });
  }

  // /sign admission anchor (request-private, routes/vault.ts:3242).
  // Each admission mints a fresh transaction id and signs fresh bytes
  // (`routes/vault.ts:3134`); nothing of a rolled-back attempt is reused.
  admit(signedOnly: boolean): void {
    this.attempt += 1;
    const reuse =
      this.mutant === "spend_readmit_reuses_identity" && this.rolledBack.has(this.attempt - 1);
    if (!reuse) {
      this.byteSeq += 1;
      this.txId = `spend-replay-tx-${crypto.randomUUID()}`;
      this.rawTx = `0x${this.byteSeq.toString(16).padStart(8, "0")}` as Hex;
    }
    this.mintedIds.set(this.attempt, this.txId);
    this.hashes = new Map([
      [1, keccak256(this.rawTx)],
      [2, REPLACEMENT_HASH],
    ]);
    this.priv = {
      status: signedOnly ? "signed" : "approved",
      hash: null,
      payload: this.stagedPayload(!signedOnly, !signedOnly),
    };
    this.lastVerdict = signedOnly ? "signed_only" : "admitted";
  }

  // Broadcast callback ENTRY: sampled before the callback waits for anything.
  private rpcEntry(bytes: Hex): void {
    this.rpcEntries += 1;
    if (!this.checkpointDone) this.rpcBeforeCheckpoint += 1;
    if (bytes !== this.rawTx) this.rpcBadBytes += 1;
  }

  // The bytes passed the handoff gate: they are at the RPC.
  private rpcHandoff(): void {
    this.rpcHandoffs += 1;
    this.handoffsByAttempt.set(this.attempt, (this.handoffsByAttempt.get(this.attempt) ?? 0) + 1);
  }

  async checkpoint(fail: boolean): Promise<void> {
    const reached = deferred<void>();
    const entered = deferred<void>();
    this.checkpointDone = false;
    this.sendGate = deferred<void>();
    this.rpc = deferred<Hex>();
    const gate = this.sendGate;
    const rpc = this.rpc;
    const lifecycle = {
      prepare: async () => this.rawTx,
      checkpoint: async (hash: Hex) => {
        // A real asynchronous boundary: the write is not complete when the
        // callback returns its promise, only when that promise settles.
        await tick();
        if (fail) {
          reached.resolve();
          throw new Error("replay checkpoint failure");
        }
        if (!this.priv) throw new Error("checkpoint without request");
        // Vault.recordSignedTransaction upsert on the request-private row.
        this.priv = { ...this.priv, status: "outcome_unknown", hash };
        this.checkpointDone = true;
        this.checkpoints += 1;
        reached.resolve();
      },
      broadcast: async (bytes: Hex) => {
        this.rpcEntry(bytes);
        entered.resolve();
        await gate.promise;
        this.rpcHandoff();
        if (this.mutant === "spend_double_send") this.rpcHandoff();
        return rpc.promise;
      },
      reconcile: async () => false,
      releaseBeforeBroadcast: async () => {
        this.releaseCalls += 1;
      },
      finalizeAccepted: async (hash: Hex) => {
        if (!this.priv) throw new Error("finalize without request");
        this.priv = { ...this.priv, status: "broadcast", hash };
      },
    };
    // Mutant orchestrations: the same callbacks in a wrong order. The
    // checkpoint-failure path keeps the real orchestration, so each mutant is
    // killed by the entry-order check and not by a missing release.
    const run = fail
      ? () => executeLocalEvmBroadcast(lifecycle)
      : this.mutant === "spend_send_before_checkpoint"
        ? async (): Promise<Hex> => {
            const bytes = await lifecycle.prepare();
            const pending = lifecycle.broadcast(bytes);
            pending.catch(() => undefined);
            await lifecycle.checkpoint(keccak256(bytes));
            return pending;
          }
        : this.mutant === "spend_unawaited_checkpoint"
          ? async (): Promise<Hex> => {
              const bytes = await lifecycle.prepare();
              void lifecycle.checkpoint(keccak256(bytes)).catch(() => undefined);
              return lifecycle.broadcast(bytes);
            }
          : () => executeLocalEvmBroadcast(lifecycle);
    this.broadcastRun = run().then(
      (hash): BroadcastResult => ({ ok: true, hash }),
      (error): BroadcastResult => ({ ok: false, error }),
    );
    await bounded(reached.promise, "checkpoint");
    if (fail) {
      const result = await bounded(this.broadcastRun, "checkpoint failure");
      this.broadcastRun = null;
      if (result.ok || result.error instanceof ExternalBroadcastOutcomeUnknownError) {
        throw new ReplayDivergence("checkpoint failure was not an ordinary pre-send error");
      }
      if (this.releaseCalls !== 1) throw new ReplayDivergence("checkpoint failure did not release");
      if (!this.priv) throw new Error("checkpointFail without request");
      // Route catch fails the approved row in the request, then it commits.
      await this.writeRow({ ...this.priv, status: "failed" });
      this.priv = null;
      this.lastVerdict = "checkpoint_failed";
      return;
    }
    // The real orchestration enters the broadcast callback right after the
    // checkpoint settles; wait for that entry so its ordering is observed.
    await bounded(entered.promise, "broadcast callback entry");
    this.inflight = "awaiting";
    this.lastVerdict = "checkpointed";
  }

  async send(): Promise<void> {
    this.sendGate?.resolve();
    await tick();
    this.inflight = "sent";
    this.lastVerdict = "sent";
  }

  async respond(kind: string): Promise<void> {
    if (!this.broadcastRun || !this.rpc || !this.sendGate || !this.priv) {
      throw new Error("respond without in-flight broadcast");
    }
    if (kind === "accepted") this.rpc.resolve(this.hashes.get(1) as Hex);
    else if (kind === "lost") this.rpc.reject(new Error("replay rpc response lost"));
    else this.sendGate.reject(new Error("replay rpc refused before handoff"));
    const result = await bounded(this.broadcastRun, "broadcast");
    this.broadcastRun = null;
    this.rpc = null;
    this.sendGate = null;
    this.inflight = "none";
    const expectedHash = this.hashes.get(1) as Hex;
    if (kind === "accepted") {
      if (!result.ok || result.hash !== expectedHash) {
        throw new ReplayDivergence("accepted RPC did not return the prepared hash");
      }
    } else if (
      result.ok ||
      !(result.error instanceof ExternalBroadcastOutcomeUnknownError) ||
      result.error.transactionHash !== expectedHash
    ) {
      throw new ReplayDivergence(`${kind} RPC did not raise the typed outcome-unknown error`);
    }
    if (this.releaseCalls !== 0) throw new ReplayDivergence("nonce released after checkpoint");
    // Route terminal write (request-private): rebuilt payload, prepared hash.
    const status = result.ok
      ? this.mutant === "spend_ack_as_final"
        ? "confirmed"
        : "broadcast"
      : "outcome_unknown";
    this.priv = { status, hash: expectedHash, payload: this.stagedPayload(true, true) };
    this.lastVerdict =
      kind === "accepted"
        ? "accepted"
        : kind === "lost"
          ? "outcome_unknown_lost"
          : "outcome_unknown_refused";
  }

  // The route's accounting call reads the request-private row: the adapter
  // makes it visible only for this call, then removes it again.
  async completeInRequest(): Promise<void> {
    if (!this.priv) throw new Error("completeInRequest without request");
    if (await this.row()) throw new Error("completeInRequest with a committed row is not replayed");
    await this.writeRow(this.priv);
    const ok = await this.api.effects.completeNonSolanaAccountingEffects({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      txId: this.txId,
    });
    const r = await this.row();
    this.priv = { ...this.priv, payload: (r?.actionPayload as Record<string, unknown>) ?? {} };
    await getDb().delete(transactions).where(eq(transactions.id, this.txId));
    this.lastVerdict = ok ? "completed_in_request:true" : "completed_in_request:false";
  }

  async commit(): Promise<void> {
    if (!this.priv) throw new Error("commit without request");
    await this.writeRow(this.priv);
    this.priv = null;
    this.lastVerdict = "committed";
  }

  // The request transaction never commits: the private row and the id are
  // gone. Redis and the RPC are not part of that transaction, so the fake
  // Redis state and the handoff count of this attempt are left as they are.
  async rollback(verdict: string): Promise<void> {
    await this.abandonBroadcast();
    if (await this.row()) throw new Error("rollback with a committed row is not replayed");
    this.rolledBack.add(this.attempt);
    this.priv = null;
    this.inflight = "none";
    this.minedHash = 0;
    this.minedOk = false;
    this.deep = false;
    this.lastVerdict = verdict;
  }

  /** Rolled-back attempts whose bytes were handed to the RPC. */
  lostSent(): number[] {
    return [...this.rolledBack].filter((a) => (this.handoffsByAttempt.get(a) ?? 0) > 0).sort();
  }

  spendKey(attempt: number): string {
    return `spend:${AGENT_ID}:event:vault:${String(this.mintedIds.get(attempt))}`;
  }

  /** Rolled-back attempts whose Redis spend marker exists. */
  orphanDebits(): number[] {
    return [...this.rolledBack].filter((a) => this.redis.markers.has(this.spendKey(a))).sort();
  }

  /** Spend increments under the live (not rolled-back) id. */
  liveCharges(): number {
    if (this.attempt === 0 || this.rolledBack.has(this.attempt)) return 0;
    return this.redis.spendByMarker.get(this.spendKey(this.attempt)) ?? 0;
  }

  private async rekeyAfterFault(): Promise<void> {
    if (this.mutant !== "spend_replay_double_charge" || !this.faultReleased) return;
    const r = await this.row();
    const p = { ...((r?.actionPayload as Record<string, unknown>) ?? {}) };
    if (p.recoveryEffectsState !== "pending") return;
    this.replayKey += 1;
    p.recoveryEffectsEventId = `vault:${this.txId}:retry-${String(this.replayKey)}`;
    await getDb()
      .update(transactions)
      .set({ actionPayload: p })
      .where(eq(transactions.id, this.txId));
  }

  async complete(): Promise<void> {
    await this.rekeyAfterFault();
    const ok = await this.api.effects.completeNonSolanaAccountingEffects({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      txId: this.txId,
    });
    this.lastVerdict = ok ? "complete:true" : "complete:false";
  }

  async crashAfterSpend(): Promise<void> {
    await this.rekeyAfterFault();
    this.api.effects.__setVaultAccountingEffectFaultForTests("after_spend");
    const ok = await this.api.effects.completeNonSolanaAccountingEffects({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      txId: this.txId,
    });
    this.api.effects.__setVaultAccountingEffectFaultForTests(null);
    this.faultReleased = true;
    this.lastVerdict = ok ? "fault:true" : "fault:false";
  }

  mine(h: number, ok: boolean): void {
    this.minedHash = h;
    this.minedOk = ok;
    this.deep = false;
    this.lastVerdict = "mined";
  }

  bury(): void {
    this.deep = true;
    this.lastVerdict = "buried";
  }

  async poll(): Promise<void> {
    const sut = this;
    const before = await this.row();
    const summary = (await this.api.poller.pollBroadcastTransactionReceipts({
      minConfirmations: MIN_CONFIRMATIONS,
      stillPendingAfterMs: Number.MAX_SAFE_INTEGER,
      clientFactory: () => ({
        async getTransactionReceipt({ hash }) {
          const mined = sut.minedHash !== 0 ? sut.hashes.get(sut.minedHash) : undefined;
          if (!mined || mined.toLowerCase() !== hash.toLowerCase()) {
            throw new Error("Transaction receipt could not be found");
          }
          return {
            transactionHash: mined,
            blockNumber: 100n,
            status: sut.minedOk ? "success" : "reverted",
          };
        },
        async getBlockNumber() {
          if (sut.beforePollCas) {
            const hook = sut.beforePollCas;
            sut.beforePollCas = null;
            await hook();
          }
          return sut.deep ? 100n + BigInt(MIN_CONFIRMATIONS) : 100n;
        },
      }),
    })) as {
      checked: number;
      confirmed: number;
      reverted: number;
      pending: number;
      skipped: number;
    };
    this.lastSummary = { checked: summary.checked, skipped: summary.skipped };
    this.lastVerdict =
      summary.checked === 0
        ? "poll:none"
        : summary.confirmed === 1
          ? "poll:confirmed"
          : summary.reverted === 1
            ? "poll:reverted"
            : summary.pending === 1
              ? "poll:pending"
              : "poll:skipped";
    const after = await this.row();
    if (
      this.mutant === "spend_release_on_ambiguous" &&
      before?.status === "outcome_unknown" &&
      after?.status === "outcome_unknown"
    ) {
      await getDb()
        .update(transactions)
        .set({ status: "failed" })
        .where(eq(transactions.id, this.txId));
    }
  }

  async replace(): Promise<void> {
    const res = await this.app.request(`/vault/${AGENT_ID}/transactions/${this.txId}/replace`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ replacementTxHash: REPLACEMENT_HASH }),
    });
    if (res.status !== 200) throw new ReplayDivergence(`replace returned ${String(res.status)}`);
    this.lastVerdict = "replaced";
  }

  // /lifecycle `transaction.failed` / `transaction.confirmed` on the real
  // handler. `fault` injects the after-spend fault into the mandatory
  // accounting completion, which must then refuse the relabel with a 503.
  async operatorRelabel(kind: string, fault: boolean, suppliedHash = 0): Promise<void> {
    const txHash = suppliedHash === 0 ? undefined : this.hashes.get(suppliedHash);
    if (suppliedHash !== 0 && !txHash) throw new Error("spend replay: unknown failure hash");
    const before = await this.row();
    if (this.mutant === "spend_relabel_skips_completion" && !fault && before) {
      const allowed =
        kind === "failed"
          ? before.status === "broadcast" || before.status === "outcome_unknown"
          : before.status === "broadcast";
      if (
        allowed &&
        (!txHash || txHash === before.txHash) &&
        envOf(before.actionPayload) === "pending"
      ) {
        await getDb()
          .update(transactions)
          .set({ status: kind as "failed" })
          .where(eq(transactions.id, this.txId));
        this.lastVerdict = "lifecycle:200";
        return;
      }
    }
    const auditCount = async () =>
      (
        await getDb()
          .select({ id: auditEvents.id })
          .from(auditEvents)
          .where(eq(auditEvents.resourceId, this.txId))
      ).length;
    const auditsBefore = await auditCount();
    if (fault) this.api.effects.__setVaultAccountingEffectFaultForTests("after_spend");
    let res: Response;
    try {
      res = await this.app.request(`/vault/${AGENT_ID}/transactions/${this.txId}/lifecycle`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          type: `transaction.${kind}`,
          txHash,
          reason: "replay operator relabel",
        }),
      });
    } finally {
      if (fault) this.api.effects.__setVaultAccountingEffectFaultForTests(null);
    }
    if (res.status === 409 && (await auditCount()) !== auditsBefore) {
      throw new ReplayDivergence("spend recovery divergence: refused relabel appended an audit");
    }
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    const error = String(body.error ?? "");
    const detail =
      res.status !== 409
        ? ""
        : error.includes("signed artifact")
          ? ":signed_origin"
          : error === "Confirmed transactions cannot be relabeled as failed"
            ? ":confirmed"
            : error === "txHash does not match transaction"
              ? ":hash_conflict"
              : error.includes("must be broadcast before confirmation")
                ? ":source"
                : ":other";
    this.lastVerdict = `lifecycle:${String(res.status)}${detail}`;
    if (
      (this.mutant === "spend_relabel_ignores_signed_origin" &&
        this.lastVerdict === "lifecycle:409:signed_origin") ||
      (this.mutant === "spend_relabel_ignores_confirmed" &&
        this.lastVerdict === "lifecycle:409:confirmed") ||
      (this.mutant === "spend_relabel_ignores_hash" &&
        this.lastVerdict === "lifecycle:409:hash_conflict")
    ) {
      await getDb()
        .update(transactions)
        .set({ status: "failed", txHash })
        .where(eq(transactions.id, this.txId));
    }
  }

  // The replacement commits after the poller's selection and cursor unit
  // committed and before its per-row transition unit (hooked at the receipt
  // client's head read, see DRIFT.md).
  async racedPoll(): Promise<void> {
    this.beforePollCas = () => this.replace();
    // A lost CAS is a row unit that ran to completion with its guarded UPDATE
    // matching no row. The batch counts that, and also a unit that threw, as
    // skipped, so the summary alone is not evidence. Observe the poller's
    // test seam for this row: the unit must reach `transition-audited` and no
    // `row-failed` may be reported. The poller swallows errors thrown by a
    // `row-failed` observer, so failures are recorded and judged afterwards.
    let unitCompleted = false;
    const rowFailures: unknown[] = [];
    this.api.poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.rowId !== this.txId) return;
      if (phase === "transition-audited") {
        if (this.mutant === "spend_unit_fail_as_cas_lost") {
          throw new Error("replay mutant: receipt row unit failed after replacement");
        }
        unitCompleted = true;
      }
      if (phase === "row-failed") rowFailures.push(detail.error ?? "row-failed");
    });
    try {
      await this.poll();
    } finally {
      this.api.poller.__setReceiptPollerSeamForTests(null);
    }
    if (this.mutant === "spend_skip_cas" && this.minedOk) {
      await getDb()
        .update(transactions)
        .set({ status: "confirmed", confirmedAt: new Date() })
        .where(eq(transactions.id, this.txId));
    }
    const lostCas =
      this.lastVerdict === "poll:skipped" &&
      this.lastSummary?.checked === 1 &&
      this.lastSummary.skipped === 1 &&
      unitCompleted &&
      rowFailures.length === 0;
    this.lastVerdict = lostCas
      ? "poll_cas_lost"
      : rowFailures.length > 0
        ? "racedPoll:row-failed"
        : `racedPoll:${this.lastVerdict}`;
  }

  async operatorBroadcast(): Promise<void> {
    const res = await this.app.request(`/vault/${AGENT_ID}/transactions/${this.txId}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "transaction.broadcasted", txHash: this.hashes.get(1) }),
    });
    if (res.status !== 200) {
      throw new ReplayDivergence(`lifecycle broadcasted returned ${String(res.status)}`);
    }
    this.lastVerdict = "operator_broadcast";
  }
}

/** Independent verdict mapping: what the real call reported for this label. */
const EXPECTED_VERDICT: Readonly<Record<string, readonly string[]>> = {
  admitted: ["admitted"],
  signed_only: ["signed_only"],
  checkpointed: ["checkpointed"],
  checkpoint_failed: ["checkpoint_failed"],
  sent: ["sent"],
  accepted: ["accepted"],
  outcome_unknown_lost: ["outcome_unknown_lost"],
  outcome_unknown_refused: ["outcome_unknown_refused"],
  completed_in_request: ["completed_in_request:true"],
  committed: ["committed"],
  rolled_back: ["rolled_back"],
  rolled_back_after_send: ["rolled_back_after_send"],
  rolled_back_after_debit: ["rolled_back_after_debit"],
  replaced_signed: ["replaced"],
  operator_failed: ["lifecycle:200"],
  operator_confirmed: ["lifecycle:200"],
  operator_failed_noop: ["lifecycle:200"],
  operator_failed_signed_origin: ["lifecycle:409:signed_origin"],
  operator_failed_confirmed: ["lifecycle:409:confirmed"],
  operator_failed_hash_conflict: ["lifecycle:409:hash_conflict"],
  operator_confirm_rejected: ["lifecycle:409:source"],
  operator_accounting_pending: ["lifecycle:503"],
  completed: ["complete:true"],
  completed_marker_hit: ["complete:true"],
  already_complete: ["complete:true", "completed_in_request:true"],
  legacy_skip: ["complete:true"],
  not_accountable: ["complete:false"],
  fault_released: ["fault:false"],
  mined: ["mined"],
  buried: ["buried"],
  poll_skip: ["poll:none"],
  poll_no_receipt: ["poll:skipped"],
  poll_shallow_broadcast: ["poll:skipped"],
  poll_promoted: ["poll:pending"],
  poll_confirmed: ["poll:confirmed"],
  poll_reverted: ["poll:reverted"],
  replaced: ["replaced"],
  poll_cas_lost: ["poll_cas_lost"],
  operator_broadcast: ["operator_broadcast"],
};

function pickOr(state: ItfState, name: string, fallback: number): number {
  const picks = state.vars["mbt::nondetPicks"];
  if (!(picks instanceof Object) || !(name in (picks as Record<string, unknown>))) return fallback;
  return asInt(nondetPick(state, name), `nondet ${name}`);
}

function hashIndex(sut: SpendRecoverySut, txHash: string | null | undefined): number {
  if (!txHash) return 0;
  for (const [i, h] of sut.hashes) if (h.toLowerCase() === txHash.toLowerCase()) return i;
  return -1;
}

function envOf(payload: unknown): string {
  const p = (payload as Record<string, unknown> | null) ?? {};
  return p.recoveryEffectsType === undefined ? "none" : String(p.recoveryEffectsState ?? "pending");
}

async function assertParity(
  sut: SpendRecoverySut,
  redis: FakeUpstash,
  trace: ItfTrace,
  state: ItfState,
  sendSteps: number,
  markerCursor: { spend: number; agg: number },
) {
  const fail = (detail: string) => {
    throw new ReplayDivergence(
      `[spend_recovery] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
    );
  };
  const mRow = asRecord(state.vars.row, "row");
  const mStatus = asStr(mRow.status, "row.status");
  const mHash = asInt(mRow.hash, "row.hash");
  const mEnv = asStr(mRow.env, "row.env");
  const r = await sut.row();
  const status = r?.status ?? "none";
  if (status !== mStatus) fail(`row.status model=${mStatus} code=${status}`);
  if (mStatus !== "none") {
    const h = hashIndex(sut, r?.txHash);
    if (h !== mHash) fail(`row.hash model=${String(mHash)} code=${String(h)}`);
    if (envOf(r?.actionPayload) !== mEnv) {
      fail(`row.env model=${mEnv} code=${envOf(r?.actionPayload)}`);
    }
    // The payload stamp the /lifecycle signed-origin guard reads.
    const mOrigin = asBool(mRow.signedOrigin, "row.signedOrigin");
    const origin =
      (r?.actionPayload as Record<string, unknown> | null)?.lifecycleOriginStatus === "signed";
    if (origin !== mOrigin)
      fail(`row.signedOrigin model=${String(mOrigin)} code=${String(origin)}`);
  }
  const mReqOpen = asBool(state.vars.reqOpen, "reqOpen");
  if (mReqOpen !== (sut.priv !== null)) fail(`reqOpen model=${String(mReqOpen)}`);
  if (mReqOpen && sut.priv) {
    const mPriv = asRecord(state.vars.priv, "priv");
    if (sut.priv.status !== asStr(mPriv.status, "priv.status")) {
      fail(`priv.status model=${String(mPriv.status)} code=${sut.priv.status}`);
    }
    if (hashIndex(sut, sut.priv.hash) !== asInt(mPriv.hash, "priv.hash")) {
      fail(`priv.hash model=${String(mPriv.hash)}`);
    }
    if (envOf(sut.priv.payload) !== asStr(mPriv.env, "priv.env")) {
      fail(`priv.env model=${String(mPriv.env)} code=${envOf(sut.priv.payload)}`);
    }
  }
  const mInflight = asStr(state.vars.inflight, "inflight");
  if (mInflight !== sut.inflight) fail(`inflight model=${mInflight} code=${sut.inflight}`);
  // Send contract. Entry: one broadcast callback entry per completed
  // checkpoint, never before the checkpoint completed, always the exact
  // signed bytes. Handoff: one per model `send` step (a refused RPC is an
  // entry with no handoff; operator-reported broadcasts and replacements are
  // not Steward RPCs).
  if (sut.rpcEntries !== sut.checkpoints) {
    fail(`rpc entries=${String(sut.rpcEntries)} checkpoints=${String(sut.checkpoints)}`);
  }
  if (sut.rpcHandoffs !== sendSteps) {
    fail(`rpc handoffs model=${String(sendSteps)} code=${String(sut.rpcHandoffs)}`);
  }
  if (sut.rpcBeforeCheckpoint !== 0) fail("rpc callback entered before the checkpoint completed");
  if (sut.rpcBadBytes !== 0) fail("rpc called with bytes other than the signed bytes");
  // Identity: one distinct transaction id per admission; a rolled-back id is
  // never minted again.
  const mTxId = asInt(state.vars.txId, "txId");
  if (sut.attempt !== mTxId) fail(`txId model=${String(mTxId)} code=${String(sut.attempt)}`);
  if (new Set(sut.mintedIds.values()).size !== mTxId) {
    fail(
      `distinct transaction ids=${String(new Set(sut.mintedIds.values()).size)} admissions=${String(mTxId)}`,
    );
  }
  const ints = (name: string) =>
    [...asSet(state.vars[name], name)].map((x) => asInt(x, name)).sort();
  const same = (x: number[], y: number[]) => x.length === y.length && x.every((v, i) => v === y[i]);
  if (!same(ints("rolledBack"), [...sut.rolledBack].sort())) fail("rolledBack ledger differs");
  // Rollback ledger: external effects of rolled-back ids that have no row.
  if (!same(ints("lostSent"), sut.lostSent())) {
    fail(`lostSent model=${String(ints("lostSent"))} code=${String(sut.lostSent())}`);
  }
  if (!same(ints("orphanDebits"), sut.orphanDebits())) {
    fail(`orphanDebits model=${String(ints("orphanDebits"))} code=${String(sut.orphanDebits())}`);
  }
  // Redis: spend and aggregation each once per charge, under the live id's
  // key; every debit is either the live id's or an orphan in the ledger.
  const mCharges = asInt(state.vars.redisCharges, "redisCharges");
  if (sut.liveCharges() !== mCharges) {
    fail(`redisCharges model=${String(mCharges)} code=${String(sut.liveCharges())}`);
  }
  if (redis.spendIncrements !== mCharges + ints("orphanDebits").length) {
    fail(
      `total debits model=${String(mCharges + ints("orphanDebits").length)} code=${String(redis.spendIncrements)}`,
    );
  }
  // Aggregation is the second write: the injected fault after the spend
  // write leaves it behind; a completed envelope means both were written.
  const completed = r !== undefined && envOf(r.actionPayload) === "complete";
  if (
    redis.aggIncrements > redis.spendIncrements ||
    (completed && redis.aggIncrements !== redis.spendIncrements)
  ) {
    fail(`aggregation=${String(redis.aggIncrements)} spend=${String(redis.spendIncrements)}`);
  }
  // Every Redis call made in this step used the current id's event key.
  const spendKey = `spend:${AGENT_ID}:event:vault:${sut.txId}`;
  const aggKey = `agg:${AGENT_ID}:event:vault:${sut.txId}`;
  if (redis.spendMarkers.slice(markerCursor.spend).some((m) => m !== spendKey)) {
    fail("spend marker key is not vault:<current txId>");
  }
  if (redis.aggMarkers.slice(markerCursor.agg).some((m) => m !== aggKey)) {
    fail("aggregation marker key is not vault:<current txId>");
  }
  markerCursor.spend = redis.spendMarkers.length;
  markerCursor.agg = redis.aggMarkers.length;
  // Independent verdict of the real call for this step.
  const outcome = asStr(state.vars.lastOutcome, "lastOutcome");
  const expected = EXPECTED_VERDICT[outcome];
  if (outcome !== "init" && (!expected || !expected.includes(sut.lastVerdict))) {
    fail(`verdict model=${outcome} code=${sut.lastVerdict}`);
  }
}

export async function replaySpendRecovery(
  traces: readonly ItfTrace[],
  mutant: SpendRecoveryMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  const originalFetch = globalThis.fetch;
  const redis = new FakeUpstash();
  process.env.NODE_ENV = "test";
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = "spend-replay-master-password-0123456789";
  process.env.STEWARD_AUDIT_HMAC_KEY = "spend-replay-audit-hmac-key-0123456789abcdef0123456789";
  process.env.REDIS_DRIVER = "upstash";
  process.env.KV_REST_API_URL = KV_URL;
  process.env.KV_REST_API_TOKEN = "spend-replay-token";
  process.env.STEWARD_RPC_8453 = "http://127.0.0.1:7/rpc-replay";
  delete process.env.REDIS_URL;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.startsWith(KV_URL)) {
      try {
        const body = JSON.parse(String(init?.body ?? "null")) as unknown[];
        // The Upstash client auto-pipelines: a body of command arrays.
        if (Array.isArray(body) && Array.isArray(body[0])) {
          const results = body.map((cmd) => ({ result: redis.handle(cmd) }));
          return new Response(JSON.stringify(results), { status: 200 });
        }
        const result = redis.handle(body);
        return new Response(JSON.stringify({ result }), { status: 200 });
      } catch (error) {
        redis.lastError = `${url}: ${(error as Error).message}`;
        throw error;
      }
    }
    // Price oracle and anything else: unavailable, so valuation uses the
    // conservative native floor.
    return new Response("unavailable", { status: 503 });
  }) as typeof fetch;

  const outcomes: Record<string, number> = {};
  let steps = 0;
  let api: Api | null = null;
  let sut: SpendRecoverySut | null = null;
  try {
    api = await loadApi();
    const { db, client } = await createReplayPGLiteDb();
    setPGLiteOverride(db, async () => client.close());
    await getDb()
      .insert(tenants)
      .values({ id: TENANT_ID, name: "Spend Replay", apiKeyHash: `hash-${TENANT_ID}` });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: "Spend Replay Agent",
      walletAddress: "0x2222222222222222222222222222222222222222",
    });
    if (!(await api.redis.initRedis())) {
      throw new Error(`spend replay: fake Upstash did not initialise (${redis.lastError})`);
    }
    sut = new SpendRecoverySut(mutant, redis, api);
    for (const trace of traces) {
      let sendSteps = 0;
      const markerCursor = { spend: 0, agg: 0 };
      for (const state of trace.states) {
        noteReplayStep("spend_recovery", trace, state);
        const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
        if (action === "send") sendSteps += 1;
        switch (action) {
          case "init":
            await sut.reset();
            markerCursor.spend = 0;
            markerCursor.agg = 0;
            break;
          case "admit":
            sut.admit(false);
            break;
          case "admitSignedOnly":
            sut.admit(true);
            break;
          case "checkpoint":
            await sut.checkpoint(false);
            break;
          case "checkpointFail":
            await sut.checkpoint(true);
            break;
          case "send":
            await sut.send();
            break;
          case "respond":
            await sut.respond(asStr(nondetPick(state, "k"), "nondet k"));
            break;
          case "completeInRequest":
            await sut.completeInRequest();
            break;
          case "commit":
            await sut.commit();
            break;
          case "rollbackBeforeSend":
            await sut.rollback("rolled_back");
            break;
          case "rollbackAfterSend":
            await sut.rollback("rolled_back_after_send");
            break;
          case "rollbackAfterDebit":
            await sut.rollback("rolled_back_after_debit");
            break;
          case "replaceImpl":
            await sut.replace();
            break;
          case "operatorRelabel": {
            const kind = asStr(nondetPick(state, "r"), "nondet r");
            const hash =
              kind === "failed" ? asInt(nondetPick(state, "suppliedHash"), "suppliedHash") : 0;
            await sut.operatorRelabel(kind, false, hash);
            break;
          }
          case "operatorRelabelBlocked":
            await sut.operatorRelabel(asStr(nondetPick(state, "r"), "nondet r"), true);
            break;
          case "complete":
            await sut.complete();
            break;
          case "crashAfterSpend":
            await sut.crashAfterSpend();
            break;
          case "mine":
            // raceStep mines the original hash only (no `h` pick).
            sut.mine(pickOr(state, "h", 1), asBool(nondetPick(state, "ok"), "nondet ok"));
            break;
          case "bury":
            sut.bury();
            break;
          case "poll":
            await sut.poll();
            break;
          case "replace":
            await sut.replace();
            break;
          case "racedPoll":
            await sut.racedPoll();
            break;
          case "operatorBroadcast":
            await sut.operatorBroadcast();
            break;
          default:
            throw new Error(`spend replay: unmapped action ${action}`);
        }
        const outcome = asStr(state.vars.lastOutcome, "lastOutcome");
        outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;
        // Derived coverage: a readmission while an orphan debit is visible,
        // and that readmission being charged under its own id.
        const orphans = asSet(state.vars.orphanDebits, "orphanDebits").size;
        if (orphans > 0 && (action === "admit" || action === "admitSignedOnly")) {
          outcomes.readmitted_after_orphan = (outcomes.readmitted_after_orphan ?? 0) + 1;
        }
        if (orphans > 0 && asBool(state.vars.chargedNow, "chargedNow")) {
          outcomes.charged_again_after_orphan = (outcomes.charged_again_after_orphan ?? 0) + 1;
        }
        // Require the original receipt-confirmed case, not just an operator
        // confirmation, and a hash conflict before accounting completes.
        if (
          outcome === "operator_failed_confirmed" &&
          !asBool(state.vars.labeledConfirm, "labeledConfirm")
        ) {
          outcomes.refused_poll_confirmed = (outcomes.refused_poll_confirmed ?? 0) + 1;
        }
        if (outcome === "operator_failed_hash_conflict") {
          const prev = asRecord(state.vars.prevRow, "prevRow");
          if (
            prev.env === "pending" &&
            (prev.status === "broadcast" || prev.status === "outcome_unknown")
          ) {
            outcomes.refused_pending_hash_conflict =
              (outcomes.refused_pending_hash_conflict ?? 0) + 1;
          }
        }
        await assertParity(sut, redis, trace, state, sendSteps, markerCursor);
        steps += 1;
      }
    }
  } finally {
    api?.effects.__setVaultAccountingEffectFaultForTests(null);
    globalThis.fetch = originalFetch;
    await api?.redis.shutdownRedis().catch(() => undefined);
    await closeDb();
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
  return { steps, outcomes };
}
