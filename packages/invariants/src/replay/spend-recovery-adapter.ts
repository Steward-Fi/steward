/**
 * Replay adapter: `quint/spend_recovery.qnt` (CURRENT behavior) against real
 * Steward code on in-memory PGLite:
 *
 * - `stageNonSolanaAccountingEffects` / `completeNonSolanaAccountingEffects`
 *   and `__setVaultAccountingEffectFaultForTests` (api vault-accounting-effects)
 *   with the real `recordVaultSpend` -> `recordSpend` idempotent Lua path and
 *   the real aggregation writer, over the real Upstash REST adapter.
 * - `executeLocalEvmBroadcast` (vault local-evm-broadcast): checkpoint, the
 *   single mutating RPC, read-only reconcile and finalize, driven step by step.
 * - `pollBroadcastTransactionReceipts` (api transaction-receipt-poller) with a
 *   stub read-only receipt client.
 * - `POST /:agentId/transactions/:txId/replace` and `/lifecycle`
 *   (`transaction.broadcasted`) through the real `vaultRoutes` Hono router.
 *
 * Boundary (see DRIFT.md "Spend recovery model at 5da98315"):
 * - Redis is an in-process Upstash REST fake behind a stubbed `fetch`. It
 *   implements only the two idempotent Lua scripts (SET NX marker, then bucket
 *   writes) by recognising the script text; bucket increments are counted.
 * - The `/sign` handler is not run end to end (key decryption, policy, RPC).
 *   Its row writes (admit anchor, checkpoint upsert, accepted upsert and the
 *   route's terminal rebuild with no status predicate) are reproduced here with
 *   the same columns and payload builders, cited in the model header.
 * - The chain is a ghost: `send`, `mine` and `bury` only change the stub
 *   receipt client and the deferred RPC promise.
 *
 * Mutants are adapter-side substitutions for one production step:
 * - `spend_replay_double_charge`: a replay re-derives the accounting event key
 *   instead of using the persisted `vault:<txId>` key.
 * - `spend_release_on_ambiguous`: a missing receipt fails an outcome_unknown row.
 * - `spend_ack_as_final`: the accepted RPC writes `confirmed`, not `broadcast`.
 * - `spend_skip_cas`: the receipt finalize write drops its status/hash CAS.
 */
import { agents, closeDb, eq, getDb, tenants, transactions } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import type { AppVariables } from "@stwd/shared";
import { executeLocalEvmBroadcast } from "@stwd/vault/src/local-evm-broadcast";
import { and } from "drizzle-orm";
import { Hono } from "hono";
import { type Hex, keccak256 } from "viem";
import {
  asBool,
  asInt,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";

export type SpendRecoveryMutant =
  | "none"
  | "spend_replay_double_charge"
  | "spend_release_on_ambiguous"
  | "spend_ack_as_final"
  | "spend_skip_cas";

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
];

const TENANT_ID = "spend-replay-tenant";
const AGENT_ID = "spend-replay-agent";
const CHAIN_ID = 8453;
const TO = "0x1111111111111111111111111111111111111111";
const VALUE = "40000000000000000";
const MIN_CONFIRMATIONS = 12;
const REPLACEMENT_HASH = `0x${"22".repeat(32)}` as Hex;
const KV_URL = "http://127.0.0.1:7/upstash-replay";
const SPEND_SCRIPT_MARK = "HINCRBY";
const AGG_SCRIPT_MARK = "ZADD";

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

/** Minimal Upstash REST fake: ping and the two idempotent Lua scripts. */
class FakeUpstash {
  markers = new Set<string>();
  spendIncrements = 0;
  lastError = "";

  reset(): void {
    this.markers.clear();
    this.spendIncrements = 0;
  }

  handle(body: unknown): unknown {
    const cmd = body as unknown[];
    if (!Array.isArray(cmd)) throw new Error("fake upstash: pipeline not supported");
    const name = String(cmd[0]).toLowerCase();
    if (name === "ping") return btoa("PONG");
    if (name === "eval") {
      const script = String(cmd[1]);
      const marker = String(cmd[3]);
      if (this.markers.has(marker)) return 0;
      this.markers.add(marker);
      if (script.includes(SPEND_SCRIPT_MARK)) this.spendIncrements += 1;
      else if (!script.includes(AGG_SCRIPT_MARK)) throw new Error("fake upstash: unknown script");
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
  return { promise, resolve, reject };
}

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

class SpendRecoverySut {
  private readonly app: ReturnType<typeof makeApp>;
  private txSeq = 0;
  txId = "";
  hashes = new Map<number, Hex>();
  sent = new Set<number>();
  minedHash = 0;
  minedOk = false;
  deep = false;
  inflight: "none" | "awaiting" | "sent" = "none";
  private rpc: Deferred<Hex> | null = null;
  private broadcastRun: Promise<{ ok: boolean }> | null = null;
  private rawTx: Hex = "0x";
  private replayKey = 0;
  /** Hook run between the poller's row read and its CAS (racedPoll). */
  private beforePollCas: (() => Promise<void>) | null = null;

  constructor(
    private readonly mutant: SpendRecoveryMutant,
    private readonly redis: FakeUpstash,
    private readonly api: Api,
  ) {
    this.app = makeApp(api.routes.vaultRoutes);
  }

  async reset(): Promise<void> {
    this.api.effects.__setVaultAccountingEffectFaultForTests(null);
    this.redis.reset();
    await getDb().delete(transactions).where(eq(transactions.agentId, AGENT_ID));
    this.txSeq += 1;
    this.txId = `spend-replay-tx-${String(this.txSeq)}`;
    this.rawTx = `0x${this.txSeq.toString(16).padStart(8, "0")}` as Hex;
    this.hashes = new Map([
      [1, keccak256(this.rawTx)],
      [2, REPLACEMENT_HASH],
    ]);
    this.sent.clear();
    this.minedHash = 0;
    this.minedOk = false;
    this.deep = false;
    this.inflight = "none";
    this.rpc = null;
    this.broadcastRun = null;
    this.replayKey = 0;
    this.beforePollCas = null;
  }

  private payload(broadcast: boolean, account: boolean): Record<string, unknown> {
    return this.api.effects.stageNonSolanaAccountingEffects(
      { type: "transaction", broadcast },
      { txId: this.txId, occurredAt: new Date("2026-12-12T00:00:00.000Z"), shouldAccount: account },
    );
  }

  async row() {
    const [r] = await getDb().select().from(transactions).where(eq(transactions.id, this.txId));
    return r;
  }

  // /sign admission anchor (routes/vault.ts:3157-3183).
  async admit(signedOnly: boolean): Promise<void> {
    await getDb()
      .insert(transactions)
      .values({
        id: this.txId,
        agentId: AGENT_ID,
        status: signedOnly ? "signed" : "approved",
        toAddress: TO,
        value: VALUE,
        chainId: CHAIN_ID,
        policyResults: [],
        signedAt: signedOnly ? new Date() : undefined,
        actionPayload: this.payload(!signedOnly, !signedOnly),
      });
  }

  // Upsert by id, as Vault.recordSignedTransaction (vault.ts K:1366-1410).
  private async recordSigned(status: "outcome_unknown" | "broadcast" | "confirmed", hash: Hex) {
    await getDb()
      .insert(transactions)
      .values({
        id: this.txId,
        agentId: AGENT_ID,
        status,
        toAddress: TO,
        value: VALUE,
        chainId: CHAIN_ID,
        txHash: hash,
        policyResults: [],
        signedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: transactions.id,
        set: {
          status,
          toAddress: TO,
          value: VALUE,
          chainId: CHAIN_ID,
          txHash: hash,
          signedAt: new Date(),
        },
        setWhere: eq(transactions.agentId, AGENT_ID),
      });
  }

  async checkpoint(fail: boolean): Promise<void> {
    const checkpointed = deferred<void>();
    this.rpc = deferred<Hex>();
    const rpc = this.rpc;
    this.broadcastRun = executeLocalEvmBroadcast({
      prepare: async () => this.rawTx,
      checkpoint: async (hash) => {
        if (fail) {
          checkpointed.resolve();
          throw new Error("replay checkpoint failure");
        }
        await this.recordSigned("outcome_unknown", hash);
        checkpointed.resolve();
      },
      broadcast: () => rpc.promise,
      reconcile: async () => false,
      releaseBeforeBroadcast: async () => {},
      finalizeAccepted: async (hash) =>
        this.recordSigned(this.mutant === "spend_ack_as_final" ? "confirmed" : "broadcast", hash),
    }).then(
      () => ({ ok: true }),
      () => ({ ok: false }),
    );
    await checkpointed.promise;
    if (fail) {
      await this.broadcastRun;
      // Guarded route catch (routes/vault.ts:3462).
      await getDb()
        .update(transactions)
        .set({ status: "failed" })
        .where(and(eq(transactions.id, this.txId), eq(transactions.status, "approved")));
      this.broadcastRun = null;
      return;
    }
    this.inflight = "awaiting";
  }

  send(): void {
    this.sent.add(1);
    this.inflight = "sent";
  }

  async respond(kind: string): Promise<void> {
    if (!this.rpc || !this.broadcastRun) throw new Error("respond without in-flight broadcast");
    if (kind === "accepted") this.rpc.resolve(this.hashes.get(1) as Hex);
    else this.rpc.reject(new Error(`replay rpc ${kind}`));
    const result = await this.broadcastRun;
    this.broadcastRun = null;
    this.rpc = null;
    this.inflight = "none";
    // Route terminal write: rebuilt payload, prepared hash, no status predicate
    // (routes/vault.ts:3256-3290 accepted, :3394-3416 outcome unknown).
    const accepted = result.ok;
    await getDb()
      .update(transactions)
      .set({
        status: accepted
          ? this.mutant === "spend_ack_as_final"
            ? "confirmed"
            : "broadcast"
          : "outcome_unknown",
        txHash: this.hashes.get(1),
        signedAt: new Date(),
        actionPayload: this.payload(true, true),
      })
      .where(and(eq(transactions.id, this.txId), eq(transactions.agentId, AGENT_ID)));
  }

  private async rekeyForReplay(): Promise<void> {
    if (this.mutant !== "spend_replay_double_charge") return;
    const r = await this.row();
    const p = { ...((r?.actionPayload as Record<string, unknown>) ?? {}) };
    if (p.recoveryEffectsType === undefined) return;
    this.replayKey += 1;
    p.recoveryEffectsEventId = `vault:${this.txId}:replay-${String(this.replayKey)}`;
    p.recoveryEffectsState = "pending";
    await getDb()
      .update(transactions)
      .set({ actionPayload: p })
      .where(eq(transactions.id, this.txId));
  }

  async complete(): Promise<void> {
    await this.rekeyForReplay();
    await this.api.effects.completeNonSolanaAccountingEffects({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      txId: this.txId,
    });
  }

  async crashAfterSpend(): Promise<void> {
    await this.rekeyForReplay();
    this.api.effects.__setVaultAccountingEffectFaultForTests("after_spend");
    await this.api.effects.completeNonSolanaAccountingEffects({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      txId: this.txId,
    });
    this.api.effects.__setVaultAccountingEffectFaultForTests(null);
  }

  mine(h: number, ok: boolean): void {
    this.minedHash = h;
    this.minedOk = ok;
    this.deep = false;
  }

  bury(): void {
    this.deep = true;
  }

  async poll(): Promise<void> {
    const sut = this;
    const before = await this.row();
    await this.api.poller.pollBroadcastTransactionReceipts({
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
    });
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
    if (res.status !== 200 && this.mutant === "none") {
      throw new ReplayDivergence(`replace returned ${String(res.status)}`);
    }
    this.sent.add(2);
  }

  async racedPoll(): Promise<void> {
    this.beforePollCas = () => this.replace();
    await this.poll();
    if (this.mutant === "spend_skip_cas" && this.minedOk) {
      // finalizeReceipt without its status/hash CAS.
      await getDb()
        .update(transactions)
        .set({ status: "confirmed", confirmedAt: new Date() })
        .where(eq(transactions.id, this.txId));
    }
  }

  async operatorBroadcast(): Promise<void> {
    const res = await this.app.request(`/vault/${AGENT_ID}/transactions/${this.txId}/lifecycle`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "transaction.broadcasted", txHash: this.hashes.get(1) }),
    });
    if (res.status !== 200 && this.mutant === "none") {
      throw new ReplayDivergence(`lifecycle broadcasted returned ${String(res.status)}`);
    }
    this.sent.add(1);
  }
}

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

async function assertParity(
  sut: SpendRecoverySut,
  redis: FakeUpstash,
  trace: ItfTrace,
  state: ItfState,
) {
  const fail = (detail: string) => {
    throw new ReplayDivergence(
      `[spend_recovery] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars["mbt::actionTaken"])}): ${detail}`,
    );
  };
  const mStatus = asStr(state.vars.status, "status");
  const mHash = asInt(state.vars.hash, "hash");
  const mEnv = asStr(state.vars.env, "env");
  const mCharges = asInt(state.vars.redisCharges, "redisCharges");
  const r = await sut.row();
  const status = r?.status ?? "none";
  if (status !== mStatus) fail(`status model=${mStatus} code=${status}`);
  const h = hashIndex(sut, r?.txHash);
  if (mStatus !== "none" && mStatus !== "approved" && h !== mHash) {
    fail(`hash model=${String(mHash)} code=${String(h)}`);
  }
  const payload = (r?.actionPayload as Record<string, unknown> | null) ?? {};
  const env =
    payload.recoveryEffectsType === undefined
      ? "none"
      : String(payload.recoveryEffectsState ?? "pending");
  if (mStatus !== "none" && env !== mEnv) fail(`env model=${mEnv} code=${env}`);
  if (redis.spendIncrements !== mCharges) {
    fail(`redisCharges model=${String(mCharges)} code=${String(redis.spendIncrements)}`);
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
        redis.lastError = `${url} ${String(init?.body).slice(0, 80)}: ${(error as Error).message}`;
        throw error;
      }
    }
    redis.lastError = `unexpected fetch ${url}`;
    // Price oracle and anything else: unavailable, so valuation uses the
    // conservative native floor.
    return new Response("unavailable", { status: 503 });
  }) as typeof fetch;

  const outcomes: Record<string, number> = {};
  let steps = 0;
  let api: Api | null = null;
  try {
    api = await loadApi();
    const { db, client } = await createPGLiteDb("memory://");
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
    const sut = new SpendRecoverySut(mutant, redis, api);
    for (const trace of traces) {
      for (const state of trace.states) {
        const action = asStr(state.vars["mbt::actionTaken"], "mbt::actionTaken");
        switch (action) {
          case "init":
            await sut.reset();
            break;
          case "admit":
            await sut.admit(false);
            break;
          case "admitSignedOnly":
            await sut.admit(true);
            break;
          case "checkpoint":
            await sut.checkpoint(false);
            break;
          case "checkpointFail":
            await sut.checkpoint(true);
            break;
          case "send":
            sut.send();
            break;
          case "respond":
            await sut.respond(asStr(nondetPick(state, "k"), "nondet k"));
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
        await assertParity(sut, redis, trace, state);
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
