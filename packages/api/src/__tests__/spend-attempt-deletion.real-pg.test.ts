import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { revocationStore } from "@stwd/auth";
import {
  type AttemptResult,
  acknowledgeDispatch,
  agents,
  cancelPrepared,
  commitDispatch,
  createDb,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  prepare,
  reconcileReceipt,
  secrets,
  spendAttempts,
  tenants,
  toTxRecord,
  transactions,
  withTenantTransactionDatabase,
} from "@stwd/db";
import { canonicalJsonStringify } from "@stwd/shared";
import { eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";
import { cleanupAgentBehaviorTestDatabase } from "./agent-behavior-test-database";

const url = process.env.DATABASE_URL;
const suite = url ? describe : describe.skip;
suite("platform tenant deletion and spend attempts on Postgres", () => {
  if (!url) return;
  const options = { max: 1, statementTimeoutMs: 10_000 };
  const writer = createDb(url, options);
  const observer = createDb(url, options);
  const key = crypto.randomUUID();
  const role = sql.identifier(`link_${key.replaceAll("-", "")}`);
  let agentRoutes: typeof import("../routes/agents").agentRoutes;
  let vault: typeof import("../routes/vault").vaultRoutes;
  const fixtures: string[] = [];
  let routes: typeof import("../routes/platform").platformRoutes;
  const env = {
    STEWARD_PLATFORM_KEYS: key,
    STEWARD_PLATFORM_KEY_SCOPES: JSON.stringify({ [key]: ["platform:*"] }),
    STEWARD_MASTER_PASSWORD: crypto.randomUUID(),
    STEWARD_JWT_SECRET: crypto.randomUUID(),
    STEWARD_AUDIT_HMAC_KEY: crypto.randomUUID(),
  };
  const original = new Map(Object.keys(env).map((name) => [name, process.env[name]]));
  beforeAll(async () => {
    Object.assign(process.env, env);
    await writer.db.execute(sql`CREATE ROLE ${role} NOLOGIN NOSUPERUSER NOBYPASSRLS`);
    await writer.db.execute(sql`GRANT USAGE ON SCHEMA steward_rls TO ${role}`);
    await writer.db.execute(sql`GRANT EXECUTE ON FUNCTION steward_rls.tenant_id() TO ${role}`);
    await writer.db.execute(
      sql`GRANT SELECT,UPDATE ON tenants,transactions,spend_attempts,evm_wallet_nonce_inflight TO ${role}`,
    );
    await writer.db.execute(
      sql`GRANT SELECT ON agents,approval_queue,agent_wallets,webhook_configs TO ${role}`,
    );
    await writer.db.execute(
      sql`GRANT SELECT,INSERT,UPDATE ON audit_chain_heads,audit_events TO ${role}`,
    );
    await writer.db.execute(sql`GRANT USAGE ON SEQUENCE audit_events_id_seq TO ${role}`);
    await writer.db.execute(
      sql`GRANT SELECT,UPDATE,DELETE ON agents,transactions,approval_queue,agent_wallets,encrypted_keys,encrypted_chain_keys,policies,intents,secret_routes,pending_proxy_requests,provider_action_bindings,upstream_credential_leases TO ${role}`,
    );
    await writer.db.execute(
      sql`GRANT EXECUTE ON FUNCTION steward_lock_tenant_deletion(text) TO ${role}`,
    );
    // Other isolated suites may already have installed the optional plugin.
    for (const table of ["capability_rate_limit_buckets", "capability_grants"]) {
      const [exists] = await writer.db.execute(
        sql`SELECT to_regclass(${`public.${table}`}) AS relation`,
      );
      if (exists?.relation)
        await writer.db.execute(
          sql`GRANT SELECT,UPDATE,DELETE ON ${sql.identifier(table)} TO ${role}`,
        );
    }
    agentRoutes = (await import("../routes/agents")).agentRoutes;
    vault = (await import("../routes/vault")).vaultRoutes;
    routes = (await import("../routes/platform")).platformRoutes;
  });
  afterAll(async () => {
    try {
      await writer.db.execute(sql`DROP OWNED BY ${role}`);
      await writer.db.execute(sql`DROP ROLE ${role}`);
      for (const id of fixtures) {
        await writer.db
          .update(transactions)
          .set({ status: "failed" })
          .where(eq(transactions.agentId, id));
        await writer.db.delete(secrets).where(eq(secrets.tenantId, id));
        await cleanupAgentBehaviorTestDatabase(id);
      }
    } finally {
      for (const [name, value] of original) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
      await Promise.all([writer.client.end(), observer.client.end()]);
    }
  });
  async function fixture() {
    const tenantId = crypto.randomUUID();
    const attemptId = crypto.randomUUID();
    const actor = "holder";
    fixtures.push(tenantId);
    await writer.db.insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: tenantId });
    async function insertAttempt(id: string) {
      await writer.db.insert(spendAttempts).values({
        id,
        tenantId,
        reservationRef: id,
        lastActor: actor,
        leaseOwner: actor,
        leaseUntil: new Date(Date.now() + 60000),
      });
    }
    await insertAttempt(attemptId);
    const allocation = {
      walletAddress: `0x${attemptId.replaceAll("-", "")}00000000`,
      chainId: 1,
      nonce: 7,
    };
    await writer.db
      .insert(evmWalletNonceOwners)
      .values({ tenantId, walletAddress: allocation.walletAddress, chainId: 1 });
    await writer.db.insert(evmWalletNonceInflight).values({ tenantId, attemptId, ...allocation });
    const common = { tenantId, attemptId, actor, signedHash: "bound", noHandoff: true };
    return {
      tenantId,
      insert: () => insertAttempt(crypto.randomUUID()),
      admission: {
        ...common,
        expectedPhase: "admitted" as const,
        expectedVersion: 0,
        reservationRef: attemptId,
        ...allocation,
      },
      prepared: { ...common, expectedPhase: "prepared" as const, expectedVersion: 1 },
      remove: async () =>
        routes.request(`/tenants/${tenantId}`, {
          method: "DELETE",
          headers: { "X-Steward-Platform-Key": key },
        }),
      rows: () =>
        writer.db
          .select({ phase: spendAttempts.phase })
          .from(spendAttempts)
          .where(eq(spendAttempts.tenantId, tenantId)),
    };
  }
  // Observe actual lock edges rather than assuming a sleep ordered the race.
  async function waitForBlock(
    tx: Pick<typeof observer.db, "execute">,
    holder: number,
    waiter?: number,
  ) {
    const until = Date.now() + 5000;
    do {
      const [row] = await tx.execute(sql`select pid from pg_locks
        where not granted and ${holder}::int=any(pg_blocking_pids(pid))
        and (${waiter ?? null}::int is null or pid=${waiter ?? null}::int)`);
      if (row) return Number(row.pid);
      await sleep(10);
    } while (Date.now() < until);
    throw new Error("expected Postgres lock wait not observed");
  }
  type Tx = Parameters<Parameters<typeof writer.db.transaction>[0]>[0];
  async function restricted<T>(
    db: typeof writer.db,
    tenantId: string,
    run: (tx: Tx) => Promise<T>,
  ) {
    return db.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE ${role}`);
      await tx.execute(sql`SELECT set_config('steward.tenant_id',${tenantId},true)`);
      return run(tx);
    });
  }
  async function legacy(status: "broadcast" | "failed" = "broadcast") {
    const f = await fixture();
    const { tenantId } = f;
    const agentId = tenantId;
    const txId = crypto.randomUUID();
    const walletAddress = f.admission.walletAddress;
    await writer.db.insert(agents).values({ id: agentId, tenantId, name: "holder", walletAddress });
    const [row] = await writer.db
      .insert(transactions)
      .values({
        id: txId,
        agentId,
        chainId: 1,
        toAddress: walletAddress,
        value: "1",
        status,
        txHash: "bound",
        signedAt: new Date(0),
        actionPayload: { keep: true },
      })
      .returning();
    if (!row) throw new Error("missing transaction");
    const app = new Hono<{ Variables: AppVariables }>();
    app.use("*", async (c, next) => {
      c.set("tenantId", tenantId);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "admin");
      c.set("userId", "admin");
      c.set("sessionMfaVerifiedAt", Date.now());
      await next();
    });
    app.route("/vault", vault);
    app.route("/agents", agentRoutes);
    const deleteAgent = (tx: Tx) =>
      withTenantTransactionDatabase(tx as unknown as typeof writer.db, { tenantId }, async () =>
        app.request(`/agents/${agentId}`, { method: "DELETE" }),
      );
    const replace = async (tx: Tx, path = "replace", type = "transaction.replaced") =>
      withTenantTransactionDatabase(tx as unknown as typeof writer.db, { tenantId }, async () =>
        app.request(`/vault/${agentId}/transactions/${txId}/${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(
            path === "replace"
              ? { replacementTxHash: "other" }
              : type === "transaction.replaced"
                ? { type, replacementTxHash: "other" }
                : { type, txHash: "other" },
          ),
        }),
      );
    const snapshot = () =>
      writer.db.execute(sql`SELECT to_jsonb(t) AS tx,to_jsonb(s) AS attempt,to_jsonb(n) AS slot,
        (SELECT count(*) FROM audit_events WHERE tenant_id=${tenantId}) AS audits
        FROM transactions t,spend_attempts s,evm_wallet_nonce_inflight n
        WHERE t.id=${txId} AND s.id=${f.admission.attemptId} AND n.tenant_id=${tenantId}`);
    return {
      ...f,
      admission: { ...f.admission, agentId, txId },
      replace,
      snapshot,
      row,
      deleteAgent,
      app,
    };
  }
  const phases = [
    "prepared",
    "dispatch_committed",
    "acknowledged",
    "confirmed",
    "reverted",
    "cancelled",
  ] as const;
  for (const phase of phases) {
    test(`both legacy replacement routes refuse ${phase} before any writes`, async () => {
      const f = await legacy();
      await restricted(writer.db, f.tenantId, async (tx) => {
        expect((await prepare(tx, f.admission)).status).toBe("won");
        if (phase === "prepared") return;
        expect(
          (await (phase === "cancelled" ? cancelPrepared : commitDispatch)(tx, f.prepared)).status,
        ).toBe("won");
        const proof = { ...f.prepared, expectedVersion: 2, lineageHash: "bound" };
        if (phase === "acknowledged")
          expect(
            (await acknowledgeDispatch(tx, { ...proof, provider: "rpc", ackKey: "ack" })).status,
          ).toBe("won");
        if (phase === "confirmed" || phase === "reverted")
          expect(
            (
              await reconcileReceipt(tx, {
                ...proof,
                requiredDepth: 1,
                receipt: {
                  eventKey: "key",
                  blockNumber: 1,
                  blockHash: "block",
                  depth: 1,
                  status: phase === "confirmed" ? "success" : "reverted",
                },
              })
            ).status,
          ).toBe("won");
      });
      const refusal = await restricted(writer.db, f.tenantId, f.deleteAgent);
      expect(refusal.status).toBe(409);
      expect(await refusal.json<unknown>()).toMatchObject({ code: "blocked_by_spend_attempt" });
      // Pending preflight would otherwise return 503 before the refusal.
      await writer.db
        .update(transactions)
        .set({
          actionPayload: {
            recoveryEffectsType: "non_solana_vault_accounting",
            recoveryEffectsState: "pending",
          },
        })
        .where(eq(transactions.id, f.row.id));
      const before = await f.snapshot();
      expect(before).toHaveLength(1);
      for (const [path, type] of [
        ["replace", "transaction.replaced"],
        ["lifecycle", "transaction.replaced"],
        ["lifecycle", "transaction.broadcasted"],
        ["lifecycle", "wallet.funds_deposited"],
        ["lifecycle", "wallet.funds_withdrawn"],
      ] as const) {
        const response = await restricted(writer.db, f.tenantId, (tx) => f.replace(tx, path, type));
        expect(response.status).toBe(409);
        expect(await response.json<unknown>()).toEqual({
          ok: false,
          code: "SPEND_ATTEMPT_LINKED",
          error: "Cannot replace a transaction linked to a spend attempt",
        });
        expect([...(await f.snapshot())]).toEqual([...before]);
      }
    });
  }
  for (const path of ["replace", "lifecycle"])
    test(`${path} rechecks the link at the write lock`, async () => {
      const f = await legacy();
      expect((await prepare(writer.db, f.admission)).status).toBe("won");
      // Simulate a stale preflight without weakening the actual first lock.
      // This session-local view hides only the first probe; the savepoint
      // must consult the link again before writing the replacement.
      await restricted(writer.db, f.tenantId, async (tx) => {
        await tx.execute(sql`CREATE TEMP SEQUENCE link_probe`);
        await tx.execute(
          sql`CREATE TEMP VIEW spend_attempts AS SELECT * FROM public.spend_attempts WHERE nextval('link_probe') > 1`,
        );
        try {
          const response = await f.replace(tx, path);
          expect(response.status).toBe(409);
          expect(await response.json<unknown>()).toMatchObject({ code: "SPEND_ATTEMPT_LINKED" });
          const [probe] = await tx.execute(sql`SELECT currval('link_probe') >= 2 AS rechecked`);
          expect(probe?.rechecked).toBe(true);
        } finally {
          await tx.execute(sql`DROP VIEW pg_temp.spend_attempts`);
          await tx.execute(sql`DROP SEQUENCE pg_temp.link_probe`);
        }
      });
      expect((await f.snapshot())[0]).toMatchObject({ tx: { tx_hash: "bound" } });
    });
  test("retiring a cancelled signed artifact leaves single-agent deletion blocked", async () => {
    const f = await legacy();
    const context = await import("../services/context");
    const evidence = {
      version: 1 as const,
      chainFamily: "evm" as const,
      artifactHash: `0x${"ab".repeat(32)}`,
      signer: f.admission.walletAddress,
      nonce: "7",
      rawIntentDigest: "c".repeat(64),
    };
    await writer.db
      .update(transactions)
      .set({
        status: "signed",
        actionType: "transaction",
        txHash: evidence.artifactHash,
        signedArtifactEvidence: evidence,
        signedArtifactEvidenceDigest: createHash("sha256")
          .update(canonicalJsonStringify(evidence))
          .digest("hex"),
      })
      .where(eq(transactions.id, f.row.id));
    expect(
      (await prepare(writer.db, { ...f.admission, signedHash: evidence.artifactHash })).status,
    ).toBe("won");
    expect((await cancelPrepared(writer.db, f.prepared)).status).toBe("won");
    expect((await restricted(writer.db, f.tenantId, (tx) => f.replace(tx))).status).toBe(409);
    const inspect = context.vault.inspectEvmSignedArtifact;
    try {
      context.vault.inspectEvmSignedArtifact = async () => ({ result: "absent_nonce_consumed" });
      const response = await restricted(writer.db, f.tenantId, (tx) =>
        withTenantTransactionDatabase(
          tx as unknown as typeof writer.db,
          { tenantId: f.tenantId },
          async () =>
            f.app.request(`/vault/${f.tenantId}/transactions/${f.row.id}/retire-signed`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ reason: "nonce consumed" }),
            }),
        ),
      );
      expect(response.status).toBe(200);
      expect((await f.snapshot())[0]).toMatchObject({
        tx: { tx_hash: evidence.artifactHash, status: "retired" },
        attempt: { phase: "cancelled", tx_id: f.row.id },
      });
      const deletion = await restricted(writer.db, f.tenantId, f.deleteAgent);
      expect(deletion.status).toBe(409);
      expect(await deletion.json<unknown>()).toMatchObject({ code: "blocked_by_spend_attempt" });
    } finally {
      context.vault.inspectEvmSignedArtifact = inspect;
    }
  });
  for (const first of ["T1", "agent deletion"])
    test(`${first} wins agent lock before transaction under RLS`, async () => {
      const f = await legacy("failed");
      const original = revocationStore.revokeAgentTokens;
      const revoked: string[] = [];
      revocationStore.revokeAgentTokens = async (id) => {
        revoked.push(id);
        return 1;
      };
      let pending: Promise<Response | AttemptResult> | undefined;
      try {
        await restricted(writer.db, f.tenantId, async (tx) => {
          const [holder] = await tx.execute(sql`select pg_backend_pid() as pid`);
          if (first === "T1") {
            expect((await prepare(tx, f.admission)).status).toBe("won");
            pending = restricted(observer.db, f.tenantId, f.deleteAgent);
          } else {
            // Pause after class 7, before class 8. An FK-only agent lock
            // would let T1 get the transaction first and deadlock here.
            await tx.select().from(agents).where(eq(agents.id, f.tenantId)).for("update");
            pending = restricted(observer.db, f.tenantId, (other) => prepare(other, f.admission));
          }
          pending.catch(() => {});
          await waitForBlock(tx, Number(holder?.pid));
          if (first !== "T1") expect((await f.deleteAgent(tx)).status).toBe(200);
        });
        const result = await pending;
        if (first === "T1") {
          if (!(result instanceof Response)) throw new Error("missing agent response");
          expect(result.status).toBe(409);
          expect(await result.json()).toMatchObject({ code: "blocked_by_spend_attempt" });
          expect(revoked).toEqual([]);
          expect((await f.snapshot())[0]).toMatchObject({
            audits: "0",
            attempt: { phase: "prepared" },
          });
        } else {
          expect(result).toMatchObject({ status: "conflict", reason: "tx_mismatch" });
          expect(revoked).toEqual([f.tenantId]);
          expect(await f.rows()).toEqual([{ phase: "admitted" }]);
        }
      } finally {
        await pending?.catch(() => {});
        revocationStore.revokeAgentTokens = original;
      }
    }, 20000);
  test("failed transaction sweep skips linked evidence and deletes its expired neighbor", async () => {
    const f = await legacy("failed");
    const old = new Date(0);
    await writer.db
      .update(transactions)
      .set({ createdAt: old })
      .where(eq(transactions.id, f.row.id));
    await writer.db
      .insert(transactions)
      .values({ ...f.row, id: crypto.randomUUID(), createdAt: old });
    expect((await prepare(writer.db, f.admission)).status).toBe("won");
    const { runRetentionSweep } = await import("../services/retention");
    const results = await runRetentionSweep({ auditWriter: async () => {} });
    expect(results.some((r) => r.table === "transactions" && r.deleted >= 1)).toBe(true);
    expect(
      await writer.db
        .select({ id: transactions.id })
        .from(transactions)
        .where(eq(transactions.agentId, f.tenantId)),
    ).toEqual([{ id: f.row.id }]);
  }, 30000);
  for (const first of ["T1", "replace"]) {
    test(`${first} wins the transaction lock under RLS`, async () => {
      const f = await legacy();
      const bind = (tx: Tx) => prepare(tx, f.admission);
      let pending: Promise<Response | AttemptResult> | undefined;
      try {
        await restricted(writer.db, f.tenantId, async (tx) => {
          const [holder] = await tx.execute(sql`select pg_backend_pid() as pid`);
          if (first === "T1") {
            expect((await bind(tx)).status).toBe("won");
            pending = restricted(observer.db, f.tenantId, (other) => f.replace(other));
          } else {
            const response = await f.replace(tx);
            expect(response.status).toBe(200);
            expect(await response.text()).toBe(
              JSON.stringify({
                ok: true,
                data: {
                  ...toTxRecord({ ...f.row, txHash: "other" }),
                  actionType: null,
                  actionPayload: { keep: true, lifecycleOriginStatus: "broadcast" },
                },
              }),
            );
            pending = restricted(observer.db, f.tenantId, bind);
          }
          pending.catch(() => {});
          await waitForBlock(tx, Number(holder?.pid));
        });
        const result = await pending;
        if (first === "T1") {
          if (!(result instanceof Response)) throw new Error("missing replacement response");
          expect(result.status).toBe(409);
          expect(await result.json()).toMatchObject({ code: "SPEND_ATTEMPT_LINKED" });
          expect((await f.snapshot())[0]).toMatchObject({
            tx: { tx_hash: "bound" },
            attempt: { phase: "prepared" },
            slot: { state: "bound" },
            audits: "0",
          });
        } else {
          expect(result).toMatchObject({ status: "conflict", reason: "tx_mismatch" });
          expect((await f.snapshot())[0]).toMatchObject({
            tx: { tx_hash: "other" },
            attempt: { phase: "admitted", tx_id: null },
            slot: { state: "allocated" },
            audits: "2",
          });
        }
      } finally {
        await pending?.catch(() => {});
      }
    }, 20000);
  }
  for (const cancel of [true, false])
    test(`terminal legacy tx leaves tenant deletion semantics intact (cancel=${cancel})`, async () => {
      const f = await legacy("failed");
      expect((await prepare(writer.db, f.admission)).status).toBe("won");
      if (cancel) expect((await cancelPrepared(writer.db, f.prepared)).status).toBe("won");
      expect((await f.remove()).status).toBe(cancel ? 200 : 409);
      expect(await f.rows()).toHaveLength(cancel ? 0 : 1);
    });
  // Settled rows keep blocking: Q2 obligations may still be owed (conservative).
  for (const phase of phases) {
    const expectedStatus = phase === "cancelled" ? 200 : 409;
    test(`${phase} wins: DELETE waits and returns ${expectedStatus}`, async () => {
      const f = await fixture();
      if (phase !== "prepared") expect((await prepare(writer.db, f.admission)).status).toBe("won");
      let pending: Promise<Response> | undefined;
      try {
        await writer.db.transaction(async (tx) => {
          const result =
            phase === "prepared"
              ? await prepare(tx, f.admission)
              : await (phase === "cancelled" ? cancelPrepared : commitDispatch)(tx, f.prepared);
          expect(result.status).toBe("won");
          if (phase === "acknowledged")
            expect(
              (
                await acknowledgeDispatch(tx, {
                  ...f.prepared,
                  expectedVersion: 2,
                  lineageHash: "bound",
                  ackKey: crypto.randomUUID(),
                  provider: "rpc",
                })
              ).status,
            ).toBe("won");
          if (phase === "confirmed" || phase === "reverted")
            expect(
              (
                await reconcileReceipt(tx, {
                  ...f.prepared,
                  expectedVersion: 2,
                  lineageHash: "bound",
                  requiredDepth: 1,
                  receipt: {
                    eventKey: crypto.randomUUID(),
                    blockNumber: 1,
                    blockHash: "0xblock",
                    depth: 1,
                    status: phase === "confirmed" ? "success" : "reverted",
                  },
                })
              ).status,
            ).toBe("won");
          const [row] = await tx.execute(sql`select pg_backend_pid() as pid`);
          pending = f.remove();
          pending.catch(() => {});
          await waitForBlock(tx, Number(row?.pid));
        });
        const response = await pending;
        expect(response?.status).toBe(expectedStatus);
        if (phase === "cancelled") {
          // READ COMMITTED rechecks the non-cancelled predicate after waiting.
          expect(await f.rows()).toHaveLength(0);
          return;
        }
        expect(await response?.json<unknown>()).toEqual({
          ok: false,
          error: "Tenant has unresolved spend attempts",
        });
        expect(await f.rows()).toEqual([{ phase }]);
      } finally {
        await pending?.catch(() => {});
      }
    }, 20000);
  }
  for (const action of ["prepare", "insert"] as const) {
    test(`delete wins: ${action} waits after preflight and leaves no orphan`, async () => {
      const f = await fixture();
      const [backend] = await writer.client`select pg_backend_pid() as pid`;
      let deleting: Promise<Response> | undefined;
      let writing: Promise<AttemptResult | void> | undefined;
      try {
        // Pause the real route at its secrets cleanup, after preflight but before
        // the tenant cascade. Only the observer touches this fixture's pause row.
        await observer.db.insert(secrets).values({
          tenantId: f.tenantId,
          name: "pause",
          ciphertext: "fixture",
          iv: "fixture",
          authTag: "fixture",
          salt: "fixture",
        });
        await observer.db.transaction(async (tx) => {
          await tx.select().from(secrets).where(eq(secrets.tenantId, f.tenantId)).for("update");
          const [row] = await tx.execute(sql`select pg_backend_pid() as pid`);
          deleting = f.remove();
          deleting.catch(() => {});
          const routePid = await waitForBlock(tx, Number(row?.pid));
          writing = action === "prepare" ? prepare(writer.db, f.admission) : f.insert();
          writing.catch(() => {});
          await waitForBlock(tx, routePid, Number(backend?.pid));
        });
        expect((await deleting)?.status).toBe(200);
        if (action === "prepare") {
          expect(await writing).toEqual({ status: "missing", row: null });
        } else {
          await expect(writing).rejects.toMatchObject({
            cause: { code: "23503", constraint_name: "spend_attempts_tenant_id_fkey" },
          });
        }
        expect(await f.rows()).toHaveLength(0);
      } finally {
        await Promise.allSettled([deleting, writing]);
      }
    }, 20000);
  }
  test("cancelled attempts can cascade", async () => {
    const f = await fixture();
    expect((await prepare(writer.db, f.admission)).status).toBe("won");
    expect((await cancelPrepared(writer.db, f.prepared)).status).toBe("won");
    expect((await f.remove()).status).toBe(200);
    expect(await f.rows()).toHaveLength(0);
  });
});
