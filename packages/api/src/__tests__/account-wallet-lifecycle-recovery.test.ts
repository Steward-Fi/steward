import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  agents,
  auditEvents,
  closeDb,
  currentTenantTransactionScope,
  digitalAssetAccountWalletLifecycles,
  getDb,
  tenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq, inArray } from "drizzle-orm";
import {
  accountWalletLifecycleUsesPglite,
  lockAccountMutation,
  recoverStaleAccountWalletLifecyclesForTenant,
  retireStagedAccountWallets,
} from "../services/account-wallet-lifecycle";
import { _clearConfiguredVaultsForTests, getConfiguredVault } from "../services/vault-factory";

const TENANT_ID = `account-wallet-recovery-${Date.now()}`;
const AUDIT_KEY = "account-wallet-recovery-audit-key-with-sufficient-entropy";

describe("configured account wallet durable recovery", () => {
  beforeAll(async () => {
    process.env.NODE_ENV = "test";
    process.env.STEWARD_DB_MODE = "pglite";
    delete process.env.STEWARD_PGLITE_MEMORY;
    process.env.STEWARD_MASTER_PASSWORD = "account-wallet-recovery-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY = AUDIT_KEY;
    __resetAuditHmacKeyCacheForTests();
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
    await getDb().insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: "hash" });
  });

  afterAll(async () => {
    await closeDb();
    _clearConfiguredVaultsForTests();
    delete process.env.STEWARD_DB_MODE;
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_AUDIT_HMAC_KEY;
    __resetAuditHmacKeyCacheForTests();
  });

  it("uses the canonical persistent-PGLite predicate and never issues an advisory lock", async () => {
    expect(accountWalletLifecycleUsesPglite()).toBe(true);
    let executed = false;
    await lockAccountMutation(
      {
        execute: async () => {
          executed = true;
          throw new Error("PGLite must not execute PostgreSQL advisory SQL");
        },
      } as never,
      TENANT_ID,
      "account",
    );
    expect(executed).toBe(false);
  });

  it("retires a crash-orphaned Vault authority exactly once under concurrent takeover", async () => {
    const lifecycleId = crypto.randomUUID();
    const walletAgentId = `crash-wallet-${Date.now()}`;
    const vault = getConfiguredVault();
    await getDb()
      .insert(digitalAssetAccountWalletLifecycles)
      .values({
        id: lifecycleId,
        tenantId: TENANT_ID,
        accountId: "crashed-account",
        walletAgentId,
        chainFamily: "evm",
        state: "staging",
        ownerToken: crypto.randomUUID(),
        leaseExpiresAt: new Date(Date.now() - 60_000),
      });
    await vault.createAgent(
      TENANT_ID,
      walletAgentId,
      "Crash orphan",
      `account-provision:${lifecycleId}`,
      "evm",
    );

    const [first, second] = await Promise.all([
      recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID),
      recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID),
    ]);
    expect(first.retired + second.retired).toBe(1);
    expect(
      await getDb()
        .select({ id: agents.id })
        .from(agents)
        .where(and(eq(agents.tenantId, TENANT_ID), eq(agents.id, walletAgentId))),
    ).toHaveLength(0);
    const [lifecycle] = await getDb()
      .select({ state: digitalAssetAccountWalletLifecycles.state })
      .from(digitalAssetAccountWalletLifecycles)
      .where(eq(digitalAssetAccountWalletLifecycles.id, lifecycleId));
    expect(lifecycle?.state).toBe("retired");
    expect(
      await getDb()
        .select({ id: auditEvents.id })
        .from(auditEvents)
        .where(
          and(
            eq(auditEvents.tenantId, TENANT_ID),
            eq(auditEvents.action, "account.wallet_provision.retire"),
          ),
        ),
    ).toHaveLength(1);
  });

  it("classifies a protected wallet agent for attention and still recovers the next candidate (#966)", async () => {
    const protectedLifecycle = crypto.randomUUID();
    const protectedAgent = `protected-wallet-${Date.now()}`;
    const ordinaryLifecycle = crypto.randomUUID();
    const ordinaryAgent = `ordinary-wallet-${Date.now()}`;
    const vault = getConfiguredVault();
    for (const [lifecycleId, walletAgentId, age] of [
      [protectedLifecycle, protectedAgent, 120_000],
      [ordinaryLifecycle, ordinaryAgent, 60_000],
    ] as const) {
      await getDb()
        .insert(digitalAssetAccountWalletLifecycles)
        .values({
          id: lifecycleId,
          tenantId: TENANT_ID,
          accountId: `account-${walletAgentId}`,
          walletAgentId,
          chainFamily: "evm",
          state: "staging",
          ownerToken: crypto.randomUUID(),
          leaseExpiresAt: new Date(Date.now() - age),
        });
      await vault.createAgent(
        TENANT_ID,
        walletAgentId,
        walletAgentId,
        `account-provision:${lifecycleId}`,
        "evm",
      );
    }
    await getDb()
      .update(agents)
      .set({
        isProtected: true,
        protectedConfig: {
          version: 1,
          pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
          officerUserIds: [crypto.randomUUID()],
          requiredApprovals: 1,
          reviewDigestPolicy: "required",
        },
      })
      .where(and(eq(agents.tenantId, TENANT_ID), eq(agents.id, protectedAgent)));

    const result = await recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID);
    expect(result).toMatchObject({ attention: 1, retired: 1 });
    const surviving = await getDb()
      .select({ id: agents.id })
      .from(agents)
      .where(and(eq(agents.tenantId, TENANT_ID), eq(agents.id, protectedAgent)));
    expect(surviving).toHaveLength(1);
    expect(
      await getDb()
        .select({ id: agents.id })
        .from(agents)
        .where(and(eq(agents.tenantId, TENANT_ID), eq(agents.id, ordinaryAgent))),
    ).toHaveLength(0);
    const states = await getDb()
      .select({
        id: digitalAssetAccountWalletLifecycles.id,
        state: digitalAssetAccountWalletLifecycles.state,
        leaseExpiresAt: digitalAssetAccountWalletLifecycles.leaseExpiresAt,
      })
      .from(digitalAssetAccountWalletLifecycles)
      .where(
        inArray(digitalAssetAccountWalletLifecycles.id, [protectedLifecycle, ordinaryLifecycle]),
      );
    const byId = new Map(states.map((row) => [row.id, row]));
    expect(byId.get(ordinaryLifecycle)?.state).toBe("retired");
    expect(byId.get(protectedLifecycle)?.state).toBe("recoverable");
    // Backoff: the protected lifecycle is not immediately reclaimable.
    expect(byId.get(protectedLifecycle)!.leaseExpiresAt.getTime()).toBeGreaterThan(Date.now());
  });

  it("commits each candidate in its own tenant job transaction through the real job boundary (#966)", async () => {
    const vault = getConfiguredVault();
    const seeded: Array<{ lifecycleId: string; walletAgentId: string }> = [];
    for (const age of [180_000, 120_000, 60_000]) {
      const lifecycleId = crypto.randomUUID();
      const walletAgentId = `per-candidate-${age}-${Date.now()}`;
      seeded.push({ lifecycleId, walletAgentId });
      await getDb()
        .insert(digitalAssetAccountWalletLifecycles)
        .values({
          id: lifecycleId,
          tenantId: TENANT_ID,
          accountId: `account-${walletAgentId}`,
          walletAgentId,
          chainFamily: "evm",
          state: "staging",
          ownerToken: crypto.randomUUID(),
          leaseExpiresAt: new Date(Date.now() - age),
        });
      await vault.createAgent(
        TENANT_ID,
        walletAgentId,
        walletAgentId,
        `account-provision:${lifecycleId}`,
        "evm",
      );
    }
    // The middle candidate cannot be retired: its authority no longer matches
    // and its retirement throws inside its own transaction.
    const jobModule = await import("../services/tenant-job");
    const realJob = jobModule.runInternalJobForTenant;
    const scopes: object[] = [];
    let failNext = false;
    const job = spyOn(jobModule, "runInternalJobForTenant").mockImplementation(((
      tenantId: string,
      name: string,
      callback: () => Promise<unknown>,
    ) =>
      realJob(tenantId, name, async () => {
        // The REAL job boundary is active here: one tenant transaction scope
        // per call. Record its identity to prove the candidates do not share.
        const scope = currentTenantTransactionScope();
        expect(scope).toBeDefined();
        scopes.push(scope as object);
        const value = await callback();
        if (scopes.length === 3 && !failNext) {
          failNext = true;
          // Second candidate: fail after its writes so its unit rolls back.
          throw new Error("injected candidate failure");
        }
        return value;
      })) as typeof jobModule.runInternalJobForTenant);
    let result: Awaited<ReturnType<typeof recoverStaleAccountWalletLifecyclesForTenant>>;
    try {
      result = await recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID);
    } finally {
      job.mockRestore();
    }
    // One listing transaction plus one per candidate, all distinct.
    expect(scopes).toHaveLength(4);
    expect(new Set(scopes).size).toBe(4);
    // The failed candidate rolled back alone; the others committed.
    expect(result).toMatchObject({ processed: 2, retired: 2, remaining: true });
    const states = await getDb()
      .select({
        id: digitalAssetAccountWalletLifecycles.id,
        state: digitalAssetAccountWalletLifecycles.state,
      })
      .from(digitalAssetAccountWalletLifecycles)
      .where(
        inArray(
          digitalAssetAccountWalletLifecycles.id,
          seeded.map((row) => row.lifecycleId),
        ),
      );
    const byId = new Map(states.map((row) => [row.id, row.state]));
    expect(byId.get(seeded[0].lifecycleId)).toBe("retired");
    expect(byId.get(seeded[1].lifecycleId)).toBe("staging");
    expect(byId.get(seeded[2].lifecycleId)).toBe("retired");
    const remainingAgents = await getDb()
      .select({ id: agents.id })
      .from(agents)
      .where(
        inArray(
          agents.id,
          seeded.map((row) => row.walletAgentId),
        ),
      );
    expect(remainingAgents.map((row) => row.id)).toEqual([seeded[1].walletAgentId]);
    // The next sweep picks the rolled-back candidate up again.
    const second = await recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID);
    expect(second).toMatchObject({ retired: 1 });
  });

  it("rejects the old shape: two candidates in ONE tenant job transaction violate the lock order (#966)", async () => {
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const { lockAgentAuthorities, withOrderedAuditedTransaction, LockOrderViolation } =
      await import("@stwd/db");
    const candidate = (agentId: string) =>
      withOrderedAuditedTransaction(TENANT_ID, async (tx, append) => {
        await lockAgentAuthorities(tx as never, TENANT_ID, [agentId]);
        await append({
          tenantId: TENANT_ID,
          actorType: "system",
          actorId: "account-wallet-lifecycle-recovery",
          action: "account.wallet_provision.retire",
          resourceType: "wallet",
          resourceId: agentId,
          metadata: {},
        });
      });
    await expect(
      runInternalJobForTenant(TENANT_ID, "account-wallet-lifecycle-recovery", async () => {
        await candidate("old-shape-a");
        await candidate("old-shape-b");
      }),
    ).rejects.toBeInstanceOf(LockOrderViolation);
  });

  it("persists a failed inline retirement for the autonomous recovery consumer", async () => {
    const lifecycleId = crypto.randomUUID();
    const ownerToken = crypto.randomUUID();
    const walletAgentId = `failed-retirement-${Date.now()}`;
    await getDb()
      .insert(digitalAssetAccountWalletLifecycles)
      .values({
        id: lifecycleId,
        tenantId: TENANT_ID,
        accountId: "failed-retirement-account",
        walletAgentId,
        chainFamily: "evm",
        state: "provisioned",
        ownerToken,
        leaseExpiresAt: new Date(Date.now() + 60_000),
      });
    await getConfiguredVault().createAgent(
      TENANT_ID,
      walletAgentId,
      "Failed retirement",
      `account-provision:${lifecycleId}`,
      "evm",
    );

    process.env.STEWARD_AUDIT_HMAC_KEY = "too-short";
    __resetAuditHmacKeyCacheForTests();
    await retireStagedAccountWallets([
      { lifecycleId, ownerToken, tenantId: TENANT_ID, accountId: "failed", walletAgentId },
    ]);
    process.env.STEWARD_AUDIT_HMAC_KEY = AUDIT_KEY;
    __resetAuditHmacKeyCacheForTests();

    const [recoverable] = await getDb()
      .select({
        state: digitalAssetAccountWalletLifecycles.state,
        leaseExpiresAt: digitalAssetAccountWalletLifecycles.leaseExpiresAt,
      })
      .from(digitalAssetAccountWalletLifecycles)
      .where(eq(digitalAssetAccountWalletLifecycles.id, lifecycleId));
    expect(recoverable?.state).toBe("recoverable");
    expect(recoverable!.leaseExpiresAt.getTime()).toBeLessThanOrEqual(Date.now());

    const recovered = await recoverStaleAccountWalletLifecyclesForTenant(TENANT_ID);
    expect(recovered.retired).toBe(1);
    expect(
      await getDb()
        .select({ id: agents.id })
        .from(agents)
        .where(and(eq(agents.tenantId, TENANT_ID), eq(agents.id, walletAgentId))),
    ).toHaveLength(0);
  });
});
