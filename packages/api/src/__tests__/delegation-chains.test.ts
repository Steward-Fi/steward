import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { closeDb, delegationGrants, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { DelegationError } from "@stwd/shared";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import { delegationRoutes } from "../routes/delegations";
import type { AppVariables } from "../services/context";
import { type DelegationActor, DelegationChainService } from "../services/delegation-chains";

setDefaultTimeout(120_000);
process.env.STEWARD_AUDIT_HMAC_KEY ??=
  "delegation-chains-test-audit-hmac-key-with-adequate-entropy";

const service = new DelegationChainService();
const TENANT = "tenant-deleg";
const FOREIGN = "tenant-deleg-foreign";
const admin: DelegationActor = { tenantId: TENANT, actorType: "api-key", actorId: "api-key" };
const scope = { operations: ["sign", "transfer"], resources: ["wallet:a", "wallet:b"] };
const future = () => new Date(Date.now() + 3_600_000).toISOString();
// Children must expire no later than their parent; parents use future().
const sooner = () => new Date(Date.now() + 1_800_000).toISOString();

async function expectCode(promise: Promise<unknown>, expected: string) {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(DelegationError);
    expect((error as DelegationError).code).toBe(expected);
    return;
  }
  throw new Error(`expected DelegationError ${expected}`);
}

async function root(overrides: Record<string, unknown> = {}) {
  return service.createDelegationGrant(admin, {
    granteeId: "agent-root",
    resourceScope: scope,
    budgetLimitAtomic: "100",
    canDelegate: true,
    maxDepth: 3,
    expiresAt: future(),
    ...overrides,
  });
}

async function childOf(parentGrantId: string, overrides: Record<string, unknown> = {}) {
  return service.createDelegationGrant(admin, {
    parentGrantId,
    granteeId: "agent-child",
    resourceScope: { operations: ["sign"], resources: ["wallet:a"] },
    budgetLimitAtomic: "80",
    canDelegate: true,
    maxDepth: 3,
    // expiresAt omitted: inherits the parent expiry.
    ...overrides,
  });
}

async function grantRow(id: string) {
  const [row] = await getDb()
    .select()
    .from(delegationGrants)
    .where(and(eq(delegationGrants.tenantId, TENANT), eq(delegationGrants.id, id)));
  return row;
}

describe("delegation chains", () => {
  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
    await getDb()
      .insert(tenants)
      .values([
        { id: TENANT, name: "Deleg", apiKeyHash: "deleg-hash" },
        { id: FOREIGN, name: "Foreign", apiKeyHash: "foreign-hash" },
      ]);
  });

  afterAll(async () => {
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
  });

  test("creates root and attenuated child grants with chain metadata", async () => {
    const r = await root();
    expect(r.rootGrantId).toBe(r.id);
    expect(r.depth).toBe(0);
    const c = await childOf(r.id);
    expect(c.parentGrantId).toBe(r.id);
    expect(c.rootGrantId).toBe(r.id);
    expect(c.depth).toBe(1);
  });

  test("rejects widening children (operations, budget, expiry, depth, canDelegate)", async () => {
    const r = await root();
    await expectCode(
      childOf(r.id, { resourceScope: { operations: ["admin"], resources: ["wallet:a"] } }),
      "scope_widened",
    );
    await expectCode(childOf(r.id, { budgetLimitAtomic: "101" }), "budget_widened");
    await expectCode(childOf(r.id, { budgetLimitAtomic: null }), "budget_widened");
    await expectCode(
      childOf(r.id, { expiresAt: new Date(Date.now() + 86_400_000).toISOString() }),
      "expiry_widened",
    );
    await expectCode(childOf(r.id, { maxDepth: 4 }), "depth_widened");
    const sealed = await root({ canDelegate: false });
    await expectCode(childOf(sealed.id), "delegation_forbidden");
  });

  test("enforces the max-depth bound along a chain", async () => {
    const r = await root({ maxDepth: 2 });
    const c1 = await childOf(r.id, { maxDepth: 2 });
    const c2 = await childOf(c1.id, { maxDepth: 2, canDelegate: false });
    expect(c2.depth).toBe(2);
    await expectCode(childOf(c2.id, { maxDepth: 2 }), "delegation_forbidden");
  });

  test("approval obligations are the union over all ancestors", async () => {
    const r = await root({ approvalRequired: true, approvalQuorum: 2 });
    const c = await childOf(r.id, { approvalRequired: false, approvalQuorum: 0 });
    const effective = await service.resolveEffectiveDelegation(TENANT, c.id);
    expect(effective.approvalRequired).toBe(true);
    expect(effective.approvalQuorum).toBeGreaterThanOrEqual(2);
    expect(effective.chain).toEqual([c.id, r.id]);
  });

  test("sibling sub-grants cannot jointly exceed the shared parent budget", async () => {
    const parent = await root({ budgetLimitAtomic: "100" });
    const siblingA = await childOf(parent.id, { budgetLimitAtomic: "80" });
    const siblingB = await childOf(parent.id, { budgetLimitAtomic: "80" });
    const a = await service.reserveDelegationBudget(admin, siblingA.id, {
      amountAtomic: "60",
      executionRef: `sib-a-${crypto.randomUUID()}`,
    });
    expect(a.reservation.ancestorGrantIds).toEqual([parent.id]);
    await expectCode(
      service.reserveDelegationBudget(admin, siblingB.id, {
        amountAtomic: "50",
        executionRef: `sib-b50-${crypto.randomUUID()}`,
      }),
      "budget_exceeded",
    );
    const b = await service.reserveDelegationBudget(admin, siblingB.id, {
      amountAtomic: "40",
      executionRef: `sib-b40-${crypto.randomUUID()}`,
    });
    expect(b.replayed).toBe(false);
    expect((await grantRow(parent.id))?.budgetReservedAtomic).toBe("100");
    expect((await grantRow(siblingA.id))?.budgetReservedAtomic).toBe("60");
    expect((await grantRow(siblingB.id))?.budgetReservedAtomic).toBe("40");
  });

  test("concurrent sibling reservations never exceed the shared parent budget", async () => {
    const parent = await root({ budgetLimitAtomic: "100" });
    const siblings = await Promise.all([
      childOf(parent.id, { budgetLimitAtomic: "80" }),
      childOf(parent.id, { budgetLimitAtomic: "80" }),
    ]);
    const results = await Promise.allSettled(
      siblings.map((sibling, index) =>
        service.reserveDelegationBudget(admin, sibling.id, {
          amountAtomic: "60",
          executionRef: `race-${index}-${crypto.randomUUID()}`,
        }),
      ),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect((await grantRow(parent.id))?.budgetReservedAtomic).toBe("60");
  });

  test("reservation is idempotent on executionRef and settle/release move budget", async () => {
    const parent = await root({ budgetLimitAtomic: "100" });
    const kid = await childOf(parent.id, { budgetLimitAtomic: "100" });
    const ref = `idem-${crypto.randomUUID()}`;
    const first = await service.reserveDelegationBudget(admin, kid.id, {
      amountAtomic: "30",
      executionRef: ref,
    });
    const replay = await service.reserveDelegationBudget(admin, kid.id, {
      amountAtomic: "30",
      executionRef: ref,
    });
    expect(replay.replayed).toBe(true);
    expect(replay.reservation.id).toBe(first.reservation.id);
    await expectCode(
      service.reserveDelegationBudget(admin, kid.id, { amountAtomic: "31", executionRef: ref }),
      "conflict",
    );
    const settled = await service.settleDelegationBudget(admin, first.reservation.id);
    expect(settled.status).toBe("settled");
    expect((await grantRow(parent.id))?.budgetSpentAtomic).toBe("30");
    expect((await grantRow(parent.id))?.budgetReservedAtomic).toBe("0");
    await expectCode(service.releaseDelegationBudget(admin, first.reservation.id), "conflict");

    const second = await service.reserveDelegationBudget(admin, kid.id, {
      amountAtomic: "70",
      executionRef: `idem2-${crypto.randomUUID()}`,
    });
    await expectCode(
      service.reserveDelegationBudget(admin, kid.id, {
        amountAtomic: "1",
        executionRef: `idem3-${crypto.randomUUID()}`,
      }),
      "budget_exceeded",
    );
    await service.releaseDelegationBudget(admin, second.reservation.id);
    expect((await grantRow(parent.id))?.budgetReservedAtomic).toBe("0");
  });

  test("revoking an ancestor fails child revalidation and cascades to descendants", async () => {
    const r = await root();
    const mid = await childOf(r.id);
    const leaf = await childOf(mid.id, { budgetLimitAtomic: "50" });
    const held = await service.reserveDelegationBudget(admin, leaf.id, {
      amountAtomic: "20",
      executionRef: `revoke-${crypto.randomUUID()}`,
    });
    expect((await grantRow(r.id))?.budgetReservedAtomic).toBe("20");

    const result = await service.revokeDelegationGrant(admin, mid.id, "compromised");
    expect(result.revokedGrantIds).toEqual([mid.id, leaf.id].sort());
    expect(result.releasedReservationIds).toEqual([held.reservation.id]);
    expect((await grantRow(leaf.id))?.status).toBe("revoked");
    expect((await grantRow(r.id))?.status).toBe("active");
    expect((await grantRow(r.id))?.budgetReservedAtomic).toBe("0");

    await expectCode(service.resolveEffectiveDelegation(TENANT, leaf.id), "ancestor_revoked");
    await expectCode(
      service.reserveDelegationBudget(admin, leaf.id, {
        amountAtomic: "1",
        executionRef: `after-${crypto.randomUUID()}`,
      }),
      "ancestor_revoked",
    );
    await expectCode(childOf(leaf.id), "ancestor_revoked");
  });

  test("revoking the root immediately blocks a grandchild created earlier", async () => {
    const r = await root();
    const c = await childOf(r.id);
    const g = await childOf(c.id, { budgetLimitAtomic: "10" });
    await service.revokeDelegationGrant(admin, r.id);
    await expectCode(
      service.reserveDelegationBudget(admin, g.id, {
        amountAtomic: "1",
        executionRef: `root-${crypto.randomUUID()}`,
      }),
      "ancestor_revoked",
    );
  });

  test("expired ancestors fail revalidation at reservation time", async () => {
    const r = await root();
    const c = await childOf(r.id);
    await getDb()
      .update(delegationGrants)
      .set({ expiresAt: new Date(Date.now() - 1000) })
      .where(eq(delegationGrants.id, r.id));
    await expectCode(
      service.reserveDelegationBudget(admin, c.id, {
        amountAtomic: "1",
        executionRef: `exp-${crypto.randomUUID()}`,
      }),
      "ancestor_expired",
    );
  });

  test("grants are not visible across tenants", async () => {
    const r = await root();
    const foreignActor: DelegationActor = { ...admin, tenantId: FOREIGN };
    await expectCode(service.getDelegationGrant(FOREIGN, r.id), "not_found");
    await expectCode(
      service.createDelegationGrant(foreignActor, {
        parentGrantId: r.id,
        granteeId: "x",
        resourceScope: { operations: ["sign"], resources: [] },
        budgetLimitAtomic: "1",
        expiresAt: future(),
      }),
      "not_found",
    );
  });

  describe("routes", () => {
    function appFor(auth: Partial<AppVariables>) {
      const app = new Hono<{ Variables: AppVariables }>();
      app.use("*", async (c, next) => {
        c.set("tenantId", TENANT);
        for (const [key, value] of Object.entries(auth)) {
          c.set(key as keyof AppVariables, value as never);
        }
        await next();
      });
      app.route("/v2/delegations", delegationRoutes);
      return app;
    }
    const json = (body: unknown) => ({
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });

    test("tenant principal creates, reads, reserves, and revokes over HTTP", async () => {
      const app = appFor({ authType: "api-key" });
      const created = await app.request(
        "/v2/delegations",
        json({
          granteeId: "agent-http",
          resourceScope: scope,
          budgetLimitAtomic: "100",
          canDelegate: true,
          approvalRequired: true,
          approvalQuorum: 2,
          expiresAt: future(),
        }),
      );
      expect(created.status).toBe(201);
      const rootGrant = ((await created.json()) as { data: { id: string } }).data;
      const kid = await app.request(
        "/v2/delegations",
        json({
          parentGrantId: rootGrant.id,
          granteeId: "agent-http-kid",
          resourceScope: { operations: ["sign"], resources: ["wallet:a"] },
          budgetLimitAtomic: "50",
          expiresAt: sooner(),
        }),
      );
      expect(kid.status).toBe(201);
      const kidGrant = ((await kid.json()) as { data: { id: string } }).data;
      const detail = await app.request(`/v2/delegations/${kidGrant.id}`);
      const detailBody = (await detail.json()) as {
        data: { effective: { approvalQuorum: number }; valid: boolean };
      };
      expect(detailBody.data.valid).toBe(true);
      expect(detailBody.data.effective.approvalQuorum).toBe(2);
      const over = await app.request(
        `/v2/delegations/${kidGrant.id}/reserve`,
        json({ amountAtomic: "51", executionRef: `http-${crypto.randomUUID()}` }),
      );
      expect(over.status).toBe(409);
      const ok = await app.request(
        `/v2/delegations/${kidGrant.id}/reserve`,
        json({ amountAtomic: "10", executionRef: `http-${crypto.randomUUID()}` }),
      );
      expect(ok.status).toBe(201);
      const reservation = ((await ok.json()) as { data: { id: string } }).data;
      const released = await app.request(
        `/v2/delegations/reservations/${reservation.id}/release`,
        json({}),
      );
      expect(released.status).toBe(200);
      const revoke = await app.request(`/v2/delegations/${rootGrant.id}/revoke`, json({}));
      expect(revoke.status).toBe(200);
      const after = await app.request(`/v2/delegations/${kidGrant.id}`);
      const afterBody = (await after.json()) as { data: { valid: boolean; invalidReason: string } };
      expect(afterBody.data.valid).toBe(false);
      expect(afterBody.data.invalidReason).toBe("ancestor_revoked");
      const list = await app.request(`/v2/delegations?parentGrantId=${rootGrant.id}`);
      expect(((await list.json()) as { data: unknown[] }).data).toHaveLength(1);
    });

    test("agents cannot mint roots or touch grants they do not hold", async () => {
      const r = await root();
      const agentApp = appFor({ authType: "agent-token", agentScope: "agent-stranger" });
      const mint = await agentApp.request(
        "/v2/delegations",
        json({ granteeId: "agent-stranger", resourceScope: scope, expiresAt: future() }),
      );
      expect(mint.status).toBe(403);
      const peek = await agentApp.request(`/v2/delegations/${r.id}`);
      expect(peek.status).toBe(404);
      const reserve = await agentApp.request(
        `/v2/delegations/${r.id}/reserve`,
        json({ amountAtomic: "1", executionRef: `agent-${crypto.randomUUID()}` }),
      );
      expect(reserve.status).toBe(404);

      const holder = appFor({ authType: "agent-token", agentScope: "agent-root" });
      const sub = await holder.request(
        "/v2/delegations",
        json({
          parentGrantId: r.id,
          granteeId: "agent-sub",
          resourceScope: { operations: ["sign"], resources: ["wallet:a"] },
          budgetLimitAtomic: "5",
          expiresAt: sooner(),
        }),
      );
      expect(sub.status).toBe(201);
    });

    test("an agent whose id collides with a non-agent grantor cannot revoke its grants", async () => {
      // Grants issued by the API key carry grantorId "api-key". An agent that
      // somehow holds that id (created before the reserved-id rule, or seeded
      // directly) must not inherit the direct-issuer revoke shortcut.
      const apiKeyRoot = await root();
      expect(apiKeyRoot.grantorId).toBe("api-key");
      expect(apiKeyRoot.grantorType).toBe("api-key");
      const apiKeyChild = await childOf(apiKeyRoot.id);
      const imposter = appFor({ authType: "agent-token", agentScope: "api-key" });
      for (const id of [apiKeyRoot.id, apiKeyChild.id]) {
        const res = await imposter.request(`/v2/delegations/${id}/revoke`, json({}));
        expect(res.status).toBe(404);
        expect((await grantRow(id))?.status).toBe("active");
      }

      // Same collision with a user id: the grantor is typed "user".
      const userId = crypto.randomUUID();
      const owner: DelegationActor = { tenantId: TENANT, actorType: "user", actorId: userId };
      const userRoot = await service.createDelegationGrant(owner, {
        granteeId: "agent-root",
        resourceScope: scope,
        expiresAt: future(),
      });
      expect(userRoot.grantorType).toBe("user");
      const userImposter = appFor({ authType: "agent-token", agentScope: userId });
      const res = await userImposter.request(`/v2/delegations/${userRoot.id}/revoke`, json({}));
      expect(res.status).toBe(404);
      expect((await grantRow(userRoot.id))?.status).toBe("active");
    });

    test("an agent revokes a child it issued, including a legacy untyped one", async () => {
      const r = await root();
      const holder = appFor({ authType: "agent-token", agentScope: "agent-root" });
      const issue = async () => {
        const res = await holder.request(
          "/v2/delegations",
          json({
            parentGrantId: r.id,
            granteeId: "agent-sub",
            resourceScope: { operations: ["sign"], resources: ["wallet:a"] },
            budgetLimitAtomic: "5",
            expiresAt: sooner(),
          }),
        );
        expect(res.status).toBe(201);
        return ((await res.json()) as { data: { id: string; grantorType: string } }).data;
      };
      const issued = await issue();
      expect(issued.grantorType).toBe("agent");
      const revoked = await holder.request(`/v2/delegations/${issued.id}/revoke`, json({}));
      expect(revoked.status).toBe(200);
      expect((await grantRow(issued.id))?.status).toBe("revoked");

      // A row the 0132 backfill could not prove agent-issued is typed "user".
      // The issuer still revokes it through the ancestor walk (it holds the
      // parent); the direct-issuer shortcut alone no longer applies.
      const legacy = await issue();
      await getDb()
        .update(delegationGrants)
        .set({ grantorType: "user" })
        .where(and(eq(delegationGrants.tenantId, TENANT), eq(delegationGrants.id, legacy.id)));
      const legacyRevoked = await holder.request(`/v2/delegations/${legacy.id}/revoke`, json({}));
      expect(legacyRevoked.status).toBe(200);

      // The grantee of the child, which never held an ancestor, cannot.
      const third = await issue();
      const grantee = appFor({ authType: "agent-token", agentScope: "agent-sub" });
      const denied = await grantee.request(`/v2/delegations/${third.id}/revoke`, json({}));
      expect(denied.status).toBe(404);
      expect((await grantRow(third.id))?.status).toBe("active");
    });

    test("member sessions are rejected", async () => {
      const app = appFor({
        authType: "session-jwt",
        userId: crypto.randomUUID(),
        tenantRole: "member",
      });
      expect((await app.request("/v2/delegations")).status).toBe(403);
    });
  });
});
