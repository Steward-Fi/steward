/**
 * Real-PostgreSQL proof that a Safe signature submission promotes only the
 * signature set it evaluated. Two real overlapping requests run through the
 * production router and transactions, each committing separately. Submission A
 * appends its signature and commits, then parks inside its live governance
 * check, outside every lock and transaction. Submission B then runs to
 * completion and commits its own append. An independent inspector connection
 * observes the committed rows. A then resumes, takes the advisory and row
 * locks, and must not promote the set that contains B's signature. Both
 * signatures stay committed.
 *
 * Cases: B breaks independence (nothing is promoted, and a re-check reports
 * the violation); B's own live check fails (only a later re-check over the
 * full set promotes); B's own live check succeeds (B promotes the full set
 * itself without a re-check, and A reports ready without a second audit).
 *
 * Excluded schedules: B arriving while A holds its promotion lock (B then
 * waits on the lock and evaluates the promoted row), a failing live check for
 * A (A returns its own pending snapshot with the RPC reason), and races with
 * cancel or refresh. Distinct backend sessions are not asserted.
 *
 * Requires a migrated real-Postgres DATABASE_URL. It fails without one.
 */
import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  auditEvents,
  closeDb,
  createPostgresClient,
  getDb,
  safeAccounts,
  safeProposals,
  tenants,
} from "@stwd/db";
import type { SafeReadClient } from "@stwd/vault";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import { getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { AppVariables } from "../services/context";

setDefaultTimeout(60_000);

const databaseUrl = process.env.DATABASE_URL;
if (
  !databaseUrl ||
  !/^postgres(?:ql)?:\/\//.test(databaseUrl) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Safe promotion race proof requires a real PostgreSQL DATABASE_URL");
}
process.env.STEWARD_AUDIT_HMAC_KEY ??= "safe-promotion-race-real-pg-audit-hmac-key-with-entropy";

const CHAIN_ID = 8453;
const SAFE_ADDRESS = getAddress("0x1111111111111111111111111111111111111411");
const TARGET_ADDRESS = getAddress("0x2222222222222222222222222222222222222222");
const TENANT = `safe-race-${crypto.randomUUID().slice(0, 12)}`;
const steward = privateKeyToAccount(
  "0x1111111111111111111111111111111111111111111111111111111111111111",
);
const hardware = privateKeyToAccount(
  "0x2222222222222222222222222222222222222222222222222222222222222222",
);
const recovery = privateKeyToAccount(
  "0x3333333333333333333333333333333333333333333333333333333333333333",
);
type Owner = typeof steward;

const inspector = createPostgresClient(databaseUrl, { max: 1 });
let routes: typeof import("../routes/safe");

function healthyClient(): SafeReadClient {
  return {
    async getChainId() {
      return CHAIN_ID;
    },
    async readContract(args) {
      switch (args.functionName) {
        case "getOwners":
          return [steward.address, hardware.address, recovery.address];
        case "getThreshold":
          return 2n;
        case "nonce":
          return 7n;
        case "VERSION":
          return "1.4.1";
        default:
          throw new Error(`unexpected readContract: ${args.functionName}`);
      }
    },
  };
}

function app() {
  const server = new Hono<{ Variables: AppVariables }>();
  server.use("*", async (c, next) => {
    c.set("tenantId", TENANT);
    c.set("authType", "session-jwt");
    c.set("tenantRole", "owner");
    c.set("userId", "safe-race-owner");
    c.set("sessionMfaVerifiedAt", Date.now());
    await next();
  });
  server.route("/safe", routes.safeRoutes);
  return server;
}

interface Json {
  ok: boolean;
  error?: string;
  data?: {
    status: string;
    signatures: { owner: string }[];
    readiness?: { ready: boolean; reason?: string; violations?: unknown[] };
  };
}

async function proposal() {
  // One Safe per tenant: each case starts from a fresh account.
  await getDb().delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT));
  routes.setSafeReadClientFactoryForTests(() => healthyClient());
  const server = app();
  const account = await server.request("/safe/accounts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chainId: CHAIN_ID,
      safeAddress: SAFE_ADDRESS,
      signerRoles: [
        { address: steward.address, custody: "steward", signerKind: "kms", roles: ["operator"] },
        {
          address: hardware.address,
          custody: "external",
          signerKind: "hardware",
          roles: ["officer"],
        },
        {
          address: recovery.address,
          custody: "external",
          signerKind: "hardware",
          roles: ["recovery"],
        },
      ].map((role, i) => ({ ...role, physicalSignerId: `device-${i}` })),
      policyConfig: {
        signerIndependence: {
          minExternalSigners: 1,
          disjointRoles: [["operator", "officer"]],
          requireDistinctPhysicalSigners: true,
        },
      },
    }),
  });
  expect(account.status).toBe(201);
  const { data: safe } = (await account.json()) as { data: { id: string } };
  const created = await server.request(`/safe/accounts/${safe.id}/proposals`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ to: TARGET_ADDRESS, value: "1", data: "0x", nonce: "7" }),
  });
  expect(created.status).toBe(201);
  const { data } = (await created.json()) as { data: { id: string; safeTxHash: Hex } };
  const path = `/safe/proposals/${data.id}`;
  const sign = async (owner: Owner, physicalSignerId?: string) => {
    const managed = owner === steward;
    const res = await server.request(`${path}/signatures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        owner: owner.address,
        kind: "eip712",
        signature: await owner.sign({ hash: data.safeTxHash }),
        source: managed ? "steward" : "external",
        signerKind: managed ? "kms" : "hardware",
        ...(physicalSignerId ? { physicalSignerId } : {}),
      }),
    });
    expect(res.status).toBe(200);
    return (await res.json()) as Json;
  };
  const recheck = () => server.request(`${path}/readiness`, { method: "POST" });
  return { id: data.id, sign, recheck };
}

async function stored(id: string) {
  const rows = await inspector<{ status: string; owners: string[] }[]>`
    select status, coalesce(
      (select array_agg(s->>'owner' order by o) from jsonb_array_elements(signatures)
        with ordinality as t(s, o)), '{}') as owners
    from safe_proposals where id = ${id}`;
  const [row] = rows;
  if (!row) throw new Error("proposal row missing");
  return row;
}

async function readyAudits(id: string) {
  const rows = await getDb()
    .select()
    .from(auditEvents)
    .where(and(eq(auditEvents.resourceId, id), eq(auditEvents.action, "safe_proposal.ready")));
  return rows.length;
}

/**
 * Starts submission A for `hardware`. Its first live read parks until
 * `release` is called. Every later live read uses `racerClient`.
 */
function parkedSubmission(
  sign: (owner: Owner) => Promise<Json>,
  racerClient: () => SafeReadClient | null,
) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let parked!: () => void;
  const reached = new Promise<void>((resolve) => {
    parked = resolve;
  });
  let first = true;
  routes.setSafeReadClientFactoryForTests(() => {
    if (!first) return racerClient();
    first = false;
    return {
      ...healthyClient(),
      async getChainId() {
        parked();
        await gate;
        return CHAIN_ID;
      },
    };
  });
  const result = sign(hardware);
  return { result, reached, release };
}

beforeAll(async () => {
  __resetAuditHmacKeyCacheForTests();
  delete process.env.STEWARD_PGLITE_MEMORY;
  routes = await import("../routes/safe");
  await getDb()
    .insert(tenants)
    .values({ id: TENANT, name: "Safe race", apiKeyHash: `hash-${TENANT}` });
});

afterAll(async () => {
  routes?.setSafeReadClientFactoryForTests(null);
  await getDb().delete(safeProposals).where(eq(safeProposals.tenantId, TENANT));
  await getDb().delete(safeAccounts).where(eq(safeAccounts.tenantId, TENANT));
  await inspector`delete from audit_events where tenant_id = ${TENANT}`;
  await inspector`delete from audit_chain_heads where tenant_id = ${TENANT}`;
  await getDb().delete(tenants).where(eq(tenants.id, TENANT));
  await inspector.end();
  await closeDb();
});

describe("Safe signature submission promotes only its evaluated set (real Postgres)", () => {
  test("a concurrent append that breaks independence is never promoted", async () => {
    const { id, sign, recheck } = await proposal();
    expect((await sign(steward)).data?.status).toBe("pending");
    const a = parkedSubmission(sign, () => healthyClient());
    await a.reached;
    // A's own append is committed and visible to an independent backend.
    expect(await stored(id)).toEqual({
      status: "pending",
      owners: [steward.address, hardware.address],
    });
    // B reuses the managed signer's device, so the three-signature set fails independence.
    const b = await sign(recovery, "device-0");
    expect(b.data).toMatchObject({
      status: "pending",
      readiness: { ready: false, reason: "signer_independence" },
    });
    a.release();
    const resumed = await a.result;
    expect(resumed.data).toMatchObject({
      status: "pending",
      readiness: { ready: false, reason: "signatures_changed" },
    });
    expect(resumed.data?.signatures.map((s) => s.owner)).toEqual([
      steward.address,
      hardware.address,
      recovery.address,
    ]);
    expect(await stored(id)).toEqual({
      status: "pending",
      owners: [steward.address, hardware.address, recovery.address],
    });
    expect(await readyAudits(id)).toBe(0);
    const later = await recheck();
    expect(later.status).toBe(200);
    expect(await later.json()).toMatchObject({
      data: { status: "pending", readiness: { ready: false, reason: "signer_independence" } },
    });
    expect((await stored(id)).status).toBe("pending");
  });

  test("an unevaluated concurrent append becomes ready only through a later re-check", async () => {
    const { id, sign, recheck } = await proposal();
    await sign(steward);
    // B's own live check fails, so no request has evaluated all three signatures.
    const a = parkedSubmission(sign, () => null);
    await a.reached;
    const b = await sign(recovery);
    expect(b.data).toMatchObject({
      status: "pending",
      readiness: { ready: false, reason: "rpc_unavailable" },
    });
    a.release();
    expect((await a.result).data).toMatchObject({
      status: "pending",
      readiness: { ready: false, reason: "signatures_changed" },
    });
    expect(await stored(id)).toMatchObject({ status: "pending" });
    expect(await readyAudits(id)).toBe(0);
    routes.setSafeReadClientFactoryForTests(() => healthyClient());
    const later = await recheck();
    expect(later.status).toBe(200);
    expect(await later.json()).toMatchObject({
      data: { status: "ready", readiness: { ready: true } },
    });
    expect(await stored(id)).toEqual({
      status: "ready",
      owners: [steward.address, hardware.address, recovery.address],
    });
    expect(await readyAudits(id)).toBe(1);
  });

  test("a concurrent append that was itself evaluated and promoted is reported, not re-promoted", async () => {
    const { id, sign } = await proposal();
    await sign(steward);
    const a = parkedSubmission(sign, () => healthyClient());
    await a.reached;
    const b = await sign(recovery);
    expect(b.data).toMatchObject({ status: "ready", readiness: { ready: true } });
    a.release();
    expect((await a.result).data).toMatchObject({ status: "ready", readiness: { ready: true } });
    expect(await stored(id)).toEqual({
      status: "ready",
      owners: [steward.address, hardware.address, recovery.address],
    });
    expect(await readyAudits(id)).toBe(1);
  });
});
