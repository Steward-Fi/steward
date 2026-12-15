/**
 * Real-route coverage for env-configurable user-wallet rate limits.
 *
 * Drives the REAL `GET /user/me/wallet/policies` handler (session JWT auth,
 * MFA step-up, personal-tenant check) against an in-memory PGlite database:
 *   1. with no wallet, the preview reflects STEWARD_USER_WALLET_MAX_TX_PER_*
 *      at request time (not module load) and invalid values fall back to 10/50,
 *   2. an existing wallet keeps its stored policy until the re-apply helper
 *      runs, then serves the new limits; the helper is dry-run by default and
 *      idempotent,
 *   3. the CLI wrapper refuses to run without an explicit tenant set.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { join } from "node:path";
import { agents, closeDb, getDb, policies, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { applyUserWalletDefaults, reapplyUserWalletRateLimit } from "@stwd/vault";
import { eq } from "drizzle-orm";

setDefaultTimeout(60000);

const NO_WALLET_USER = crypto.randomUUID();
const WALLET_USER = crypto.randomUUID();
const NO_WALLET_TENANT = `personal-${NO_WALLET_USER}`;
const WALLET_TENANT = `personal-${WALLET_USER}`;
const WALLET_AGENT = `user-wallet-${WALLET_USER}`;
const HOUR = "STEWARD_USER_WALLET_MAX_TX_PER_HOUR";
const DAY = "STEWARD_USER_WALLET_MAX_TX_PER_DAY";

const MUTATED_ENV = [
  "STEWARD_DB_MODE",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_AUDIT_HMAC_KEY",
  HOUR,
  DAY,
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

function setLimits(hour?: string, day?: string) {
  if (hour === undefined) delete process.env[HOUR];
  else process.env[HOUR] = hour;
  if (day === undefined) delete process.env[DAY];
  else process.env[DAY] = day;
}

type PolicyBody = {
  ok: boolean;
  error?: string;
  data?: Array<{ id: string; type: string; config: Record<string, unknown> }>;
};

describe("user-wallet rate limits (real /me/wallet/policies route)", () => {
  let userRoutes: typeof import("../routes/user").userRoutes;
  let createSessionToken: typeof import("../routes/auth").createSessionToken;

  beforeAll(async () => {
    process.env.STEWARD_DB_MODE = "pglite";
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "user-wallet-ratelimit-route-master-password";
    process.env.STEWARD_JWT_SECRET = "user-wallet-ratelimit-route-jwt-secret-32chars";
    process.env.STEWARD_AUDIT_HMAC_KEY = "user-wallet-ratelimit-route-audit-hmac-key-32chars";
    setLimits(undefined, undefined);

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    await getDb()
      .insert(users)
      .values([
        { id: NO_WALLET_USER, email: `nowallet-${NO_WALLET_USER}@example.test` },
        { id: WALLET_USER, email: `wallet-${WALLET_USER}@example.test` },
      ]);
    // Personal tenants must commit together with their single canonical owner.
    await getDb().transaction(async (tx) => {
      await tx.insert(tenants).values([
        { id: NO_WALLET_TENANT, name: "No Wallet", apiKeyHash: `hash-${NO_WALLET_TENANT}` },
        { id: WALLET_TENANT, name: "Wallet", apiKeyHash: `hash-${WALLET_TENANT}` },
      ]);
      await tx.insert(userTenants).values([
        { userId: NO_WALLET_USER, tenantId: NO_WALLET_TENANT, role: "owner" },
        { userId: WALLET_USER, tenantId: WALLET_TENANT, role: "owner" },
      ]);
    });
    await getDb()
      .insert(agents)
      .values({
        id: WALLET_AGENT,
        tenantId: WALLET_TENANT,
        name: "User Wallet",
        walletAddress: `0x${"1".repeat(40)}`,
        platformId: `user:${WALLET_USER}`,
      });
    // Provisioned under the default env: stored policy is 10/50.
    await applyUserWalletDefaults(WALLET_USER);

    ({ userRoutes } = await import("../routes/user"));
    ({ createSessionToken } = await import("../routes/auth"));
  });

  afterAll(async () => {
    await closeDb();
    for (const [name, value] of originalEnv) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  async function getPolicies(userId: string, tenantId: string, mfa = true) {
    const token = await createSessionToken(`${userId}@example.test`, tenantId, {
      userId,
      tenantId,
      ...(mfa ? { mfaVerifiedAt: Date.now(), mfaMethod: "totp" } : {}),
    });
    const res = await userRoutes.request("/me/wallet/policies", {
      headers: { Authorization: `Bearer ${token}` },
    });
    return { status: res.status, body: (await res.json()) as PolicyBody };
  }

  function rateLimit(body: PolicyBody) {
    return body.data?.find((p) => p.type === "rate-limit")?.config;
  }

  it("still requires a recent MFA step-up", async () => {
    const { status } = await getPolicies(NO_WALLET_USER, NO_WALLET_TENANT, false);
    expect(status).toBe(403);
  });

  it("preview defaults to 10/50 when env is unset", async () => {
    setLimits(undefined, undefined);
    const { status, body } = await getPolicies(NO_WALLET_USER, NO_WALLET_TENANT);
    expect(status).toBe(200);
    expect(rateLimit(body)).toEqual({ maxTxPerHour: 10, maxTxPerDay: 50 });
    expect(body.data?.find((p) => p.type === "spending-limit")).toBeDefined();
  });

  it("preview reflects env at request time, not module load", async () => {
    setLimits("25", "120");
    try {
      const { body } = await getPolicies(NO_WALLET_USER, NO_WALLET_TENANT);
      expect(rateLimit(body)).toEqual({ maxTxPerHour: 25, maxTxPerDay: 120 });
    } finally {
      setLimits(undefined, undefined);
    }
  });

  it("invalid env values fall back to the defaults", async () => {
    setLimits("0", "lots");
    try {
      const { body } = await getPolicies(NO_WALLET_USER, NO_WALLET_TENANT);
      expect(rateLimit(body)).toEqual({ maxTxPerHour: 10, maxTxPerDay: 50 });
    } finally {
      setLimits(undefined, undefined);
    }
  });

  it("an existing wallet keeps its stored policy until re-applied, then serves the new limits", async () => {
    setLimits("40", "300");
    try {
      const before = await getPolicies(WALLET_USER, WALLET_TENANT);
      expect(before.status).toBe(200);
      expect(rateLimit(before.body)).toEqual({ maxTxPerHour: 10, maxTxPerDay: 50 });

      const dry = await reapplyUserWalletRateLimit({ tenantIds: [WALLET_TENANT] });
      expect(dry).toMatchObject({ mode: "dry-run", scanned: 1, updated: 1, inserted: 0 });
      expect(rateLimit((await getPolicies(WALLET_USER, WALLET_TENANT)).body)).toEqual({
        maxTxPerHour: 10,
        maxTxPerDay: 50,
      });

      const applied = await reapplyUserWalletRateLimit({
        tenantIds: [WALLET_TENANT],
        apply: true,
      });
      expect(applied).toMatchObject({ mode: "apply", scanned: 1, updated: 1 });
      expect(rateLimit((await getPolicies(WALLET_USER, WALLET_TENANT)).body)).toEqual({
        maxTxPerHour: 40,
        maxTxPerDay: 300,
      });

      const again = await reapplyUserWalletRateLimit({
        tenantIds: [WALLET_TENANT],
        apply: true,
      });
      expect(again).toMatchObject({ scanned: 1, updated: 0, inserted: 0, unchanged: 1 });

      // Only the rate-limit row was touched.
      const spend = await getDb()
        .select()
        .from(policies)
        .where(eq(policies.id, `user-spend-limit-${WALLET_USER}`));
      expect(spend).toHaveLength(1);
    } finally {
      setLimits(undefined, undefined);
    }
  });

  it("the re-apply CLI refuses to run without --tenants", async () => {
    const script = join(import.meta.dir, "../../../vault/scripts/reapply-user-wallet-ratelimit.ts");
    const proc = Bun.spawn(["bun", script], {
      stdout: "pipe",
      stderr: "pipe",
      env: { ...process.env, DATABASE_URL: "postgres://unused.invalid:5432/none" },
    });
    const exitCode = await proc.exited;
    const stderr = await new Response(proc.stderr).text();
    expect(exitCode).toBe(1);
    expect(stderr).toContain("--tenants");
  });
});
