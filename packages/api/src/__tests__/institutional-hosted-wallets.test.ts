import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import {
  __resetAuditHmacKeyCacheForTests,
  auditEvents,
  authenticators,
  getDb,
  tenantConfigs,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { provisionUserWallet, Vault } from "@stwd/vault";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import { getAddress } from "viem";
import { setWebAuthnStepUpVerifierForTests } from "../services/webauthn-step-up";
import {
  cleanupAgentBehaviorTestDatabase,
  setupAgentBehaviorTestDatabase,
} from "./agent-behavior-test-database";

const SUFFIX = crypto.randomUUID().slice(0, 8);
const USER_STD = crypto.randomUUID();
const USER_INST = crypto.randomUUID();
const PERSONAL_STD = `personal-${USER_STD}`;
const PERSONAL_INST = `personal-${USER_INST}`;
const CRED_STD = `cred-std-${SUFFIX}`;
const TARGET_A = getAddress("0x2222222222222222222222222222222222222222");
const TARGET_B = getAddress("0x3333333333333333333333333333333333333333");

const MUTATED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_ALLOW_KEY_EXPORT",
  "STEWARD_ALLOW_PRIVATE_KEY_EXPORT",
  "STEWARD_ALLOW_USER_PRIVATE_KEY_EXPORT",
  "STEWARD_ALLOW_PLAINTEXT_PRIVATE_KEY_EXPORT",
  "STEWARD_JWT_SECRET",
  "JWT_SECRET",
  "NODE_ENV",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((k) => [k, process.env[k]]));

let app: Hono;
let createSessionToken: typeof import("../routes/auth").createSessionToken;
let stdToken = "";
let instToken = "";
let vault: Vault;

beforeAll(async () => {
  process.env.STEWARD_MASTER_PASSWORD = "inst-hosted-api-master-password";
  process.env.STEWARD_AUDIT_HMAC_KEY = "inst-hosted-api-audit-hmac-key-with-enough-entropy";
  process.env.STEWARD_JWT_SECRET = "inst-hosted-api-jwt-secret-with-enough-entropy";
  process.env.JWT_SECRET = process.env.STEWARD_JWT_SECRET;
  process.env.STEWARD_ALLOW_KEY_EXPORT = "true";
  process.env.STEWARD_ALLOW_PRIVATE_KEY_EXPORT = "true";
  process.env.STEWARD_ALLOW_USER_PRIVATE_KEY_EXPORT = "true";
  process.env.STEWARD_ALLOW_PLAINTEXT_PRIVATE_KEY_EXPORT = "true";
  process.env.NODE_ENV = "test";
  __resetAuditHmacKeyCacheForTests();
  await setupAgentBehaviorTestDatabase();

  const db = getDb();
  const now = new Date();
  await db.transaction(async (tx) => {
    await tx
      .insert(users)
      .values([
        { id: USER_STD, email: `std-${SUFFIX}@example.test`, createdAt: now, updatedAt: now },
        { id: USER_INST, email: `inst-${SUFFIX}@example.test`, createdAt: now, updatedAt: now },
      ])
      .onConflictDoNothing();
    await tx
      .insert(tenants)
      .values([
        { id: PERSONAL_STD, name: "Personal Std", apiKeyHash: `hash-std-${SUFFIX}` },
        { id: PERSONAL_INST, name: "Personal Inst", apiKeyHash: `hash-inst-${SUFFIX}` },
      ])
      .onConflictDoNothing();
    await tx
      .insert(userTenants)
      .values([
        { userId: USER_STD, tenantId: PERSONAL_STD, role: "owner" },
        { userId: USER_INST, tenantId: PERSONAL_INST, role: "owner" },
      ])
      .onConflictDoNothing();
  });
  await db.insert(authenticators).values({
    userId: USER_STD,
    credentialId: CRED_STD,
    credentialPublicKey: "dGVzdC1wdWJrZXk",
    counter: 1,
    rpId: "localhost",
  });

  vault = new Vault({ masterPassword: process.env.STEWARD_MASTER_PASSWORD });
  await provisionUserWallet(vault, USER_STD, "Std User");
  await provisionUserWallet(vault, USER_INST, "Inst User", undefined, 0, {
    tier: "institutional-kms",
    allowLocalEnvelopeFallback: true,
  });

  const authMod = await import("../routes/auth");
  const userMod = await import("../routes/user");
  createSessionToken = authMod.createSessionToken;

  stdToken = await createSessionToken(`std-${SUFFIX}@example.test`, PERSONAL_STD, {
    userId: USER_STD,
    email: `std-${SUFFIX}@example.test`,
    mfaVerifiedAt: Date.now(),
    mfaMethod: "passkey",
  });
  instToken = await createSessionToken(`inst-${SUFFIX}@example.test`, PERSONAL_INST, {
    userId: USER_INST,
    email: `inst-${SUFFIX}@example.test`,
    mfaVerifiedAt: Date.now(),
    mfaMethod: "passkey",
  });

  app = new Hono();
  app.route("/user", userMod.userRoutes);
});

beforeEach(async () => {
  setWebAuthnStepUpVerifierForTests(async ({ response, expectedChallenge }) => {
    const r = response as { challenge?: string };
    return { verified: r.challenge === expectedChallenge, newCounter: 2 };
  });
  await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, PERSONAL_STD));
  await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, PERSONAL_INST));
});

afterAll(async () => {
  setWebAuthnStepUpVerifierForTests(null);
  const db = getDb();
  await db.delete(authenticators).where(eq(authenticators.userId, USER_STD));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, PERSONAL_STD));
  await db.delete(tenantConfigs).where(eq(tenantConfigs.tenantId, PERSONAL_INST));
  await cleanupAgentBehaviorTestDatabase(PERSONAL_STD);
  if (process.env.DATABASE_URL && process.env.STEWARD_PGLITE_MEMORY !== "true") {
    await cleanupAgentBehaviorTestDatabase(PERSONAL_INST);
    await db.delete(users).where(eq(users.id, USER_STD));
    await db.delete(users).where(eq(users.id, USER_INST));
  }
  for (const name of MUTATED_ENV) {
    const prev = originalEnv.get(name);
    if (prev === undefined) delete process.env[name];
    else process.env[name] = prev;
  }
});

describe("Institutional hosted wallet controls (step-up + key export)", () => {
  test("blocks private key export for non-exportable institutional wallet tier and writes blocked audit event", async () => {
    const res = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${instToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(res.status).toBe(403);
    const json = (await res.json()) as { ok: boolean; error: string };
    expect(json.ok).toBe(false);
    expect(json.error).toContain("non-exportable");

    const blockedEvents = await getDb()
      .select()
      .from(auditEvents)
      .where(
        and(
          eq(auditEvents.tenantId, PERSONAL_INST),
          eq(auditEvents.action, "user.wallet.private_key_export.blocked"),
        ),
      );
    expect(blockedEvents.length).toBeGreaterThan(0);
  });

  test("enforces tenant walletExportPolicy: deny blocks before decrypt, audited-step-up requires exact digest-bound token", async () => {
    // 1. walletExportPolicy: "deny"
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: PERSONAL_STD,
        featureFlags: { walletExportPolicy: "deny" },
      });

    const deniedRes = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(deniedRes.status).toBe(403);
    const deniedJson = (await deniedRes.json()) as { ok: boolean; error: string };
    expect(deniedJson.error).toContain("tenant wallet export policy");

    // 2. walletExportPolicy: "audited-step-up"
    await getDb()
      .update(tenantConfigs)
      .set({ featureFlags: { walletExportPolicy: "audited-step-up" } })
      .where(eq(tenantConfigs.tenantId, PERSONAL_STD));

    // Missing step-up token -> 403 with actionDigest
    const missingToken = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(missingToken.status).toBe(403);
    const missingJson = (await missingToken.json()) as {
      data?: { code: string; actionDigest: string };
    };
    expect(missingJson.data?.code).toBe("step_up_required");

    // Issue challenge for WRONG action (sign_transaction instead of wallet_export) -> rejected
    const wrongChalRes = await app.request("/user/me/wallet/step-up/challenge", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        action: "sign_transaction",
        chainId: 8453,
        target: TARGET_A,
        amount: "1000",
      }),
    });
    expect(wrongChalRes.status).toBe(200);
    const wrongChal = (await wrongChalRes.json()) as {
      data: { challengeId: string; challenge: string };
    };
    const wrongVerRes = await app.request("/user/me/wallet/step-up/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        challengeId: wrongChal.data.challengeId,
        response: { id: CRED_STD, challenge: wrongChal.data.challenge },
      }),
    });
    expect(wrongVerRes.status).toBe(200);
    const wrongVer = (await wrongVerRes.json()) as { data: { stepUpToken: string } };

    const mismatchExport = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "X-Steward-Step-Up-Token": wrongVer.data.stepUpToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(mismatchExport.status).toBe(403);
    const mismatchJson = (await mismatchExport.json()) as { data?: { code: string } };
    expect(mismatchJson.data?.code).toBe("step_up_digest_mismatch");

    // Issue challenge for exact wallet_export action -> verify -> export succeeds ONCE, replay fails
    const chalRes = await app.request("/user/me/wallet/step-up/challenge", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ action: "wallet_export" }),
    });
    expect(chalRes.status).toBe(200);
    const chal = (await chalRes.json()) as {
      data: { challengeId: string; challenge: string; actionDigest: string };
    };
    expect(chal.data.actionDigest).toBe(missingJson.data?.actionDigest);

    const verRes = await app.request("/user/me/wallet/step-up/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        challengeId: chal.data.challengeId,
        response: { id: CRED_STD, challenge: chal.data.challenge },
      }),
    });
    expect(verRes.status).toBe(200);
    const ver = (await verRes.json()) as { data: { stepUpToken: string } };

    // Challenge replay fails closed
    const chalReplay = await app.request("/user/me/wallet/step-up/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        challengeId: chal.data.challengeId,
        response: { id: CRED_STD, challenge: chal.data.challenge },
      }),
    });
    expect(chalReplay.status).toBe(401);

    // Export with valid step-up token succeeds
    const okExport = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "X-Steward-Step-Up-Token": ver.data.stepUpToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(okExport.status).toBe(200);

    // Token replay on second export fails closed
    const replayExport = await app.request("/user/me/wallet/export", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "X-Steward-Step-Up-Token": ver.data.stepUpToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ allowPlaintextPrivateKeyExport: true }),
    });
    expect(replayExport.status).toBe(403);
  });

  test("enforces digest-bound step-up threshold on /me/wallet/sign and rejects recipient tampering", async () => {
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: PERSONAL_STD,
        featureFlags: { stepUpValueThresholdWei: "100000000000000000" }, // 0.1 ETH
      });

    // High-value transfer without step-up token fails with 403 step_up_required
    const noToken = await app.request("/user/me/wallet/sign", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        to: TARGET_A,
        value: "200000000000000000",
        chainId: 8453,
        broadcast: false,
      }),
    });
    expect(noToken.status).toBe(403);
    const noTokenJson = (await noToken.json()) as { data?: { code: string } };
    expect(noTokenJson.data?.code).toBe("step_up_required");

    // Mint step-up token bound to TARGET_A, then attempt to sign to TARGET_B -> digest mismatch 403
    const chalRes = await app.request("/user/me/wallet/step-up/challenge", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        action: "sign_transaction",
        chainId: 8453,
        target: TARGET_A,
        amount: "200000000000000000",
      }),
    });
    const chal = (await chalRes.json()) as { data: { challengeId: string; challenge: string } };
    const verRes = await app.request("/user/me/wallet/step-up/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        Origin: "http://localhost:3200",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        challengeId: chal.data.challengeId,
        response: { id: CRED_STD, challenge: chal.data.challenge },
      }),
    });
    const ver = (await verRes.json()) as { data: { stepUpToken: string } };

    const tampered = await app.request("/user/me/wallet/sign", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stdToken}`,
        "X-Steward-Step-Up-Token": ver.data.stepUpToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        to: TARGET_B,
        value: "200000000000000000",
        chainId: 8453,
        broadcast: false,
      }),
    });
    expect(tampered.status).toBe(403);
    const tamperedJson = (await tampered.json()) as { data?: { code: string } };
    expect(tamperedJson.data?.code).toBe("step_up_digest_mismatch");
  });
});
