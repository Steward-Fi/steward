import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  mock,
  spyOn,
} from "bun:test";
import { generateTotp, hashSha256Hex, verifyTotp } from "@stwd/auth";
import { closeDb, getDb, tenants, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { createLocalJWKSet, exportPKCS8, generateKeyPair, jwtVerify } from "jose";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { identityDiscoveryRoutes } from "../routes/discovery";

type WebhookDispatch = {
  tenantId: string;
  agentId: string;
  type: string;
  data: Record<string, unknown>;
};

const webhookDispatches: WebhookDispatch[] = [];

mock.module("../services/webhook-dispatch", () => ({
  dispatchWebhook: mock(
    (tenantId: string, agentId: string, type: string, data: Record<string, unknown>) => {
      webhookDispatches.push({ tenantId, agentId, type, data });
    },
  ),
}));

// Env must be set before the route module is imported (it reads secrets at
// module load). Shaw's hardening default-denies missing audit/jwt secrets, so
// these have to exist up front, not in beforeAll.
process.env.NODE_ENV = "test";
process.env.SMS_PROVIDER = "mock";
// SIWE messages below are signed for steward.fi; bind it explicitly (there is
// no hosted-domain fallback for the default SIWE domain).
process.env.APP_URL = "https://steward.fi";
process.env.STEWARD_MASTER_PASSWORD = "mfa-sms-test-master-password";
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_JWT_SECRET =
  process.env.STEWARD_JWT_SECRET ?? "mfa-sms-test-jwt-secret-with-enough-entropy-32b";
process.env.STEWARD_AUDIT_HMAC_KEY =
  process.env.STEWARD_AUDIT_HMAC_KEY ?? "mfa-sms-test-audit-hmac-key-with-enough-entropy-32b";

const { authRoutes, verifySessionToken, _getAuthMfaBackendForTests, clearSmsVerifyFailures } =
  await import("../routes/auth");

beforeAll(async () => {
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
});

afterAll(async () => {
  await closeDb();
});

async function fetchSiweNonce(): Promise<string> {
  const nonceRes = await authRoutes.request("/nonce", {
    headers: { Origin: "https://steward.fi" },
  });
  expect(nonceRes.status).toBe(200);
  const nonceJson = (await nonceRes.json()) as { nonce: string };
  return nonceJson.nonce;
}

function buildSiweMessage(address: string, nonce: string): string {
  return [
    "steward.fi wants you to sign in with your Ethereum account:",
    address,
    "",
    "Sign in to Steward",
    "",
    "URI: https://steward.fi",
    "Version: 1",
    "Chain ID: 1",
    `Nonce: ${nonce}`,
    `Issued At: ${new Date().toISOString()}`,
  ].join("\n");
}

describe("SMS OTP auth and TOTP MFA routes", () => {
  beforeEach(() => {
    webhookDispatches.length = 0;
  });

  const signingEnv = ["PRIVATE_KEY", "ALG", "KID", "ISSUER", "AUDIENCE"].map(
    (key) => `STEWARD_IDENTITY_JWT_${key}`,
  );
  const originalSigningEnv = signingEnv.map((key) => process.env[key]);
  afterEach(() => {
    signingEnv.forEach((key, i) => {
      const value = originalSigningEnv[i];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    });
  });

  it("dispatches webhooks for TOTP MFA enable and disable", async () => {
    const phone = "+14155550777";

    const sendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(sendRes.status).toBe(200);
    const inboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const inbox = (await inboxRes.json()) as { code: string };
    const verifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: inbox.code }),
    });
    expect(verifyRes.status).toBe(200);
    const auth = (await verifyRes.json()) as { token: string; user: { id: string } };

    const enrollRes = await authRoutes.request("/mfa/totp/enroll", {
      method: "POST",
      headers: { Authorization: `Bearer ${auth.token}` },
    });
    expect(enrollRes.status).toBe(200);
    const enrollment = (await enrollRes.json()) as { secret: string };
    webhookDispatches.length = 0;

    const code = await generateTotp(enrollment.secret);
    const invalidCode = code === "000000" ? "000001" : "000000";
    const invalidVerifyRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: invalidCode }),
    });
    expect(invalidVerifyRes.status).toBe(401);
    expect(webhookDispatches).toHaveLength(0);

    const verifyMfaRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code }),
    });
    expect(verifyMfaRes.status).toBe(200);
    const verifyMfa = (await verifyMfaRes.json()) as { recoveryCodes: string[] };
    expect(webhookDispatches).toEqual([
      expect.objectContaining({
        agentId: auth.user.id,
        type: "mfa.enabled",
        data: {
          userId: auth.user.id,
          factor: "totp",
          recoveryCodesIssued: 10,
        },
      }),
      expect.objectContaining({
        agentId: auth.user.id,
        type: "wallet.recovery_setup",
        data: {
          userId: auth.user.id,
          source: "totp_enable",
          recoveryCodesIssued: 10,
        },
      }),
    ]);

    const secondSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(secondSendRes.status).toBe(200);
    const secondInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const secondInbox = (await secondInboxRes.json()) as { code: string };
    const secondVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: secondInbox.code }),
    });
    expect(secondVerifyRes.status).toBe(200);
    const mfaRequired = (await secondVerifyRes.json()) as { mfa: { challengeId: string } };
    await Bun.sleep(1100);
    const completeRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        recoveryCode: verifyMfa.recoveryCodes[0],
      }),
    });
    expect(completeRes.status).toBe(200);
    const freshToken = ((await completeRes.json()) as { token: string }).token;
    webhookDispatches.splice(2);

    delete process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY;
    const recoveryStepUpRes = await authRoutes.request("/mfa/totp/step-up", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${freshToken!}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ recoveryCode: verifyMfa.recoveryCodes[1] }),
    });
    expect(recoveryStepUpRes.status).toBe(200);
    const recoveryStepUp = (await recoveryStepUpRes.json()) as { token: string };
    expect(recoveryStepUp).not.toHaveProperty("identityToken");
    expect(await verifySessionToken(recoveryStepUp.token)).toMatchObject({
      userId: auth.user.id,
      mfaMethod: "recovery_code",
    });

    const invalidUnenrollRes = await authRoutes.request("/mfa/totp/unenroll", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${freshToken!}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        code: await generateTotp(enrollment.secret, { time: Date.now() + 10 * 30_000 }),
      }),
    });
    expect(invalidUnenrollRes.status).toBe(401);
    expect(webhookDispatches).toHaveLength(2);

    const originalNow = Date.now;
    const unenrollTime = originalNow() + 360_000;
    const unenrollCode = await generateTotp(enrollment.secret, { time: unenrollTime });
    Date.now = () => unenrollTime;
    try {
      const unenrollRes = await authRoutes.request("/mfa/totp/unenroll", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${freshToken!}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: unenrollCode }),
      });
      expect(unenrollRes.status).toBe(200);
    } finally {
      Date.now = originalNow;
    }
    expect(webhookDispatches).toEqual([
      expect.objectContaining({ type: "mfa.enabled" }),
      expect.objectContaining({ type: "wallet.recovery_setup" }),
      expect.objectContaining({
        agentId: auth.user.id,
        type: "mfa.disabled",
        data: {
          userId: auth.user.id,
          factor: "totp",
        },
      }),
    ]);
  });

  it("signs in with SMS OTP and manages TOTP enrollment", async () => {
    const phone = "+14155550123";

    const sendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(sendRes.status).toBe(200);

    const inboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    expect(inboxRes.status).toBe(200);
    const inbox = (await inboxRes.json()) as { code: string };
    expect(inbox.code).toMatch(/^\d{6}$/);

    const verifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: inbox.code }),
    });
    expect(verifyRes.status).toBe(200);
    const auth = (await verifyRes.json()) as {
      token: string;
      refreshToken: string;
      user: { id: string };
    };
    expect(auth.refreshToken).toBeTruthy();
    expect(await verifySessionToken(auth.token)).toMatchObject({ userId: auth.user.id });

    const { privateKey } = await generateKeyPair("RS256", { extractable: true });
    Object.assign(process.env, {
      STEWARD_IDENTITY_JWT_PRIVATE_KEY: await exportPKCS8(privateKey),
      STEWARD_IDENTITY_JWT_ALG: "RS256",
      STEWARD_IDENTITY_JWT_KID: "step-up",
      STEWARD_IDENTITY_JWT_ISSUER: "https://api.example.test",
      STEWARD_IDENTITY_JWT_AUDIENCE: "steward-identity",
    });
    const jwks = await identityDiscoveryRoutes.request(
      "https://api.example.test/.well-known/jwks.json",
    );
    expect(jwks.status).toBe(200);
    const keys = createLocalJWKSet((await jwks.json()) as Parameters<typeof createLocalJWKSet>[0]);
    const tenantId = (await verifySessionToken(auth.token))?.tenantId;
    const verifyIdentity = async (token: string, expectedTenant = tenantId) => {
      const { protectedHeader, payload } = await jwtVerify(token, keys, {
        algorithms: ["RS256"],
        issuer: `https://api.example.test/tenants/${expectedTenant}`,
        audience: "steward-identity",
        subject: auth.user.id,
      });
      expect(protectedHeader.kid).toBe("step-up");
      expect(payload).toMatchObject({
        typ: "identity",
        tenantId: expectedTenant,
        iat: expect.any(Number),
        exp: expect.any(Number),
      });
      return payload;
    };
    const exchange = async (token: string, expectedTenant = tenantId) => {
      const res = await authRoutes.request("/identity-token", {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(res.status).toBe(200);
      return verifyIdentity(((await res.json()) as { token: string }).token, expectedTenant);
    };
    const initial = await exchange(auth.token);
    expect(initial).not.toHaveProperty("mfaVerifiedAt");
    expect(initial).not.toHaveProperty("amr");

    const enrollRes = await authRoutes.request("/mfa/totp/enroll", {
      method: "POST",
      headers: { Authorization: `Bearer ${auth.token}` },
    });
    expect(enrollRes.status).toBe(200);
    const enrollment = (await enrollRes.json()) as { secret: string; otpauthUri: string };
    expect(enrollment.otpauthUri).toContain("otpauth://totp/");

    const code = await generateTotp(enrollment.secret);
    const mfaVerifyRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code }),
    });
    expect(mfaVerifyRes.status).toBe(200);
    const mfaVerify = (await mfaVerifyRes.json()) as { enabled: boolean; recoveryCodes: string[] };
    expect(mfaVerify.enabled).toBe(true);
    expect(mfaVerify.recoveryCodes).toHaveLength(10);

    const blockedSmsEnroll = await authRoutes.request("/mfa/sms/enroll", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ phone: "+14155550124" }),
    });
    expect(blockedSmsEnroll.status).toBe(401);

    const firstSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(firstSendRes.status).toBe(200);
    const firstInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const firstInbox = (await firstInboxRes.json()) as { code: string };
    const firstVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: firstInbox.code }),
    });
    expect(firstVerifyRes.status).toBe(200);
    const firstMfaRequired = (await firstVerifyRes.json()) as {
      token?: string;
      refreshToken?: string;
      mfaRequired: boolean;
      mfa: { type: string; challengeId: string };
    };
    expect(firstMfaRequired.mfaRequired).toBe(true);
    expect(firstMfaRequired.mfa.type).toBe("totp");
    expect(firstMfaRequired.token).toBeUndefined();
    expect(firstMfaRequired.refreshToken).toBeUndefined();

    await Bun.sleep(1100);
    const firstCompleteRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: firstMfaRequired.mfa.challengeId,
        recoveryCode: mfaVerify.recoveryCodes[1],
      }),
    });
    expect(firstCompleteRes.status).toBe(200);
    const firstCompletedToken = ((await firstCompleteRes.json()) as { token: string }).token;

    const recoveryStatusRes = await authRoutes.request("/mfa/recovery-codes/status", {
      headers: { Authorization: `Bearer ${firstCompletedToken!}` },
    });
    expect(recoveryStatusRes.status).toBe(200);
    const recoveryStatus = (await recoveryStatusRes.json()) as {
      enabled: boolean;
      remaining: number;
    };
    expect(recoveryStatus).toMatchObject({ enabled: true, remaining: 9 });

    const replayRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${firstCompletedToken!}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code }),
    });
    expect(replayRes.status).toBe(401);

    const secondSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(secondSendRes.status).toBe(200);
    const secondInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const secondInbox = (await secondInboxRes.json()) as { code: string };

    const secondVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: secondInbox.code }),
    });
    expect(secondVerifyRes.status).toBe(200);
    const mfaRequired = (await secondVerifyRes.json()) as {
      token?: string;
      refreshToken?: string;
      mfaRequired: boolean;
      mfa: { challengeId: string };
    };
    expect(mfaRequired.mfaRequired).toBe(true);
    expect(mfaRequired.token).toBeUndefined();
    expect(mfaRequired.refreshToken).toBeUndefined();

    const wrongRecoveryRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        recoveryCode: "ABCDE-ABCDE-ABCD",
      }),
    });
    expect(wrongRecoveryRes.status).toBe(401);

    const mfaBackend = _getAuthMfaBackendForTests();
    const originalConsume = mfaBackend.consume.bind(mfaBackend);
    const challengeKey = `auth:challenge:${mfaRequired.mfa.challengeId}`;
    const consumeFailure = spyOn(mfaBackend, "consume").mockImplementation(async (key) =>
      key === challengeKey ? null : originalConsume(key),
    );
    const lostChallengeRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        recoveryCode: mfaVerify.recoveryCodes[0],
      }),
    });
    expect(lostChallengeRes.status).toBe(401);
    consumeFailure.mockRestore();
    const statusAfterConsumeFailure = await authRoutes.request("/mfa/recovery-codes/status", {
      headers: { Authorization: `Bearer ${firstCompletedToken}` },
    });
    expect(await statusAfterConsumeFailure.json()).toMatchObject({ remaining: 9 });

    const completeRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        recoveryCode: mfaVerify.recoveryCodes[0],
      }),
    });
    expect(completeRes.status).toBe(200);
    const completed = (await completeRes.json()) as { token: string; refreshToken: string };
    expect(completed.refreshToken).toBeTruthy();
    expect(await verifySessionToken(completed.token)).toMatchObject({
      userId: auth.user.id,
      mfaMethod: "recovery_code",
    });

    const totpStepUpTime = Date.now() + 60_000;
    const totpStepUpCode = await generateTotp(enrollment.secret, { time: totpStepUpTime });
    const originalNowForTotpStepUp = Date.now;
    Date.now = () => totpStepUpTime;
    try {
      let wrong = "000000";
      while (
        (await verifyTotp(enrollment.secret, wrong, { time: totpStepUpTime, windowSteps: 2 })).valid
      ) {
        wrong = String(Number(wrong) + 1).padStart(6, "0");
      }
      const invalid = await authRoutes.request("/mfa/totp/step-up", {
        method: "POST",
        headers: { Authorization: `Bearer ${completed.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          code: wrong,
        }),
      });
      expect(invalid.status).toBe(401);
      const failure = await invalid.json();
      expect(failure).not.toHaveProperty("identityToken");
      expect(failure).not.toHaveProperty("token");
      const totpStepUpRes = await authRoutes.request("/mfa/totp/step-up", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${completed.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: totpStepUpCode }),
      });
      expect(totpStepUpRes.status).toBe(200);
      const totpStepUp = (await totpStepUpRes.json()) as {
        token: string;
        refreshToken: string;
        identityToken: string;
      };
      const evidence = { mfaVerifiedAt: totpStepUpTime, amr: ["totp"] };
      expect(await verifyIdentity(totpStepUp.identityToken)).toMatchObject(evidence);
      expect(await exchange(totpStepUp.token)).toMatchObject(evidence);
      Date.now = () => totpStepUpTime + 120_000;
      const rotated = await authRoutes.request("/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: totpStepUp.refreshToken }),
      });
      expect(rotated.status).toBe(200);
      const pair = (await rotated.json()) as { token: string; refreshToken: string };
      expect(await exchange(pair.token)).toMatchObject(evidence);

      const target = "mfa-switch-target";
      await getDb().insert(tenants).values({ id: target, name: target, apiKeyHash: target });
      await getDb()
        .insert(userTenants)
        .values({ userId: auth.user.id, tenantId: target, role: "member" });
      const switched = await authRoutes.request("/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: pair.refreshToken, tenantId: target }),
      });
      expect(switched.status).toBe(200);
      const stripped = await exchange(((await switched.json()) as { token: string }).token, target);
      expect(stripped).not.toHaveProperty("mfaVerifiedAt");
      expect(stripped).not.toHaveProperty("amr");
      expect(totpStepUp.refreshToken).toBeTruthy();
      expect(await verifySessionToken(totpStepUp.token)).toMatchObject({
        userId: auth.user.id,
        mfaMethod: "totp",
      });
    } finally {
      Date.now = originalNowForTotpStepUp;
    }

    const reusedRecoveryRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        recoveryCode: mfaVerify.recoveryCodes[0],
      }),
    });
    expect(reusedRecoveryRes.status).toBe(401);

    const recoveryStatusAfterUseRes = await authRoutes.request("/mfa/recovery-codes/status", {
      headers: { Authorization: `Bearer ${completed.token}` },
    });
    const recoveryStatusAfterUse = (await recoveryStatusAfterUseRes.json()) as {
      remaining: number;
    };
    expect(recoveryStatusAfterUse.remaining).toBe(8);

    const regenerateTime = Date.now() + 120_000;
    const regenerateCode = await generateTotp(enrollment.secret, { time: regenerateTime });
    const originalNowForRegenerate = Date.now;
    Date.now = () => regenerateTime;
    let regeneratedCodes: string[];
    try {
      const regenerateRes = await authRoutes.request("/mfa/recovery-codes/regenerate", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${completed.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: regenerateCode }),
      });
      expect(regenerateRes.status).toBe(200);
      const regenerate = (await regenerateRes.json()) as { recoveryCodes: string[] };
      expect(regenerate.recoveryCodes).toHaveLength(10);
      regeneratedCodes = regenerate.recoveryCodes;
    } finally {
      Date.now = originalNowForRegenerate;
    }
    expect(regeneratedCodes![0]).not.toBe(mfaVerify.recoveryCodes[0]);

    const challengeIds: string[] = [];
    for (let i = 0; i < 2; i++) {
      const sendConcurrentRes = await authRoutes.request("/sms/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone }),
      });
      expect(sendConcurrentRes.status).toBe(200);
      const inboxConcurrentRes = await authRoutes.request(
        `/test/sms-inbox/${encodeURIComponent(phone)}`,
      );
      const inboxConcurrent = (await inboxConcurrentRes.json()) as { code: string };
      const verifyConcurrentRes = await authRoutes.request("/sms/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone, code: inboxConcurrent.code }),
      });
      expect(verifyConcurrentRes.status).toBe(200);
      const verifyConcurrent = (await verifyConcurrentRes.json()) as {
        mfa: { challengeId: string };
      };
      challengeIds.push(verifyConcurrent.mfa.challengeId);
    }
    const concurrentRecoveryResults = await Promise.all(
      challengeIds.map((challengeId) =>
        authRoutes.request("/mfa/totp/complete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challengeId, recoveryCode: regeneratedCodes![0] }),
        }),
      ),
    );
    expect(concurrentRecoveryResults.map((res) => res.status).sort()).toEqual([200, 401]);

    const originalNow = Date.now;
    const unenrollTime = originalNow() + 180_000;
    const nextCode = await generateTotp(enrollment.secret, { time: unenrollTime });
    Date.now = () => unenrollTime;
    try {
      const unenrollRes = await authRoutes.request("/mfa/totp/unenroll", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${completed.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: nextCode }),
      });
      expect(unenrollRes.status).toBe(200);
    } finally {
      Date.now = originalNow;
    }
  });

  it("requires TOTP MFA for a returning SIWE user", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const signIn = async () => {
      const nonce = await fetchSiweNonce();
      const message = buildSiweMessage(account.address, nonce);
      const signature = await account.signMessage({ message });
      return authRoutes.request("/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://steward.fi" },
        body: JSON.stringify({ message, signature }),
      });
    };

    const initialRes = await signIn();
    expect(initialRes.status).toBe(200);
    const initial = (await initialRes.json()) as { token: string; userId: string };
    expect(initial.token).toBeTruthy();

    const enrollRes = await authRoutes.request("/mfa/totp/enroll", {
      method: "POST",
      headers: { Authorization: `Bearer ${initial.token}` },
    });
    expect(enrollRes.status).toBe(200);
    const enrollment = (await enrollRes.json()) as { secret: string };
    const verifyRes = await authRoutes.request("/mfa/totp/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${initial.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: await generateTotp(enrollment.secret) }),
    });
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as { recoveryCodes: string[] };

    const returningRes = await signIn();
    expect(returningRes.status).toBe(200);
    const returning = (await returningRes.json()) as {
      token?: string;
      refreshToken?: string;
      mfaRequired: boolean;
      mfa: { type: string; challengeId: string };
    };
    expect(returning).toMatchObject({ mfaRequired: true, mfa: { type: "totp" } });
    expect(returning.token).toBeUndefined();
    expect(returning.refreshToken).toBeUndefined();

    await Bun.sleep(1100);
    const completeRes = await authRoutes.request("/mfa/totp/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: returning.mfa.challengeId,
        recoveryCode: verified.recoveryCodes[0],
      }),
    });
    expect(completeRes.status).toBe(200);
    const completed = (await completeRes.json()) as { token: string };
    expect(await verifySessionToken(completed.token)).toMatchObject({
      userId: initial.userId,
      mfaMethod: "recovery_code",
    });
  });

  it("enrolls and completes SMS MFA and preserves step-up with a broken identity key", async () => {
    const phone = "+14155550999";

    const sendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(sendRes.status).toBe(200);
    const inboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const inbox = (await inboxRes.json()) as { code: string };

    const verifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: inbox.code }),
    });
    expect(verifyRes.status).toBe(200);
    const auth = (await verifyRes.json()) as {
      token: string;
      user: { id: string };
    };

    const statusRes = await authRoutes.request("/mfa/sms/status", {
      headers: { Authorization: `Bearer ${auth.token}` },
    });
    expect(statusRes.status).toBe(200);
    expect(await statusRes.json()).toMatchObject({ enabled: false, pending: false });

    const enrollRes = await authRoutes.request("/mfa/sms/enroll", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ phone }),
    });
    expect(enrollRes.status).toBe(200);
    expect(await enrollRes.json()).toMatchObject({ phone: "***0999" });
    const enrollInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const enrollInbox = (await enrollInboxRes.json()) as { code: string };
    const invalidEnrollCode = enrollInbox.code === "000000" ? "000001" : "000000";
    webhookDispatches.length = 0;

    const invalidVerifyMfaRes = await authRoutes.request("/mfa/sms/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: invalidEnrollCode }),
    });
    expect(invalidVerifyMfaRes.status).toBe(401);
    expect(webhookDispatches).toHaveLength(0);

    const verifyMfaRes = await authRoutes.request("/mfa/sms/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: enrollInbox.code }),
    });
    expect(verifyMfaRes.status).toBe(200);
    expect(await verifyMfaRes.json()).toMatchObject({ enabled: true, phone: "***0999" });
    expect(webhookDispatches).toEqual([
      expect.objectContaining({
        agentId: auth.user.id,
        type: "mfa.enabled",
        data: {
          userId: auth.user.id,
          factor: "sms",
          phoneHash: hashSha256Hex(phone),
        },
      }),
    ]);

    const secondSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(secondSendRes.status).toBe(200);
    const secondInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const secondInbox = (await secondInboxRes.json()) as { code: string };

    const secondVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: secondInbox.code }),
    });
    expect(secondVerifyRes.status).toBe(200);
    const mfaRequired = (await secondVerifyRes.json()) as {
      token?: string;
      mfaRequired: boolean;
      mfa: { type: string; challengeId: string };
    };
    expect(mfaRequired.token).toBeUndefined();
    expect(mfaRequired).toMatchObject({ mfaRequired: true, mfa: { type: "sms" } });

    const mfaInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const mfaInbox = (await mfaInboxRes.json()) as { code: string };
    const unrelatedLoginOtpRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(unrelatedLoginOtpRes.status).toBe(200);
    const unrelatedInboxRes = await authRoutes.request(
      `/test/sms-inbox/${encodeURIComponent(phone)}`,
    );
    const unrelatedInbox = (await unrelatedInboxRes.json()) as { code: string };
    const wrongPurposeRes = await authRoutes.request("/mfa/sms/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: mfaRequired.mfa.challengeId,
        code: unrelatedInbox.code,
      }),
    });
    expect(wrongPurposeRes.status).toBe(401);

    const repeatSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(repeatSendRes.status).toBe(200);
    const repeatInboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const repeatInbox = (await repeatInboxRes.json()) as { code: string };
    const repeatVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: repeatInbox.code }),
    });
    const repeatMfaRequired = (await repeatVerifyRes.json()) as {
      mfa: { challengeId: string };
    };
    const completeRes = await authRoutes.request("/mfa/sms/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: repeatMfaRequired.mfa.challengeId,
        code: mfaInbox.code,
      }),
    });
    expect(completeRes.status).toBe(401);

    const validSendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(validSendRes.status).toBe(200);
    const validLoginInboxRes = await authRoutes.request(
      `/test/sms-inbox/${encodeURIComponent(phone)}`,
    );
    const validLoginInbox = (await validLoginInboxRes.json()) as { code: string };
    const validVerifyRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: validLoginInbox.code }),
    });
    expect(validVerifyRes.status).toBe(200);
    const validMfaRequired = (await validVerifyRes.json()) as {
      mfa: { challengeId: string };
    };
    const validMfaInboxRes = await authRoutes.request(
      `/test/sms-inbox/${encodeURIComponent(phone)}`,
    );
    const validMfaInbox = (await validMfaInboxRes.json()) as { code: string };
    await Bun.sleep(1100);
    const validCompleteRes = await authRoutes.request("/mfa/sms/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: validMfaRequired.mfa.challengeId,
        code: validMfaInbox.code,
      }),
    });
    expect(validCompleteRes.status).toBe(200);
    const completed = (await validCompleteRes.json()) as { token: string; refreshToken: string };
    expect(await verifySessionToken(completed.token)).toMatchObject({
      userId: auth.user.id,
      mfaMethod: "sms",
    });

    const refreshRes = await authRoutes.request("/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: completed.refreshToken }),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = (await refreshRes.json()) as { token: string };
    expect(await verifySessionToken(refreshed.token)).toMatchObject({
      userId: auth.user.id,
      mfaMethod: "sms",
    });
    webhookDispatches.splice(1);

    const smsStepUpSendRes = await authRoutes.request("/mfa/sms/send", {
      method: "POST",
      headers: { Authorization: `Bearer ${completed.token}` },
    });
    expect(smsStepUpSendRes.status).toBe(200);
    const smsStepUpInboxRes = await authRoutes.request(
      `/test/sms-inbox/${encodeURIComponent(phone)}`,
    );
    const smsStepUpInbox = (await smsStepUpInboxRes.json()) as { code: string };
    process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = "invalid-pem";
    const smsStepUpRes = await authRoutes.request("/mfa/sms/step-up", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${completed.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: smsStepUpInbox.code }),
    });
    expect(smsStepUpRes.status).toBe(200);
    const smsStepUp = (await smsStepUpRes.json()) as { token: string; refreshToken: string };
    expect(smsStepUp).not.toHaveProperty("identityToken");
    expect(smsStepUp.refreshToken).toBeTruthy();
    expect(await verifySessionToken(smsStepUp.token)).toMatchObject({
      userId: auth.user.id,
      mfaMethod: "sms",
    });

    const replayRes = await authRoutes.request("/mfa/sms/complete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId: validMfaRequired.mfa.challengeId,
        code: validMfaInbox.code,
      }),
    });
    expect(replayRes.status).toBe(401);

    const unenrollSendRes = await authRoutes.request("/mfa/sms/send", {
      method: "POST",
      headers: { Authorization: `Bearer ${completed.token}` },
    });
    expect(unenrollSendRes.status).toBe(200);
    const unenrollInboxRes = await authRoutes.request(
      `/test/sms-inbox/${encodeURIComponent(phone)}`,
    );
    const unenrollInbox = (await unenrollInboxRes.json()) as { code: string };
    const invalidUnenrollCode = unenrollInbox.code === "000000" ? "000001" : "000000";
    const invalidUnenrollRes = await authRoutes.request("/mfa/sms/unenroll", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${completed.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: invalidUnenrollCode }),
    });
    expect(invalidUnenrollRes.status).toBe(401);
    expect(webhookDispatches).toHaveLength(1);

    const unenrollRes = await authRoutes.request("/mfa/sms/unenroll", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${completed.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ code: unenrollInbox.code }),
    });
    expect(unenrollRes.status).toBe(200);
    expect(webhookDispatches).toEqual([
      expect.objectContaining({ type: "mfa.enabled" }),
      expect.objectContaining({
        agentId: auth.user.id,
        type: "mfa.disabled",
        data: {
          userId: auth.user.id,
          factor: "sms",
          phoneHash: hashSha256Hex(phone),
        },
      }),
    ]);
  });

  it("claims SMS verify attempts before verifying: concurrent wrong codes cannot exceed the slot budget", async () => {
    const phone = "+14155550901";
    const sendRes = await authRoutes.request("/sms/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    expect(sendRes.status).toBe(200);
    const inboxRes = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    const inbox = (await inboxRes.json()) as { code: string };
    const wrongCode = inbox.code === "000000" ? "000001" : "000000";

    // Six concurrent wrong-code verifies against a five-slot budget. With the
    // claim-first boundary the attempt slot is consumed BEFORE verifyOtp runs,
    // so the sixth request is denied without ever reaching verification — a
    // check-then-record boundary would let all six through.
    const statuses = await Promise.all(
      Array.from({ length: 6 }, async () => {
        const res = await authRoutes.request("/sms/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ phone, code: wrongCode }),
        });
        return res.status;
      }),
    );
    expect(statuses.filter((status) => status === 401)).toHaveLength(5);
    expect(statuses.filter((status) => status === 429)).toHaveLength(1);

    // The budget stays exhausted for subsequent requests.
    const afterRes = await authRoutes.request("/sms/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone, code: wrongCode }),
    });
    expect(afterRes.status).toBe(429);
    expect(await afterRes.json()).toEqual({
      ok: false,
      code: "mfa_code_attempts_exhausted",
      error: "Too many invalid codes. Request a new code and try again later.",
    });
  });
});

describe("MFA code exhaustion", () => {
  const retry = "mfa_code_attempts_exhausted";
  const restart = "mfa_challenge_exhausted";
  const restartError = "Too many invalid codes. Start a new MFA challenge.";
  const smsError = "Too many invalid codes. Request a new code and try again later.";
  const smsVerifyError = "Too many invalid SMS verification attempts. Request a new code.";

  function post(path: string, body: object, token?: string) {
    return authRoutes.request(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
  }

  async function inbox(phone: string) {
    const res = await authRoutes.request(`/test/sms-inbox/${encodeURIComponent(phone)}`);
    return ((await res.json()) as { code: string }).code;
  }

  async function login(phone: string) {
    expect((await post("/sms/send", { phone })).status).toBe(200);
    const res = await post("/sms/verify", { phone, code: await inbox(phone) });
    expect(res.status).toBe(200);
    return (await res.json()) as {
      token: string;
      user: { id: string };
      mfa: { challengeId: string };
    };
  }

  async function expectChallengeError(res: Response, status: 401 | 429, error: string) {
    expect(res.status).toBe(status);
    const body: unknown = await res.json();
    expect(body).toEqual(
      status === 429 ? { ok: false, code: restart, error } : { ok: false, error },
    );
  }

  async function exhaust(path: string, body: object, code: string, error: string, token?: string) {
    for (let i = 0; i < 5; i++) {
      expect((await post(path, body, token)).status).toBe(401);
    }
    const res = await post(path, body, token);
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ ok: false, code, error });
  }

  it("counts concurrent TOTP failures and exhausts step-up at exactly five", async () => {
    // No stored factor, so the code cannot accidentally verify.
    const { token, user } = await login("+14155550908");
    const key = `totp-verify-attempts:${hashSha256Hex(`step-up:${user.id}`)}`;
    const backend = _getAuthMfaBackendForTests();
    const attempt = () => post("/mfa/totp/step-up", { code: "000000" }, token);
    // Hold any non-atomic counter writes until all four have read their snapshots.
    // Atomic backend operations do not go through this separate set call.
    const set = backend.set.bind(backend);
    let writes = 0;
    let release!: () => void;
    const ready = new Promise<void>((resolve) => {
      release = resolve;
    });
    const spy = spyOn(backend, "set").mockImplementation(async (k, value, ttl) => {
      if (k === key) {
        if (++writes === 4) release();
        await ready;
      }
      return set(k, value, ttl);
    });
    const responses = await Promise.all(Array.from({ length: 4 }, attempt)).finally(() =>
      spy.mockRestore(),
    );
    expect(responses.map((res) => res.status)).toEqual([401, 401, 401, 401]);
    expect(await backend.get(key)).toBe("4");
    expect((await attempt()).status).toBe(401);
    expect(await backend.get(key)).toBe("5");
    const exhausted = await attempt();
    expect(exhausted.status).toBe(429);
    expect(await exhausted.json()).toMatchObject({ code: retry });
    expect(await backend.get(key)).toBe("5");
  });

  // Reserve-before-verify harness. Every TOTP path reads the attempt counter
  // once (the pre-check) and reads the stored factor once per verification, so
  // holding counter reads lines requests up on the same snapshot and counting
  // factor reads counts verifications.
  async function until(condition: () => boolean) {
    for (let i = 0; i < 5000 && !condition(); i++) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    expect(condition()).toBe(true);
  }

  function raceHarness(scope: string, userId: string) {
    const backend = _getAuthMfaBackendForTests();
    const key = `totp-verify-attempts:${hashSha256Hex(scope)}`;
    const get = backend.get.bind(backend);
    const del = backend.delete.bind(backend);
    const heldReads: Array<() => void> = [];
    const heldClears: Array<() => void> = [];
    let holdClears = false;
    let clears = 0;
    let holdReads = true;
    let verifications = 0;
    const getSpy = spyOn(backend, "get").mockImplementation(async (k) => {
      if (k === `totp:enabled:${userId}`) verifications++;
      if (k !== key) return get(k);
      const snapshot = await get(k);
      if (holdReads) await new Promise<void>((resolve) => heldReads.push(resolve));
      return snapshot;
    });
    const deleteSpy = spyOn(backend, "delete").mockImplementation(async (k) => {
      if (k === key) {
        clears++;
        if (holdClears) {
          await new Promise<void>((resolve) => heldClears.push(resolve));
        }
      }
      return del(k);
    });
    return {
      heldReads,
      heldClears,
      stopHoldingReads: () => {
        holdReads = false;
      },
      holdClearsOnSuccess: () => {
        holdClears = true;
      },
      clears: () => clears,
      verifications: () => verifications,
      count: () => get(key),
      restore: () => {
        getSpy.mockRestore();
        deleteSpy.mockRestore();
      },
    };
  }

  async function enrollTotp(token: string) {
    const enroll = await post("/mfa/totp/enroll", {}, token);
    const { secret } = (await enroll.json()) as { secret: string };
    expect(
      (await post("/mfa/totp/verify", { code: await generateTotp(secret) }, token)).status,
    ).toBe(200);
    // Exclude the verification window plus one step in case the clock rolls over.
    let wrong = "000000";
    while ((await verifyTotp(secret, wrong, { windowSteps: 2 })).valid) {
      wrong = String(Number(wrong) + 1).padStart(6, "0");
    }
    return { secret, wrong };
  }

  it("reserves login TOTP attempts before verifying: eight concurrent wrong codes verify five", async () => {
    const phone = "+14155550911";
    const { token } = await login(phone);
    const { wrong } = await enrollTotp(token);
    const { mfa, user } = await login(phone);
    const race = raceHarness(`login:${user.id}:${mfa.challengeId}`, user.id);
    try {
      const pending = Array.from({ length: 8 }, () =>
        post("/mfa/totp/complete", { challengeId: mfa.challengeId, code: wrong }),
      );
      // All eight pass the pre-check on the same empty snapshot.
      await until(() => race.heldReads.length === 8);
      for (const release of race.heldReads) release();
      const responses = await Promise.all(pending);
      const bodies = await Promise.all(responses.map((res) => res.json()));
      expect(race.verifications()).toBe(5);
      expect(responses.filter((res) => res.status === 401)).toHaveLength(4);
      expect(responses.filter((res) => res.status === 429)).toHaveLength(4);
      for (const body of bodies) {
        expect(body).toEqual(
          (body as { code?: string }).code
            ? { ok: false, code: restart, error: restartError }
            : { ok: false, error: "Invalid code" },
        );
      }
      expect(await race.count()).toBe("8");
    } finally {
      race.restore();
    }
    await expectChallengeError(
      await post("/mfa/totp/complete", { challengeId: mfa.challengeId, code: wrong }),
      401,
      "Invalid or expired MFA challenge",
    );
  });

  for (const [phone, path, scope] of [
    ["+14155550912", "totp/step-up", "step-up"],
    ["+14155550915", "recovery-codes/regenerate", "manage:%s:recovery-regenerate"],
    ["+14155550916", "totp/unenroll", "manage:%s:totp-unenroll"],
  ] as const) {
    it(`reserves ${path} attempts before verifying: eight concurrent wrong codes verify five`, async () => {
      // No stored factor, so the code cannot accidentally verify.
      const { token, user } = await login(phone);
      const attemptScope =
        scope === "step-up" ? `step-up:${user.id}` : scope.replace("%s", user.id);
      const race = raceHarness(attemptScope, user.id);
      try {
        const pending = Array.from({ length: 8 }, () =>
          post(`/mfa/${path}`, { code: "000000" }, token),
        );
        await until(() => race.heldReads.length === 8);
        for (const release of race.heldReads) release();
        const responses = await Promise.all(pending);
        expect(race.verifications()).toBe(5);
        expect(responses.filter((res) => res.status === 401)).toHaveLength(5);
        const refused = responses.filter((res) => res.status === 429);
        expect(refused).toHaveLength(3);
        for (const res of refused) {
          const body: unknown = await res.json();
          expect(body).toEqual({
            ok: false,
            code: retry,
            error: "Too many invalid codes. Please try again later.",
          });
        }
        expect(await race.count()).toBe("8");
        // Sequential requests after exhaustion are refused by the read-only
        // pre-check without verifying and do not grow the counter.
        race.stopHoldingReads();
        expect((await post(`/mfa/${path}`, { code: "000000" }, token)).status).toBe(429);
        expect(race.verifications()).toBe(5);
        expect(await race.count()).toBe("8");
      } finally {
        race.restore();
      }
    });
  }

  it("keeps the reservation when verification fails closed on a store error", async () => {
    const { token, user } = await login("+14155550917");
    const backend = _getAuthMfaBackendForTests();
    const key = `totp-verify-attempts:${hashSha256Hex(`step-up:${user.id}`)}`;
    const get = backend.get.bind(backend);
    const spy = spyOn(backend, "get").mockImplementation(async (k) => {
      if (k === `totp:enabled:${user.id}`) throw new Error("store unavailable");
      return get(k);
    });
    try {
      const res = await post("/mfa/totp/step-up", { code: "000000" }, token);
      expect(res.status).toBe(500);
      expect(await get(key)).toBe("1");
    } finally {
      spy.mockRestore();
    }
  });

  for (const [phone, winner] of [
    ["+14155550913", "correct"],
    ["+14155550914", "wrong"],
  ] as const) {
    it(`gives the fifth step-up slot to exactly one racing code (${winner} first)`, async () => {
      const enrolled = await login(phone);
      const { secret } = await enrollTotp(enrolled.token);
      // Enabling TOTP revokes earlier sessions; complete a fresh MFA login on
      // the next step so neither code replays the enrollment step.
      const { mfa, user } = await login(phone);
      const originalNow = Date.now;
      const start = originalNow();
      const time = start + 90_000;
      let wrong = "000000";
      while (
        (await verifyTotp(secret, wrong, { windowSteps: 2 })).valid ||
        (await verifyTotp(secret, wrong, { time, windowSteps: 2 })).valid
      ) {
        wrong = String(Number(wrong) + 1).padStart(6, "0");
      }
      let race: ReturnType<typeof raceHarness> | undefined;
      try {
        Date.now = () => start + 30_000;
        const completed = await post("/mfa/totp/complete", {
          challengeId: mfa.challengeId,
          code: await generateTotp(secret, { time: start + 30_000 }),
        });
        expect(completed.status).toBe(200);
        const { token } = (await completed.json()) as { token: string };
        for (let i = 0; i < 4; i++) {
          expect((await post("/mfa/totp/step-up", { code: wrong }, token)).status).toBe(401);
        }
        const correct = await generateTotp(secret, { time });
        Date.now = () => time;
        const held = raceHarness(`step-up:${user.id}`, user.id);
        race = held;
        // A held clear from a later correct code would deadlock Promise.all(rest).
        if (winner === "correct") held.holdClearsOnSuccess();
        const first = post(
          "/mfa/totp/step-up",
          { code: winner === "correct" ? correct : wrong },
          token,
        );
        await until(() => held.heldReads.length === 1);
        const rest = [
          ...(winner === "correct" ? [] : [post("/mfa/totp/step-up", { code: correct }, token)]),
          ...Array.from({ length: winner === "correct" ? 3 : 2 }, () =>
            post("/mfa/totp/step-up", { code: wrong }, token),
          ),
        ];
        // All four read the same "4" snapshot and pass the pre-check.
        await until(() => held.heldReads.length === 4);
        held.heldReads[0]?.();
        if (winner === "correct") {
          // The correct code reserved slot 5, verified, and is about to clear.
          await until(() => held.heldClears.length === 1);
        } else {
          expect((await first).status).toBe(401);
        }
        for (const release of held.heldReads.slice(1)) release();
        const restResponses = await Promise.all(rest);
        for (const release of held.heldClears) release();
        const firstResponse = await first;
        // Only the holder of slot 5 ever reaches verification.
        expect(held.clears()).toBe(winner === "correct" ? 1 : 0);
        expect(held.verifications()).toBe(1);
        if (winner === "correct") {
          expect(firstResponse.status).toBe(200);
          expect(restResponses.map((res) => res.status)).toEqual([429, 429, 429]);
          expect(await held.count()).toBeNull();
        } else {
          // The correct code arrived after the budget was spent and is refused
          // without being verified or burned.
          expect(restResponses.map((res) => res.status)).toEqual([429, 429, 429]);
          expect(await restResponses[0]?.json()).toMatchObject({ code: retry });
          expect(await held.count()).toBe("8");
        }
      } finally {
        race?.restore();
        Date.now = originalNow;
      }
    });
  }

  it("leaves TOTP management retryable after exhaustion", async () => {
    const phone = "+14155550903";
    const { token } = await login(phone);
    // No stored factor yet, so a six-digit value cannot accidentally verify.
    for (const path of ["totp/step-up", "recovery-codes/regenerate", "totp/unenroll"]) {
      await exhaust(
        `/mfa/${path}`,
        { code: "000000" },
        retry,
        "Too many invalid codes. Please try again later.",
        token,
      );
    }
  });

  for (const [phone, sequence] of [
    ["+14155550905", "TTTTT"],
    ["+14155550906", "RRRRR"],
    ["+14155550907", "RTRTT"],
    ["+14155550908", "TRTRR"],
  ] as const) {
    it(`exhausts the shared TOTP and recovery budget on failure five (${sequence})`, async () => {
      const { token } = await login(phone);
      const enroll = await post("/mfa/totp/enroll", {}, token);
      const { secret } = (await enroll.json()) as { secret: string };
      expect(
        (await post("/mfa/totp/verify", { code: await generateTotp(secret) }, token)).status,
      ).toBe(200);
      const { mfa } = await login(phone);
      // Exclude the verification window plus one step in case the clock rolls over.
      let code = "000000";
      while ((await verifyTotp(secret, code, { windowSteps: 2 })).valid) {
        code = String(Number(code) + 1).padStart(6, "0");
      }
      const complete = (kind: string) =>
        post("/mfa/totp/complete", {
          challengeId: mfa.challengeId,
          ...(kind === "T" ? { code } : { recoveryCode: "invalid" }),
        });
      for (const kind of sequence.slice(0, 4)) {
        await expectChallengeError(await complete(kind), 401, "Invalid code");
      }
      await expectChallengeError(await complete(sequence.slice(4)), 429, restartError);
      await expectChallengeError(await complete("T"), 401, "Invalid or expired MFA challenge");
    });
  }

  it("distinguishes SMS login challenges from enrollment and shared management limits", async () => {
    const phone = "+14155550904";
    const { token, user } = await login(phone);
    expect((await post("/mfa/sms/enroll", { phone }, token)).status).toBe(200);
    const code = await inbox(phone);
    await exhaust(
      "/mfa/sms/verify",
      { code: code === "000000" ? "000001" : "000000" },
      retry,
      smsVerifyError,
      token,
    );
    await clearSmsVerifyFailures(phone, `mfa:sms:enroll:${user.id}`);
    expect((await post("/mfa/sms/verify", { code }, token)).status).toBe(200);
    const { mfa } = await login(phone);
    const challengeCode = await inbox(phone);
    await exhaust(
      "/mfa/sms/complete",
      { challengeId: mfa.challengeId, code: challengeCode === "000000" ? "000001" : "000000" },
      restart,
      restartError,
    );
    const blocked = await post("/mfa/sms/complete", {
      challengeId: mfa.challengeId,
      code: challengeCode,
    });
    await expectChallengeError(blocked, 429, restartError);
    const fresh = await login(phone);
    await Bun.sleep(1100);
    const complete = await post("/mfa/sms/complete", {
      challengeId: fresh.mfa.challengeId,
      code: await inbox(phone),
    });
    expect(complete.status).toBe(200);
    const session = (await complete.json()) as { token: string };
    await exhaust("/mfa/sms/step-up", { code: "000000" }, retry, smsVerifyError, session.token);
    const res = await post("/mfa/sms/unenroll", { code: "000000" }, session.token);
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ ok: false, code: retry, error: smsError });
  });

  it("does not tag generic throttling as code exhaustion", async () => {
    const redis = await import("../middleware/redis");
    const limiter = await import("@stwd/redis");
    const client = spyOn(redis, "getRedisClient").mockReturnValue(
      {} as NonNullable<ReturnType<typeof redis.getRedisClient>>,
    );
    const limit = spyOn(limiter, "checkRateLimit").mockResolvedValue({
      allowed: false,
      remaining: 0,
      resetMs: 60000,
    });
    try {
      const res = await post("/mfa/totp/complete", {});
      expect(res.status).toBe(429);
      expect(await res.json()).toEqual({
        ok: false,
        error: "Too many requests. Please try again later.",
      });
    } finally {
      limit.mockRestore();
      client.mockRestore();
    }
  });
});
