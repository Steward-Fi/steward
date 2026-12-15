import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { MockEmailInbox } from "@stwd/auth";
import { closeDb, getDb, tenantConfigs, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";

process.env.NODE_ENV = "test";
process.env.EMAIL_PROVIDER = "mock";
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_MASTER_PASSWORD = "email-send-origin-master-password";
process.env.STEWARD_JWT_SECRET = "email-send-origin-jwt-secret-with-enough-entropy";
process.env.STEWARD_AUDIT_HMAC_KEY = "email-send-origin-audit-key-with-enough-entropy";
process.env.STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL = "true";
process.env.APP_URL = "https://api.example.test";

const TENANT_ID = "email-send-origin";

let auth: typeof import("../routes/auth");

async function setEmailConfig(magicLinkBaseUrl: string, magicLinkCallbackPath?: string) {
  // Written directly, as a row stored before write validation existed would be.
  const emailConfig = {
    magicLinkBaseUrl,
    ...(magicLinkCallbackPath ? { magicLinkCallbackPath } : {}),
  };
  await getDb()
    .insert(tenantConfigs)
    .values({ tenantId: TENANT_ID, emailConfig, joinMode: "open" })
    .onConflictDoUpdate({ target: tenantConfigs.tenantId, set: { emailConfig } });
  auth.invalidateEmailAuthForTenant(TENANT_ID);
}

async function sendMagicLink(email: string) {
  return auth.authRoutes.request("/email/send", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Steward-Tenant": TENANT_ID },
    body: JSON.stringify({ email, tenantId: TENANT_ID }),
  });
}

beforeAll(async () => {
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  auth = await import("../routes/auth");
  await getDb()
    .insert(tenants)
    .values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: `${TENANT_ID}-hash` });
});

beforeEach(() => {
  MockEmailInbox.clear();
  auth.clearEmailAuthTenantCacheForTests();
});

afterAll(async () => {
  auth.clearEmailAuthTenantCacheForTests();
  await closeDb();
});

describe("magic-link send re-validates the stored callback", () => {
  it("sends a link on the configured origin for a canonical config", async () => {
    await setEmailConfig("https://app.example.test", "/auth/email/verify");
    const email = "canonical@app.example.test";
    const res = await sendMagicLink(email);
    expect(res.status).toBe(200);
    const link = new URL(MockEmailInbox.last(email)?.magicLink ?? "");
    expect(link.origin).toBe("https://app.example.test");
    expect(link.pathname).toBe("/auth/email/verify");
  });

  const unsafe: Array<[string, string | undefined]> = [
    ["https://app.example.test", "/\\alt.example.test/callback"],
    ["https://app.example.test", "//alt.example.test/callback"],
    ["https://app.example.test", "/%2f%2falt.example.test"],
    ["https://app.example.test", "/auth/../../x"],
    ["http://app.example.test", "/auth/email/verify"],
    ["https://app.example.test/nested", "/auth/email/verify"],
    ["https://user:pass@app.example.test", undefined],
  ];
  for (const [base, path] of unsafe) {
    it(`refuses to send for stored base ${JSON.stringify(base)} path ${JSON.stringify(path)}`, async () => {
      await setEmailConfig(base, path);
      const email = `unsafe-${Math.random().toString(36).slice(2, 8)}@app.example.test`;
      const res = await sendMagicLink(email);
      expect(res.status).toBe(503);
      expect(MockEmailInbox.last(email)).toBeUndefined();
    });
  }

  it("does not let a bad stored callback block OTP codes (no link in them)", async () => {
    await setEmailConfig("https://app.example.test", "/\\alt.example.test/callback");
    const email = "otp-ok@app.example.test";
    const res = await auth.authRoutes.request("/email/otp/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Steward-Tenant": TENANT_ID },
      body: JSON.stringify({ email, tenantId: TENANT_ID }),
    });
    expect(res.status).toBe(200);
    const sent = MockEmailInbox.last(email);
    expect(sent).toBeDefined();
    expect(sent?.text ?? "").not.toContain("alt.example.test");
  });
});
