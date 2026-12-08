/**
 * POST /auth/email/send builds the magic link against the request `Origin`
 * only when that origin is an https bare origin, an exact (trimmed) entry in
 * the tenant's `allowedOrigins`, and the tenant already stores a
 * `magicLinkBaseUrl`. Everything else falls back to the stored base.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { MockEmailInbox } from "@stwd/auth";
import { closeDb, getDb, tenantConfigs, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { correlationId } from "../middleware/correlation";

process.env.NODE_ENV = "test";
process.env.EMAIL_PROVIDER = "mock";
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_MASTER_PASSWORD ??= "email-send-origin-master-password";
process.env.STEWARD_JWT_SECRET ??= "email-send-origin-jwt-secret-with-enough-entropy";
process.env.STEWARD_AUDIT_HMAC_KEY ??= "email-send-origin-audit-key-with-enough-entropy";
process.env.STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL = "true";

const TENANT_ID = "tenant-email-send-origin";
const OTHER_TENANT_ID = "tenant-email-send-origin-other";
const USER_ID = crypto.randomUUID();
const STORED_BASE = "https://primary.example.test";
const SECOND_ORIGIN = "https://secondary.example.test";
const THIRD_ORIGIN = "https://tertiary.example.test";
const NOT_ALLOWED = "https://attacker.example.test";
const STEWARD_APP_URL = "https://steward.example.test";
const CALLBACK = "/auth/callback";

type AuthModule = typeof import("../routes/auth");
let auth: AuthModule;
let tenantApp: Hono;
let adminToken = "";
let emailCounter = 0;

function freshEmail(label: string): string {
  emailCounter += 1;
  return `${label}-${emailCounter}@example.test`;
}

async function sendMagicLink(
  email: string,
  origin?: string,
  tenantId = TENANT_ID,
): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Steward-Tenant": tenantId,
  };
  if (origin !== undefined) headers.Origin = origin;
  return auth.authRoutes.request("/email/send", {
    method: "POST",
    headers,
    body: JSON.stringify({ email }),
  });
}

async function linkFor(email: string, origin?: string, tenantId = TENANT_ID): Promise<string> {
  const response = await sendMagicLink(email, origin, tenantId);
  expect(response.status).toBe(200);
  const message = MockEmailInbox.last(email);
  if (!message?.magicLink) throw new Error(`no magic link captured for ${email}`);
  return message.magicLink;
}

async function setTenantConfig(
  values: {
    magicLinkBaseUrl?: string;
    magicLinkCallbackPath?: string;
    allowedOrigins: string[];
  },
  tenantId = TENANT_ID,
): Promise<void> {
  const emailConfig = values.magicLinkBaseUrl
    ? {
        magicLinkBaseUrl: values.magicLinkBaseUrl,
        ...(values.magicLinkCallbackPath
          ? { magicLinkCallbackPath: values.magicLinkCallbackPath }
          : {}),
      }
    : null;
  await getDb()
    .insert(tenantConfigs)
    .values({ tenantId, joinMode: "open", allowedOrigins: values.allowedOrigins, emailConfig })
    .onConflictDoUpdate({
      target: tenantConfigs.tenantId,
      set: { allowedOrigins: values.allowedOrigins, emailConfig },
    });
  auth.clearEmailAuthTenantCacheForTests();
}

/** Run inside a bound runtime environment so the request-local cache is live. */
function withCache<T>(callback: () => Promise<T>): Promise<T> {
  return withRuntimeEnvironment({ ...process.env }, callback);
}

function baseUrlOf(emailAuth: unknown): string {
  return (emailAuth as { baseUrl: string }).baseUrl;
}

describe("POST /auth/email/send allowlisted request origin", () => {
  beforeAll(async () => {
    process.env.APP_URL = STEWARD_APP_URL;
    process.env.EMAIL_FROM = "Test <login@example.test>";
    delete process.env.RESEND_API_KEY;
    delete process.env.EMAIL_MAGIC_LINK_BASE_URL;
    delete process.env.EMAIL_MAGIC_LINK_CALLBACK_PATH;

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());

    auth = await import("../routes/auth");
    await getDb()
      .insert(tenants)
      .values([
        { id: TENANT_ID, name: "Email Send Origin", apiKeyHash: "email-send-origin-hash" },
        {
          id: OTHER_TENANT_ID,
          name: "Email Send Origin Other",
          apiKeyHash: "email-send-origin-other-hash",
        },
      ]);
    await getDb()
      .insert(users)
      .values({ id: USER_ID, email: `${USER_ID}@example.test` });
    await getDb()
      .insert(userTenants)
      .values({ userId: USER_ID, tenantId: TENANT_ID, role: "owner" });

    adminToken = await auth.createSessionToken(
      "0x0000000000000000000000000000000000000000",
      TENANT_ID,
      { userId: USER_ID, tenantId: TENANT_ID, mfaVerifiedAt: Date.now(), mfaMethod: "totp" },
    );
    const { tenantConfigRoutes } = await import("../routes/tenant-config");
    tenantApp = new Hono();
    tenantApp.use("*", correlationId);
    tenantApp.route("/tenants", tenantConfigRoutes);
  });

  afterAll(async () => {
    auth.clearEmailAuthTenantCacheForTests();
    MockEmailInbox.clear();
    await closeDb();
    delete process.env.APP_URL;
    delete process.env.EMAIL_FROM;
  });

  beforeEach(() => {
    MockEmailInbox.clear();
  });

  it("builds the link against an exact allowlisted https request origin", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });
    const link = await linkFor(freshEmail("allowlisted"), SECOND_ORIGIN);
    const parsed = new URL(link);
    expect(parsed.origin).toBe(SECOND_ORIGIN);
    expect(parsed.pathname).toBe(CALLBACK);
    expect(parsed.searchParams.get("token")).toBeTruthy();
  });

  it("keeps the stored base when the request origin is the stored base", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: `${STORED_BASE}/`,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });
    const link = await linkFor(freshEmail("stored-origin"), STORED_BASE);
    expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
  });

  it("falls back to the stored base for a non-allowlisted origin", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });
    const link = await linkFor(freshEmail("not-allowlisted"), NOT_ALLOWED);
    expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    expect(link).not.toContain("attacker.example.test");
  });

  it("falls back to the stored base when no Origin header is sent", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });
    const link = await linkFor(freshEmail("no-origin"));
    expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
  });

  it("never treats a wildcard allowlist entry as permission for an arbitrary origin", async () => {
    for (const wildcard of ["*", " * "]) {
      await setTenantConfig({
        magicLinkBaseUrl: STORED_BASE,
        magicLinkCallbackPath: CALLBACK,
        allowedOrigins: [wildcard],
      });
      const link = await linkFor(freshEmail("wildcard"), NOT_ALLOWED);
      expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    }
  });

  it("ignores an http origin even when it is allowlisted", async () => {
    const httpOrigin = "http://localhost:5173";
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, httpOrigin, "http://secondary.example.test"],
    });
    for (const origin of [httpOrigin, "http://secondary.example.test"]) {
      const link = await linkFor(freshEmail("http-origin"), origin);
      expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    }
  });

  it("rejects request origins with a path, query, fragment, userinfo, or non-canonical form", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });
    for (const origin of [
      `${SECOND_ORIGIN}/`,
      `${SECOND_ORIGIN}/path`,
      `${SECOND_ORIGIN}?x=1`,
      `${SECOND_ORIGIN}#frag`,
      "https://user:pass@secondary.example.test",
      "https://user@secondary.example.test",
      "https://SECONDARY.example.test",
      "https://secondary.example.test:443",
      "null",
      "not a url",
    ]) {
      const link = await linkFor(freshEmail("malformed-origin"), origin);
      expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    }
  });

  it("matches a padded allowlist entry after trimming", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, `  ${SECOND_ORIGIN}  `],
    });
    const link = await linkFor(freshEmail("padded"), SECOND_ORIGIN);
    expect(link.startsWith(`${SECOND_ORIGIN}${CALLBACK}?`)).toBe(true);
  });

  it("leaves tenants without a stored magicLinkBaseUrl on Steward's own callback", async () => {
    await setTenantConfig({ allowedOrigins: [SECOND_ORIGIN] });
    const link = await linkFor(freshEmail("no-stored-base"), SECOND_ORIGIN);
    expect(link.startsWith(`${STEWARD_APP_URL}/auth/callback/email?`)).toBe(true);
    expect(link).not.toContain("secondary.example.test");
  });

  it("does not honour another tenant's allowlist", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE],
    });
    await setTenantConfig(
      {
        magicLinkBaseUrl: "https://other-tenant.example.test",
        magicLinkCallbackPath: CALLBACK,
        allowedOrigins: [SECOND_ORIGIN],
      },
      OTHER_TENANT_ID,
    );
    const link = await linkFor(freshEmail("cross-tenant"), SECOND_ORIGIN);
    expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
  });

  it("caches EmailAuth per {tenant, origin} without clobbering concurrent origins", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN, THIRD_ORIGIN],
    });

    await withCache(async () => {
      const [second, third, stored, secondAgain] = await Promise.all([
        auth.getEmailAuthForTenantOrigin(TENANT_ID, SECOND_ORIGIN),
        auth.getEmailAuthForTenantOrigin(TENANT_ID, THIRD_ORIGIN),
        auth.getEmailAuthForTenantOrigin(TENANT_ID, STORED_BASE),
        auth.getEmailAuthForTenantOrigin(TENANT_ID, SECOND_ORIGIN),
      ]);
      expect(baseUrlOf(second)).toBe(SECOND_ORIGIN);
      expect(baseUrlOf(third)).toBe(THIRD_ORIGIN);
      expect(baseUrlOf(stored)).toBe(STORED_BASE);
      expect(secondAgain).toBe(second);
      expect(second).not.toBe(third);
      // Stored-origin and no-origin requests share the ordinary tenant entry.
      expect(await auth.getEmailAuthForTenant(TENANT_ID)).toBe(stored);
      expect(await auth.getEmailAuthForTenantOrigin(TENANT_ID, undefined)).toBe(stored);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(3);

      // Links from the two origins stay on their own origins.
      const secondEmail = freshEmail("cache-second");
      const thirdEmail = freshEmail("cache-third");
      expect((await linkFor(secondEmail, SECOND_ORIGIN)).startsWith(SECOND_ORIGIN)).toBe(true);
      expect((await linkFor(thirdEmail, THIRD_ORIGIN)).startsWith(THIRD_ORIGIN)).toBe(true);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(3);
    });
  });

  it("invalidateEmailAuthForTenant evicts every origin entry for that tenant only", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN, THIRD_ORIGIN],
    });
    await setTenantConfig(
      {
        magicLinkBaseUrl: "https://other-tenant.example.test",
        magicLinkCallbackPath: CALLBACK,
        allowedOrigins: [SECOND_ORIGIN],
      },
      OTHER_TENANT_ID,
    );

    await withCache(async () => {
      const second = await auth.getEmailAuthForTenantOrigin(TENANT_ID, SECOND_ORIGIN);
      await auth.getEmailAuthForTenantOrigin(TENANT_ID, THIRD_ORIGIN);
      await auth.getEmailAuthForTenant(TENANT_ID);
      const otherTenant = await auth.getEmailAuthForTenantOrigin(OTHER_TENANT_ID, SECOND_ORIGIN);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(4);

      auth.invalidateEmailAuthForTenant(TENANT_ID);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(1);
      expect(await auth.getEmailAuthForTenantOrigin(OTHER_TENANT_ID, SECOND_ORIGIN)).toBe(
        otherTenant,
      );
      expect(await auth.getEmailAuthForTenantOrigin(TENANT_ID, SECOND_ORIGIN)).not.toBe(second);
    });
  });

  it("PUT /tenants/:id/config evicts origin entries so a removed origin stops producing links", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });

    await withCache(async () => {
      const before = await linkFor(freshEmail("before-put"), SECOND_ORIGIN);
      expect(before.startsWith(`${SECOND_ORIGIN}${CALLBACK}?`)).toBe(true);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(1);

      const response = await tenantApp.request(`/tenants/${TENANT_ID}/config`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ allowedOrigins: [STORED_BASE] }),
      });
      expect(response.status).toBe(200);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(0);

      const after = await linkFor(freshEmail("after-put"), SECOND_ORIGIN);
      expect(after.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    });

    const [stored] = await getDb()
      .select({ allowedOrigins: tenantConfigs.allowedOrigins })
      .from(tenantConfigs)
      .where(eq(tenantConfigs.tenantId, TENANT_ID));
    expect(stored?.allowedOrigins).toEqual([STORED_BASE]);
  });

  it("DELETE /tenants/:id/app-origins also evicts origin entries", async () => {
    await setTenantConfig({
      magicLinkBaseUrl: STORED_BASE,
      magicLinkCallbackPath: CALLBACK,
      allowedOrigins: [STORED_BASE, SECOND_ORIGIN],
    });

    await withCache(async () => {
      await auth.getEmailAuthForTenantOrigin(TENANT_ID, SECOND_ORIGIN);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(1);

      const response = await tenantApp.request(`/tenants/${TENANT_ID}/app-origins`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ origin: SECOND_ORIGIN }),
      });
      expect(response.status).toBe(200);
      expect(auth.emailAuthRequestCacheSizeForTests()).toBe(0);

      const link = await linkFor(freshEmail("after-delete"), SECOND_ORIGIN);
      expect(link.startsWith(`${STORED_BASE}${CALLBACK}?`)).toBe(true);
    });
  });
});
