import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { __resetAuditHmacKeyCacheForTests, closeDb, getDb, tenantConfigs, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";

const PLATFORM_KEY = "platform-email-config-validation-key";
const TENANT_ID = "platform-email-config-validation";

describe("PATCH /tenants/:tenantId/email-config callback validation", () => {
  let platformRoutes: Awaited<typeof import("../routes/platform")>["platformRoutes"];

  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "platform-email-config-validation-master";
    process.env.STEWARD_AUDIT_HMAC_KEY = "platform-email-config-validation-audit-key-entropy";
    __resetAuditHmacKeyCacheForTests();
    process.env.STEWARD_PLATFORM_KEYS = PLATFORM_KEY;
    process.env.STEWARD_PLATFORM_KEY_SCOPES = JSON.stringify({
      [PLATFORM_KEY]: [
        "platform:read",
        "platform:write",
        "platform:tenant-email-config:read",
        "platform:tenant-email-config:write",
      ],
    });
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    await getDb()
      .insert(tenants)
      .values({
        id: TENANT_ID,
        name: TENANT_ID,
        apiKeyHash: `${TENANT_ID}-hash`,
      });
    ({ platformRoutes } = await import("../routes/platform"));
  });

  afterAll(async () => {
    await closeDb();
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_AUDIT_HMAC_KEY;
    __resetAuditHmacKeyCacheForTests();
    delete process.env.STEWARD_PLATFORM_KEYS;
    delete process.env.STEWARD_PLATFORM_KEY_SCOPES;
  });

  function patch(body: Record<string, unknown>) {
    return platformRoutes.request(`/tenants/${TENANT_ID}/email-config`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Steward-Platform-Key": PLATFORM_KEY },
      body: JSON.stringify(body),
    });
  }

  async function stored() {
    const [row] = await getDb()
      .select({ emailConfig: tenantConfigs.emailConfig })
      .from(tenantConfigs)
      .where(eq(tenantConfigs.tenantId, TENANT_ID));
    return row?.emailConfig ?? null;
  }

  it("accepts an exact https origin and a canonical path", async () => {
    for (const body of [
      { magicLinkBaseUrl: "https://app.example.test", magicLinkCallbackPath: "/auth/email/verify" },
      {
        magicLinkBaseUrl: "https://app.example.test/",
        magicLinkCallbackPath: "/auth/callback/email",
      },
      { magicLinkBaseUrl: "https://app.example.test:8443", magicLinkCallbackPath: "/a-b_c~d/e" },
    ]) {
      const res = await patch(body);
      expect(res.status).toBe(200);
    }
    expect(await stored()).toMatchObject({
      magicLinkBaseUrl: "https://app.example.test:8443",
      magicLinkCallbackPath: "/a-b_c~d/e",
    });
  });

  const invalidBases = [
    "http://app.example.test",
    "javascript:alert(1)",
    "https://user:pass@app.example.test",
    "https://app.example.test/path",
    "https://app.example.test/?next=1",
    "https://app.example.test#frag",
    " https://app.example.test",
    "app.example.test",
  ];
  for (const magicLinkBaseUrl of invalidBases) {
    it(`rejects base ${JSON.stringify(magicLinkBaseUrl)}`, async () => {
      const before = await stored();
      const res = await patch({ magicLinkBaseUrl, magicLinkCallbackPath: "/auth/email/verify" });
      expect(res.status).toBe(400);
      expect(await stored()).toEqual(before);
    });
  }

  const invalidPaths = [
    "//alt.example.test/callback",
    "/\\alt.example.test/callback",
    "/\\/alt.example.test",
    "/%2f%2falt.example.test",
    "/%2F/alt.example.test",
    "/%5calt.example.test",
    "/auth/../../alt",
    "/auth/./callback",
    "/%2e%2e/alt",
    "/auth/%2E%2E/alt",
    "/auth/callback?next=https://alt.example.test",
    "/auth/callback#https://alt.example.test",
    "/auth/\tcallback",
    "/auth/ callback",
    "auth/callback",
    "/auth/%zz",
  ];
  for (const magicLinkCallbackPath of invalidPaths) {
    it(`rejects path ${JSON.stringify(magicLinkCallbackPath)}`, async () => {
      const before = await stored();
      const res = await patch({
        magicLinkBaseUrl: "https://app.example.test",
        magicLinkCallbackPath,
      });
      expect(res.status).toBe(400);
      expect(await stored()).toEqual(before);
    });
  }

  it("rejects a bad path even when sent alone (merged onto the stored base)", async () => {
    const res = await patch({ magicLinkCallbackPath: "/\\alt.example.test" });
    expect(res.status).toBe(400);
  });
});
