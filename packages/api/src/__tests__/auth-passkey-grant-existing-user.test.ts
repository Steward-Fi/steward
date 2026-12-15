import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout, spyOn } from "bun:test";
import { randomUUID } from "node:crypto";
import { PasskeyAuth } from "@stwd/auth";
import { accounts, authenticators, closeDb, getDb, tenantConfigs, tenants, users } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";

process.env.NODE_ENV = "test";
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_MASTER_PASSWORD = "passkey-grant-existing-master-password";
process.env.STEWARD_JWT_SECRET = "passkey-grant-existing-jwt-secret-with-enough-entropy";
process.env.STEWARD_AUDIT_HMAC_KEY = "passkey-grant-existing-audit-key-with-enough-entropy";
process.env.STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL = "true";
process.env.PASSKEY_RP_ID = "app.example.test";
process.env.PASSKEY_ORIGIN = "https://app.example.test";
process.env.PASSKEY_ALLOWED_ORIGINS = "https://app.example.test,https://alt.example.test";
setDefaultTimeout(60_000);

const ORIGIN = "https://app.example.test";
const TENANT_A = "passkey-grant-existing-a";
const TENANT_B = "passkey-grant-existing-b";

let auth: typeof import("../routes/auth");

type Json = Record<string, unknown>;

async function post(path: string, body: Json, tenantId: string, origin = ORIGIN) {
  const response = await auth.authRoutes.request(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: origin,
      "X-Steward-Tenant": tenantId,
    },
    body: JSON.stringify(body),
  });
  return { status: response.status, json: (await response.json()) as Json };
}

async function grantFor(email: string, tenantId: string): Promise<string> {
  const grant = `grant-${randomUUID()}`;
  await auth._seedEmailGrantForTests(grant, email, tenantId);
  return grant;
}

function options(email: string, emailGrant: string, tenantId: string, origin = ORIGIN) {
  return post("/passkey/register/options", { email, emailGrant, tenantId }, tenantId, origin);
}

function verify(email: string, emailGrant: string, tenantId: string, credentialId: string) {
  return post(
    "/passkey/register/verify",
    {
      email,
      emailGrant,
      tenantId,
      response: { id: credentialId, response: { transports: ["internal"] } },
    },
    tenantId,
  );
}

function mockCeremony() {
  return spyOn(PasskeyAuth.prototype, "verifyRegistration").mockImplementation(
    async (_userId, response) => ({
      verified: true,
      registrationInfo: {
        credential: {
          id: (response as { id: string }).id,
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
        },
        credentialDeviceType: "singleDevice",
        credentialBackedUp: false,
        origin: ORIGIN,
        rpID: "app.example.test",
      },
    }),
  );
}

async function userByEmail(email: string) {
  const [row] = await getDb().select().from(users).where(eq(users.email, email));
  return row;
}

async function authenticatorCount(userId: string): Promise<number> {
  const rows = await getDb()
    .select({ id: authenticators.id })
    .from(authenticators)
    .where(eq(authenticators.userId, userId));
  return rows.length;
}

beforeAll(async () => {
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  auth = await import("../routes/auth");
  await getDb()
    .insert(tenants)
    .values([
      { id: TENANT_A, name: TENANT_A, apiKeyHash: `${TENANT_A}-hash` },
      { id: TENANT_B, name: TENANT_B, apiKeyHash: `${TENANT_B}-hash` },
    ]);
  await getDb()
    .insert(tenantConfigs)
    .values([
      { tenantId: TENANT_A, joinMode: "open" },
      { tenantId: TENANT_B, joinMode: "open" },
    ]);
});

afterAll(async () => {
  await closeDb();
});

describe("verified-email grant cannot attach a passkey to an existing account", () => {
  it("refuses options and verify for an existing verified account with no passkey", async () => {
    const email = `existing-verified-${randomUUID().slice(0, 8)}@app.example.test`;
    const [existing] = await getDb()
      .insert(users)
      .values({ email, emailVerified: true })
      .returning();
    const grant = await grantFor(email, TENANT_A);

    const opts = await options(email, grant, TENANT_A);
    expect(opts.status).toBe(409);
    expect(opts.json).toMatchObject({ ok: false, code: "account_exists" });

    const ceremony = mockCeremony();
    try {
      const res = await verify(email, grant, TENANT_A, `cred-${randomUUID()}`);
      expect(res.status).toBe(409);
      expect(res.json).toMatchObject({ ok: false, code: "account_exists" });
      expect(res.json.token).toBeUndefined();
    } finally {
      ceremony.mockRestore();
    }
    expect(await authenticatorCount(existing!.id)).toBe(0);
  });

  it("refuses an existing unverified account that has a linked OAuth identity", async () => {
    const email = `existing-oauth-${randomUUID().slice(0, 8)}@app.example.test`;
    const [existing] = await getDb()
      .insert(users)
      .values({ email, emailVerified: false })
      .returning();
    await getDb()
      .insert(accounts)
      .values({ userId: existing!.id, provider: "google", providerAccountId: randomUUID() });
    const grant = await grantFor(email, TENANT_A);

    const opts = await options(email, grant, TENANT_A);
    expect(opts.status).toBe(409);
    expect(opts.json).toMatchObject({ code: "account_exists" });

    const ceremony = mockCeremony();
    try {
      const res = await verify(email, grant, TENANT_A, `cred-${randomUUID()}`);
      expect(res.status).toBe(409);
    } finally {
      ceremony.mockRestore();
    }
    expect(await authenticatorCount(existing!.id)).toBe(0);
  });

  it("refuses verify when the account was created outside the grant flow, even with no options call", async () => {
    const email = `existing-bare-${randomUUID().slice(0, 8)}@app.example.test`;
    const [existing] = await getDb()
      .insert(users)
      .values({ email, emailVerified: false })
      .returning();
    const grant = await grantFor(email, TENANT_A);
    const ceremony = mockCeremony();
    try {
      const res = await verify(email, grant, TENANT_A, `cred-${randomUUID()}`);
      expect(res.status).toBe(409);
      expect(res.json).toMatchObject({ code: "account_exists" });
    } finally {
      ceremony.mockRestore();
    }
    expect(await authenticatorCount(existing!.id)).toBe(0);
  });

  it("does not let a first-enrollment intent from tenant A authorize tenant B", async () => {
    const email = `cross-tenant-${randomUUID().slice(0, 8)}@app.example.test`;
    const grantA = await grantFor(email, TENANT_A);
    expect((await options(email, grantA, TENANT_A)).status).toBe(200);

    const grantB = await grantFor(email, TENANT_B);
    const optsB = await options(email, grantB, TENANT_B);
    expect(optsB.status).toBe(409);
    expect(optsB.json).toMatchObject({ code: "account_exists" });
  });

  it("does not let a first-enrollment intent for one RP authorize another RP", async () => {
    const email = `cross-rp-${randomUUID().slice(0, 8)}@app.example.test`;
    const grant = await grantFor(email, TENANT_A);
    expect((await options(email, grant, TENANT_A)).status).toBe(200);
    const other = await options(email, grant, TENANT_A, "https://alt.example.test");
    expect(other.status).toBe(409);
    expect(other.json).toMatchObject({ code: "account_exists" });
  });

  it("still enrolls a brand-new account, including a retry after a failed ceremony", async () => {
    const email = `brand-new-${randomUUID().slice(0, 8)}@app.example.test`;
    const grant = await grantFor(email, TENANT_A);

    expect((await options(email, grant, TENANT_A)).status).toBe(200);
    const failed = await post(
      "/passkey/register/verify",
      { email, emailGrant: grant, tenantId: TENANT_A, response: { malformed: true } },
      TENANT_A,
    );
    expect(failed.status).toBe(400);
    expect((await options(email, grant, TENANT_A)).status).toBe(200);

    const ceremony = mockCeremony();
    try {
      const res = await verify(email, grant, TENANT_A, `cred-${randomUUID()}`);
      expect(res.status).toBe(200);
      expect(typeof res.json.token).toBe("string");
    } finally {
      ceremony.mockRestore();
    }
    const created = await userByEmail(email);
    expect(created?.emailVerified).toBe(true);
    expect(await authenticatorCount(created!.id)).toBe(1);

    // The intent is spent: a second grant cannot add another passkey.
    const second = await grantFor(email, TENANT_A);
    const again = await options(email, second, TENANT_A);
    expect(again.status).toBe(409);
  });

  it("recovers an abandoned first enrollment when the user returns with a fresh verified-email grant", async () => {
    const email = `abandoned-${randomUUID().slice(0, 8)}@app.example.test`;
    const firstGrant = await grantFor(email, TENANT_A);
    const firstOpts = await options(email, firstGrant, TENANT_A);
    expect(firstOpts.status).toBe(200);

    // User abandons ceremony; later returns with a brand-new OTP grant.
    const freshGrant = await grantFor(email, TENANT_A);
    const retryOpts = await options(email, freshGrant, TENANT_A);
    expect(retryOpts.status).toBe(200);

    const ceremony = mockCeremony();
    try {
      const res = await verify(email, freshGrant, TENANT_A, `cred-recovered-${randomUUID()}`);
      expect(res.status).toBe(200);
      expect(typeof res.json.token).toBe("string");
    } finally {
      ceremony.mockRestore();
    }
    const created = await userByEmail(email);
    expect(created?.emailVerified).toBe(true);
    expect(await authenticatorCount(created!.id)).toBe(1);
  });

  it("rejects duplicate credential conflicts without marking enrolled and keeps pending enrollment recoverable", async () => {
    // Another user already owns this credentialId.
    const existingCredId = `cred-dup-${randomUUID()}`;
    const [otherUser] = await getDb()
      .insert(users)
      .values({ email: `owner-${randomUUID().slice(0, 8)}@app.example.test`, emailVerified: true })
      .returning();
    await getDb()
      .insert(authenticators)
      .values({
        userId: otherUser!.id,
        credentialId: existingCredId,
        credentialPublicKey: "AQID",
        rpId: "app.example.test",
        counter: 0,
        credentialDeviceType: "singleDevice",
        credentialBackedUp: false,
        transports: ["internal"],
      });

    const email = `conflict-${randomUUID().slice(0, 8)}@app.example.test`;
    const grant1 = await grantFor(email, TENANT_A);
    expect((await options(email, grant1, TENANT_A)).status).toBe(200);

    const ceremony = mockCeremony();
    try {
      const conflictRes = await verify(email, grant1, TENANT_A, existingCredId);
      expect(conflictRes.status).toBe(409);
      expect(conflictRes.json).toMatchObject({ ok: false, code: "credential_already_registered" });
      expect(conflictRes.json.token).toBeUndefined();

      // Transaction rolled back: email still unverified, 0 authenticators, and
      // the durable pending enrollment marker survived for recovery.
      const afterConflict = await userByEmail(email);
      expect(afterConflict?.emailVerified).toBe(false);
      expect(await authenticatorCount(afterConflict!.id)).toBe(0);

      const grant2 = await grantFor(email, TENANT_A);
      expect((await options(email, grant2, TENANT_A)).status).toBe(200);
      const okRes = await verify(email, grant2, TENANT_A, `cred-fresh-${randomUUID()}`);
      expect(okRes.status).toBe(200);
      expect(typeof okRes.json.token).toBe("string");
    } finally {
      ceremony.mockRestore();
    }

    const finalUser = await userByEmail(email);
    expect(finalUser?.emailVerified).toBe(true);
    expect(await authenticatorCount(finalUser!.id)).toBe(1);
  });
});
