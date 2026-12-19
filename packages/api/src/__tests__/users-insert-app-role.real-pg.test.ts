import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createDb, tenantConfigs, tenants, withRequestDatabase } from "@stwd/db";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { Hono } from "hono";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createSiweMessage } from "viem/siwe";
import { authRoutes } from "../routes/auth";
import { platformRoutes } from "../routes/platform";
import { isolatedRlsDatabase } from "./isolated-rls-database";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("User creation proof requires a real PostgreSQL DATABASE_URL");
}
const isolated = isolatedRlsDatabase(source, "users_insert");
const { login, roles, options, isolatedUrl } = isolated;
const admin = createDb(isolatedUrl.href, options);
const { client, db } = createDb(login(roles.app), options);
const platformKey = crypto.randomUUID();
const app = new Hono().route("/platform", platformRoutes).route("/auth", authRoutes);
const open = "signup-open";
const invite = "signup-invite";

const environment = {
  NODE_ENV: "test",
  DATABASE_URL: login(roles.app),
  EMAIL_PROVIDER: "mock",
  SIWE_ALLOWED_DOMAINS: "steward.fi",
  STEWARD_APP_DATABASE_ROLE: roles.app,
  STEWARD_PLATFORM_DATABASE_URL: login(roles.platform),
  STEWARD_PLATFORM_DATABASE_ROLE: roles.platform,
  STEWARD_PLATFORM_KEYS: platformKey,
  STEWARD_PLATFORM_KEY_SCOPES: JSON.stringify({ [platformKey]: ["platform:*"] }),
  STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL: "true",
  STEWARD_JWT_SECRET: crypto.randomUUID(),
  STEWARD_EMAIL_CODE_SECRET: crypto.randomUUID(),
  STEWARD_AUDIT_HMAC_KEY: "ab".repeat(32),
  STEWARD_MASTER_PASSWORD: crypto.randomUUID(),
};
const previous = new Map(Object.keys(environment).map((key) => [key, process.env[key]]));
function request(path: string, body?: object) {
  return withRuntimeEnvironment(environment, () =>
    withRequestDatabase(db, async () =>
      app.request(path, {
        method: body ? "POST" : "GET",
        body: JSON.stringify(body),
        headers: {
          "content-type": "application/json",
          ...(path.startsWith("/platform/")
            ? { "X-Steward-Platform-Key": platformKey }
            : { origin: "https://steward.fi" }),
        },
      }),
    ),
  );
}
async function addMember(email: string) {
  const response = await request(`/platform/tenants/${invite}/members`, { email, role: "member" });
  expect(response.status).toBe(201);
}

async function verifyEmail(email: string, tenantId: string) {
  expect((await request("/auth/email/send", { email, tenantId })).status).toBe(200);
  const inbox = await request(`/auth/test/inbox/${encodeURIComponent(email)}`);
  expect(inbox.status).toBe(200);
  const { text } = (await inbox.json()) as { text: string };
  const code = text.match(/\b\d{6}\b/)?.[0];
  expect(code).toBeDefined();
  return request("/auth/email/code/verify", { email, tenantId, code });
}

async function siwe(account: ReturnType<typeof privateKeyToAccount>) {
  const { nonce } = (await (await request("/auth/nonce")).json()) as { nonce: string };
  const message = createSiweMessage({
    address: account.address,
    chainId: 1,
    domain: "steward.fi",
    nonce,
    uri: "https://steward.fi",
    version: "1",
    statement: "Sign in to Steward",
  });
  const signature = await account.signMessage({ message });
  const response = await request("/auth/verify", { message, signature });
  expect(response.status).toBe(200);
  const { userId, tenant } = (await response.json()) as { userId: string; tenant: { id: string } };
  expect(userId).toBeTruthy();
  expect(tenant.id).toBe(`eth:${account.address.toLowerCase()}`);
  return { userId, tenantId: tenant.id };
}

describe("users INSERT through the activated app login", () => {
  beforeAll(async () => {
    await isolated.activate();
    // Platform keys, JWT and the audit signer read process settings directly.
    Object.assign(process.env, environment);
    await admin.db
      .insert(tenants)
      .values([open, invite].map((id) => ({ id, name: id, apiKeyHash: id })));
    await admin.db.insert(tenantConfigs).values([
      { tenantId: open, joinMode: "open" },
      { tenantId: invite, joinMode: "invite" },
    ]);
    expect((await client`select current_user as role`)[0].role).toBe(roles.app);
  }, 120_000);
  afterAll(async () => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    await isolated.dispose(() =>
      Promise.all([client, admin.client].map((c) => c.end({ timeout: 2 }))),
    );
  }, 30_000);

  test("fresh tenant member gets database lifecycle defaults", async () => {
    const email = "fresh@example.test";
    await addMember(email);
    expect([
      ...(await admin.client`select deactivated_at,tokens_revoked_before::int from users where email=${email}`),
    ]).toEqual([{ deactivated_at: null, tokens_revoked_before: -1 }]);
  });
  test("open email login creates the user and membership", async () => {
    const email = "open@example.test";
    expect((await verifyEmail(email, open)).status).toBe(200);
    expect([
      ...(await admin.client`select role from users u join user_tenants m on u.id=m.user_id where u.email=${email} and m.tenant_id=${open}`),
    ]).toEqual([{ role: "member" }]);
  });
  test("invite-only rejects a non-member before creating a user", async () => {
    const email = "outsider@example.test";
    expect((await verifyEmail(email, invite)).status).toBe(403);
    expect(await admin.client`select id from users where email=${email}`).toHaveLength(0);
  });
  test("invite-only accepts a member added by the platform route", async () => {
    const email = "invited@example.test";
    await addMember(email);
    expect((await verifyEmail(email, invite)).status).toBe(200);
  });
  test("first SIWE login provisions a wallet identity", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    await siwe(account);
    expect(
      await admin.client`select id from users where wallet_address=${account.address.toLowerCase()}`,
    ).toHaveLength(1);
  });
  test("existing wallet SIWE reuses the same user and tenant", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const first = await siwe(account);
    expect(await siwe(account)).toEqual(first);
  });
  test("guest creation succeeds", async () => {
    expect((await request("/auth/guest", { tenantId: open })).status).toBe(200);
  });
  test("the app still cannot name deactivated_at even with DEFAULT", async () => {
    await expect(
      Promise.resolve(
        client`insert into users (email,deactivated_at) values ('closed@example.test',default)`,
      ),
    ).rejects.toMatchObject({ code: "42501" });
  });
});
