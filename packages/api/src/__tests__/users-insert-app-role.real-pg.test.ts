import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  createDb,
  tenantConfigs,
  tenants,
  users,
  userTenants,
  withRequestDatabase,
} from "@stwd/db";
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

async function siweResponse(account: ReturnType<typeof privateKeyToAccount>) {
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
  return request("/auth/verify", { message, signature });
}

async function siwe(
  account: ReturnType<typeof privateKeyToAccount>,
  expectedId = `eth:${account.address.toLowerCase()}`,
) {
  const response = await siweResponse(account);
  expect(response.status).toBe(200);
  const { userId, tenant } = (await response.json()) as { userId: string; tenant: { id: string } };
  expect(userId).toBeTruthy();
  expect(tenant.id).toBe(expectedId);
  return { userId, tenantId: tenant.id };
}

function checksummedAccount() {
  let account = privateKeyToAccount(generatePrivateKey());
  while (account.address === account.address.toLowerCase()) {
    account = privateKeyToAccount(generatePrivateKey());
  }
  return account;
}

/** Tenant ids the activated app login can see while bound to `tenantId`. */
function visibleTenantIds(tenantId: string, ids: string[]) {
  return client.begin(async (tx) => {
    await tx`select set_config('steward.tenant_id',${tenantId},true)`;
    const rows = await tx`select id from tenants where id in ${tx(ids)} order by id`;
    return rows.map((row) => row.id as string);
  });
}

async function seedLegacyOwner(ownerAddress: string) {
  const walletAddress = ownerAddress.toLowerCase();
  const tenantId = `t-${walletAddress.slice(2, 10)}`;
  await admin.db
    .insert(tenants)
    .values({ id: tenantId, name: tenantId, ownerAddress, apiKeyHash: crypto.randomUUID() });
  const userId = crypto.randomUUID();
  await admin.db.insert(users).values({ id: userId, walletAddress, walletChain: "ethereum" });
  await admin.db.insert(userTenants).values({ userId, tenantId, role: "owner" });
  return { userId, tenantId };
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
  test("historical SIWE owner signs in twice without duplicating tenant or user", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const address = account.address.toLowerCase();
    const legacy = await seedLegacyOwner(address);
    expect(await siwe(account, legacy.tenantId)).toEqual(legacy);
    expect(await siwe(account, legacy.tenantId)).toEqual(legacy);
    expect(
      await admin.client`select id from tenants where lower(owner_address)=${address}`,
    ).toHaveLength(1);
    expect(
      await admin.client`select id from users where lower(wallet_address)=${address}`,
    ).toHaveLength(1);
  });
  test("historical SIWE owner may be stored checksummed", async () => {
    const account = checksummedAccount();
    const legacy = await seedLegacyOwner(account.address);
    expect(await siwe(account, legacy.tenantId)).toEqual(legacy);
    expect(
      await admin.client`select id from tenants where lower(owner_address)=${account.address.toLowerCase()}`,
    ).toHaveLength(1);
  });
  test("a shared prefix never grants the other owner's legacy tenant", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const address = account.address.toLowerCase();
    const other = address.slice(0, -1) + (address.endsWith("0") ? "1" : "0");
    const legacy = await seedLegacyOwner(other);
    // The unique index covers the full owner, so this wallet can provision normally.
    const result = await siwe(account);
    expect(result.userId).not.toBe(legacy.userId);
    expect([
      ...(await admin.client`select owner_address, user_id, role from tenants t join user_tenants m on m.tenant_id=t.id where t.id=${legacy.tenantId}`),
    ]).toEqual([{ owner_address: other, user_id: legacy.userId, role: "owner" }]);
    // Bound to the signer's own tenant, RLS shows that row and hides the other owner's.
    expect(await visibleTenantIds(result.tenantId, [result.tenantId, legacy.tenantId])).toEqual([
      result.tenantId,
    ]);
  });
  test("a canonical id owned by another address fails closed without writes", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const address = account.address.toLowerCase();
    const id = `eth:${address}`;
    const ownerAddress = privateKeyToAccount(generatePrivateKey()).address.toLowerCase();
    await admin.db
      .insert(tenants)
      .values({ id, name: id, ownerAddress, apiKeyHash: crypto.randomUUID() });
    const response = await siweResponse(account);
    expect(response.status).toBe(500);
    expect((await response.json()) as { ok: boolean; error: string }).toEqual({
      ok: false,
      error: "Failed to create tenant",
    });
    expect(
      await admin.client`select id from users where lower(wallet_address)=${address}`,
    ).toHaveLength(0);
    expect(await admin.client`select user_id from user_tenants where tenant_id=${id}`).toHaveLength(
      0,
    );
    expect([...(await admin.client`select owner_address from tenants where id=${id}`)]).toEqual([
      { owner_address: ownerAddress },
    ]);
  });
  test("a non-derivable legacy id fails closed only for an exact owner", async () => {
    async function seedNonDerivable(ownerAddress: string) {
      const derived = `t-${ownerAddress.slice(2, 10).toLowerCase()}`;
      const tenantId = `${derived.slice(0, -1)}${derived.endsWith("0") ? "1" : "0"}`;
      await admin.db
        .insert(tenants)
        .values({ id: tenantId, name: tenantId, ownerAddress, apiKeyHash: crypto.randomUUID() });
      return tenantId;
    }
    const owners = (address: string) =>
      admin.client`select id from tenants where lower(owner_address)=${address} order by id`;

    // A lowercase owner collides on the owner index: clean 500, nothing written.
    const exact = privateKeyToAccount(generatePrivateKey());
    const exactAddress = exact.address.toLowerCase();
    const exactId = await seedNonDerivable(exactAddress);
    const response = await siweResponse(exact);
    expect(response.status).toBe(500);
    expect((await response.json()) as { ok: boolean; error: string }).toEqual({
      ok: false,
      error: "Failed to create tenant",
    });
    expect([...(await owners(exactAddress))]).toEqual([{ id: exactId }]);
    expect(
      await admin.client`select id from users where lower(wallet_address)=${exactAddress}`,
    ).toHaveLength(0);

    // A checksummed owner misses the case-sensitive index: canonical is created beside it.
    const mixed = checksummedAccount();
    const mixedAddress = mixed.address.toLowerCase();
    const mixedId = await seedNonDerivable(mixed.address);
    const canonical = `eth:${mixedAddress}`;
    expect((await siwe(mixed)).tenantId).toBe(canonical);
    // "eth:" sorts before "t-" in every collation.
    expect([...(await owners(mixedAddress))]).toEqual([{ id: canonical }, { id: mixedId }]);
  });
  test("canonical wins when case-sensitive owner uniqueness permits both ids", async () => {
    const account = checksummedAccount();
    const legacy = await seedLegacyOwner(account.address);
    const ownerAddress = account.address.toLowerCase();
    const id = `eth:${ownerAddress}`;
    await admin.db
      .insert(tenants)
      .values({ id, name: id, ownerAddress, apiKeyHash: crypto.randomUUID() });
    expect(await siwe(account)).toEqual({ userId: legacy.userId, tenantId: id });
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
