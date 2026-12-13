import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  mock,
  setDefaultTimeout,
} from "bun:test";
import {
  createCipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
} from "node:crypto";
import { generateApiKey } from "@stwd/auth";
import {
  agents,
  agentWallets,
  auditEvents,
  closeDb,
  encryptedChainKeys,
  encryptedKeys,
  getDb,
  tenantConfigs,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import type { AppVariables } from "../services/context";

const dispatchWebhookMock = mock(() => {});

mock.module("../services/webhook-dispatch", () => ({
  dispatchWebhook: dispatchWebhookMock,
  dispatchWebhookDurably: mock(async () => {}),
  WebhookConfigBusyError: class extends Error {},
}));

const TENANT_ID = `vault-mfa-tenant-${Date.now()}`;
const AGENT_ID = `vault-mfa-agent-${Date.now()}`;
const OTHER_AGENT_ID = `vault-mfa-other-agent-${Date.now()}`;
const USER_ID = crypto.randomUUID();

setDefaultTimeout(30000);

let apiKey = "";
let createSessionToken: typeof import("../routes/auth").createSessionToken;
let getImportSessionBackend: typeof import("../routes/auth").getImportSessionBackend;
let tenantAuth: typeof import("../services/context").tenantAuth;
let vaultRoutes: typeof import("../routes/vault").vaultRoutes;
let previousJwtSecret: string | undefined;
let previousAuditHmacKey: string | undefined;
let previousNodeEnv: string | undefined;
let previousStewardEnv: string | undefined;
let previousPlaintextProductionExport: string | undefined;

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLength = (4 - (padded.length % 4)) % 4;
  const binary = atob(`${padded}${"=".repeat(paddingLength)}`);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function encryptedImportPayload(input: {
  importSessionId: string;
  tenantId: string;
  agentId: string;
  chain: "evm" | "solana";
  publicKey: string;
  privateKey: string;
}) {
  const clientKeyPair = generateKeyPairSync("x25519");
  const serverPublicKey = createPublicKey({
    key: base64UrlDecode(input.publicKey) as never,
    type: "spki",
    format: "der",
  });
  const sharedSecret = diffieHellman({
    privateKey: clientKeyPair.privateKey,
    publicKey: serverPublicKey,
  });
  const info = new TextEncoder().encode(
    `steward:vault-import:v1:${input.tenantId}:${input.agentId}:${input.chain}:${input.importSessionId}`,
  );
  const aesKey = hkdfSync("sha256", sharedSecret, new Uint8Array(), info, 32);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = createCipheriv("aes-256-gcm", aesKey as never, iv as never);
  cipher.setAAD(new TextEncoder().encode(input.importSessionId));
  const plaintext = new TextEncoder().encode(input.privateKey);
  const first = cipher.update(plaintext);
  const final = cipher.final();
  const ciphertext = new Uint8Array(first.length + final.length);
  ciphertext.set(first, 0);
  ciphertext.set(final, first.length);
  const tag = cipher.getAuthTag();

  return {
    importSessionId: input.importSessionId,
    ephemeralPublicKey: base64UrlEncode(
      clientKeyPair.publicKey.export({ type: "spki", format: "der" }) as Uint8Array,
    ),
    iv: base64UrlEncode(iv),
    ciphertext: base64UrlEncode(ciphertext),
    tag: base64UrlEncode(tag),
  };
}

async function makeApp() {
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", tenantAuth);
  app.route("/vault", vaultRoutes);
  return app;
}

async function sessionToken(extra?: Record<string, unknown>) {
  return createSessionToken("0x0000000000000000000000000000000000000001", TENANT_ID, {
    userId: USER_ID,
    ...extra,
  });
}

async function failCompletionAudit<T>(action: string, run: () => Promise<T>): Promise<T> {
  const fn = sql.identifier(`fail_${action.replaceAll(".", "_")}_${randomSuffix()}`);
  await getDb().execute(
    sql`CREATE FUNCTION ${fn}() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''injected completion audit failure''; END'`,
  );
  await getDb().execute(sql`CREATE TRIGGER ${fn} BEFORE INSERT ON audit_events
    FOR EACH ROW WHEN (NEW.action = ${sql.raw(`'${action}'`)}) EXECUTE FUNCTION ${fn}()`);
  try {
    return await run();
  } finally {
    await getDb().execute(sql`DROP TRIGGER IF EXISTS ${fn} ON audit_events`);
    await getDb().execute(sql`DROP FUNCTION IF EXISTS ${fn}()`);
  }
}
function randomSuffix(): string {
  return crypto.randomUUID().replaceAll("-", "").slice(0, 12);
}

describe("vault MFA-sensitive actions", () => {
  let app: Awaited<ReturnType<typeof makeApp>>;

  beforeAll(async () => {
    previousJwtSecret = process.env.STEWARD_JWT_SECRET;
    previousAuditHmacKey = process.env.STEWARD_AUDIT_HMAC_KEY;
    previousNodeEnv = process.env.NODE_ENV;
    previousStewardEnv = process.env.STEWARD_ENV;
    previousPlaintextProductionExport =
      process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION;
    process.env.STEWARD_JWT_SECRET = "vault-mfa-sensitive-actions-jwt-secret-with-enough-entropy";
    process.env.STEWARD_AUDIT_HMAC_KEY =
      "vault-mfa-sensitive-actions-audit-hmac-key-with-enough-entropy";
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "vault-mfa-master-password";
    process.env.STEWARD_ALLOW_PRIVATE_KEY_EXPORT = "true";
    process.env.STEWARD_ALLOW_VAULT_PRIVATE_KEY_EXPORT = "true";
    process.env.STEWARD_ALLOW_PRIVATE_KEY_IMPORT = "true";
    process.env.STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT = "true";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });

    const keyPair = generateApiKey();
    apiKey = keyPair.key;
    await getDb().insert(tenants).values({
      id: TENANT_ID,
      name: "Vault MFA Tenant",
      apiKeyHash: keyPair.hash,
    });
    await getDb().insert(users).values({
      id: USER_ID,
      email: "vault-mfa@example.test",
      emailVerified: true,
    });
    await getDb().insert(userTenants).values({
      userId: USER_ID,
      tenantId: TENANT_ID,
      role: "admin",
    });
    await getDb().insert(agents).values({
      id: AGENT_ID,
      tenantId: TENANT_ID,
      name: "Vault MFA Agent",
      walletAddress: "0x0000000000000000000000000000000000000001",
    });
    await getDb().insert(agents).values({
      id: OTHER_AGENT_ID,
      tenantId: TENANT_ID,
      name: "Other Vault MFA Agent",
      walletAddress: "0x0000000000000000000000000000000000000002",
    });

    ({ createSessionToken, getImportSessionBackend } = await import("../routes/auth"));
    ({ tenantAuth } = await import("../services/context"));
    ({ vaultRoutes } = await import("../routes/vault"));
    app = await makeApp();
  });

  beforeEach(() => {
    dispatchWebhookMock.mockClear();
  });

  afterAll(async () => {
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_ALLOW_PRIVATE_KEY_EXPORT;
    delete process.env.STEWARD_ALLOW_VAULT_PRIVATE_KEY_EXPORT;
    delete process.env.STEWARD_ALLOW_PRIVATE_KEY_IMPORT;
    delete process.env.STEWARD_ALLOW_VAULT_PRIVATE_KEY_IMPORT;
    delete process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION;
    if (previousNodeEnv === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = previousNodeEnv;
    }
    if (previousStewardEnv === undefined) {
      delete process.env.STEWARD_ENV;
    } else {
      process.env.STEWARD_ENV = previousStewardEnv;
    }
    if (previousPlaintextProductionExport !== undefined) {
      process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION =
        previousPlaintextProductionExport;
    }
    if (previousJwtSecret === undefined) {
      delete process.env.STEWARD_JWT_SECRET;
    } else {
      process.env.STEWARD_JWT_SECRET = previousJwtSecret;
    }
    if (previousAuditHmacKey === undefined) {
      delete process.env.STEWARD_AUDIT_HMAC_KEY;
    } else {
      process.env.STEWARD_AUDIT_HMAC_KEY = previousAuditHmacKey;
    }
  });

  it("rejects API-key auth for vault private-key export even when export flags are enabled", async () => {
    const res = await app.request(`/vault/${AGENT_ID}/export`, {
      method: "POST",
      headers: { "X-Steward-Tenant": TENANT_ID, "X-Steward-Key": apiKey },
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).toBe(403);
    expect(body.ok).toBe(false);
    // API-key auth must not reach the MFA-only export path; private-key export
    // requires an authenticated tenant admin session first.
    expect(body.error).toContain("tenant admin session authentication");
  });

  it("rejects tenant admin session export without recent MFA", async () => {
    const token = await sessionToken();
    const res = await app.request(`/vault/${AGENT_ID}/export`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).toBe(403);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("recent MFA");
    expect(dispatchWebhookMock).not.toHaveBeenCalled();
  });

  it("allows recent MFA to reach vault export handling", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const res = await app.request(`/vault/${AGENT_ID}/export`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).not.toBe(403);
    expect(body.error ?? "").not.toContain("recent MFA step-up");
    expect(body.error ?? "").not.toContain("tenant admin session authentication");
  });

  it("honors per-surface MFA max-age windows for private-key import/export", async () => {
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: TENANT_ID,
        authAbuseConfig: {
          mfa: {
            maxAgeSeconds: 3600,
            maxAgeFor: { keyImport: 30, keyExport: 60 },
          },
        },
      })
      .onConflictDoUpdate({
        target: tenantConfigs.tenantId,
        set: {
          authAbuseConfig: {
            mfa: {
              maxAgeSeconds: 3600,
              maxAgeFor: { keyImport: 30, keyExport: 60 },
            },
          },
        },
      });

    try {
      const token = await sessionToken({
        mfaVerifiedAt: Date.now() - 45_000,
        mfaMethod: "totp",
      });
      const importRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ chain: "evm" }),
      });
      const importBody = (await importRes.json()) as { ok: boolean; error?: string };
      expect(importRes.status).toBe(403);
      expect(importBody.error).toContain("recent MFA step-up");

      const exportRes = await app.request(`/vault/${AGENT_ID}/export`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const exportBody = (await exportRes.json()) as { ok: boolean; error?: string };
      expect(exportRes.status).not.toBe(403);
      expect(exportBody.error ?? "").not.toContain("recent MFA step-up");
    } finally {
      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));
    }
  });

  it("rejects production plaintext vault export responses without the production override", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    process.env.STEWARD_ENV = "prod";
    delete process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION;

    try {
      const res = await app.request(`/vault/${AGENT_ID}/export`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const body = (await res.json()) as { ok: boolean; error?: string };

      expect(res.status).toBe(403);
      expect(body.ok).toBe(false);
      expect(body.error).toContain("disabled in production");
      expect(dispatchWebhookMock).not.toHaveBeenCalled();
    } finally {
      if (previousStewardEnv === undefined) {
        delete process.env.STEWARD_ENV;
      } else {
        process.env.STEWARD_ENV = previousStewardEnv;
      }
      if (previousPlaintextProductionExport === undefined) {
        delete process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION;
      } else {
        process.env.STEWARD_ALLOW_PLAINTEXT_KEY_EXPORT_IN_PRODUCTION =
          previousPlaintextProductionExport;
      }
    }
  });

  it("rolls back the imported key when the import completion audit fails (#966)", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const snapshot = async () => ({
      agent: await getDb().select().from(agents).where(eq(agents.id, AGENT_ID)),
      legacy: await getDb().select().from(encryptedKeys).where(eq(encryptedKeys.agentId, AGENT_ID)),
      chain: await getDb()
        .select()
        .from(encryptedChainKeys)
        .where(eq(encryptedChainKeys.agentId, AGENT_ID)),
      wallets: await getDb().select().from(agentWallets).where(eq(agentWallets.agentId, AGENT_ID)),
    });
    const before = await snapshot();
    const response = await failCompletionAudit("vault.key.import", () =>
      app.request(`/vault/${AGENT_ID}/import`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ privateKey: `0x${"7".repeat(64)}`, chain: "evm" }),
      }),
    );
    expect(response.status).toBe(500);
    expect(await snapshot()).toEqual(before);
  });

  // Delete the agent and recreate it with every exposed field identical
  // (same id, tenant, name, address, platform binding and timestamps).
  async function replaceAgentWithIdenticalRow(agentId: string) {
    const [row] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    await getDb().delete(agents).where(eq(agents.id, agentId));
    // The original generation is supplied on purpose: the database must
    // override it, so the recreated row cannot impersonate the original.
    await getDb().insert(agents).values(row);
    const [recreated] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    const { generation: recreatedGeneration, ...recreatedColumns } = recreated;
    const { generation: originalGeneration, ...originalColumns } = row;
    expect(recreatedColumns).toEqual(originalColumns);
    expect(recreatedGeneration).toBeGreaterThan(originalGeneration);
    return recreated;
  }
  // Runs `replace` after the route has done all of its own reads and before
  // the vault unit takes its locks: the route's call into Vault.importKey.
  async function withReplacementBeforeLock<T>(agentId: string, request: () => Promise<T>) {
    const { Vault } = await import("@stwd/vault");
    const original = Vault.prototype.importKey;
    let replaced = 0;
    Vault.prototype.importKey = async function (...args) {
      if (args[1] === agentId) {
        replaced += 1;
        await replaceAgentWithIdenticalRow(agentId);
      }
      return original.apply(this, args);
    };
    try {
      const result = await request();
      expect(replaced).toBe(1);
      return result;
    } finally {
      Vault.prototype.importKey = original;
    }
  }
  const keyRows = async (agentId: string) => ({
    legacy: await getDb().select().from(encryptedKeys).where(eq(encryptedKeys.agentId, agentId)),
    chain: await getDb()
      .select()
      .from(encryptedChainKeys)
      .where(eq(encryptedChainKeys.agentId, agentId)),
    wallets: await getDb().select().from(agentWallets).where(eq(agentWallets.agentId, agentId)),
  });

  it("existing-only POST /import decides on the locked row: missing is 404, protected is 403, nothing is created (#966)", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const agentId = `vault-mfa-locked-first-${Date.now()}`;
    const seed = () =>
      getDb().insert(agents).values({
        id: agentId,
        tenantId: TENANT_ID,
        name: "Locked first",
        walletAddress: "0x00000000000000000000000000000000000000d1",
      });
    await seed();
    const post = () =>
      app.request(`/vault/${agentId}/import`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ privateKey: `0x${"5".repeat(64)}`, chain: "evm" }),
      });
    // Runs `change` after every read the route does itself and before the
    // vault unit takes its locks.
    const { Vault } = await import("@stwd/vault");
    const original = Vault.prototype.importKey;
    const withChangeBeforeLock = async (change: () => Promise<unknown>) => {
      let changed = 0;
      Vault.prototype.importKey = async function (...args) {
        if (args[1] === agentId) {
          changed += 1;
          await change();
        }
        return original.apply(this, args);
      };
      try {
        const response = await post();
        expect(changed).toBe(1);
        return response;
      } finally {
        Vault.prototype.importKey = original;
      }
    };

    // Replaced by a PROTECTED agent after the unlocked precheck passed: the
    // locked row refuses with the endpoint's protected 403, not a 500.
    const protectedResponse = await withChangeBeforeLock(async () => {
      await getDb().delete(agents).where(eq(agents.id, agentId));
      await seed();
      await getDb()
        .update(agents)
        .set({
          isProtected: true,
          protectedConfig: {
            version: 1,
            pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
            officerUserIds: [crypto.randomUUID()],
            requiredApprovals: 1,
            reviewDigestPolicy: "required",
          },
        })
        .where(eq(agents.id, agentId));
    });
    expect(protectedResponse.status).toBe(403);
    expect(await protectedResponse.json()).toEqual({
      ok: false,
      code: "PROTECTED_AGENT_IMMUTABLE",
      error: "Key import is forbidden for protected signer agents",
    });
    expect(await keyRows(agentId)).toEqual({ legacy: [], chain: [], wallets: [] });

    // Deleted before the lock: not found on the locked read, never a create.
    await getDb().delete(agents).where(eq(agents.id, agentId));
    await seed();
    const missing = await withChangeBeforeLock(() =>
      getDb().delete(agents).where(eq(agents.id, agentId)),
    );
    expect(missing.status).toBe(404);
    expect(await getDb().select().from(agents).where(eq(agents.id, agentId))).toHaveLength(0);
    expect(await keyRows(agentId)).toEqual({ legacy: [], chain: [], wallets: [] });

    // Accepted single-request semantics (locked-first): an UNPROTECTED agent
    // recreated under the same id is the current target of this request,
    // authorized on the locked row, and is written. Nothing read before the
    // lock is bound; only the two-request flow binds a generation.
    await seed();
    const replaced = await withChangeBeforeLock(() => replaceAgentWithIdenticalRow(agentId));
    expect(replaced.status).toBe(200);
    expect((await keyRows(agentId)).chain).toHaveLength(1);
    const completions = (
      await getDb()
        .select({ action: auditEvents.action })
        .from(auditEvents)
        .where(eq(auditEvents.resourceId, agentId))
    ).map((row) => row.action);
    expect(completions.filter((action) => action === "vault.key.import")).toHaveLength(1);
    expect(completions.filter((action) => action === "vault.key.import.authorized")).toHaveLength(
      3,
    );
    // The route does not read a row version for this single-request path.
    const routeSource = await Bun.file(new URL("../routes/vault.ts", import.meta.url)).text();
    const plaintextRoute = routeSource.slice(
      routeSource.indexOf('vaultRoutes.post("/:agentId/import", async'),
      routeSource.indexOf('vaultRoutes.post("/:agentId/export"'),
    );
    expect(plaintextRoute).toContain("authorize: lockedRowIsAuthoritative()");
    expect(plaintextRoute).not.toContain("getAgentGeneration");
    expect(plaintextRoute).not.toContain("sessionGeneration");
    await getDb().delete(agents).where(eq(agents.id, agentId));
  });

  it("POST /import/submit binds the session to the agent generation recorded at init (#966)", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const agentId = `vault-mfa-session-bound-${Date.now()}`;
    await getDb().insert(agents).values({
      id: agentId,
      tenantId: TENANT_ID,
      name: "Session bound",
      walletAddress: "0x00000000000000000000000000000000000000d2",
    });
    const generation = async () =>
      (
        await getDb()
          .select({ generation: agents.generation })
          .from(agents)
          .where(eq(agents.id, agentId))
      )[0]?.generation as number;
    const init = async () => {
      const response = await app.request(`/vault/${agentId}/import/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ chain: "evm" }),
      });
      expect(response.status).toBe(200);
      return ((await response.json()) as { data: { importSessionId: string; publicKey: string } })
        .data;
    };
    const submit = (session: { importSessionId: string; publicKey: string }) =>
      app.request(`/vault/${agentId}/import/submit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(
          encryptedImportPayload({
            importSessionId: session.importSessionId,
            tenantId: TENANT_ID,
            agentId,
            chain: "evm",
            publicKey: session.publicKey,
            privateKey: `0x${"6".repeat(64)}`,
          }),
        ),
      });
    const expectConflict = async (response: Response) => {
      expect(response.status).toBe(409);
      expect(await response.json()).toEqual({
        ok: false,
        code: "AGENT_GENERATION_CONFLICT",
        error: "Agent changed since the import session was issued; restart the import",
      });
      expect(await keyRows(agentId)).toEqual({ legacy: [], chain: [], wallets: [] });
    };

    // Modified between init and submit (a rename).
    const renamed = await init();
    await getDb().update(agents).set({ name: "Renamed after init" }).where(eq(agents.id, agentId));
    await expectConflict(await submit(renamed));

    // A no-op UPDATE also advances the generation: every writer bumps it.
    const noop = await init();
    const beforeNoop = await generation();
    await getDb().execute(sql`UPDATE agents SET name = name WHERE id = ${agentId}`);
    expect(await generation()).toBeGreaterThan(beforeNoop);
    await expectConflict(await submit(noop));

    // Deleted and recreated under the same id with identical columns.
    const stale = await init();
    await replaceAgentWithIdenticalRow(agentId);
    await expectConflict(await submit(stale));

    // Replaced inside the submit request, after its reads and before the lock.
    const racing = await init();
    await expectConflict(await withReplacementBeforeLock(agentId, () => submit(racing)));

    // Protected after init. Protecting is a write, so the session is stale:
    // the generation conflict takes precedence over the protected refusal.
    const protect = () =>
      getDb()
        .update(agents)
        .set({
          isProtected: true,
          protectedConfig: {
            version: 1,
            pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
            officerUserIds: [crypto.randomUUID()],
            requiredApprovals: 1,
            reviewDigestPolicy: "required",
          },
        })
        .where(eq(agents.id, agentId));
    const unprotect = () =>
      getDb()
        .update(agents)
        .set({ isProtected: false, protectedConfig: null })
        .where(eq(agents.id, agentId));
    // (a) protection lands before submit starts: the unlocked posture read
    // sees a protected agent and must not pre-empt the valid session.
    const protectedBeforeSubmit = await init();
    await protect();
    await expectConflict(await submit(protectedBeforeSubmit));
    // Without a valid session the protected refusal is still the answer.
    const noSession = await submit({
      importSessionId: "not-a-session",
      publicKey: stale.publicKey,
    });
    expect(noSession.status).toBe(403);
    expect(((await noSession.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");
    await unprotect();
    // (b) protection lands inside submit, after its unlocked reads and before
    // the vault lock: the locked compare runs before the posture check.
    const protectedInsideSubmit = await init();
    {
      const { Vault } = await import("@stwd/vault");
      const original = Vault.prototype.importKey;
      let protectedInside = 0;
      Vault.prototype.importKey = async function (...args) {
        if (args[1] === agentId) {
          protectedInside += 1;
          await protect();
        }
        return original.apply(this, args);
      };
      try {
        await expectConflict(await submit(protectedInsideSubmit));
      } finally {
        Vault.prototype.importKey = original;
      }
      expect(protectedInside).toBe(1);
    }
    await unprotect();

    // A session issued before generations existed carries none: refused.
    const legacy = await init();
    const {
      getImportSessionBackend: backend,
      encryptImportSessionJson,
      decryptImportSessionJson,
    } = await import("../routes/auth");
    const key = `vault-agent:${legacy.importSessionId}`;
    const stored = decryptImportSessionJson<Record<string, unknown>>(
      (await backend().get(key)) as string,
    );
    expect(stored.agentGeneration).toBe(await generation());
    delete stored.agentGeneration;
    await backend().set(key, encryptImportSessionJson(stored), 60_000);
    await expectConflict(await submit(legacy));

    // The caller cannot choose the generation: INSERT and UPDATE values are
    // overridden by the database.
    const current = await generation();
    await getDb().execute(sql`UPDATE agents SET generation = 1 WHERE id = ${agentId}`);
    expect(await generation()).toBeGreaterThan(current);
    const forgedId = `${agentId}-forged`;
    await getDb().execute(sql`
      INSERT INTO agents (id, tenant_id, name, wallet_address, generation)
      VALUES (${forgedId}, ${TENANT_ID}, 'Forged generation', '0x00000000000000000000000000000000000000d4', 1)
    `);
    const [forged] = await getDb()
      .select({ generation: agents.generation })
      .from(agents)
      .where(eq(agents.id, forgedId));
    expect(forged?.generation).toBeGreaterThan(await generation());
    await getDb().delete(agents).where(eq(agents.id, forgedId));

    // Control: an unmodified agent imports.
    const accepted = await submit(await init());
    expect(accepted.status).toBe(200);
    expect((await keyRows(agentId)).chain).toHaveLength(1);
    await getDb().delete(agents).where(eq(agents.id, agentId));
  });

  it("dispatches private_key.exported after successful vault export", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const privateKey = `0x${"1".repeat(64)}`;
    const importRes = await app.request(`/vault/${AGENT_ID}/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ privateKey, chain: "evm" }),
    });
    const importBody = (await importRes.json()) as { ok: boolean; error?: string };
    expect(importBody.ok).toBe(true);
    const { vault } = await import("../services/context");
    const bitcoinWallet = await vault.createWallet({
      agentId: AGENT_ID,
      tenantId: TENANT_ID,
      chainType: "bitcoin",
      bitcoin: { network: "testnet", addressType: "p2wpkh" },
    });
    dispatchWebhookMock.mockClear();

    const res = await app.request(`/vault/${AGENT_ID}/export`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "break-glass key recovery audit" }),
    });
    const body = (await res.json()) as {
      ok: boolean;
      error?: string;
      data?: {
        bitcoin?: Array<{
          privateKey: string;
          address: string;
          venue: string | null;
          metadata: { bitcoin?: { network?: string; addressType?: string; path?: string } };
        }>;
      };
    };

    expect(res.status).toBe(200);
    expect(body.ok).toBe(true);
    expect(body.data?.bitcoin).toHaveLength(1);
    expect(body.data?.bitcoin?.[0]).toMatchObject({
      address: bitcoinWallet.address,
      venue: "bitcoin:testnet:p2wpkh:0:0:0",
      metadata: {
        bitcoin: {
          network: "testnet",
          addressType: "p2wpkh",
          path: "m/84'/1'/0'/0/0",
        },
      },
    });
    expect(body.data?.bitcoin?.[0]?.privateKey).toMatch(/^0x[0-9a-f]{64}$/);
    expect(dispatchWebhookMock).toHaveBeenCalledTimes(1);
    expect(dispatchWebhookMock).toHaveBeenCalledWith(TENANT_ID, AGENT_ID, "private_key.exported", {
      agentId: AGENT_ID,
      breakGlass: true,
    });
  });

  it("rejects API-key auth for vault private-key import even when import flags are enabled", async () => {
    const res = await app.request(`/vault/${AGENT_ID}/import`, {
      method: "POST",
      headers: {
        "X-Steward-Tenant": TENANT_ID,
        "X-Steward-Key": apiKey,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ privateKey: "0x" + "1".repeat(64), chain: "evm" }),
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).toBe(403);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("tenant admin session authentication");
  });

  it("rejects tenant admin session import without recent MFA", async () => {
    const token = await sessionToken();
    const res = await app.request(`/vault/${AGENT_ID}/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ privateKey: "0x" + "1".repeat(64), chain: "evm" }),
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).toBe(403);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("recent MFA step-up");
    expect(dispatchWebhookMock).not.toHaveBeenCalled();
  });

  it("allows recent MFA to reach vault import handling", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const res = await app.request(`/vault/${AGENT_ID}/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ privateKey: "0x" + "2".repeat(64), chain: "evm" }),
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).not.toBe(403);
    expect(body.error ?? "").not.toContain("recent MFA step-up");
    expect(body.error ?? "").not.toContain("tenant admin session authentication");
  });

  it("denies vault import and export when tenant policy disables private-key posture", async () => {
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: TENANT_ID,
        authAbuseConfig: {
          mfa: {
            disableFor: { keyImport: true, keyExport: true },
          },
        },
      })
      .onConflictDoUpdate({
        target: tenantConfigs.tenantId,
        set: {
          authAbuseConfig: {
            mfa: {
              disableFor: { keyImport: true, keyExport: true },
            },
          },
        },
      });

    try {
      const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
      const importRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ chain: "evm" }),
      });
      const importBody = (await importRes.json()) as { ok: boolean; error?: string };
      expect(importRes.status).toBe(403);
      expect(importBody.ok).toBe(false);
      expect(importBody.error).toContain("Private key import is disabled by tenant MFA policy");

      const exportRes = await app.request(`/vault/${AGENT_ID}/export`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const exportBody = (await exportRes.json()) as { ok: boolean; error?: string };
      expect(exportRes.status).toBe(403);
      expect(exportBody.ok).toBe(false);
      expect(exportBody.error).toContain("Private key export is disabled by tenant MFA policy");
      expect(dispatchWebhookMock).not.toHaveBeenCalled();
    } finally {
      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));
    }
  });

  it("does not let requireFor=false override disableFor=true for key import", async () => {
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: TENANT_ID,
        authAbuseConfig: {
          mfa: {
            requireFor: { keyImport: false },
            disableFor: { keyImport: true },
          },
        },
      })
      .onConflictDoUpdate({
        target: tenantConfigs.tenantId,
        set: {
          authAbuseConfig: {
            mfa: {
              requireFor: { keyImport: false },
              disableFor: { keyImport: true },
            },
          },
        },
      });

    try {
      const token = await sessionToken();
      const res = await app.request(`/vault/${AGENT_ID}/import/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ chain: "evm" }),
      });
      const body = (await res.json()) as { ok: boolean; error?: string };

      expect(res.status).toBe(403);
      expect(body.ok).toBe(false);
      expect(body.error).toContain("Private key import is disabled by tenant MFA policy");
    } finally {
      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));
    }
  });

  it("falls back to maxAgeSeconds when keyImport maxAgeFor is omitted", async () => {
    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: TENANT_ID,
        authAbuseConfig: {
          mfa: {
            maxAgeSeconds: 30,
            maxAgeFor: { keyExport: 3600 },
          },
        },
      })
      .onConflictDoUpdate({
        target: tenantConfigs.tenantId,
        set: {
          authAbuseConfig: {
            mfa: {
              maxAgeSeconds: 30,
              maxAgeFor: { keyExport: 3600 },
            },
          },
        },
      });

    try {
      const token = await sessionToken({
        mfaVerifiedAt: Date.now() - 45_000,
        mfaMethod: "totp",
      });
      const res = await app.request(`/vault/${AGENT_ID}/import/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ chain: "evm" }),
      });
      const body = (await res.json()) as { ok: boolean; error?: string };

      expect(res.status).toBe(403);
      expect(body.ok).toBe(false);
      expect(body.error).toContain("recent MFA step-up");
    } finally {
      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));
    }
  });

  it("imports an encrypted private key with a one-time import session", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const privateKey = `0x${"3".repeat(64)}`;

    const initRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "evm" }),
    });
    const initBody = (await initRes.json()) as {
      ok: boolean;
      data?: {
        importSessionId: string;
        publicKey: string;
        algorithm: string;
        aad: { tenantId: string; agentId: string; chain: "evm" | "solana" };
      };
    };

    expect(initRes.status).toBe(200);
    expect(initBody.ok).toBe(true);
    expect(initBody.data?.algorithm).toBe("X25519-HKDF-SHA256-AES-256-GCM");
    expect(initBody.data?.aad).toMatchObject({
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      chain: "evm",
    });

    const encryptedBody = encryptedImportPayload({
      importSessionId: initBody.data!.importSessionId,
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      chain: "evm",
      publicKey: initBody.data!.publicKey,
      privateKey,
    });

    const submitRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(encryptedBody),
    });
    const submitBody = (await submitRes.json()) as {
      ok: boolean;
      data?: { agentId: string; walletAddress: string; chain: string };
      error?: string;
    };

    expect(submitRes.status).toBe(200);
    expect(submitBody.ok).toBe(true);
    expect(submitBody.data).toMatchObject({ agentId: AGENT_ID, chain: "evm" });
    expect(JSON.stringify(submitBody)).not.toContain(privateKey);

    const encryptedImportAudits = await getDb()
      .select({
        action: auditEvents.action,
        metadata: auditEvents.metadata,
      })
      .from(auditEvents)
      .where(eq(auditEvents.resourceId, AGENT_ID));
    const encryptedImportAuditText = JSON.stringify(
      encryptedImportAudits.filter((event) =>
        event.action.startsWith("vault.key.import_encrypted"),
      ),
    );
    expect(encryptedImportAuditText).not.toContain(privateKey);
    expect(encryptedImportAuditText).not.toContain(encryptedBody.ciphertext);

    const replayRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(encryptedBody),
    });
    const replayBody = (await replayRes.json()) as { ok: boolean; error?: string };
    expect(replayRes.status).toBe(400);
    expect(replayBody.ok).toBe(false);
    expect(replayBody.error).toContain("invalid or expired");
  });

  it("re-checks disabled tenant policy on encrypted import submit after session init", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const privateKey = `0x${"6".repeat(64)}`;
    const initRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "evm" }),
    });
    const initBody = (await initRes.json()) as {
      data?: {
        importSessionId: string;
        publicKey: string;
      };
    };
    expect(initRes.status).toBe(200);

    const encryptedBody = encryptedImportPayload({
      importSessionId: initBody.data!.importSessionId,
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      chain: "evm",
      publicKey: initBody.data!.publicKey,
      privateKey,
    });

    await getDb()
      .insert(tenantConfigs)
      .values({
        tenantId: TENANT_ID,
        authAbuseConfig: { mfa: { disableFor: { keyImport: true } } },
      })
      .onConflictDoUpdate({
        target: tenantConfigs.tenantId,
        set: { authAbuseConfig: { mfa: { disableFor: { keyImport: true } } } },
      });

    try {
      const deniedRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(encryptedBody),
      });
      const deniedBody = (await deniedRes.json()) as { ok: boolean; error?: string };
      expect(deniedRes.status).toBe(403);
      expect(deniedBody.ok).toBe(false);
      expect(deniedBody.error).toContain("Private key import is disabled by tenant MFA policy");

      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));

      const allowedRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(encryptedBody),
      });
      const allowedBody = (await allowedRes.json()) as { ok: boolean; error?: string };
      expect(allowedRes.status).toBe(200);
      expect(allowedBody.ok).toBe(true);
    } finally {
      await getDb().delete(tenantConfigs).where(eq(tenantConfigs.tenantId, TENANT_ID));
    }
  });

  it("rejects plaintext privateKey fields on encrypted import submit", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const initRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "evm" }),
    });
    const initBody = (await initRes.json()) as { data?: { importSessionId: string } };

    const res = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        importSessionId: initBody.data?.importSessionId,
        privateKey: `0x${"4".repeat(64)}`,
      }),
    });
    const body = (await res.json()) as { ok: boolean; error?: string };

    expect(res.status).toBe(400);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("Plaintext privateKey is not accepted");
  });

  it("binds encrypted import sessions to the selected agent without consuming wrong-agent submits", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const privateKey = `0x${"5".repeat(64)}`;
    const initRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "evm" }),
    });
    const initBody = (await initRes.json()) as {
      data?: {
        importSessionId: string;
        publicKey: string;
      };
    };
    const encryptedBody = encryptedImportPayload({
      importSessionId: initBody.data!.importSessionId,
      tenantId: TENANT_ID,
      agentId: AGENT_ID,
      chain: "evm",
      publicKey: initBody.data!.publicKey,
      privateKey,
    });

    const wrongAgentRes = await app.request(`/vault/${OTHER_AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(encryptedBody),
    });
    const wrongAgentBody = (await wrongAgentRes.json()) as { ok: boolean; error?: string };
    expect(wrongAgentRes.status).toBe(400);
    expect(wrongAgentBody.ok).toBe(false);
    expect(wrongAgentBody.error).toContain("does not match this tenant or agent");

    const validRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(encryptedBody),
    });
    const validBody = (await validRes.json()) as { ok: boolean; error?: string };
    expect(validRes.status).toBe(200);
    expect(validBody.ok).toBe(true);

    const replayRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(encryptedBody),
    });
    const replayBody = (await replayRes.json()) as { ok: boolean; error?: string };
    expect(replayRes.status).toBe(400);
    expect(replayBody.ok).toBe(false);
    expect(replayBody.error).toContain("invalid or expired");
  });

  it("rejects expired encrypted import sessions from the shared import-session store", async () => {
    const token = await sessionToken({ mfaVerifiedAt: Date.now(), mfaMethod: "totp" });
    const initRes = await app.request(`/vault/${AGENT_ID}/import/init`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "evm" }),
    });
    const initBody = (await initRes.json()) as { data?: { importSessionId: string } };
    const sessionId = initBody.data?.importSessionId;
    expect(sessionId).toBeString();
    const backend = getImportSessionBackend();
    const key = `vault-agent:${sessionId}`;
    const raw = await backend.get(key);
    expect(raw).toBeString();
    expect(raw).not.toContain("privateKey");
    expect(raw).not.toContain(sessionId as string);
    await backend.set(key, raw!, 1);
    await new Promise((resolve) => setTimeout(resolve, 5));

    const expiredRes = await app.request(`/vault/${AGENT_ID}/import/submit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        importSessionId: sessionId,
        ephemeralPublicKey: "missing",
        iv: "missing",
        ciphertext: "missing",
        tag: "missing",
      }),
    });
    const expiredBody = (await expiredRes.json()) as { ok: boolean; error?: string };
    expect(expiredRes.status).toBe(400);
    expect(expiredBody.ok).toBe(false);
    expect(expiredBody.error).toContain("invalid or expired");
  });
});
