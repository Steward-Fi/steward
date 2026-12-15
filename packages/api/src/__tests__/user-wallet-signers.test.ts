import { afterAll, beforeAll, describe, expect, it, spyOn } from "bun:test";
import {
  agentSigners,
  agents,
  auditEvents,
  closeDb,
  getDb,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { Vault } from "@stwd/vault";
import { and, eq, sql } from "drizzle-orm";

const USER_ID = crypto.randomUUID();
const USER_ADDRESS = "0x1234567890123456789012345678901234567890";
const PERSONAL_TENANT_ID = `personal-${USER_ID}`;
const PRIMARY_WALLET_AGENT_ID = `user-wallet-${USER_ID}`;
const WALLET_AGENT_ID = `user-wallet-${USER_ID}-2`;
const RECIPIENT = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MUTATED_ENV = [
  "STEWARD_DB_MODE",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_SIGNER_CREDENTIAL_PEPPER",
  "STEWARD_ALLOW_UNSAFE_MESSAGE_SIGNING",
  "STEWARD_ALLOW_USER_UNSAFE_MESSAGE_SIGNING",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

describe("user wallet additional signers API", () => {
  let userRoutes: typeof import("../routes/user").userRoutes;
  let createSessionToken: typeof import("../routes/auth").createSessionToken;

  beforeAll(async () => {
    process.env.STEWARD_DB_MODE = "pglite";
    delete process.env.STEWARD_PGLITE_MEMORY;
    process.env.STEWARD_MASTER_PASSWORD = "user-wallet-signers-master-password";
    process.env.STEWARD_JWT_SECRET = "user-wallet-signers-jwt-secret-32chars";
    process.env.STEWARD_AUDIT_HMAC_KEY = "user-wallet-signers-audit-hmac-key-32chars";
    process.env.STEWARD_SIGNER_CREDENTIAL_PEPPER = "user-wallet-signers-credential-pepper";
    process.env.STEWARD_ALLOW_UNSAFE_MESSAGE_SIGNING = "true";
    process.env.STEWARD_ALLOW_USER_UNSAFE_MESSAGE_SIGNING = "true";

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });

    await getDb().transaction(async (tx) => {
      await tx
        .insert(tenants)
        .values({ id: PERSONAL_TENANT_ID, name: "User Wallet Signers", apiKeyHash: "hash" });
      await tx
        .insert(users)
        .values({ id: USER_ID, walletAddress: USER_ADDRESS, walletChain: "ethereum" });
      await tx
        .insert(userTenants)
        .values({ userId: USER_ID, tenantId: PERSONAL_TENANT_ID, role: "owner" });
    });
    await getDb()
      .insert(agents)
      .values([
        {
          id: PRIMARY_WALLET_AGENT_ID,
          tenantId: PERSONAL_TENANT_ID,
          name: "Primary User Wallet",
          walletAddress: USER_ADDRESS,
          platformId: `user:${USER_ID}`,
        },
        {
          id: WALLET_AGENT_ID,
          tenantId: PERSONAL_TENANT_ID,
          name: "Indexed User Wallet",
          walletAddress: USER_ADDRESS,
          platformId: `user:${USER_ID}`,
        },
      ]);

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

  async function token(opts: { mfa?: boolean } = {}) {
    return createSessionToken(USER_ADDRESS, PERSONAL_TENANT_ID, {
      userId: USER_ID,
      tenantId: PERSONAL_TENANT_ID,
      ...(opts.mfa ? { mfaVerifiedAt: Date.now(), mfaMethod: "totp" } : {}),
    });
  }

  async function createSigner(
    subjectId: string,
    permissions: string[],
  ): Promise<{ id: string; credentialSecret: string }> {
    const response = await userRoutes.request("/me/wallet/signers", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${await token({ mfa: true })}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        walletIndex: 2,
        subjectId,
        permissions,
      }),
    });
    const body = (await response.json()) as {
      data: { id: string; credentialSecret?: string };
    };
    expect(response.status).toBe(201);
    expect(typeof body.data.credentialSecret).toBe("string");
    return { id: body.data.id, credentialSecret: body.data.credentialSecret as string };
  }

  it("refuses signer creation on a protected wallet under the row lock without writes (#966)", async () => {
    const scope = and(eq(agents.tenantId, PERSONAL_TENANT_ID), eq(agents.id, WALLET_AGENT_ID));
    await getDb()
      .update(agents)
      .set({
        isProtected: true,
        protectedConfig: {
          version: 1,
          pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
          officerUserIds: [USER_ID],
          requiredApprovals: 1,
          reviewDigestPolicy: "required",
        },
      })
      .where(scope);
    const signersBefore = await getDb()
      .select({ id: agentSigners.id })
      .from(agentSigners)
      .where(eq(agentSigners.agentId, WALLET_AGENT_ID));
    try {
      const response = await userRoutes.request("/me/wallet/signers", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${await token({ mfa: true })}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          walletIndex: 2,
          subjectId: `protected-${crypto.randomUUID()}`,
          permissions: ["sign_message"],
        }),
      });
      expect(response.status).toBe(403);
      expect(((await response.json()) as { code?: string }).code).toBe("PROTECTED_AGENT_IMMUTABLE");
      expect(
        await getDb()
          .select({ id: agentSigners.id })
          .from(agentSigners)
          .where(eq(agentSigners.agentId, WALLET_AGENT_ID)),
      ).toEqual(signersBefore);
      expect(
        await getDb()
          .select({ id: auditEvents.id })
          .from(auditEvents)
          .where(
            and(
              eq(auditEvents.tenantId, PERSONAL_TENANT_ID),
              eq(auditEvents.action, "user.wallet.signer.create"),
              sql`${auditEvents.metadata}->>'agentId' = ${WALLET_AGENT_ID}`,
            ),
          ),
      ).toHaveLength(0);
    } finally {
      await getDb().update(agents).set({ isProtected: false, protectedConfig: null }).where(scope);
    }
  });

  it("requires recent MFA to create user-wallet signer credentials", async () => {
    const response = await userRoutes.request("/me/wallet/signers", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${await token()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ walletIndex: 2, subjectId: "device-no-mfa" }),
    });
    const body = (await response.json()) as { ok: boolean; error?: string };

    expect(response.status).toBe(403);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("recent MFA");
  });

  it("creates, lists, and revokes a bounded signer under explicit PGLite mode", async () => {
    const auth = { Authorization: `Bearer ${await token({ mfa: true })}` };
    const createResponse = await userRoutes.request("/me/wallet/signers", {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        walletIndex: 2,
        subjectType: "external",
        subjectId: "device-1",
        label: "Laptop",
        permissions: ["sign_transaction", "sign_message"],
        metadata: { device: "laptop" },
      }),
    });
    const created = (await createResponse.json()) as {
      ok: boolean;
      data: {
        id: string;
        agentId: string;
        signerType: string;
        keyType: string;
        permissions: string[];
        policyIds: string[];
        metadata: Record<string, unknown>;
        hasCredential: boolean;
        credentialSecret?: string;
      };
    };

    expect(createResponse.status).toBe(201);
    expect(createResponse.headers.get("Cache-Control")).toBe("no-store, max-age=0");
    expect(createResponse.headers.get("Pragma")).toBe("no-cache");
    expect(createResponse.headers.get("Expires")).toBe("0");
    expect(created.ok).toBe(true);
    expect(created.data.agentId).toBe(WALLET_AGENT_ID);
    expect(created.data.signerType).toBe("delegated");
    expect(created.data.keyType).toBe("hmac");
    expect(created.data.permissions).toEqual(["sign_transaction", "sign_message"]);
    expect(created.data.policyIds).toEqual([]);
    expect(created.data.hasCredential).toBe(true);
    expect(created.data.credentialSecret?.startsWith("stwd_signer_")).toBe(true);
    expect(created.data.metadata).toEqual({ device: "laptop" });
    expect(created.data.metadata.credentialHash).toBeUndefined();

    const [stored] = await getDb()
      .select({ metadata: agentSigners.metadata })
      .from(agentSigners)
      .where(eq(agentSigners.id, created.data.id));
    expect(typeof stored?.metadata.credentialHash).toBe("string");

    const listResponse = await userRoutes.request(
      "/me/wallet/signers?walletIndex=2&status=active",
      { headers: auth },
    );
    const listed = (await listResponse.json()) as {
      data: {
        signers: Array<{
          id: string;
          credentialSecret?: string;
          metadata: Record<string, unknown>;
          hasCredential: boolean;
        }>;
      };
    };
    expect(listResponse.status).toBe(200);
    expect(listed.data.signers).toHaveLength(1);
    expect(listed.data.signers[0].id).toBe(created.data.id);
    expect(listed.data.signers[0].credentialSecret).toBeUndefined();
    expect(listed.data.signers[0].metadata.credentialHash).toBeUndefined();
    expect(listed.data.signers[0].hasCredential).toBe(true);

    const revokeResponse = await userRoutes.request(
      `/me/wallet/signers/${created.data.id}?walletIndex=2`,
      {
        method: "DELETE",
        headers: auth,
      },
    );
    const revoked = (await revokeResponse.json()) as { data: { status: string } };
    expect(revokeResponse.status).toBe(200);
    expect(revoked.data.status).toBe("revoked");
  });

  it("rolls back user-wallet signer creation and revocation when completion audits fail", async () => {
    const suffix = crypto.randomUUID().replaceAll("-", "");
    const functionName = `fail_user_wallet_signer_audit_${suffix}`;
    const triggerName = `user_wallet_signer_audit_failure_${suffix}`;
    const seededId = crypto.randomUUID();
    await getDb()
      .insert(agentSigners)
      .values({
        id: seededId,
        tenantId: PERSONAL_TENANT_ID,
        agentId: WALLET_AGENT_ID,
        signerType: "delegated",
        subjectType: "external",
        subjectId: `audit-rollback-existing-${suffix}`,
        permissions: ["sign_message"],
        status: "active",
        createdBy: USER_ID,
      });
    try {
      await getDb().execute(
        sql.raw(`
          CREATE FUNCTION ${functionName}() RETURNS trigger AS $$
          BEGIN
            IF NEW.tenant_id = '${PERSONAL_TENANT_ID}' AND NEW.action IN (
              'user.wallet.signer.create', 'user.wallet.signer.revoke'
            ) THEN
              RAISE EXCEPTION 'required user wallet signer audit failed';
            END IF;
            RETURN NEW;
          END;
          $$ LANGUAGE plpgsql
        `),
      );
      await getDb().execute(
        sql.raw(`
          CREATE TRIGGER ${triggerName} BEFORE INSERT ON audit_events
          FOR EACH ROW EXECUTE FUNCTION ${functionName}()
        `),
      );
      const auth = {
        Authorization: `Bearer ${await token({ mfa: true })}`,
        "Content-Type": "application/json",
      };
      const subjectId = `audit-rollback-create-${suffix}`;
      const create = await userRoutes.request("/me/wallet/signers", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ walletIndex: 2, subjectId }),
      });
      expect(create.status).toBe(500);
      expect(
        await getDb()
          .select()
          .from(agentSigners)
          .where(
            and(eq(agentSigners.agentId, WALLET_AGENT_ID), eq(agentSigners.subjectId, subjectId)),
          ),
      ).toHaveLength(0);

      const revoke = await userRoutes.request(`/me/wallet/signers/${seededId}?walletIndex=2`, {
        method: "DELETE",
        headers: auth,
      });
      expect(revoke.status).toBe(500);
      expect(
        await getDb()
          .select({ status: agentSigners.status })
          .from(agentSigners)
          .where(eq(agentSigners.id, seededId)),
      ).toEqual([{ status: "active" }]);
      expect(
        await getDb()
          .select()
          .from(auditEvents)
          .where(
            and(
              eq(auditEvents.tenantId, PERSONAL_TENANT_ID),
              eq(auditEvents.resourceId, seededId),
              eq(auditEvents.action, "user.wallet.signer.revoke"),
            ),
          ),
      ).toHaveLength(0);
    } finally {
      await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${triggerName} ON audit_events`));
      await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${functionName}()`));
      await getDb().delete(agentSigners).where(eq(agentSigners.id, seededId));
    }
  });

  it("rejects forbidden non-signing capabilities and caller supplied secrets", async () => {
    const auth = {
      Authorization: `Bearer ${await token({ mfa: true })}`,
      "Content-Type": "application/json",
    };
    const exportPermission = await userRoutes.request("/me/wallet/signers", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        walletIndex: 2,
        subjectId: "bad-export",
        permissions: ["sign_transaction", "export_private_key"],
      }),
    });
    expect(exportPermission.status).toBe(400);
    expect(((await exportPermission.json()) as { error?: string }).error).toContain(
      "private-key export",
    );

    const callerSecret = await userRoutes.request("/me/wallet/signers", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        walletIndex: 2,
        subjectId: "bad-secret",
        credentialSecret: "stwd_signer_weak",
      }),
    });
    expect(callerSecret.status).toBe(400);
    expect(((await callerSecret.json()) as { error?: string }).error).toContain("server-generated");
  });

  it("allows a user-wallet signer credential to sign transactions for its selected walletIndex", async () => {
    const signer = await createSigner("device-tx-signer", ["sign_transaction"]);
    const rpcSpy = spyOn(Vault.prototype, "rpcPassthrough").mockResolvedValue({
      jsonrpc: "2.0",
      id: 1,
      result: "0x",
    } as Awaited<ReturnType<Vault["rpcPassthrough"]>>);
    const signSpy = spyOn(Vault.prototype, "signTransaction").mockResolvedValue("0xsigned");
    try {
      const response = await userRoutes.request("/me/wallet/sign", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-steward-signer-id": signer.id,
          "x-steward-signer-secret": signer.credentialSecret,
        },
        body: JSON.stringify({
          walletIndex: 2,
          to: RECIPIENT,
          value: "1",
          chainId: 8453,
          broadcast: false,
        }),
      });
      const body = (await response.json()) as { ok: boolean; data?: { txHash: string } };

      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("no-store, max-age=0");
      expect(response.headers.get("Pragma")).toBe("no-cache");
      expect(response.headers.get("Expires")).toBe("0");
      expect(body.ok).toBe(true);
      expect(body.data?.txHash).toBe("0xsigned");
      expect(signSpy).toHaveBeenCalled();
      const [request] = signSpy.mock.calls[0];
      expect(request.agentId).toBe(WALLET_AGENT_ID);
      expect(request.tenantId).toBe(PERSONAL_TENANT_ID);

      const [stored] = await getDb()
        .select({ metadata: agentSigners.metadata })
        .from(agentSigners)
        .where(eq(agentSigners.id, signer.id));
      expect(typeof stored?.metadata.credentialLastUsedAt).toBe("string");
    } finally {
      rpcSpy.mockRestore();
      signSpy.mockRestore();
    }
  });

  it("rejects a user-wallet signer credential for a different selected walletIndex", async () => {
    const signer = await createSigner("device-wrong-wallet", ["sign_transaction"]);
    const response = await userRoutes.request("/me/wallet/sign", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-steward-signer-id": signer.id,
        "x-steward-signer-secret": signer.credentialSecret,
      },
      body: JSON.stringify({
        walletIndex: 0,
        to: RECIPIENT,
        value: "1",
        chainId: 8453,
        broadcast: false,
      }),
    });
    const body = (await response.json()) as { ok: boolean; error?: string };

    expect(response.status).toBe(403);
    expect(body.ok).toBe(false);
    expect(body.error).toContain("selected walletIndex");
  });

  it("allows signer-authorized message signing but not management, recovery, or export routes", async () => {
    const signer = await createSigner("device-message-signer", ["sign_message"]);
    const signSpy = spyOn(Vault.prototype, "signMessage").mockResolvedValue("0xmessage");
    const signerHeaders = {
      "x-steward-signer-id": signer.id,
      "x-steward-signer-secret": signer.credentialSecret,
    };
    try {
      const signed = await userRoutes.request("/me/wallet/sign-message", {
        method: "POST",
        headers: { ...signerHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ walletIndex: 2, message: "hello from signer" }),
      });
      expect(signed.status).toBe(200);
      expect(signed.headers.get("Cache-Control")).toBe("no-store, max-age=0");
      expect(signed.headers.get("Pragma")).toBe("no-cache");
      expect(signed.headers.get("Expires")).toBe("0");
      expect(signSpy).toHaveBeenCalledWith(
        PERSONAL_TENANT_ID,
        WALLET_AGENT_ID,
        "hello from signer",
      );

      for (const [path, init] of [
        ["/me/wallet/signers?walletIndex=2", { method: "GET" }],
        ["/me/wallet/policies?walletIndex=2", { method: "GET" }],
        ["/me/wallet/export", { method: "POST" }],
        ["/me/wallet/recovery/setup", { method: "POST" }],
        ["/me/wallet/recovery/restore", { method: "POST" }],
      ] as const) {
        const response = await userRoutes.request(path, {
          ...init,
          headers: signerHeaders,
        });
        expect(response.status).toBe(401);
      }
    } finally {
      signSpy.mockRestore();
    }
  });
});
