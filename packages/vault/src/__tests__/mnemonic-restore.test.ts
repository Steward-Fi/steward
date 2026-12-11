import { afterAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  agents,
  agentWallets,
  and,
  encryptedChainKeys,
  encryptedKeys,
  getDb,
  isNull,
  tenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";
import { Vault } from "../vault";

const MASTER_PASSWORD = "test-vault-mnemonic-restore";
const TENANT_ID = "mnemonic-restore-tenant";
const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

setDefaultTimeout(30000);

const openClients: Array<{ close: () => Promise<void> }> = [];

async function freshVault(): Promise<Vault> {
  const { db, client } = await createPGLiteDb("memory://");
  openClients.push(client);
  setPGLiteOverride(db as never, async () => {
    await client.close();
  });

  await getDb().insert(tenants).values({
    id: TENANT_ID,
    name: "Mnemonic Restore Tenant",
    apiKeyHash: "test-hash",
  });

  return new Vault({ masterPassword: MASTER_PASSWORD });
}

describe("Vault mnemonic restore", () => {
  let vault: Vault;

  beforeEach(async () => {
    vault = await freshVault();
  });

  afterAll(async () => {
    for (const client of openClients) {
      await client.close().catch(() => {});
    }
    openClients.length = 0;
  });

  test("creates a missing recoverable wallet from a mnemonic", async () => {
    const restored = await vault.restoreAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent",
      "Recoverable Agent",
      TEST_MNEMONIC,
      { walletType: "recoverable_user", platformId: "user:user-1" },
    );

    expect(restored.restoredExisting).toBe(false);
    expect(restored.walletAddress).toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    expect(restored.walletAddresses?.solana).toBeTruthy();
  });

  test("derives distinct deterministic identities for indexed recoverable wallets", async () => {
    const first = await vault.restoreAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent",
      "Recoverable Agent",
      TEST_MNEMONIC,
      { walletType: "recoverable_user", platformId: "user:user-1" },
    );
    const second = await vault.restoreAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent-1",
      "Recoverable Agent 1",
      TEST_MNEMONIC,
      {
        walletType: "recoverable_user",
        platformId: "user:user-1",
        evmIndex: 1,
        solanaAccount: 1,
      },
    );

    expect(first.walletAddress).toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    expect(second.walletAddress).not.toBe(first.walletAddress);
    expect(second.walletAddresses?.solana).toBeTruthy();
    expect(second.walletAddresses?.solana).not.toBe(first.walletAddresses?.solana);
  });

  test("re-encrypts keys for an existing recoverable wallet only when identity matches", async () => {
    await vault.createAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent",
      "Recoverable Agent",
      TEST_MNEMONIC,
      {
        walletType: "recoverable_user",
      },
    );
    await getDb().delete(encryptedKeys).where(eq(encryptedKeys.agentId, "recoverable-agent"));
    await getDb()
      .delete(encryptedChainKeys)
      .where(eq(encryptedChainKeys.agentId, "recoverable-agent"));

    const restored = await vault.restoreAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent",
      "Recoverable Agent",
      TEST_MNEMONIC,
      { walletType: "recoverable_user" },
    );

    expect(restored.restoredExisting).toBe(true);
    const [legacyKey] = await getDb()
      .select({ agentId: encryptedKeys.agentId })
      .from(encryptedKeys)
      .where(eq(encryptedKeys.agentId, "recoverable-agent"));
    expect(legacyKey?.agentId).toBe("recoverable-agent");
    const chainKeys = await getDb()
      .select({ chainFamily: encryptedChainKeys.chainFamily })
      .from(encryptedChainKeys)
      .where(eq(encryptedChainKeys.agentId, "recoverable-agent"));
    expect(chainKeys.map((row) => row.chainFamily).sort()).toEqual(["evm", "solana"]);
  });

  test("restore authorizes the row it locks: a replacement committed after the pre-lock read is not written to (#966)", async () => {
    const agentId = "recoverable-replaced";
    const options = { walletType: "recoverable_user", platformId: "user:original-owner" };
    await vault.createAgentFromMnemonic(TENANT_ID, agentId, "Recoverable", TEST_MNEMONIC, options);
    const [original] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    const chainKeys = () =>
      getDb().select().from(encryptedChainKeys).where(eq(encryptedChainKeys.agentId, agentId));

    // Commit a replacement after restore's pre-lock read and before its
    // lock. Key derivation is the first step after that read.
    const proto = Vault.prototype as unknown as {
      deriveMnemonicWalletMaterial: (...args: unknown[]) => Promise<unknown>;
    };
    const originalDerive = proto.deriveMnemonicWalletMaterial;
    const restoreAfter = async (replacement: Partial<typeof agents.$inferInsert>) => {
      // Each scenario starts from the original row, so the pre-lock read
      // passes and only the locked authorization can refuse.
      await getDb().delete(agents).where(eq(agents.id, agentId));
      await getDb().insert(agents).values(original);
      let replaced = 0;
      proto.deriveMnemonicWalletMaterial = async function (this: unknown, ...args: unknown[]) {
        const material = await originalDerive.apply(this, args);
        if (replaced === 0) {
          replaced += 1;
          await getDb().delete(agents).where(eq(agents.id, agentId));
          await getDb()
            .insert(agents)
            .values({ ...original, ...replacement });
        }
        return material;
      };
      try {
        return await vault
          .restoreAgentFromMnemonic(TENANT_ID, agentId, "Recoverable", TEST_MNEMONIC, options)
          .then(
            (value) => ({ ok: true as const, value }),
            (error: Error) => ({ ok: false as const, error }),
          );
      } finally {
        proto.deriveMnemonicWalletMaterial = originalDerive;
        expect(replaced).toBe(1);
      }
    };

    // Same id, address, type and timestamps, but bound to another owner.
    const otherOwner = await restoreAfter({ platformId: "user:someone-else" });
    expect(otherOwner.ok).toBe(false);
    expect(await chainKeys()).toEqual([]);
    // Same id and owner, but no longer a recoverable wallet.
    const otherType = await restoreAfter({ walletType: "agent" });
    expect(otherType.ok).toBe(false);
    expect(await chainKeys()).toEqual([]);
    // Same id and owner, different custody identity.
    const otherAddress = await restoreAfter({
      walletAddress: "0x00000000000000000000000000000000000000e1",
    });
    expect(otherAddress.ok).toBe(false);
    expect(await chainKeys()).toEqual([]);
    // Replaced by a protected agent.
    const protectedReplacement = await restoreAfter({
      isProtected: true,
      protectedConfig: {
        version: 1,
        pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
        officerUserIds: ["00000000-0000-4000-8000-0000000000ab"],
        requiredApprovals: 1,
        reviewDigestPolicy: "required",
      },
    });
    expect(protectedReplacement.ok).toBe(false);
    expect(await chainKeys()).toEqual([]);

    // Deleted after the pre-lock read: a conflict, never recreated.
    await getDb().delete(agents).where(eq(agents.id, agentId));
    await getDb().insert(agents).values(original);
    let deleted = 0;
    proto.deriveMnemonicWalletMaterial = async function (this: unknown, ...args: unknown[]) {
      const material = await originalDerive.apply(this, args);
      if (deleted === 0) {
        deleted += 1;
        await getDb().delete(agents).where(eq(agents.id, agentId));
      }
      return material;
    };
    try {
      await expect(
        vault.restoreAgentFromMnemonic(TENANT_ID, agentId, "Recoverable", TEST_MNEMONIC, options),
      ).rejects.toThrow("Agent changed concurrently");
    } finally {
      proto.deriveMnemonicWalletMaterial = originalDerive;
    }
    expect(await getDb().select().from(agents).where(eq(agents.id, agentId))).toHaveLength(0);

    // The restore reads no row version: not in its own body, and not through
    // the shared lock helper, which reads one only for the two-request
    // session binding that restore never sets.
    const source = await Bun.file(new URL("../vault.ts", import.meta.url)).text();
    const restore = source.slice(
      source.indexOf("async restoreAgentFromMnemonic("),
      source.indexOf("async getAgentRowVersion("),
    );
    expect(restore).not.toContain("readAgentRowVersion");
    expect(restore).not.toContain("sessionRowVersion");
    expect(restore).not.toContain("xmin");
    // Nothing written by restore comes from the pre-lock row.
    const update = restore.slice(restore.indexOf(".update(agents)"));
    expect(update.slice(0, update.indexOf(".where("))).not.toContain("existingAgent");
    const helper = source.slice(
      source.indexOf("async function lockTenantAgentForCustody("),
      source.indexOf("export function linkedTransactionsLockKey("),
    );
    const helperRead = helper.indexOf("readAgentRowVersion(");
    expect(helperRead).toBeGreaterThan(0);
    expect(helper.indexOf("readAgentRowVersion(", helperRead + 1)).toBe(-1);
    expect(
      helper.lastIndexOf("expectedGeneration.sessionRowVersion !== undefined", helperRead),
    ).toBeGreaterThan(0);
  });

  test("restore with platformId omitted keeps a binding committed after the pre-lock read (#966)", async () => {
    const agentId = "recoverable-binding";
    await vault.createAgentFromMnemonic(TENANT_ID, agentId, "Recoverable", TEST_MNEMONIC, {
      walletType: "recoverable_user",
      platformId: "user:stale-binding",
    });
    const [before] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    const proto = Vault.prototype as unknown as {
      deriveMnemonicWalletMaterial: (...args: unknown[]) => Promise<unknown>;
    };
    const originalDerive = proto.deriveMnemonicWalletMaterial;
    let rebound = 0;
    // Key derivation runs after restore's pre-lock read and before its lock:
    // commit a newer platform binding, name and owner exactly there.
    proto.deriveMnemonicWalletMaterial = async function (this: unknown, ...args: unknown[]) {
      const material = await originalDerive.apply(this, args);
      if (rebound === 0) {
        rebound += 1;
        await getDb()
          .update(agents)
          .set({
            platformId: "user:newer-binding",
            name: "Renamed concurrently",
            ownerUserId: "00000000-0000-4000-8000-0000000000cd",
          })
          .where(eq(agents.id, agentId));
      }
      return material;
    };
    let restored: Awaited<ReturnType<Vault["restoreAgentFromMnemonic"]>>;
    try {
      // platformId omitted: the caller asserts no binding.
      restored = await vault.restoreAgentFromMnemonic(
        TENANT_ID,
        agentId,
        "Recoverable",
        TEST_MNEMONIC,
        { walletType: "recoverable_user" },
      );
    } finally {
      proto.deriveMnemonicWalletMaterial = originalDerive;
    }
    expect(rebound).toBe(1);
    expect(restored.restoredExisting).toBe(true);
    const [after] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    // The newer values survive; restore wrote only what it derived.
    expect(after).toMatchObject({
      platformId: "user:newer-binding",
      name: "Renamed concurrently",
      ownerUserId: "00000000-0000-4000-8000-0000000000cd",
      walletType: "recoverable_user",
      walletAddress: before.walletAddress,
      createdAt: before.createdAt,
    });
  });

  test("refuses an existing unrelated wallet instead of replacing it", async () => {
    const random = await vault.createAgent(TENANT_ID, "random-agent", "Random Agent");
    expect(random.walletAddress).not.toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");

    await expect(
      vault.restoreAgentFromMnemonic(TENANT_ID, "random-agent", "Random Agent", TEST_MNEMONIC, {
        walletType: "recoverable_user",
      }),
    ).rejects.toThrow(/not mnemonic-recoverable/);
  });

  test("refuses mismatched mnemonic for a recoverable wallet", async () => {
    await vault.createAgentFromMnemonic(
      TENANT_ID,
      "recoverable-agent",
      "Recoverable Agent",
      TEST_MNEMONIC,
      {
        walletType: "recoverable_user",
      },
    );
    await getDb()
      .update(agents)
      .set({ walletAddress: "0x000000000000000000000000000000000000dEaD" })
      .where(eq(agents.id, "recoverable-agent"));

    await expect(
      vault.restoreAgentFromMnemonic(
        TENANT_ID,
        "recoverable-agent",
        "Recoverable Agent",
        TEST_MNEMONIC,
        { walletType: "recoverable_user" },
      ),
    ).rejects.toThrow(/does not match/);
  });

  test("refuses to restore local keys over an external-custody wallet", async () => {
    const agentId = "external-recoverable-agent";
    await vault.createAgentFromMnemonic(
      TENANT_ID,
      agentId,
      "External Recoverable Agent",
      TEST_MNEMONIC,
      { walletType: "recoverable_user" },
    );
    await getDb().delete(encryptedKeys).where(eq(encryptedKeys.agentId, agentId));
    await getDb().delete(encryptedChainKeys).where(eq(encryptedChainKeys.agentId, agentId));
    await getDb()
      .update(agentWallets)
      .set({
        metadata: {
          custody: "external",
          externalKey: {
            providerId: "test-hsm",
            keyId: "recoverable-key",
            registeredAt: new Date().toISOString(),
            exportablePrivateKey: false,
            signingAvailability: "provider-signing",
          },
        },
      })
      .where(
        and(
          eq(agentWallets.agentId, agentId),
          eq(agentWallets.chainFamily, "evm"),
          isNull(agentWallets.venue),
        ),
      );

    await expect(
      vault.restoreAgentFromMnemonic(
        TENANT_ID,
        agentId,
        "External Recoverable Agent",
        TEST_MNEMONIC,
        { walletType: "recoverable_user" },
      ),
    ).rejects.toThrow(/external-custody/);
    expect(
      await getDb().select().from(encryptedKeys).where(eq(encryptedKeys.agentId, agentId)),
    ).toHaveLength(0);
    expect(
      await getDb()
        .select()
        .from(encryptedChainKeys)
        .where(eq(encryptedChainKeys.agentId, agentId)),
    ).toHaveLength(0);
  });
});
