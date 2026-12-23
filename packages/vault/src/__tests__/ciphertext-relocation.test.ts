/**
 * Encrypted rows are bound to their tenant, agent, name and version. A row whose
 * ciphertext was copied from somewhere else in the database must not decrypt,
 * even though the root key is the same.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { closeDb, encryptedChainKeys, getDb, secrets, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, eq } from "drizzle-orm";
import { recoverMessageAddress } from "viem";
import { SecretVault } from "../secret-vault";
import { Vault } from "../vault";

setDefaultTimeout(60_000);

const MASTER_PASSWORD = "ciphertext-relocation-master-password";
const TENANT = "relocation-a";
const OTHER_TENANT = "relocation-b";
const FALLBACK_FLAG = "STEWARD_ALLOW_LEGACY_KEYSTORE_DECRYPT_FALLBACK";
const savedFallback = process.env[FALLBACK_FLAG];

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  delete process.env[FALLBACK_FLAG];
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  for (const id of [TENANT, OTHER_TENANT]) {
    await getDb()
      .insert(tenants)
      .values({ id, name: id, apiKeyHash: `hash-${id}` });
  }
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
  if (savedFallback !== undefined) process.env[FALLBACK_FLAG] = savedFallback;
});

describe("secret rows", () => {
  const vault = new SecretVault(MASTER_PASSWORD);

  async function copySealedValue(fromId: string, toId: string) {
    const [source] = await getDb().select().from(secrets).where(eq(secrets.id, fromId));
    const { ciphertext, iv, authTag, salt } = source!;
    await getDb()
      .update(secrets)
      .set({ ciphertext, iv, authTag, salt })
      .where(eq(secrets.id, toId));
  }

  async function readings(tenantId: string, id: string) {
    const seen: string[] = [];
    await expect(vault.decryptSecret(tenantId, id)).rejects.toThrow();
    await expect(
      vault.exerciseSecret(tenantId, id, (value) => {
        seen.push(value);
      }),
    ).rejects.toThrow();
    return seen;
  }

  it("does not decrypt a value copied from another tenant's secret of the same name", async () => {
    const victim = await vault.createSecret(OTHER_TENANT, "api-key", "victim-value");
    const target = await vault.createSecret(TENANT, "api-key", "own-value");
    expect(await vault.decryptSecret(TENANT, target.id)).toBe("own-value");

    await copySealedValue(victim.id, target.id);
    expect(await readings(TENANT, target.id)).toEqual([]);
    expect(await vault.decryptSecret(OTHER_TENANT, victim.id)).toBe("victim-value");
  });

  it("does not decrypt a value copied from another secret of the same tenant", async () => {
    const source = await vault.createSecret(TENANT, "source", "source-value");
    const target = await vault.createSecret(TENANT, "target", "target-value");
    await copySealedValue(source.id, target.id);
    expect(await readings(TENANT, target.id)).toEqual([]);
  });

  it("does not decrypt an older version copied over the current one", async () => {
    const first = await vault.createSecret(TENANT, "rotated", "old-value");
    const second = await vault.rotateSecret(TENANT, "rotated", "new-value");
    expect(await vault.decryptSecret(TENANT, second.id)).toBe("new-value");
    await copySealedValue(first.id, second.id);
    expect(await readings(TENANT, second.id)).toEqual([]);
  });
});

describe("agent signing keys", () => {
  it("does not sign with a key copied from another agent or tenant", async () => {
    const vault = new Vault({ masterPassword: MASTER_PASSWORD });
    const target = await vault.createAgent(TENANT, "relocation-target", "Target");
    await vault.createAgent(TENANT, "relocation-sibling", "Sibling");
    await vault.createAgent(OTHER_TENANT, "relocation-foreign", "Foreign");

    const evmKey = (agentId: string) =>
      and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm"));
    const sealed = async (agentId: string) => {
      const [row] = await getDb().select().from(encryptedChainKeys).where(evmKey(agentId));
      const { ciphertext, iv, tag, salt } = row!;
      return { ciphertext, iv, tag, salt };
    };
    const sign = () => vault.signMessage(TENANT, "relocation-target", "hello");
    const signer = async () =>
      recoverMessageAddress({ message: "hello", signature: (await sign()) as `0x${string}` });

    expect((await signer()).toLowerCase()).toBe(target.walletAddress.toLowerCase());

    const original = await sealed("relocation-target");
    for (const other of ["relocation-sibling", "relocation-foreign"]) {
      await getDb()
        .update(encryptedChainKeys)
        .set(await sealed(other))
        .where(evmKey("relocation-target"));
      await expect(sign()).rejects.toThrow();
    }

    await getDb().update(encryptedChainKeys).set(original).where(evmKey("relocation-target"));
    expect((await signer()).toLowerCase()).toBe(target.walletAddress.toLowerCase());
  });
});
