// SEC-023/SEC-024 regression tests for Vault.importKey.
//
// SEC-023: importing a Solana key for a legacy (pre-multi-chain) agent used to
// delete the legacy encrypted_keys row — the sole store of the agent's EVM key —
// and insert a Solana-AAD row there, permanently bricking EVM signing.
//
// SEC-024: importKey used to upsert a server-managed key over a wallet row
// marked custody:"external", silently converting the wallet back to server
// custody while the metadata kept claiming external custody.

import { afterAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Keypair } from "@solana/web3.js";
import {
  agents,
  agentWallets,
  and,
  encryptedChainKeys,
  encryptedKeys,
  eq,
  getDb,
  isNull,
  tenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { generatePrivateKey } from "viem/accounts";
import type {
  ExternalKeyCustodyProvider,
  ExternalKeyHandleImportRequest,
  ExternalKeyHandleRegistration,
} from "../external-key-custody";
import { AgentChangedError, ProtectedAgentCustodyError, Vault } from "../vault";

setDefaultTimeout(30000);

const MASTER_PASSWORD = "test-vault-import-key";
const TENANT_ID = "import-tenant";

const openClients: Array<{ close: () => Promise<void> }> = [];

async function freshVault(provider?: ExternalKeyCustodyProvider): Promise<Vault> {
  const { db, client } = await createPGLiteDb("memory://");
  openClients.push(client);
  setPGLiteOverride(db as never, async () => {
    await client.close();
  });

  await getDb().insert(tenants).values({
    id: TENANT_ID,
    name: "Import Tenant",
    apiKeyHash: "import-hash",
  });

  return new Vault({ masterPassword: MASTER_PASSWORD, externalKeyCustodyProvider: provider });
}

function solanaKeyHex(): string {
  return Buffer.from(Keypair.generate().secretKey).toString("hex");
}

class RaceTestProvider implements ExternalKeyCustodyProvider {
  id = "race-test-provider";
  readonly contractVersion = 1 as const;
  registrationCalls = 0;

  async registerKeyHandle(
    request: ExternalKeyHandleImportRequest,
  ): Promise<ExternalKeyHandleRegistration> {
    this.registrationCalls += 1;
    return {
      custody: "external",
      tenantId: request.tenantId,
      agentId: request.agentId,
      chainFamily: request.chainFamily,
      address: request.address,
      handle: request.handle,
      venue: request.venue ?? null,
      purpose: request.purpose ?? null,
      metadata: request.metadata ?? {},
      registeredAt: new Date("2026-06-05T00:00:00.000Z"),
      exportablePrivateKey: false,
      signingAvailability: "not-supported",
    };
  }
}

describe("Vault.importKey custody hardening", () => {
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

  test("SEC-023: importing a Solana key preserves the legacy EVM encrypted_keys row", async () => {
    const agentId = "legacy-evm-agent";
    const evmKey = generatePrivateKey();
    await vault.importKey(TENANT_ID, agentId, evmKey, "evm");

    // Simulate a pre-multi-chain legacy agent: its EVM key lives ONLY in the
    // legacy encrypted_keys table (no encrypted_chain_keys / agent_wallets).
    await getDb()
      .delete(encryptedChainKeys)
      .where(
        and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm")),
      );
    await getDb()
      .delete(agentWallets)
      .where(and(eq(agentWallets.agentId, agentId), eq(agentWallets.chainFamily, "evm")));

    await vault.importKey(TENANT_ID, agentId, solanaKeyHex(), "solana");

    // The legacy row must survive untouched (exactly one row, still the EVM key).
    const legacyRows = await getDb()
      .select()
      .from(encryptedKeys)
      .where(eq(encryptedKeys.agentId, agentId));
    expect(legacyRows).toHaveLength(1);

    const keyStore = (
      vault as unknown as {
        keyStore: { decrypt: (row: unknown, ctx: unknown) => Promise<string> };
      }
    ).keyStore;
    const decrypted = await keyStore.decrypt(legacyRows[0], {
      tenantId: TENANT_ID,
      agentId,
      chainFamily: "evm",
      venue: null,
    });
    expect(decrypted.toLowerCase()).toBe(evmKey.toLowerCase());

    // The Solana key landed in the multi-wallet table as usual.
    const solRows = await getDb()
      .select()
      .from(encryptedChainKeys)
      .where(
        and(
          eq(encryptedChainKeys.agentId, agentId),
          eq(encryptedChainKeys.chainFamily, "solana"),
          isNull(encryptedChainKeys.venue),
        ),
      );
    expect(solRows).toHaveLength(1);
  });

  test("SEC-024: importKey rejects wallets marked as external custody", async () => {
    const agentId = "external-custody-agent";
    await vault.createAgent(TENANT_ID, agentId, "External Custody Agent");
    await getDb()
      .update(agentWallets)
      .set({
        metadata: {
          custody: "external",
          externalKey: {
            providerId: "aws-kms",
            keyId: "arn:aws:kms:us-east-1:123:key/abc",
            registeredAt: new Date().toISOString(),
            exportablePrivateKey: false,
            signingAvailability: "sign-only",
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

    const [before] = await getDb()
      .select({ ciphertext: encryptedChainKeys.ciphertext })
      .from(encryptedChainKeys)
      .where(
        and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm")),
      );

    await expect(vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm")).rejects.toThrow(
      /external-custody/,
    );

    // The server-managed key material must be untouched by the rejected import.
    const [after] = await getDb()
      .select({ ciphertext: encryptedChainKeys.ciphertext })
      .from(encryptedChainKeys)
      .where(
        and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm")),
      );
    expect(after.ciphertext).toBe(before.ciphertext);
  });

  test("SEC-024: a Solana import is also rejected over an external-custody wallet", async () => {
    const agentId = "external-custody-sol-agent";
    await vault.createAgent(TENANT_ID, agentId, "External Sol Agent");
    await getDb()
      .update(agentWallets)
      .set({
        metadata: {
          custody: "external",
          externalKey: {
            providerId: "aws-kms",
            keyId: "arn:aws:kms:us-east-1:123:key/def",
            registeredAt: new Date().toISOString(),
            exportablePrivateKey: false,
            signingAvailability: "sign-only",
          },
        },
      })
      .where(
        and(
          eq(agentWallets.agentId, agentId),
          eq(agentWallets.chainFamily, "solana"),
          isNull(agentWallets.venue),
        ),
      );

    await expect(vault.importKey(TENANT_ID, agentId, solanaKeyHex(), "solana")).rejects.toThrow(
      /external-custody/,
    );
  });

  // The importKey / importExternalKeyHandle custody guards are
  // check-then-act with no DB-level serialization — two concurrent admin
  // custody ops for the same scope could interleave and BOTH commit, leaving
  // a server-managed key shadowing an external-custody wallet. The guards now
  // run inside a per-scope advisory-locked transaction, so exactly one
  // transition can commit and the loser fails closed.
  test("concurrent importKey and importExternalKeyHandle cannot both win a custody transition", async () => {
    vault = await freshVault(new RaceTestProvider());
    const agentId = "race-agent";
    await vault.createAgent(TENANT_ID, agentId, "Race Agent");
    // Bare agent: strip the server-managed rows createAgent provisioned so
    // both custody transitions start from an empty (evm, venue-less) scope.
    await getDb()
      .delete(encryptedChainKeys)
      .where(
        and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm")),
      );
    await getDb()
      .delete(agentWallets)
      .where(and(eq(agentWallets.agentId, agentId), eq(agentWallets.chainFamily, "evm")));

    const results = await Promise.allSettled([
      vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm"),
      vault.importExternalKeyHandle({
        tenantId: TENANT_ID,
        agentId,
        chainFamily: "evm",
        address: "0x1111111111111111111111111111111111111111",
        handle: { providerId: "race-hsm", keyId: "key-1" },
      }),
    ]);

    // Exactly one custody transition may commit; the loser must fail closed.
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(results.filter((r) => r.status === "rejected")).toHaveLength(1);

    // Final state must be consistent: never both a server-managed key AND an
    // external-custody wallet row in the same scope.
    const [chainKey] = await getDb()
      .select({ id: encryptedChainKeys.id })
      .from(encryptedChainKeys)
      .where(
        and(
          eq(encryptedChainKeys.agentId, agentId),
          eq(encryptedChainKeys.chainFamily, "evm"),
          isNull(encryptedChainKeys.venue),
        ),
      );
    const [wallet] = await getDb()
      .select({ metadata: agentWallets.metadata })
      .from(agentWallets)
      .where(
        and(
          eq(agentWallets.agentId, agentId),
          eq(agentWallets.chainFamily, "evm"),
          isNull(agentWallets.venue),
        ),
      );
    const walletIsExternal =
      wallet?.metadata != null &&
      typeof wallet.metadata === "object" &&
      (wallet.metadata as Record<string, unknown>).custody === "external";
    expect(chainKey != null && walletIsExternal).toBe(false);
  });

  test("rejects known local-custody conflicts before contacting the external provider", async () => {
    const provider = new RaceTestProvider();
    vault = await freshVault(provider);
    const agentId = "provider-precheck-agent";
    await vault.createAgent(TENANT_ID, agentId, "Provider Precheck Agent");
    // Exercise the multi-chain-key fast-fail specifically, not the older
    // legacy-key precheck. The local encrypted_chain_keys/wallet rows remain.
    await getDb().delete(encryptedKeys).where(eq(encryptedKeys.agentId, agentId));

    await expect(
      vault.importExternalKeyHandle({
        tenantId: TENANT_ID,
        agentId,
        chainFamily: "evm",
        address: "0x1111111111111111111111111111111111111111",
        handle: { providerId: "race-hsm", keyId: "must-not-be-disclosed" },
      }),
    ).rejects.toThrow(/server-managed/);
    expect(provider.registrationCalls).toBe(0);
  });

  test("rejects a legacy EVM key after a Solana import changes the primary wallet family", async () => {
    const provider = new RaceTestProvider();
    vault = await freshVault(provider);
    const agentId = "legacy-evm-after-solana-agent";

    await vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm");
    // Reproduce a pre-multi-wallet EVM agent: only encrypted_keys retains its
    // EVM key. A later Solana import changes agents.walletAddress to Solana but
    // intentionally preserves that legacy EVM row (SEC-023).
    await getDb()
      .delete(encryptedChainKeys)
      .where(
        and(eq(encryptedChainKeys.agentId, agentId), eq(encryptedChainKeys.chainFamily, "evm")),
      );
    await getDb()
      .delete(agentWallets)
      .where(and(eq(agentWallets.agentId, agentId), eq(agentWallets.chainFamily, "evm")));
    await vault.importKey(TENANT_ID, agentId, solanaKeyHex(), "solana");

    await expect(
      vault.importExternalKeyHandle({
        tenantId: TENANT_ID,
        agentId,
        chainFamily: "evm",
        address: "0x1111111111111111111111111111111111111111",
        handle: { providerId: "race-hsm", keyId: "must-not-be-disclosed-after-solana" },
      }),
    ).rejects.toThrow(/legacy server-managed key/);
    expect(provider.registrationCalls).toBe(0);
  });

  test("existing-only import authorizes the CURRENT row: a replacement with identical exposed fields is not mistaken for the original (#966)", async () => {
    const agentId = "identical-replacement-agent";
    const key = generatePrivateKey();
    const original = await vault.importKey(TENANT_ID, agentId, key, "evm");
    const [before] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    // Replace the agent with a row that reproduces every exposed field: the
    // same supplied key material (same address), the same createdAt
    // millisecond and the same platform binding. Only its owner differs.
    await getDb().delete(agents).where(eq(agents.id, agentId));
    const replacement = await vault.importKey(TENANT_ID, agentId, key, "evm");
    const replacementOwner = "00000000-0000-4000-8000-0000000000aa";
    await getDb()
      .update(agents)
      .set({ createdAt: before.createdAt, ownerUserId: replacementOwner })
      .where(eq(agents.id, agentId));
    const [current] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    expect(replacement.walletAddress).toBe(original.walletAddress);
    expect(current.createdAt.getTime()).toBe(before.createdAt.getTime());
    expect(current.walletAddress).toBe(before.walletAddress);
    expect(current.platformId).toBe(before.platformId);
    const keysBefore = await getDb()
      .select()
      .from(encryptedChainKeys)
      .where(eq(encryptedChainKeys.agentId, agentId));

    // The caller authorized an import into an agent with no owner. That is
    // decided on the row locked now, so the identical-looking replacement is
    // refused and nothing is written.
    const seen: Array<string | null> = [];
    await expect(
      vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
        expectedGeneration: {
          kind: "existing",
          authorize: (locked) => {
            seen.push(locked.ownerUserId);
            if (locked.ownerUserId !== null) throw new Error("not the authorized agent");
          },
        },
      }),
    ).rejects.toThrow("not the authorized agent");
    expect(seen).toEqual([replacementOwner]);
    expect(
      await getDb()
        .select()
        .from(encryptedChainKeys)
        .where(eq(encryptedChainKeys.agentId, agentId)),
    ).toEqual(keysBefore);
    expect((await getDb().select().from(agents).where(eq(agents.id, agentId)))[0]).toEqual(current);

    // A missing row is a conflict, never a create; an authorized current row
    // is written.
    await expect(
      vault.importKey(TENANT_ID, "identical-replacement-missing", generatePrivateKey(), "evm", {
        expectedGeneration: { kind: "existing", authorize: () => {} },
      }),
    ).rejects.toThrow("Agent changed concurrently");

    // Generation binding: the generation recorded from the ORIGINAL row
    // never matches the identical-looking replacement, with no field compared.
    const recorded = await vault.getAgentGeneration(TENANT_ID, agentId);
    expect(recorded).not.toBeNull();
    const [snapshot] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    await getDb().delete(agents).where(eq(agents.id, agentId));
    // The old generation is supplied in the INSERT; the database overrides it.
    await getDb().insert(agents).values(snapshot);
    const [recreatedRow] = await getDb().select().from(agents).where(eq(agents.id, agentId));
    expect({ ...recreatedRow, generation: 0 }).toEqual({ ...snapshot, generation: 0 });
    expect(recreatedRow.generation).toBeGreaterThan(recorded as number);
    // Precedence: with a session generation the stale binding is reported
    // even when the row has become protected; without one, posture decides.
    await getDb()
      .update(agents)
      .set({
        isProtected: true,
        protectedConfig: {
          version: 1,
          pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
          officerUserIds: ["00000000-0000-4000-8000-0000000000ac"],
          requiredApprovals: 1,
          reviewDigestPolicy: "required",
        },
      })
      .where(eq(agents.id, agentId));
    await expect(
      vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
        expectedGeneration: { kind: "existing", authorize: () => {}, sessionGeneration: recorded },
      }),
    ).rejects.toBeInstanceOf(AgentChangedError);
    await expect(
      vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
        expectedGeneration: { kind: "existing", authorize: () => {} },
      }),
    ).rejects.toBeInstanceOf(ProtectedAgentCustodyError);
    await getDb()
      .update(agents)
      .set({ isProtected: false, protectedConfig: null })
      .where(eq(agents.id, agentId));
    for (const sessionGeneration of [recorded, null]) {
      await expect(
        vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
          expectedGeneration: { kind: "existing", authorize: () => {}, sessionGeneration },
        }),
      ).rejects.toBeInstanceOf(AgentChangedError);
    }
    await getDb()
      .update(agents)
      .set({ ownerUserId: replacementOwner })
      .where(eq(agents.id, agentId));
    const accepted = await vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
      expectedGeneration: {
        kind: "existing",
        authorize: (locked) => {
          if (locked.ownerUserId !== replacementOwner) throw new Error("not the authorized agent");
        },
      },
    });
    expect(accepted.walletAddress).not.toBe(original.walletAddress);
  });

  test("no row version (xmin) is read anywhere; the generation is compared only when a session supplies one (#966)", async () => {
    const source = readFileSync(join(import.meta.dir, "..", "vault.ts"), "utf8");
    expect(source).not.toContain("xmin");
    expect(source).not.toContain("RowVersion");
    const helper = source.slice(
      source.indexOf("async function lockTenantAgentForCustody("),
      source.indexOf("export function linkedTransactionsLockKey("),
    );
    const compare = helper.indexOf("locked.generation !== recorded");
    expect(compare).toBeGreaterThan(0);
    expect(
      helper.lastIndexOf("expectedGeneration.sessionGeneration !== undefined", compare),
    ).toBeGreaterThan(0);
    // The generation compare precedes the protected refusal.
    expect(helper.indexOf("throw new ProtectedAgentCustodyError()")).toBeGreaterThan(compare);

    // A single-request existing-only import is authorized on the locked row
    // and binds no generation.
    const agentId = "no-generation-binding-agent";
    await vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm");
    const authorized: string[] = [];
    await vault.importKey(TENANT_ID, agentId, generatePrivateKey(), "evm", {
      expectedGeneration: {
        kind: "existing",
        authorize: (locked) => {
          authorized.push(locked.id);
        },
      },
    });
    expect(authorized).toEqual([agentId]);
  });

  test("non-EVM addresses are never case-folded when authorizing a restore (#966)", () => {
    const source = readFileSync(join(import.meta.dir, "..", "vault.ts"), "utf8");
    expect(source).not.toContain("sameAgentIncarnation");
    expect(source).not.toContain("solanaAddress.toLowerCase()");
    expect(source).toContain("solanaWallet.address !== material.solanaAddress");
  });

  // Structural guard (PGlite serializes transactions, so the lock itself is
  // exercised but cannot interleave here): both custody transitions must take
  // the advisory lock INSIDE their transaction, before any custody check or
  // write, and the provider call must stay outside the lock.
  test("custody transitions lock before their guards (source structure)", () => {
    const source = readFileSync(join(import.meta.dir, "..", "vault.ts"), "utf8");

    const importKeyBody = source.slice(
      source.indexOf("async importKey("),
      source.indexOf("async importExternalKeyHandle("),
    );
    const ikTx = importKeyBody.indexOf("await custodyTransaction(db,");
    // Canonical order (#966): one shared helper takes tenant parent,
    // authority, sorted custody and the agent row with its protected posture;
    // the custody guard and the branch then use that locked row.
    const helper = source.slice(
      source.indexOf("async function lockTenantAgentForCustody("),
      source.indexOf("export function linkedTransactionsLockKey("),
    );
    const hParent = helper.indexOf('.for("key share")');
    const hAuthority = helper.indexOf("lockAgentAuthorities(");
    const hCustody = helper.indexOf("lockCustodyTuples(");
    const hRow = helper.indexOf('.for("update")');
    const hProtected = helper.indexOf("locked?.isProtected");
    const hGeneration = helper.indexOf("expectedGeneration.authorize(locked)");
    expect(hParent).toBeGreaterThan(0);
    expect(hAuthority).toBeGreaterThan(hParent);
    expect(hCustody).toBeGreaterThan(hAuthority);
    expect(hRow).toBeGreaterThan(hCustody);
    expect(hProtected).toBeGreaterThan(hRow);
    expect(hGeneration).toBeGreaterThan(hRow);

    const ikHelper = importKeyBody.indexOf("lockTenantAgentForCustody(");
    const ikGuard = importKeyBody.indexOf("isExternalKeyWalletMetadata(externalWallet.metadata)");
    const ikBranch = importKeyBody.indexOf("if (lockedAgent) {");
    expect(ikTx).toBeGreaterThanOrEqual(0);
    expect(ikHelper).toBeGreaterThan(ikTx);
    expect(ikGuard).toBeGreaterThan(ikHelper);
    expect(ikBranch).toBeGreaterThan(ikGuard);
    expect(importKeyBody).toContain("unit.expectedGeneration");

    const importExternalBody = source.slice(
      source.indexOf("async importExternalKeyHandle("),
      source.indexOf("async registerExternalKeyHandle("),
    );
    const ieTx = importExternalBody.indexOf("await custodyTransaction(db,");
    const ieLock = importExternalBody.indexOf("lockTenantAgentForCustody(");
    const ieGuard = importExternalBody.indexOf("over a server-managed signing key", ieLock);
    const ieWrite = importExternalBody.indexOf(".insert(agentWallets)");
    const ieProvider = importExternalBody.indexOf("registerKeyHandle(request)");
    expect(ieTx).toBeGreaterThanOrEqual(0);
    expect(ieLock).toBeGreaterThan(ieTx);
    expect(ieGuard).toBeGreaterThan(ieLock);
    expect(ieWrite).toBeGreaterThan(ieLock);
    expect(ieProvider).toBeGreaterThanOrEqual(0);
    expect(ieProvider).toBeLessThan(ieTx);
    expect(source).toContain("lockCustodyTuples(tx, tenantId, agentId, tuples)");
  });
});
