/**
 * Typed-data authorized-wallet assertion (issue #870 polish).
 *
 * The vault never uses `expectedWalletAddress` to select a key. It is a
 * fail-closed assertion: the scoped wallet row and decrypted key must both
 * derive that address under the custody lock. These tests pin three things:
 *
 *   1. A supplied-but-blank assertion ("" or whitespace) throws an explicit
 *      error instead of degrading into "no assertion supplied".
 *   2. The TRIMMED address is what the comparisons use, so a padded but
 *      correct address still signs and a padded wrong address still fails.
 *   3. Polymarket has the same mandatory binding as Hyperliquid.
 */
import { afterAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import { agentWallets, and, eq, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { recoverTypedDataAddress } from "viem";
import { KeyStore } from "../keystore";
import { backendFromKeyStore } from "../keystore-backend";
import { normalizeExpectedWalletAddress, Vault } from "../vault";

const MASTER_PASSWORD = "test-typed-data-wallet-assertion";
const TENANT_ID = "assertion-tenant";
const AGENT_ID = "assertion-agent";
const OTHER_WALLET = "0x2222222222222222222222222222222222222222";
const BLANK_ERROR = "Typed-data wallet assertion must not be empty or whitespace";
const MISMATCH_ERROR = "Typed-data signer no longer matches the authorized wallet";

setDefaultTimeout(30000);

const openClients: Array<{ close: () => Promise<void> }> = [];

async function freshVault(): Promise<Vault> {
  delete process.env.STEWARD_ALLOW_LEGACY_KEYSTORE_DECRYPT_FALLBACK;
  const { db, client } = await createPGLiteDb("memory://");
  openClients.push(client);
  setPGLiteOverride(db as never, async () => {
    await client.close();
  });
  await getDb()
    .insert(tenants)
    .values({ id: TENANT_ID, name: "Assertion Tenant", apiKeyHash: "assertion-hash" });
  return new Vault({
    masterPassword: MASTER_PASSWORD,
    keystoreBackend: backendFromKeyStore(new KeyStore(MASTER_PASSWORD)),
  });
}

const typedDataBody = {
  domain: { name: "Steward wallet binding", version: "1", chainId: 137 },
  types: { Binding: [{ name: "session", type: "string" }] },
  primaryType: "Binding",
  value: { session: "session-under-test" },
};

function typedData(venue: "hyperliquid" | "polymarket") {
  return { agentId: AGENT_ID, tenantId: TENANT_ID, venue, ...typedDataBody };
}

async function provision(vault: Vault, venue: "hyperliquid" | "polymarket"): Promise<string> {
  await vault.provisionVenueWallet({
    tenantId: TENANT_ID,
    agentId: AGENT_ID,
    venue,
    chainFamily: "evm",
    approvedAddresses: [],
  });
  const [row] = await getDb()
    .select({ address: agentWallets.address })
    .from(agentWallets)
    .where(and(eq(agentWallets.agentId, AGENT_ID), eq(agentWallets.venue, venue)));
  expect(row?.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
  return row!.address;
}

async function recover(signature: string): Promise<string> {
  return recoverTypedDataAddress({
    domain: typedDataBody.domain,
    types: typedDataBody.types,
    primaryType: "Binding",
    message: typedDataBody.value,
    signature: signature as `0x${string}`,
  });
}

describe("normalizeExpectedWalletAddress", () => {
  test("undefined stays absent while explicit null fails closed", () => {
    expect(normalizeExpectedWalletAddress(undefined)).toBeUndefined();
    expect(() => normalizeExpectedWalletAddress(null)).toThrow(
      "Typed-data wallet assertion must be a string address",
    );
  });

  test("blank assertions throw instead of reading as absent", () => {
    for (const blank of ["", " ", "   ", "\t", "\n", " \r\n\t "]) {
      expect(() => normalizeExpectedWalletAddress(blank)).toThrow(BLANK_ERROR);
    }
  });

  test("non-string assertions throw", () => {
    for (const bad of [0, 1, true, false, {}, []]) {
      expect(() => normalizeExpectedWalletAddress(bad)).toThrow(
        "Typed-data wallet assertion must be a string address",
      );
    }
  });

  test("returns the trimmed address", () => {
    expect(normalizeExpectedWalletAddress(`  ${OTHER_WALLET}\n`)).toBe(OTHER_WALLET);
    expect(normalizeExpectedWalletAddress(OTHER_WALLET)).toBe(OTHER_WALLET);
  });
});

describe("Vault.signTypedData authorized-wallet assertion", () => {
  let vault: Vault;

  beforeEach(async () => {
    vault = await freshVault();
    await vault.createAgent(TENANT_ID, AGENT_ID, "Assertion Agent");
  });

  afterAll(async () => {
    for (const client of openClients) await client.close().catch(() => {});
    openClients.length = 0;
  });

  for (const venue of ["hyperliquid", "polymarket"] as const) {
    const label = venue === "hyperliquid" ? "Hyperliquid" : "Polymarket";

    test(`${venue}: a missing assertion fails closed`, async () => {
      await provision(vault, venue);
      await expect(vault.signTypedData(typedData(venue))).rejects.toThrow(
        `${label} typed-data signing requires an authorized wallet assertion`,
      );
    });

    test(`${venue}: empty and whitespace-only assertions fail closed with the explicit error`, async () => {
      await provision(vault, venue);
      for (const blank of ["", " ", "   ", "\t\n"]) {
        await expect(
          vault.signTypedData({ ...typedData(venue), expectedWalletAddress: blank }),
        ).rejects.toThrow(BLANK_ERROR);
      }
    });

    test(`${venue}: the trimmed address is what gets compared`, async () => {
      const address = await provision(vault, venue);

      const exact = await vault.signTypedData({
        ...typedData(venue),
        expectedWalletAddress: address,
      });
      expect((await recover(exact)).toLowerCase()).toBe(address.toLowerCase());

      // Padding around the CORRECT address still signs with the same key.
      const padded = await vault.signTypedData({
        ...typedData(venue),
        expectedWalletAddress: `  ${address}\n`,
      });
      expect(padded).toBe(exact);

      // Padding around a WRONG address is still a mismatch, not a bypass.
      await expect(
        vault.signTypedData({
          ...typedData(venue),
          expectedWalletAddress: ` ${OTHER_WALLET} `,
        }),
      ).rejects.toThrow(MISMATCH_ERROR);
    });

    test(`${venue}: a wallet row rotated after authorization refuses to sign`, async () => {
      const address = await provision(vault, venue);
      await getDb()
        .update(agentWallets)
        .set({ address: OTHER_WALLET })
        .where(and(eq(agentWallets.agentId, AGENT_ID), eq(agentWallets.venue, venue)));

      // Neither the stale authorization nor the new row address may sign: the
      // row and the decrypted key must BOTH derive the asserted address.
      await expect(
        vault.signTypedData({ ...typedData(venue), expectedWalletAddress: address }),
      ).rejects.toThrow(MISMATCH_ERROR);
      await expect(
        vault.signTypedData({ ...typedData(venue), expectedWalletAddress: OTHER_WALLET }),
      ).rejects.toThrow(MISMATCH_ERROR);
    });
  }

  test("unscoped signing: a blank assertion throws rather than signing unbound", async () => {
    const unscoped = {
      agentId: AGENT_ID,
      tenantId: TENANT_ID,
      ...typedDataBody,
    };
    // No assertion is still allowed for the unscoped (null-venue) wallet.
    const signature = await vault.signTypedData(unscoped);
    expect(signature).toMatch(/^0x[0-9a-f]{130}$/i);

    for (const blank of ["", "   "]) {
      await expect(
        vault.signTypedData({ ...unscoped, expectedWalletAddress: blank }),
      ).rejects.toThrow(BLANK_ERROR);
    }
  });
});
