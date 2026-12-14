/**
 * Order identity against the real pinned SDKs: clob-client builds and signs,
 * order-utils hashes. Only clob-client's HTTP GETs (tick size, fee rate) are
 * stubbed; no network. The expected digest is recomputed independently with
 * viem from the exchange's published EIP-712 domain and Order struct.
 */
import { afterEach, describe, expect, setSystemTime, spyOn, test } from "bun:test";
import { ClobClient } from "@polymarket/clob-client";
import {
  type Hex,
  hashTypedData,
  keccak256,
  recoverTypedDataAddress,
  type TypedDataDomain,
  toHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { EthersSignerLike, PolymarketAccount } from "./credentials.js";
import { PolymarketExecutionAdapter } from "./execution.js";

// Deterministic, non-secret fixture key derived from a label.
const fixtureKey = keccak256(toHex("steward polymarket order identity fixture"));
const wallet = privateKeyToAccount(fixtureKey);
const TOKEN_ID = "71321045679252212594626385532706912750332728571942532289631379312455583992563";
// Polygon CTF exchanges, as published by Polymarket (independent of the SDK).
const CTF_EXCHANGE = "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E";
const NEG_RISK_CTF_EXCHANGE = "0xC5d563A36AE78145C45a50134d48A1215220f80a";
const ORDER_TYPES = {
  Order: [
    { name: "salt", type: "uint256" },
    { name: "maker", type: "address" },
    { name: "signer", type: "address" },
    { name: "taker", type: "address" },
    { name: "tokenId", type: "uint256" },
    { name: "makerAmount", type: "uint256" },
    { name: "takerAmount", type: "uint256" },
    { name: "expiration", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "feeRateBps", type: "uint256" },
    { name: "side", type: "uint8" },
    { name: "signatureType", type: "uint8" },
  ],
} as const;

type Signed = Record<string, string | number> & { signature: Hex };

function fixtureSigner(): EthersSignerLike & { domains: TypedDataDomain[] } {
  const domains: TypedDataDomain[] = [];
  return {
    domains,
    address: wallet.address,
    async getAddress() {
      return wallet.address;
    },
    async _signTypedData(...args: unknown[]) {
      const [domain, types, message] = args as [
        TypedDataDomain,
        Record<string, Array<{ name: string; type: string }>>,
        Record<string, unknown>,
      ];
      domains.push(domain);
      return wallet.signTypedData({ domain, types, primaryType: "Order", message });
    },
  };
}

function independentDigest(signed: Signed, verifyingContract: Hex): Hex {
  const n = (k: string) => BigInt(String(signed[k]));
  return hashTypedData({
    domain: { name: "Polymarket CTF Exchange", version: "1", chainId: 137, verifyingContract },
    types: ORDER_TYPES,
    primaryType: "Order",
    message: {
      salt: n("salt"),
      maker: String(signed.maker) as Hex,
      signer: String(signed.signer) as Hex,
      taker: String(signed.taker) as Hex,
      tokenId: n("tokenId"),
      makerAmount: n("makerAmount"),
      takerAmount: n("takerAmount"),
      expiration: n("expiration"),
      nonce: n("nonce"),
      feeRateBps: n("feeRateBps"),
      side: Number(signed.side),
      signatureType: Number(signed.signatureType),
    },
  });
}

async function buildFixture(negRisk: boolean) {
  // order-utils salts with Math.round(Math.random() * Date.now()); pin both.
  setSystemTime(new Date("2026-01-01T00:00:00Z"));
  spyOn(Math, "random").mockReturnValue(0.25);
  spyOn(ClobClient.prototype as never, "get").mockImplementation((async (endpoint: string) => {
    const path = new URL(endpoint).pathname;
    if (path === "/tick-size") return { minimum_tick_size: 0.01 };
    if (path === "/fee-rate") return { base_fee: 0 };
    throw new Error(`unexpected CLOB GET ${path}`);
  }) as never);
  const signer = fixtureSigner();
  const account: PolymarketAccount = {
    apiCredentials: { key: "k", secret: "s", passphrase: "p" },
    funderAddress: wallet.address,
    signer,
    signatureType: 0,
  };
  const adapter = new PolymarketExecutionAdapter(account, {
    clobUrl: "https://clob.fixture.invalid",
  });
  const signed = (await adapter.buildSignedOrder({
    tokenId: TOKEN_ID,
    side: "buy",
    amount: 10,
    price: 0.5,
    tickSize: "0.01",
    negRisk,
  })) as Signed;
  return { adapter, signed, signer };
}

afterEach(() => {
  setSystemTime();
});

describe("PolymarketExecutionAdapter.orderIdentity (real SDKs)", () => {
  const cases = [
    { name: "normal CTF market", negRisk: false, exchange: CTF_EXCHANGE },
    { name: "neg-risk market", negRisk: true, exchange: NEG_RISK_CTF_EXCHANGE },
  ] as const;
  for (const { name, negRisk, exchange } of cases) {
    test(`${name}: identity is the signed EIP-712 digest under the signing exchange`, async () => {
      const { adapter, signed, signer } = await buildFixture(negRisk);
      try {
        expect(signer.domains).toHaveLength(1);
        expect(String(signer.domains[0].verifyingContract).toLowerCase()).toBe(
          exchange.toLowerCase(),
        );
        const identity = await adapter.orderIdentity(signed);
        expect(identity).toMatch(/^0x[0-9a-f]{64}$/);
        expect(identity).toBe(independentDigest(signed, exchange));
        // The signature commits to exactly this digest.
        const recovered = await recoverTypedDataAddress({
          domain: {
            name: "Polymarket CTF Exchange",
            version: "1",
            chainId: 137,
            verifyingContract: exchange as Hex,
          },
          types: ORDER_TYPES,
          primaryType: "Order",
          message: {
            salt: BigInt(String(signed.salt)),
            maker: String(signed.maker) as Hex,
            signer: String(signed.signer) as Hex,
            taker: String(signed.taker) as Hex,
            tokenId: BigInt(String(signed.tokenId)),
            makerAmount: BigInt(String(signed.makerAmount)),
            takerAmount: BigInt(String(signed.takerAmount)),
            expiration: BigInt(String(signed.expiration)),
            nonce: BigInt(String(signed.nonce)),
            feeRateBps: BigInt(String(signed.feeRateBps)),
            side: Number(signed.side),
            signatureType: Number(signed.signatureType),
          },
          signature: signed.signature,
        });
        expect(recovered).toBe(wallet.address);
        // The other exchange's domain yields a different id.
        const other = negRisk ? CTF_EXCHANGE : NEG_RISK_CTF_EXCHANGE;
        expect(identity).not.toBe(independentDigest(signed, other));
      } finally {
        (Math.random as unknown as { mockRestore(): void }).mockRestore();
        (ClobClient.prototype as unknown as { get: { mockRestore(): void } }).get.mockRestore();
      }
    });
  }

  test("fixture digests are stable", async () => {
    const digests: string[] = [];
    for (const negRisk of [false, true]) {
      const { adapter, signed } = await buildFixture(negRisk);
      try {
        digests.push(await adapter.orderIdentity(signed));
      } finally {
        (Math.random as unknown as { mockRestore(): void }).mockRestore();
        (ClobClient.prototype as unknown as { get: { mockRestore(): void } }).get.mockRestore();
      }
    }
    expect(digests).toEqual([
      "0x2550eb96ecaf6f1e2343e61305af6f3a6485db3977631386efc12955a0a5fc6e",
      "0x2c9ed56f527af0f3477a2db888ef74ebd3cc42430ea26942ab93e7c26edc9252",
    ]);
  });

  test("an order this adapter did not build fails closed", async () => {
    const { adapter } = await buildFixture(false);
    try {
      await expect(adapter.orderIdentity({ salt: "1" })).rejects.toThrow(/built by this adapter/);
      await expect(adapter.orderIdentity(null)).rejects.toThrow(/built by this adapter/);
    } finally {
      (Math.random as unknown as { mockRestore(): void }).mockRestore();
      (ClobClient.prototype as unknown as { get: { mockRestore(): void } }).get.mockRestore();
    }
  });

  test("regression: clob-client's own OrderBuilder has no hash path", () => {
    const client = new ClobClient("https://clob.fixture.invalid", 137);
    const builder = (client as unknown as { orderBuilder: Record<string, unknown> }).orderBuilder;
    expect(typeof builder.buildOrder).toBe("function");
    expect(builder.buildOrderTypedData).toBeUndefined();
    expect(builder.buildOrderHash).toBeUndefined();
    const legacy = () =>
      (builder as unknown as { buildOrderHash(x: unknown): string }).buildOrderHash(
        (builder as unknown as { buildOrderTypedData(x: unknown): unknown }).buildOrderTypedData(
          {},
        ),
      );
    expect(legacy).toThrow(TypeError);
  });
});
